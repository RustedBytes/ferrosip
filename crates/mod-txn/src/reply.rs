//! Replies: those received for our branches (`handle_reply`) and those we send (`t_reply`).

use super::*;

impl Tm {
    /// `t_reply(code, reason)`: stateful in a `failure_route`, else stateless.
    pub(crate) fn t_reply(&self, ctx: &mut Ctx<'_, '_>, code: u16, reason: &str) -> i32 {
        let Some(skey) = ctx
            .ext::<InFailure>()
            .map(|f| f.skey.clone())
            .or_else(|| ctx.ext::<InResume>().map(|r| r.skey.clone()))
            .or_else(|| ctx.ext::<NewTran>().map(|n| n.skey.clone()))
        else {
            // No transaction kept here; after a failed relay tm still
            // answers for the request (`TxnReply`): this is its final.
            return if matches!(ctx.send_reply(code, reason), Ok(true)) { 1 } else { -1 };
        };
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let mut io = Vec::new();
        let done = self.txns.with(&skey, |t| {
            if t.final_sent {
                return false;
            }
            let Some(r) = synth(&t.orig_req, code, reason) else { return false };
            let r: Arc<[u8]> = r.into();
            t.final_sent = true;
            t.in_failure = false;
            t.local_reply_upstream(r.clone(), &mut io);
            t.last_reply = Some(r);
            io.push(Io::Timer(wait, TimerKind::Wait, t.timer_key()));
            true
        });
        if done != Some(true) {
            return -1;
        }
        if let Some(f) = ctx.ext_get_mut::<InFailure>() {
            f.replied = true;
        }
        if let Some(r) = ctx.ext_get_mut::<InResume>() {
            r.replied = true;
        }
        let (net, worker) = (ctx.net, ctx.worker);
        self.exec(io, net, worker, &mut |d, m| drop(ctx.send(d, m)), &mut |c| self.schedule_cmd(worker, c));
        1
    }

    pub(crate) fn handle_reply(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        if ctx.msg.parse_headers(HdrFlags::VIA).is_err() {
            return false;
        }
        let Some(code) = ctx.msg.status() else { return false };
        sip_core::stats::inc(st().rpl_received);
        let Some(via) = ctx.msg.via1 else { return false };
        let Some(branch) = via.branch else { return false };
        let Some(skey) = self.by_branch.get_cloned(branch) else { return false }; // not ours
        let id: Box<[u8]> = branch.into();
        // A reply to our CANCEL shares the INVITE branch's Via: it ends the
        // CANCEL's retransmissions and goes no further.
        let cseq_cancel = skey.1 == Method::Invite
            && ctx.msg.parse_headers(HdrFlags::CSEQ).is_ok()
            && ctx
                .msg
                .get(HdrKind::CSeq)
                .is_some_and(|h| h.body.split(u8::is_ascii_whitespace).filter(|x| !x.is_empty()).nth(1).is_some_and(|m| m.eq_ignore_ascii_case(b"CANCEL")));
        if cseq_cancel {
            if code >= 200 {
                self.txns.with(&skey, |t| {
                    if let Some(b) = t.branches.iter_mut().find(|b| b.id == id) {
                        b.cancel_rt = 0;
                    }
                });
            }
            return true;
        }
        // onreply_route[name] armed with t_on_reply(): may edit the reply
        // (lumps) or `drop` a provisional.
        let route = self.txns.with(&skey, |t| t.on_reply.map(|r| (r, t.vars.clone(), t.branches.iter().position(|b| b.id == id)))).flatten();
        if let (Some((idx, vars, bi)), Some(runner)) = (route, self.hub.get().and_then(|h| h.runner())) {
            *ctx.ext_mut::<TxnVars>() = vars;
            ctx.ext_mut::<BranchIdx>().0 = bi.unwrap_or(0);
            let keep = runner.run_onreply(idx, ctx);
            let vars = ctx.ext::<TxnVars>().cloned().unwrap_or_default();
            self.txns.with(&skey, |t| t.vars = vars);
            if !keep && code < 200 {
                return true;
            }
        }

        // Strip our Via: whole line, or just the first value if the line has more.
        // via1 is parsed, so via1_hdr is set; never relay a reply with our Via.
        let Some(hdr) = ctx.msg.via1_hdr.and_then(|i| ctx.msg.headers.get(i)).copied() else {
            sip_core::log::log(sip_core::log::L_BUG, "tm: reply without its first Via header, dropped");
            return true;
        };
        match ctx.msg.via1_next {
            Some(next) => {
                let at = ctx.msg.offset_of(via.raw);
                ctx.lumps.delete(at, next.saturating_sub(at));
            }
            None => ctx.lumps.delete(hdr.start, hdr.end.saturating_sub(hdr.start)),
        }
        // One copy of the reply as it goes upstream, shared by the send
        // queue, the branch and last_reply.
        let fwd: Arc<[u8]> = ctx.render().into();

        let wait = self.wait_timer.load(Ordering::Relaxed);
        let net = ctx.net;
        let mut io = Vec::new();
        let mut ack = None;
        self.txns.with(&skey, |t| {
            let Some((i, b)) = t.branches.iter_mut().enumerate().find(|(_, b)| b.id == id) else { return };
            let st = b.state;
            if code < 200 {
                if st == BState::Calling {
                    b.state = BState::Proceeding;
                    if t.method == Method::Invite && !b.fr_inv_armed {
                        // From now on fr_inv_timer decides, counted from this 1xx.
                        b.fr_inv_armed = true;
                        io.push(Io::Timer(t.fr_inv, TimerKind::InviteFinal, b.id.clone()));
                    }
                }
                if t.canceled && t.method == Method::Invite && !b.cancel_sent && b.state == BState::Proceeding {
                    // §9.1: a CANCEL waits for the branch's first provisional.
                    t.send_cancel(i, net, &mut io);
                }
                if code > 100 && !t.final_sent && st != BState::Completed {
                    t.reply_upstream(fwd.clone(), false, &mut io);
                    t.last_reply = Some(fwd.clone());
                }
                return;
            }
            if t.method == Method::Invite && code >= 300 {
                ack = Some((b.ruri.clone(), b.dst, b.ack.clone()));
            }
            if st == BState::Completed {
                // Retransmitted final: 2xx to INVITE are end-to-end, pass on.
                if t.method == Method::Invite && (200..300).contains(&code) {
                    t.reply_upstream(fwd.clone(), false, &mut io);
                }
                return;
            }
            t.on_final(i, code, fwd.clone(), wait, net, &mut io);
        });
        match ack {
            // Retransmitted final: the same ACK again.
            Some((_, dst, Some(a))) => drop(ctx.send(&dst, &a)),
            Some((ruri, dst, None)) => {
                if let Some(a) = self.send_ack(ctx, &id, &ruri, dst) {
                    self.txns.with(&skey, |t| {
                        if let Some(b) = t.branches.iter_mut().find(|b| b.id == id) {
                            b.ack = Some(a);
                        }
                    });
                }
            }
            None => {}
        }
        let worker = ctx.worker;
        self.exec(io, ctx.net, worker, &mut |d, m| drop(ctx.send(d, m)), &mut |c| self.schedule_cmd(worker, c));
        true
    }
}
