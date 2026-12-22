//! Relaying a request (`t_relay` and its variants), CANCEL, and the ACK for a 2xx.

use super::*;

impl Tm {
    /// `t_relay()` and its variants (`relay`): Kamailio's `_w_t_relay_to()`.
    /// A failure in the request route after tm took the request (its
    /// `t_forward_nonack()` failed: unresolvable, nothing sent, no branch
    /// left) is answered by tm itself (`delay_error`).
    pub(crate) fn t_relay(self: &Arc<Self>, ctx: &mut Ctx<'_, '_>, relay: impl FnOnce(&Arc<Self>, &mut Ctx<'_, '_>) -> i32) -> i32 {
        if let Some(e) = ctx.ext_get_mut::<RelayErr>() {
            *e = RelayErr::default();
        }
        let rc = relay(self, ctx);
        if rc < 0
            && let Some(RelayErr(Some(err), trying)) = ctx.ext_get_mut::<RelayErr>().map(std::mem::take)
        {
            self.delay_error(ctx, err, trying);
        }
        rc
    }

    /// `t_relay()` and friends: to `dst`, else `$du`, else the R-URI's next
    /// hops (over `proto` when given).
    pub(crate) fn forward(&self, ctx: &mut Ctx<'_, '_>, dst: Option<Dest>, proto: Option<Proto>) -> i32 {
        // A CANCEL goes where its INVITE's branches went (relay() finds the
        // transaction): its own R-URI isn't resolved.
        if ctx.msg.method() == Some(Method::Cancel) {
            let src = ctx.src;
            return self.relay(ctx, src, Vec::new());
        }
        let (mut dst, mut alts) = match dst.or(ctx.dst) {
            Some(d) => (d, Vec::new()),
            // `$du` was set but didn't resolve: not the R-URI's host instead.
            None if ctx.ext::<sip_core::module::UnresolvedDst>().is_some() => return relay_error(ctx, E_BAD_ADDRESS),
            None => match self.ruri_dests(ctx.ruri()) {
                Some(d) => d,
                None => return relay_error(ctx, E_BAD_ADDRESS),
            },
        };
        if let Some(p) = proto {
            dst.proto = p;
            for d in &mut alts {
                d.proto = p;
            }
        }
        self.relay(ctx, dst, alts)
    }

    pub(crate) fn relay(&self, ctx: &mut Ctx<'_, '_>, dst: Dest, alts: Vec<Dest>) -> i32 {
        self.request_in(ctx);
        if ctx.ext.iter().any(|e| e.is::<InFailure>() || e.is::<InResume>() || e.is::<NewTran>()) {
            return self.add_branches(ctx, dst, alts);
        }
        if ctx.msg.parse_headers(HdrFlags::VIA).is_err() {
            ctx.last_error = Some((400, "Bad Via"));
            return -1;
        }
        let method = ctx.msg.method().unwrap_or(Method::Other);
        let Some(branch) = ctx.msg.via1.and_then(|v| txn_branch(&v)) else {
            ctx.last_error = Some((400, "Missing Via branch (RFC 2543 not supported)"));
            return -1;
        };
        let first_line_end = ctx.msg.first_line_end;

        match method {
            Method::Ack => {
                // ACK for a non-2xx we already ACKed hop-by-hop: absorb.
                if self.txns.with(&(branch.clone(), Method::Invite), |_| ()).is_some() {
                    return 0;
                }
                // ACK for 2xx is end-to-end: forward statelessly.
                let b = format!("z9hG4bKfs.{:x}.ack.{:x}", branch_nonce(), self.seq.fetch_add(1, Ordering::Relaxed));
                ctx.lumps.insert(first_line_end, via_line(dst.proto, ctx.advertise_to(&dst), b.as_bytes()));
                return if ctx.send_rendered(&dst).is_ok() { 1 } else { -1 };
            }
            Method::Cancel => return self.cancel(ctx, &branch),
            _ => {}
        }

        let skey: ServerKey = (branch, method);
        // Retransmission of a request we already handle?
        if let Some(last) = self.txns.with(&skey, |t| t.last_reply.clone().map(|r| (t.upstream, r))) {
            if let Some((up, r)) = last {
                let _ = ctx.send(&up, &r);
            }
            return 0;
        }

        let ovr = ctx.ext::<FrOverride>();
        let fr = ovr.and_then(|o| o.fr).unwrap_or(self.fr_timer.load(Ordering::Relaxed));
        let fr_inv = ovr.and_then(|o| o.fr_inv).unwrap_or(self.fr_inv_timer.load(Ordering::Relaxed));
        let arm = ctx.ext::<Arm>().map(|a| (a.failure, a.reply));
        let awaits = ctx.ext::<Arm>().is_some_and(|a| a.awaits);
        let branches = self.build_branches(ctx, dst, alts, 0, sip_core::module::max_branches());
        // Every next hop blocklisted: Kamailio adds the branches but sends
        // none (t_fwd.c t_send_branch()), so t_forward_nonack() fails E_SEND.
        if branches.is_empty() {
            return relay_error(ctx, E_SEND);
        }

        let cancel_hdrs = cancel_headers(ctx, method);

        let orig_req = ctx.msg.buf.to_vec();
        // Only kept when a failure route or `await` may start new branches.
        let (fail_req, rr) = if arm.is_some_and(|a| a.0.is_some()) || awaits {
            let req = (!ctx.lumps.is_empty()).then(|| ctx.render_uri(ctx.msg.ruri().map(<[u8]>::to_vec).as_deref()).to_vec());
            (req, ctx.ext::<sip_core::rr::RecordRoute>().cloned())
        } else {
            (None, None)
        };
        // INVITE: answer 100 Trying at once (stops upstream retransmissions).
        // From the request as received (already parsed), not a re-parse of the copy.
        let trying: Option<Arc<[u8]>> =
            (method == Method::Invite && self.auto_100.load(Ordering::Relaxed)).then(|| trying_or_reply(ctx.msg, 100, "Trying")).flatten().map(Into::into);
        let ids: Vec<Box<[u8]>> = branches.iter().map(|b| b.id.clone()).collect();
        // The first group goes out right after publishing. Marked Calling here,
        // before the transaction is visible (no reply can precede our send),
        // which saves taking its lock again just for this.
        let mut branches = branches;
        let first: Vec<FirstSend> = branches
            .iter_mut()
            .enumerate()
            .filter(|(_, b)| b.group == 0)
            .map(|(i, b)| {
                b.state = BState::Calling;
                (i, b.dst, b.req_out.clone(), b.id.clone())
            })
            .collect();
        let txn = Txn {
            method,
            created: Instant::now(),
            timed: 0,
            upstream: ctx.reply_dest(),
            orig_req,
            fail_req,
            rr,
            cancel_hdrs,
            branches,
            group: 0,
            canceled: false,
            final_sent: false,
            last_reply: trying.clone(),
            fr,
            fr_inv,
            skey: skey.clone(),
            on_failure: arm.and_then(|a| a.0),
            on_reply: arm.and_then(|a| a.1),
            awaiting: awaits.then_some(None),
            await_ready: false,
            in_failure: false,
            upstream_canceled: false,
            vars: ctx.ext::<TxnVars>().cloned().unwrap_or_default(),
            local: false,
            local_cb: None,
            susp: None,
            timer_id: None,
            handle: 0,
            t1: self.t1.load(Ordering::Relaxed),
            t2: self.t2.load(Ordering::Relaxed),
            blind: 0,
            step: 0,
            max_br: sip_core::module::max_branches(),
            rpl_rt: 0,
        };
        // Publish before sending: a reply may be processed by another thread
        // (another UDP worker, or a TCP reader) before send() returns.
        if !self.txns.insert_if_absent(skey.clone(), txn) {
            return 0; // a concurrent retransmission won the race
        }
        sip_core::stats::inc(st().total);
        for id in &ids {
            self.by_branch.insert(id.clone(), skey.clone());
        }
        if let Some(t) = &trying {
            let up = ctx.reply_dest();
            let _ = ctx.send(&up, t);
        }

        // Start the first group; synchronous send failures become local 477s.
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let net = ctx.net;
        let mut io = Vec::new();
        let mut failed = Vec::new();
        for (i, d, m, id) in &first {
            if let Err(e) = ctx.send(d, m) {
                sip_core::log::log(sip_core::log::L_WARN, &format!("tm: send to {d}: {e}"));
                failed.push(*i);
            } else {
                if d.proto == Proto::Udp {
                    io.push(Io::Timer(self.t1.load(Ordering::Relaxed), TimerKind::Retransmit, id.clone()));
                }
                io.push(Io::Timer(fr, TimerKind::FinalResponse, id.clone()));
            }
        }
        // Nothing could be sent and nothing else to try: let the script
        // decide (it usually answers with sl_reply_error()). Claimed under
        // the transaction lock: a reader thread may already have seen the
        // connection fail and answered 477 through on_transport_event (a
        // refused loopback connect can fail before our own write returns).
        // Then the request has its final reply and the script must not send
        // another one.
        let all_failed = failed.len() == first.len()
            && self.txns.with(&skey, |t| {
                // (With another address to try, the failover below does.)
                let claim = t.branches.len() == first.len() && !t.final_sent && t.branches.iter().all(|b| b.alts.is_empty());
                if claim {
                    t.final_sent = true;
                    t.branches.iter_mut().for_each(|b| b.state = BState::Completed);
                }
                claim
            }) == Some(true);
        if all_failed {
            self.drop_txn(&skey);
            if trying.is_some() {
                ctx.ext_mut::<RelayErr>().1 = true;
            }
            return relay_error(ctx, E_SEND);
        }
        if !failed.is_empty() {
            self.txns.with(&skey, |t| {
                for &i in &failed {
                    t.on_local_final(i, E_SEND.0, E_SEND.1, wait, net, &mut io);
                }
            });
        }
        let worker = ctx.worker;
        self.exec(io, ctx.net, worker, &mut |d, m| ctx.send(d, m), &mut |c| self.schedule_cmd(worker, c));
        1
    }

    pub(crate) fn cancel(&self, ctx: &mut Ctx<'_, '_>, branch: &[u8]) -> i32 {
        let ikey: ServerKey = (branch.into(), Method::Invite);
        let net = ctx.net;
        let mut io = Vec::new();
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let found = self.txns.with(&ikey, |t| {
            t.upstream_canceled = true;
            if !t.final_sent {
                t.cancel_all(None, net, &mut io);
                // Suspended (no branch to answer): the INVITE gets its 487 now.
                if t.branches.is_empty() {
                    t.susp = None;
                    t.local_final(487, "Request Terminated", wait, &mut io);
                } else if t.susp.as_ref().is_some_and(|s| s.failure.is_some()) {
                    // Its failure context waits for an awaited call: the
                    // caller gave up, so the best reply (487) goes now.
                    t.susp = None;
                    t.in_failure = false;
                    t.send_best(wait, &mut io);
                }
            }
        });
        if found.is_none() {
            let _ = ctx.reply(481, "Call/Transaction Does Not Exist");
            return 0;
        }
        let _ = ctx.reply(200, "OK");
        let worker = ctx.worker;
        self.exec(io, ctx.net, worker, &mut |d, m| ctx.send(d, m), &mut |c| self.schedule_cmd(worker, c));
        0
    }

    /// Hop-by-hop ACK for a non-2xx final reply to our INVITE.
    pub(crate) fn send_ack(&self, ctx: &mut Ctx<'_, '_>, id: &[u8], ruri: &[u8], dst: Dest) -> Option<Arc<[u8]>> {
        let adv = ctx.advertise_to(&dst);
        let m = &mut *ctx.msg;
        if m.parse_headers(HdrFlags::EOH).is_err() {
            return None;
        }
        let mut a = Vec::with_capacity(512);
        a.extend_from_slice(b"ACK ");
        a.extend_from_slice(ruri);
        a.extend_from_slice(b" SIP/2.0\r\n");
        a.extend_from_slice(&via_line(dst.proto, adv, id));
        for h in &m.headers {
            match h.kind {
                HdrKind::From | HdrKind::To | HdrKind::CallId => a.extend_from_slice(m.buf.get(h.start..h.end).unwrap_or_default()),
                HdrKind::CSeq => {
                    let n = h.body.split(u8::is_ascii_whitespace).next().unwrap_or(b"1");
                    a.extend_from_slice(b"CSeq: ");
                    a.extend_from_slice(n);
                    a.extend_from_slice(b" ACK\r\n");
                }
                _ => {}
            }
        }
        a.extend_from_slice(b"Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n");
        let _ = ctx.send(&dst, &a);
        Some(a.into())
    }
}
