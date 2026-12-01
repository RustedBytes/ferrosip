//! Suspending a transaction's script and resuming it (`t_suspend`, `t_continue`, async).

use super::*;

impl Tm {
    /// Suspend the current request (Kamailio `t_suspend`): a transaction
    /// without branches that absorbs retransmissions (INVITE: 100 Trying)
    /// and answers a CANCEL with 487, until `resume`. After `fr_timer`
    /// (`fr_inv_timer` for INVITE) without a relay or reply it answers 500.
    /// `Err(0)`: a retransmission of a request we already hold (absorbed —
    /// the script should stop); `Err(-1)`: can't suspend here.
    pub fn suspend(&self, ctx: &mut Ctx<'_, '_>) -> Result<TxnId, i32> {
        self.suspend_for(ctx, 0)
    }

    /// `suspend`, with `extra_ms` added to the timeout (the planned delay
    /// of `async_route` / `async_sleep`).
    pub fn suspend_for(&self, ctx: &mut Ctx<'_, '_>, extra_ms: u64) -> Result<TxnId, i32> {
        if ctx.ext.iter().any(|e| e.is::<InFailure>() || e.is::<InBranchRoute>()) || ctx.msg.parse_headers(HdrFlags::VIA).is_err() {
            return Err(-1);
        }
        let method = ctx.msg.method().unwrap_or(Method::Other);
        if matches!(method, Method::Ack | Method::Cancel) {
            return Err(-1);
        }
        let Some(branch) = ctx.msg.via1.and_then(|v| txn_branch(&v)) else { return Err(-1) };
        let skey: ServerKey = (branch.clone(), method);
        let saved = self.save_script_state(ctx);
        // The transaction t_newtran created: suspend it.
        if ctx.ext::<NewTran>().is_some_and(|n| n.skey == skey) {
            let h = self.txns.with(&skey, |t| {
                t.susp = Some(saved);
                t.blind = t.blind.saturating_add(1);
                if t.handle == 0 {
                    t.handle = self.seq.fetch_add(1, Ordering::Relaxed);
                }
                t.handle
            });
            let Some(h) = h else { return Err(-1) };
            self.handles.insert(h, skey.clone());
            *ctx.ext_mut::<SuspendedHandle>() = SuspendedHandle(h);
            return Ok(TxnId(skey));
        }
        // Suspending again while resumed (async_sleep after async_sleep).
        if ctx.ext::<InResume>().is_some_and(|r| r.skey == skey) {
            self.txns.with(&skey, |t| {
                t.susp = Some(saved);
                t.blind = t.blind.saturating_add(1);
            });
            if let Some(r) = ctx.ext_get_mut::<InResume>() {
                r.again = true;
            }
            let h = self.txns.with(&skey, |t| t.handle).unwrap_or(0);
            *ctx.ext_mut::<SuspendedHandle>() = SuspendedHandle(h);
            return Ok(TxnId(skey));
        }
        if let Some(last) = self.txns.with(&skey, |t| t.last_reply.clone().map(|r| (t.upstream, r))) {
            if let Some((up, r)) = last {
                let _ = ctx.send(&up, &r);
            }
            return Err(0);
        }
        let ovr = ctx.ext::<FrOverride>();
        let fr = ovr.and_then(|o| o.fr).unwrap_or(self.fr_timer.load(Ordering::Relaxed));
        let fr_inv = ovr.and_then(|o| o.fr_inv).unwrap_or(self.fr_inv_timer.load(Ordering::Relaxed));
        let cancel_hdrs = cancel_headers(ctx, method);
        let orig_req = ctx.msg.buf.to_vec();
        // From the request as received (already parsed), not a re-parse of the copy.
        let trying: Option<Arc<[u8]>> =
            (method == Method::Invite && self.auto_100.load(Ordering::Relaxed)).then(|| trying_or_reply(ctx.msg, 100, "Trying")).flatten().map(Into::into);
        let handle = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut tid = b"susp.".to_vec();
        tid.extend_from_slice(&branch);
        let tid: Box<[u8]> = tid.into();
        let txn = Txn {
            method,
            created: Instant::now(),
            timed: 0,
            upstream: ctx.reply_dest(),
            orig_req,
            fail_req: Some(saved.req.clone()),
            rr: saved.rr.clone(),
            cancel_hdrs,
            branches: Vec::new(),
            group: 0,
            canceled: false,
            final_sent: false,
            last_reply: trying.clone(),
            fr,
            fr_inv,
            skey: skey.clone(),
            on_failure: saved.arm.0,
            on_reply: saved.arm.1,
            awaiting: None,
            await_ready: false,
            in_failure: false,
            upstream_canceled: false,
            vars: ctx.ext::<TxnVars>().cloned().unwrap_or_default(),
            local: false,
            local_cb: None,
            susp: Some(saved),
            timer_id: Some(tid.clone()),
            handle,
            t1: self.t1.load(Ordering::Relaxed),
            t2: self.t2.load(Ordering::Relaxed),
            blind: 1,
            step: 0,
            max_br: sip_core::module::max_branches(),
        };
        if !self.txns.insert_if_absent(skey.clone(), txn) {
            return Err(0);
        }
        sip_core::stats::inc(st().total);
        self.by_branch.insert(tid.clone(), skey.clone());
        self.handles.insert(handle, skey.clone());
        if let Some(t) = &trying {
            let up = ctx.reply_dest();
            let _ = ctx.send(&up, t);
        }
        self.schedule(ctx.worker, suspend_timeout(extra_ms, if method == Method::Invite { fr_inv } else { fr }), TimerKind::FinalResponse, &tid);
        *ctx.ext_mut::<SuspendedHandle>() = SuspendedHandle(handle);
        Ok(TxnId(skey))
    }

    pub(crate) fn save_script_state(&self, ctx: &mut Ctx<'_, '_>) -> Box<Suspended> {
        let arm = ctx.ext::<Arm>().map_or((None, None, None), |a| (a.failure, a.reply, a.branch));
        let fr = ctx.ext::<FrOverride>().map_or((None, None), |o| (o.fr_inv, o.fr));
        let path = ctx.ext::<sip_core::module::RuriPath>().map(|p| p.0.clone());
        Box::new(Suspended {
            req: ctx.render_uri(ctx.msg.ruri().map(<[u8]>::to_vec).as_deref()).to_vec(),
            new_ruri: ctx.new_ruri.clone(),
            dst: ctx.dst,
            dst_unresolved: ctx.ext::<sip_core::module::UnresolvedDst>().is_some(),
            ruri_q: ctx.ruri_q,
            branches: ctx.branches.clone(),
            path,
            arm,
            fr,
            rr: ctx.ext::<sip_core::rr::RecordRoute>().cloned(),
        })
    }

    /// A suspended transaction by `$T(id_index)` / `$T(id_label)`.
    pub fn txn_by_handle(&self, index: u64, label: u64) -> Option<TxnId> {
        if label_of(index) != label {
            return None;
        }
        self.handles.get_cloned(&index).map(TxnId)
    }

    /// Resume a suspended transaction: rebuild the request with the
    /// script state it had, run `f` (the continuation) on it, then settle —
    /// a `t_relay()` there forks on this transaction, `t_reply()` or a
    /// stateless reply answers it. False if it is gone, answered or
    /// `CANCELed` meanwhile.
    pub fn resume(&self, id: &TxnId, f: impl FnOnce(&dyn sip_core::RouteRunner, &mut Ctx<'_, '_>)) -> bool {
        let (Some(net), Some(runner)) = (self.net().cloned(), self.hub.get().and_then(|h| h.runner()).cloned()) else { return false };
        let Some(Some((saved, up, vars))) = self.txns.with(&id.0, |t| {
            if t.final_sent || t.upstream_canceled {
                return None;
            }
            t.susp.take().map(|s| (s, t.upstream, t.vars.clone()))
        }) else {
            return false;
        };
        let arena = Bump::new();
        let Ok(mut msg) = Msg::parse(&saved.req, &arena) else { return false };
        let (mut lumps, mut out) = (Lumps::default(), Vec::new());
        let mut ctx = Ctx::new(&mut msg, &mut lumps, &mut out, &*net, None, up, 0);
        ctx.new_ruri = saved.new_ruri;
        ctx.dst = saved.dst;
        if saved.dst_unresolved {
            ctx.set_unresolved_dst();
        }
        ctx.ruri_q = saved.ruri_q;
        ctx.branches = saved.branches;
        if let Some(p) = saved.path {
            ctx.ext.push(Box::new(sip_core::module::RuriPath(p)));
        }
        ctx.ext.push(Box::new(Arm { failure: saved.arm.0, reply: saved.arm.1, branch: saved.arm.2, awaits: false }));
        ctx.ext.push(Box::new(FrOverride { fr_inv: saved.fr.0, fr: saved.fr.1 }));
        if let Some(rr) = saved.rr {
            ctx.ext.push(Box::new(rr));
        }
        ctx.ext.push(Box::new(vars));
        ctx.ext.push(Box::new(InResume { skey: id.0.clone(), added: false, replied: false, again: false }));
        ctx.ext.push(Box::new(sip_core::module::ReplyCapture(None)));
        let h = self.txns.with(&id.0, |t| t.handle).unwrap_or(0);
        ctx.ext.push(Box::new(SuspendedHandle(h)));
        if sip_core::panic::catch(|| f(&*runner, &mut ctx)).is_err() {
            sip_core::elog!("tm: panic while resuming a suspended request");
        }
        let (added, replied, again) = ctx.ext::<InResume>().map_or((false, false, false), |r| (r.added, r.replied, r.again));
        let vars = ctx.ext::<TxnVars>().cloned().unwrap_or_default();
        let sl = ctx.ext_get_mut::<sip_core::module::ReplyCapture>().and_then(|c| c.0.take());
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let mut io = Vec::new();
        self.txns.with(&id.0, |t| {
            t.vars = vars;
            if added || replied || again || t.final_sent {
                return;
            }
            // Answered statelessly (sl_send_reply): that is the transaction's
            // reply now, for retransmissions too.
            if let Some(r) = sl.filter(|r| code_of(r) >= 200) {
                t.final_sent = true;
                t.last_reply = Some(r.into());
                io.push(Io::Timer(wait, TimerKind::Wait, t.timer_key()));
            }
        });
        self.exec(io, &*net, 0, &mut |d, m| drop(net.send(d, m)), &mut |c| self.schedule_cmd(0, c));
        true
    }
}
