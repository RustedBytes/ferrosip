//! `failure_route`: running it, delayed errors, and the gate for its replies.

use super::*;

impl Tm {
    /// Run a transaction's `failure_route` on a context rebuilt from the
    /// original request (like Kamailio's "faked" request). If the route
    /// neither forks again nor replies, the best response goes upstream.
    pub(crate) fn run_failure(&self, skey: &ServerKey, net: &dyn Outbound, worker: usize) {
        enum Then {
            Route(usize),
            Resume(sip_core::Continuation),
        }
        let runner = self.hub.get().and_then(|h| h.runner()).cloned();
        let mut wait_for_script = false;
        let snap = self
            .txns
            .with(skey, |t| {
                let idx = match (t.on_failure.take(), t.awaiting.take()) {
                    (Some(i), _) => Then::Route(i),
                    (None, Some(Some(c))) => Then::Resume(c),
                    (None, Some(None)) => {
                        // The script hasn't finished unwinding: it resumes
                        // as soon as it has (see `t_relay_await`).
                        t.awaiting = Some(None);
                        t.await_ready = true;
                        wait_for_script = true;
                        return None;
                    }
                    (None, None) => return None,
                };
                // After a 2xx (`await`): that one; else the best negative final.
                let win = t.branches.iter().find(|b| (200..300).contains(&b.code)).or_else(|| t.best());
                let (code, timeout) = win.map_or((408, true), |b| (b.code, b.local && b.code == 408));
                let reply = win.and_then(|b| b.reply.as_deref().map(<[u8]>::to_vec)).unwrap_or_default();
                let req = t.fail_req.clone().unwrap_or_else(|| t.orig_req.clone());
                Some((idx, req, t.upstream, code, timeout, (t.vars.clone(), reply, t.final_sent, t.rr.clone()), (t.branches.len(), t.step)))
            })
            .flatten();
        if wait_for_script {
            return;
        }
        let mode = self.failure_reply_mode.load(Ordering::Relaxed);
        // After the route (Kamailio t_reply.c t_should_relay_response()):
        // the branches before it, the last relay's first one, the drop mode
        // and the relay error.
        let mut after: Option<AfterFailure> = None;
        let arena = Bump::new();
        let (mut lumps, mut out) = (Lumps::default(), Vec::new());
        if let (Some(runner), Some((idx, req, up, code, timeout, (vars, reply, answered, rr), (count, step)))) = (runner, snap) {
            let parsed = Msg::parse(&req, &arena);
            if let Ok(mut msg) = parsed {
                // After a 2xx went upstream, the code after `await` runs
                // with the transaction already answered.
                let failure = InFailure { skey: skey.clone(), code, timeout, added: false, replied: answered, drop: mode, tm_error: None, suspended: false };
                let mut ctx = Ctx::new(&mut msg, &mut lumps, &mut out, net, None, up, worker);
                ctx.ext.push(Box::new(failure));
                if let Some(g) = self.failure_reply_gate(skey, worker) {
                    ctx.ext.push(Box::new(g));
                }
                ctx.ext.push(Box::new(sip_core::module::FakedMsg));
                ctx.ext.push(Box::new(vars));
                ctx.ext.push(Box::new(sip_core::module::FailureReply(reply)));
                if let Some(rr) = rr {
                    ctx.ext.push(Box::new(rr));
                }
                let run = |ctx: &mut Ctx<'_, '_>| match &idx {
                    Then::Route(i) => runner.run_failure(*i, ctx),
                    Then::Resume(c) => {
                        runner.resume(c, ctx);
                    }
                };
                if sip_core::panic::catch(|| run(&mut ctx)).is_err() {
                    sip_core::elog!("tm: panic in failure_route; sending the best reply");
                }
                let (drop, tm_error, suspended) = ctx.ext::<InFailure>().map_or((mode, None, false), |f| (f.drop, f.tm_error, f.suspended));
                let vars = ctx.ext::<TxnVars>().cloned().unwrap_or_default();
                self.txns.with(skey, |t| t.vars = vars);
                // An awaited call: the route goes on (and settles) when resumed.
                if suspended {
                    return;
                }
                after = Some((count, step, drop, tm_error));
            }
        }
        self.settle_failure(skey, after, net, worker);
    }

    /// The end of a failure context (the route, or the code after an
    /// `await`): unless it answered, new branches decide, or the best reply
    /// goes upstream (`after`: what `run_failure` recorded; None when the
    /// route couldn't run).
    pub(crate) fn settle_failure(&self, skey: &ServerKey, after: Option<AfterFailure>, net: &dyn Outbound, worker: usize) {
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let mut io = Vec::new();
        self.txns.with(skey, |t| {
            t.in_failure = false;
            if t.final_sent {
                return; // answered in the route (or a 2xx before it)
            }
            let Some((count, step, drop, tm_error)) = after else {
                if !t.branches.iter().any(|b| matches!(b.state, BState::Calling | BState::Proceeding)) {
                    t.send_best(wait, &mut io);
                }
                return;
            };
            let added = t.branches.len() > count;
            if drop_replies(t.branches.get_mut(..count).unwrap_or_default(), step, drop, added) && !added {
                // t_reply.c `branches_failed`: nothing left to forward.
                let (code, reason) = tm_error.unwrap_or(E_UNSPEC);
                t.local_final(code, reason, wait, &mut io);
                return;
            }
            // New branches: their finals (some may have come during the
            // route) decide; else the best reply goes upstream.
            t.check_done(wait, net, &mut io);
        });
        self.exec(io, net, worker, &mut |d, m| drop(net.send(d, m)), &mut |c| self.schedule_cmd(worker, c));
    }

    /// A request-route `t_relay` failed: as Kamailio's `t_relay_to()` with
    /// tm's `delayed_reply` (default 1, tm.c:236), the error reply waits for
    /// the end of the script (t_funcs.c:340-378: `set_kr(REQ_ERR_DELAYED)`,
    /// `tm_error`; tm.c:1916-1921: `FL_DELAYED_REPLY`), so the script can
    /// answer with `t_reply()` / `send_reply()` (through tm), while
    /// `sl_reply_error()` / `send_reply_error()` send nothing (the stock
    /// `if (!t_relay()) { sl_reply_error(); }` puts one reply on the wire,
    /// tm's). Then `t_unref()` sends it unless a final went out through tm
    /// (t_lookup.c:2101-2110, `kill_transaction()` t_funcs.c:161-187).
    /// An INVITE had its 100 Trying before the forwarding (t_funcs.c:330-335).
    pub(crate) fn delay_error(self: &Arc<Self>, ctx: &mut Ctx<'_, '_>, err: (u16, &'static str), trying: bool) {
        if ctx.ext.iter().any(|e| e.is::<InFailure>() || e.is::<InResume>()) {
            return;
        }
        let method = ctx.msg.method();
        if matches!(method, Some(Method::Ack | Method::Cancel)) {
            return;
        }
        // Another failed relay: its error is the one sent (tm_error).
        if let Some(d) = ctx.ext_get_mut::<Delayed>() {
            d.err = err;
            return;
        }
        if method == Some(Method::Invite)
            && !trying
            && ctx.ext::<NewTran>().is_none()
            && self.auto_100.load(Ordering::Relaxed)
            && let Some(t) = trying_or_reply(ctx.msg, 100, "Trying")
        {
            let up = ctx.reply_dest();
            let _ = ctx.send(&up, &t);
        }
        let done = Arc::new(AtomicBool::new(false));
        ctx.ext.push(Box::new(Delayed { err, done: done.clone() }));
        ctx.ext.push(Box::new(sip_core::module::DelayedReply));
        // t_reply() / send_reply() meanwhile: tm's final (t_reply.c
        // _reply_light(): one final only).
        let gate = done.clone();
        ctx.ext.push(Box::new(sip_core::module::TxnReply(Arc::new(move |code, _| {
            if gate.load(Ordering::Relaxed) {
                return false;
            }
            if code >= 200 {
                gate.store(true, Ordering::Relaxed);
            }
            true
        }))));
        let tm = self.clone();
        ctx.at_script_end(Box::new(move |ctx| tm.send_delayed(ctx)));
    }

    /// The end of the request route: the delayed error reply
    /// (`kill_transaction()`), through the request's transaction if it has
    /// one by now (`t_newtran`, or a later relay: its branches are
    /// canceled, as `_reply_light()` does), else as a plain reply.
    pub(crate) fn send_delayed(&self, ctx: &mut Ctx<'_, '_>) {
        let Some((err, done)) = ctx.ext::<Delayed>().map(|d| (d.err, d.done.load(Ordering::Relaxed))) else { return };
        if done {
            return;
        }
        let skey = ctx.ext::<NewTran>().map(|n| n.skey.clone()).or_else(|| {
            let _ = ctx.msg.parse_headers(HdrFlags::VIA);
            ctx.msg.via1.and_then(|v| txn_branch(&v)).map(|b| (b, ctx.msg.method().unwrap_or(Method::Other)))
        });
        let wait = self.wait_timer.load(Ordering::Relaxed);
        let (net, worker) = (ctx.net, ctx.worker);
        let mut io = Vec::new();
        let found = skey.and_then(|k| {
            self.txns.with(&k, |t| {
                if !t.final_sent {
                    t.cancel_all(None, net, &mut io);
                    t.local_final(err.0, err.1, wait, &mut io);
                }
            })
        });
        if found.is_none() {
            let _ = ctx.reply(err.0, err.1);
        }
        self.exec(io, net, worker, &mut |d, m| drop(ctx.send(d, m)), &mut |c| self.schedule_cmd(worker, c));
    }

    /// In a failure route, sl's `send_reply()` / `send_reply_error()` answer
    /// through tm (`TxnReply`; Kamailio sl.c:296-303, 360-364 → tm.c:1594
    /// `t_reply_str_unsafe()`): the reply is the transaction's final, so the
    /// best reply isn't relayed after the route; refused (nothing sent) when
    /// it already has one.
    pub(crate) fn failure_reply_gate(&self, skey: &ServerKey, worker: usize) -> Option<sip_core::module::TxnReply> {
        let me = self.me.get()?.upgrade()?;
        let key = skey.clone();
        Some(sip_core::module::TxnReply(Arc::new(move |code, r| {
            let wait = me.wait_timer.load(Ordering::Relaxed);
            let mut io = Vec::new();
            let ok = me.txns.with(&key, |t| {
                if t.final_sent {
                    return false;
                }
                if code >= 200 {
                    let r: Arc<[u8]> = r.into();
                    sip_core::stats::inc(st().rpl_generated);
                    t.final_sent = true;
                    t.in_failure = false;
                    t.local_reply_upstream(r.clone(), &mut io);
                    t.last_reply = Some(r);
                    io.push(Io::Timer(wait, TimerKind::Wait, t.timer_key()));
                }
                true
            });
            // The caller sends the reply itself.
            io.retain(|a| !matches!(a, Io::Send(..)));
            if let Some(net) = me.net().cloned() {
                me.exec(io, &*net, worker, &mut |d, m| drop(net.send(d, m)), &mut |c| me.schedule_cmd(worker, c));
            }
            ok == Some(true)
        })))
    }
}
