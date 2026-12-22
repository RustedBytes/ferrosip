//! Retransmission, final-response and wait timers.

use super::*;

impl Tm {
    /// A timer fired for branch `cmd.branch`; returns follow-up side effects.
    pub(crate) fn on_timer(&self, cmd: &TimerCmd, net: &dyn Outbound, io: &mut Vec<Io>) {
        let Some(skey) = self.by_branch.get_cloned(&cmd.branch) else { return };
        if let TimerKind::Wait = cmd.kind {
            self.drop_txn(&skey);
            return;
        }
        let wait = self.wait_timer.load(Ordering::Relaxed);
        self.txns.with(&skey, |t| {
            if let TimerKind::ReplyRetransmit = cmd.kind {
                if t.rpl_rt > 0
                    && let Some(r) = &t.last_reply
                {
                    sip_core::stats::inc(st().retransmissions);
                    io.push(Io::Send(t.upstream, r.clone()));
                    t.rpl_rt = t.rpl_rt.saturating_mul(2).min(t.t2).max(1);
                    io.push(Io::Timer(t.rpl_rt, TimerKind::ReplyRetransmit, cmd.branch.clone()));
                }
                return;
            }
            if t.timer_id.as_deref() == Some(&*cmd.branch) {
                // A failure context nobody resumed: as if the route had
                // done nothing, the best reply goes upstream.
                if !t.final_sent && t.susp.as_ref().is_some_and(|s| s.failure.is_some()) {
                    t.susp = None;
                    t.in_failure = false;
                    t.send_best(wait, io);
                    return;
                }
                // Suspended too long (nobody resumed it, or the resumed
                // script neither relayed nor replied).
                if t.branches.is_empty() && !t.final_sent {
                    t.susp = None;
                    t.local_final(500, "Server Internal Error - Suspended Too Long", wait, io);
                }
                return;
            }
            let Some(i) = t.branches.iter().position(|b| b.id == cmd.branch) else { return };
            let invite = t.method == Method::Invite;
            match cmd.kind {
                TimerKind::Retransmit => {
                    let Some(b) = t.branches.get_mut(i) else { return };
                    let active = if invite { b.state == BState::Calling } else { matches!(b.state, BState::Calling | BState::Proceeding) };
                    if active {
                        sip_core::stats::inc(st().retransmissions);
                        io.push(send_io(b.dst, b.req_out.clone()));
                        b.rt_ms = if invite { b.rt_ms.saturating_mul(2) } else { b.rt_ms.saturating_mul(2).min(t.t2) };
                        io.push(Io::Timer(b.rt_ms, TimerKind::Retransmit, b.id.clone()));
                    }
                }
                TimerKind::FinalResponse | TimerKind::InviteFinal => {
                    let (fr, fr_inv) = (t.fr, t.fr_inv);
                    let Some(b) = t.branches.get_mut(i) else { return };
                    let inv_timer = matches!(cmd.kind, TimerKind::InviteFinal);
                    match b.state {
                        BState::Completed | BState::Pending => {}
                        // A ringing INVITE: its own fr_inv_timer (started by
                        // the 1xx) decides, not fr_timer.
                        BState::Proceeding if invite && b.fr_inv_armed && !inv_timer => {}
                        // Ringing without a timer of its own (a 1xx seen
                        // before the branch was Calling): fr_inv from now.
                        BState::Proceeding if invite && !b.fr_inv_armed && fr_inv > fr => {
                            b.fr_inv_armed = true;
                            io.push(Io::Timer(fr_inv.saturating_sub(fr), TimerKind::InviteFinal, b.id.clone()));
                        }
                        state => {
                            // No final in time: CANCEL a ringing INVITE branch and
                            // treat the branch as a local 408.
                            if invite && state == BState::Proceeding && !b.cancel_sent {
                                t.send_cancel(i, net, io);
                            }
                            sip_core::stats::inc(st().timeouts);
                            t.on_local_final(i, 408, "Request Timeout", wait, net, io);
                        }
                    }
                }
                TimerKind::CancelRetransmit => {
                    let t2 = t.t2;
                    let Some(b) = t.branches.get_mut(i) else { return };
                    // Until the CANCEL is answered, or the INVITE got a real final.
                    let answered = b.state == BState::Completed && !b.local && b.code != 0;
                    if b.cancel_rt > 0 && !answered {
                        if let Some(m) = &b.cancel_req {
                            io.push(Io::Send(b.dst, m.clone()));
                        }
                        b.cancel_rt = b.cancel_rt.saturating_mul(2).min(t2);
                        io.push(Io::Timer(b.cancel_rt, TimerKind::CancelRetransmit, b.id.clone()));
                    }
                }
                TimerKind::CancelTimeout => {
                    let Some(b) = t.branches.get_mut(i) else { return };
                    b.cancel_rt = 0;
                    if b.state != BState::Completed {
                        sip_core::stats::inc(st().timeouts);
                        t.on_local_final(i, 408, "Request Timeout", wait, net, io);
                    }
                }
                TimerKind::Wait | TimerKind::ReplyRetransmit => {}
            }
        });
    }

    pub(crate) fn timer_loop(&self, net: Arc<dyn Outbound>) {
        let mut wheel: TimerWheel<TimerCmd> = TimerWheel::new(8192);
        let start = Instant::now();
        let mut fired = Vec::new();
        let mut batch = Vec::new();
        loop {
            let next_tick = tick_deadline(start, wheel.now().saturating_add(1));
            if let Some(d) = next_tick.checked_duration_since(Instant::now()) {
                thread::sleep(d);
            }
            for ib in &self.inbox {
                // Swap the vector out so the lock is held for O(1).
                std::mem::swap(&mut *lock(ib), &mut batch);
                for c in batch.drain(..) {
                    wheel.schedule(ms_to_ticks(c.delay_ms), c);
                }
            }
            wheel.advance(&mut fired);
            for cmd in fired.drain(..) {
                // One timer's bug must not stop every other transaction's
                // timers (the thread would die and nothing would time out).
                let r = sip_core::panic::catch(|| {
                    let mut io = Vec::new();
                    self.on_timer(&cmd, &*net, &mut io);
                    self.exec(io, &*net, 0, &mut |d, m| net.send(d, m), &mut |c| wheel.schedule(ms_to_ticks(c.delay_ms), c));
                });
                if r.is_err() {
                    sip_core::elog!("tm: panic in a {:?} timer; that timer is dropped", cmd.kind);
                }
            }
        }
    }
}
