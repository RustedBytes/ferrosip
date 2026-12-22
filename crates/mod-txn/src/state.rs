//! The transaction state machine: replies upstream, failover, finals, completion.

use super::*;

impl Txn {
    /// A final reply made here (not a branch's) to send upstream; then
    /// `event_route[tm:local-response]`.
    pub(crate) fn local_reply_upstream(&mut self, reply: Arc<[u8]>, io: &mut Vec<Io>) {
        self.reply_upstream(reply.clone(), true, io);
        if !self.local {
            io.push(Io::LocalOut(reply, Box::new(self.vars.clone())));
        }
    }

    /// Send a reply towards the originator: upstream, or — for local
    /// requests — the completion callback (finals only).
    pub(crate) fn reply_upstream(&mut self, reply: impl Into<Arc<[u8]>>, is_final: bool, io: &mut Vec<Io>) {
        let r: Arc<[u8]> = reply.into();
        let c = code_of(&r);
        if is_final && let Some(class) = class_index(c).and_then(|k| st().class.get(k)) {
            sip_core::stats::inc(class);
        }
        // Latency, once per transaction (INVITE 2xx retransmissions and
        // forked 2xx come through here again).
        if !self.local && c > 100 && self.timed & (TIMED_FINAL | TIMED_FIRST) != TIMED_FINAL | TIMED_FIRST {
            let t = self.created.elapsed();
            let invite = self.method == Method::Invite;
            if invite && self.timed & TIMED_FIRST == 0 {
                self.timed |= TIMED_FIRST;
                times().first.observe(t);
            }
            if is_final
                && self.timed & TIMED_FINAL == 0
                && let Some(h) = times().txn.get(usize::from(!invite)).zip(class_index(c)).and_then(|(row, k)| row.get(k))
            {
                self.timed |= TIMED_FINAL | TIMED_FIRST;
                h.observe(t);
            }
        }
        if !self.local {
            sip_core::stats::inc(st().rpl_sent);
            io.push(Io::Send(self.upstream, r.clone()));
            if HOOKS.load(Ordering::Relaxed) {
                io.push(Io::Out(self.upstream, r, self.orig_req.clone().into(), Box::new(self.vars.clone())));
            }
        } else if is_final && let Some(cb) = self.local_cb.take() {
            io.push(Io::Callback(cb, code_of(&r), r));
        }
    }

    /// Key for the transaction's own timers (wait timer).
    pub(crate) fn timer_key(&self) -> Box<[u8]> {
        self.branches.first().map(|b| b.id.clone()).or_else(|| self.timer_id.clone()).unwrap_or_default()
    }

    /// Answer the transaction ourselves (suspended, or a failure route left
    /// nothing to forward).
    pub(crate) fn local_final(&mut self, code: u16, reason: &str, wait: u64, io: &mut Vec<Io>) {
        if self.final_sent {
            return;
        }
        sip_core::stats::inc(st().rpl_generated);
        let Some(r) = synth(&self.orig_req, code, reason) else { return };
        let r: Arc<[u8]> = r.into();
        self.final_sent = true;
        self.local_reply_upstream(r.clone(), io);
        self.last_reply = Some(r);
        self.keep_final(code, wait, io);
    }

    /// The transaction has its final reply: how long it stays. A negative
    /// final to an INVITE over UDP is sent again until the ACK, for up to
    /// 64·T1 (RFC 3261 §17.2.1, timers G and H): after our 100 the caller
    /// doesn't retransmit, so a lost final would leave it waiting.
    pub(crate) fn keep_final(&mut self, code: u16, wait: u64, io: &mut Vec<Io>) {
        let key = self.timer_key();
        if self.method == Method::Invite && !self.local && code >= 300 && self.upstream.proto == Proto::Udp {
            self.rpl_rt = self.t1.max(1);
            io.push(Io::Timer(self.rpl_rt, TimerKind::ReplyRetransmit, key.clone()));
            io.push(Io::Timer(wait.max(self.t1.saturating_mul(64)), TimerKind::Wait, key));
        } else {
            io.push(Io::Timer(wait, TimerKind::Wait, key));
        }
    }

    /// CANCEL branch `i` (RFC 3261 §9.1): a client transaction of its own,
    /// retransmitted over UDP until answered, abandoned after 64·T1.
    pub(crate) fn send_cancel(&mut self, i: usize, net: &dyn Outbound, io: &mut Vec<Io>) {
        let Some(b) = self.branches.get(i) else { return };
        let adv = net.advertise_to(b.dst.proto, b.dst.addr).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5060)));
        let m: Arc<[u8]> = self.cancel_msg(b, adv).into();
        let t1 = self.t1;
        let Some(b) = self.branches.get_mut(i) else { return };
        b.cancel_sent = true;
        b.cancel_req = Some(m.clone());
        io.push(Io::Send(b.dst, m));
        if b.dst.proto == Proto::Udp {
            b.cancel_rt = t1;
            io.push(Io::Timer(t1, TimerKind::CancelRetransmit, b.id.clone()));
        }
        io.push(Io::Timer(t1.saturating_mul(64), TimerKind::CancelTimeout, b.id.clone()));
    }

    pub(crate) fn cancel_msg(&self, b: &Branch, adv: SocketAddr) -> Vec<u8> {
        let mut c = Vec::with_capacity(self.cancel_hdrs.len().saturating_add(256));
        c.extend_from_slice(b"CANCEL ");
        c.extend_from_slice(&b.ruri);
        c.extend_from_slice(b" SIP/2.0\r\n");
        c.extend_from_slice(&via_line(b.dst.proto, adv, &b.id));
        c.extend_from_slice(&self.cancel_hdrs);
        c.extend_from_slice(b"Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n");
        c
    }

    /// Stop forking: CANCEL ringing branches; branches still waiting for a
    /// provisional get theirs when it arrives (§9.1); queued ones are dropped.
    pub(crate) fn cancel_all(&mut self, except: Option<usize>, net: &dyn Outbound, io: &mut Vec<Io>) {
        self.canceled = true;
        if self.method != Method::Invite {
            return;
        }
        for i in 0..self.branches.len() {
            if Some(i) == except {
                continue;
            }
            let Some(b) = self.branches.get_mut(i) else { continue };
            match b.state {
                BState::Proceeding if !b.cancel_sent => self.send_cancel(i, net, io),
                BState::Pending => b.state = BState::Completed,
                _ => {}
            }
        }
    }

    /// Branch `i` failed over to its next unblocked address; false (and
    /// nothing changed but `alts`) if there is none left — another thread
    /// may have blocklisted it since the caller looked.
    pub(crate) fn failover(&mut self, i: usize, net: &dyn Outbound, io: &mut Vec<Io>) -> bool {
        let Some(old) = self.branches.get_mut(i) else { return false };
        old.alts.retain(|d| !sip_core::blst::blocklist().is_blocked(d));
        let Some((&nd, rest)) = old.alts.split_first() else { return false };
        let alts = rest.to_vec();
        old.alts = Vec::new();
        old.state = BState::Completed;
        old.code = 0; // replaced, not aggregated
        let n = self.branches.len();
        let Some(old) = self.branches.get(i) else { return false };
        let mut id = old.id.to_vec();
        let _ = write!(id, ".{n}");
        let id: Box<[u8]> = id.into();
        // Same request, new Via (transport, address and branch may change).
        let adv_old = net.advertise_to(old.dst.proto, old.dst.addr).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5060)));
        let adv_new = net.advertise_to(nd.proto, nd.addr).unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5060)));
        let (from, to) = (via_line(old.dst.proto, adv_old, &old.id), via_line(nd.proto, adv_new, &id));
        let req: Vec<u8> = memfind(&old.req_out, &from)
            .and_then(|p| old.req_out.split_at_checked(p))
            .and_then(|(head, tail)| Some([head, to.as_slice(), tail.strip_prefix(from.as_slice())?].concat()))
            .unwrap_or_else(|| old.req_out.to_vec());
        let b = Branch {
            id: id.clone(),
            dst: nd,
            ruri: old.ruri.clone(),
            req_out: req.into(),
            group: old.group,
            state: BState::Pending,
            rt_ms: self.t1,
            fr_inv_armed: false,
            cancel_sent: false,
            code: 0,
            reply: None,
            local: false,
            alts,
            cancel_req: None,
            cancel_rt: 0,
            ack: None,
        };
        self.branches.push(b);
        io.push(Io::Map(id, self.skey.clone()));
        self.start_branch(n, io);
        true
    }

    pub(crate) fn start_branch(&mut self, i: usize, io: &mut Vec<Io>) {
        let Some(b) = self.branches.get_mut(i) else { return };
        b.state = BState::Calling;
        io.push(Io::Start(b.dst, b.req_out.clone(), b.id.clone(), self.skey.clone()));
        if b.dst.proto == Proto::Udp {
            io.push(Io::Timer(self.t1, TimerKind::Retransmit, b.id.clone()));
        }
        io.push(Io::Timer(self.fr, TimerKind::FinalResponse, b.id.clone()));
    }

    /// A branch reached a final state (received, timed out or failed).
    pub(crate) fn on_final(&mut self, i: usize, code: u16, reply: Arc<[u8]>, wait: u64, net: &dyn Outbound, io: &mut Vec<Io>) {
        self.on_final_x(i, code, reply, false, wait, net, io);
    }

    /// Same, for a final we generated ourselves.
    pub(crate) fn on_local_final(&mut self, i: usize, code: u16, reason: &str, wait: u64, net: &dyn Outbound, io: &mut Vec<Io>) {
        sip_core::stats::inc(st().rpl_generated);
        let r = synth(&self.orig_req, code, reason).unwrap_or_default();
        self.on_final_x(i, code, r.into(), true, wait, net, io);
    }

    #[allow(clippy::too_many_arguments, reason = "one final reply: branch, code, bytes, origin, wait, and the output sinks")]
    pub(crate) fn on_final_x(&mut self, i: usize, code: u16, reply: Arc<[u8]>, local: bool, wait: u64, net: &dyn Outbound, io: &mut Vec<Io>) {
        let Some(b) = self.branches.get(i) else { return };
        if b.state == BState::Completed {
            return;
        }
        let blst = sip_core::blst::blocklist();
        if blst.enabled.load(Ordering::Relaxed) {
            if local && (code == 477 || code == 408 && b.state == BState::Calling) {
                // Send failure, or no reply at all.
                blst.add(&b.dst, None);
            } else if !local && code == 503 && blst.on_503.load(Ordering::Relaxed) {
                let ra = header_lines(&reply, b"Retry-After")
                    .first()
                    .and_then(|l| std::str::from_utf8(l.get(b"Retry-After:".len()..)?).ok()?.trim().split([' ', ';', '(']).next()?.parse::<u64>().ok());
                let def = blst.def_503.load(Ordering::Relaxed);
                if let Some(secs) = ra.or((def > 0).then_some(def)) {
                    blst.add(&b.dst, Some(secs));
                }
            }
        }
        // RFC 3263 §4.3: 503, a timeout or a send failure → the next address
        // of the same DNS name, as a new client transaction.
        // Kamailio t_fwd.c add_uac_dns_fallback(): not beyond max_branches.
        if b.alts.iter().any(|d| !blst.is_blocked(d))
            && self.used_slots() < self.max_br
            && !self.canceled
            && !self.final_sent
            && (code == 503 || (local && matches!(code, 408 | 477)))
            && self.failover(i, net, io)
        {
            return;
        }
        let Some(b) = self.branches.get_mut(i) else { return };
        b.state = BState::Completed;
        b.code = code;
        b.local = local;
        b.reply = Some(reply.clone());
        let id = b.id.clone();
        if (200..300).contains(&code) {
            // Every 2xx to an INVITE goes upstream (each may create a dialog);
            // for other methods only the first one.
            if self.method == Method::Invite || !self.final_sent {
                self.reply_upstream(reply.clone(), true, io);
            }
            if !self.final_sent {
                self.final_sent = true;
                self.last_reply = Some(reply);
                io.push(Io::Timer(wait, TimerKind::Wait, id));
                // `await`: the code after it runs too (it can't reply now).
                if self.awaiting.is_some() {
                    io.push(Io::Failure(self.skey.clone()));
                }
            }
            self.cancel_all(Some(i), net, io);
            return;
        }
        if code >= 600 {
            self.cancel_all(Some(i), net, io);
        }
        self.check_done(wait, net, io);
    }

    /// All branches of the current group final → next q-group, or send the
    /// best response upstream.
    pub(crate) fn check_done(&mut self, wait: u64, _net: &dyn Outbound, io: &mut Vec<Io>) {
        if self.final_sent || self.in_failure || self.branches.iter().any(|b| matches!(b.state, BState::Calling | BState::Proceeding)) {
            return;
        }
        let six = self.branches.iter().any(|b| b.code >= 600);
        if !self.canceled
            && !six
            && let Some(g) = self.branches.iter().find(|b| b.state == BState::Pending).map(|b| b.group)
        {
            self.group = g;
            let group: Vec<usize> = self.branches.iter().enumerate().filter(|(_, b)| b.state == BState::Pending && b.group == g).map(|(i, _)| i).collect();
            for i in group {
                self.start_branch(i, io);
            }
            return;
        }
        // Kamailio: a failed transaction first goes through its failure_route,
        // which may fork again (t_relay) or answer (t_reply). It runs after
        // the caller's CANCEL too (`t_is_canceled` is for that); only new
        // branches are refused then.
        if self.on_failure.is_some() || self.awaiting.is_some() {
            self.in_failure = true;
            io.push(Io::Failure(self.skey.clone()));
            return;
        }
        self.send_best(wait, io);
    }

    pub(crate) fn send_best(&mut self, wait: u64, io: &mut Vec<Io>) {
        let (reply, remapped) = self.best_reply();
        let reply: Arc<[u8]> = reply.into();
        self.final_sent = true;
        // Our own 408/487/477 (no real final won).
        if self.best().is_none_or(|b| b.local) {
            self.local_reply_upstream(reply.clone(), io);
        } else {
            if remapped {
                sip_core::stats::inc(st().rpl_generated);
            }
            self.reply_upstream(reply.clone(), true, io);
        }
        let code = code_of(&reply);
        self.last_reply = Some(reply);
        self.keep_final(code, wait, io);
    }

    /// Index of the best final response (RFC 3261 §16.7 step 6); real
    /// responses beat our own timeouts/failures of the same rank.
    pub(crate) fn best_index(&self) -> Option<usize> {
        let done = self.branches.iter().enumerate().filter(|(_, b)| b.code >= 300 && b.reply.is_some());
        done.min_by_key(|(_, b)| (rank(b.code), b.local)).map(|(i, _)| i)
    }

    /// The branch of `best_index()`.
    pub(crate) fn best(&self) -> Option<&Branch> {
        self.best_index().and_then(|i| self.branches.get(i))
    }

    /// Branch slots taken: `branches` + `blind` (compared with `max_br`).
    pub(crate) fn used_slots(&self) -> usize {
        self.branches.len().saturating_add(self.blind)
    }

    /// The reply to send upstream, and whether it is a 503 answered with
    /// our own 500.
    pub(crate) fn best_reply(&self) -> (Vec<u8>, bool) {
        let done: Vec<&Branch> = self.branches.iter().filter(|b| b.code >= 300 && b.reply.is_some()).collect();
        let canceled = self.upstream_canceled && self.method == Method::Invite;
        let best = self.best();
        // Canceled by the caller and no real final came back: 487.
        if canceled && best.is_none_or(|b| b.local) {
            return (synth(&self.orig_req, 487, "Request Terminated").unwrap_or_default(), false);
        }
        // best_index() only picks branches with a reply.
        let Some((best, best_raw)) = best.and_then(|b| Some((b, b.reply.as_deref()?))) else {
            return (synth(&self.orig_req, 408, "Request Timeout").unwrap_or_default(), false);
        };
        if best.code == 503 && !best.local && !self.local {
            // §16.7 step 6: a 503 must not be forwarded (it would make the
            // upstream think *we* are overloaded). As Kamailio (t_reply.c
            // relay_reply(), remap_503_500): a new 500 built from the
            // request, with the 503's reason text "Service Unavailable"
            // (error_text(503)); nothing of the 503 is copied. Local
            // transactions (t_uac) get the 503 itself (local_reply()).
            return (synth(&self.orig_req, 500, "Service Unavailable").unwrap_or_default(), true);
        }
        let mut r = best_raw.to_vec();
        if matches!(best.code, 401 | 407) {
            // §16.7 step 7: merge the challenges of all 401/407 branches.
            let mut extra = Vec::new();
            for b in done.iter().filter(|b| !std::ptr::eq(**b, best) && matches!(b.code, 401 | 407)) {
                let reply = b.reply.as_deref().unwrap_or_default();
                for name in [&b"WWW-Authenticate"[..], b"Proxy-Authenticate"] {
                    for l in header_lines(reply, name) {
                        extra.extend_from_slice(l);
                        extra.extend_from_slice(b"\r\n");
                    }
                }
            }
            // After the last header line's CRLF.
            if let Some(at) = memfind(&r, b"\r\n\r\n").and_then(|eoh| eoh.checked_add(2)) {
                r.splice(at..at, extra);
            }
        }
        (r, false)
    }
}
