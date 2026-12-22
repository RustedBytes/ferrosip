//! Transactions (starting, running, routing, send failures) and timers.

use super::*;

impl UaEngine {
    /// Execute a transaction's effects.
    pub(super) fn run(&mut self, id: TxnId, outs: Vec<TxnOut>, now: u64) {
        let Some((dest, purpose)) = self.txns.get(&id).map(|e| (e.txn.dest, e.purpose)) else { return };
        for o in outs {
            match o {
                TxnOut::Send(b) => self.send_raw(dest, b, Some(id)),
                TxnOut::Arm(k, at) => self.schedule(at, TimerRef::Txn(id, k)),
                TxnOut::Response(r) => self.on_txn_response(id, purpose, r, now),
                TxnOut::Ack(a) => self.on_dialog_ack(a, now),
                TxnOut::Timeout => self.on_txn_failure(id, purpose, CauseKind::Timeout, now),
                TxnOut::TransportError => self.on_txn_failure(id, purpose, CauseKind::Transport, now),
                TxnOut::Terminated => self.remove_txn(id),
            }
        }
    }

    pub(super) fn txn_do(&mut self, id: TxnId, now: u64, f: impl FnOnce(&mut Txn) -> Vec<TxnOut>) {
        if self.lease_lapsed(now) {
            return;
        }
        self.mark_txn(id);
        let Some(e) = self.txns.get_mut(&id) else { return };
        let outs = f(&mut e.txn);
        self.run(id, outs, now);
    }

    /// Start a client transaction for `req`, adding our Via (and Contact
    /// where the method needs one).
    pub(super) fn start_client(&mut self, mut req: SipMessage, dest: Dest, purpose: Purpose, now: u64) -> Result<TxnId, CommandError> {
        let adv = self.local_addr(dest.proto).ok_or(CommandError::NoLocalAddress)?;
        let branch = self.branch();
        req.prepend_header("Via", format!("SIP/2.0/{} {adv};branch={branch};rport", dest.proto.via_name()));
        let method = req.method().cloned().unwrap_or(Method::Options);
        self.finish_contact(&mut req, dest.proto, purpose);
        Ok(self.start_client_prepared(req, dest, purpose, ClientKey { branch, method }, now))
    }

    pub(super) fn finish_contact(&mut self, req: &mut SipMessage, proto: Proto, purpose: Purpose) {
        let needs = matches!(req.method(), Some(Method::Invite | Method::Update));
        if !needs || req.header("Contact").is_some() {
            return;
        }
        let leg_id = match purpose {
            Purpose::Invite(l) | Purpose::ReInvite(l, _) | Purpose::Update(l, _) => Some(l),
            _ => None,
        };
        let secure = leg_id.and_then(|l| self.legs.get(&l)).is_some_and(|l| l.secure);
        let existing = leg_id.and_then(|l| self.legs.get(&l)).map(|l| l.local_contact.clone()).filter(|c| !c.is_empty());
        let contact = existing.or_else(|| self.contact_for(proto, secure));
        if let Some(c) = contact {
            req.push_header("Contact", format!("<{c}>"));
            if let Some(l) = leg_id.and_then(|l| self.legs.get_mut(&l)) {
                l.local_contact = c;
            }
            if let Some(l) = leg_id {
                self.mark_leg(l);
            }
        }
    }

    pub(super) fn start_client_prepared(&mut self, mut req: SipMessage, dest: Dest, purpose: Purpose, key: ClientKey, now: u64) -> TxnId {
        // RFC 3325 §5: an asserted identity never leaves the trust domain.
        if req.header("P-Asserted-Identity").is_some() && !self.cfg.trust.is_trusted(dest.addr.ip()) {
            req.remove_header("P-Asserted-Identity");
            self.stats.identity_stripped = self.stats.identity_stripped.saturating_add(1);
        }
        let id = self.new_txn_id();
        let (txn, outs) = Txn::client(id, req, dest, self.cfg.timers, now);
        self.client_keys.insert(key.clone(), id);
        self.txns.insert(id, TxnEntry { txn, purpose, key: TxnKey::Client(key) });
        self.mark_txn(id);
        if let Purpose::Invite(l) | Purpose::ReInvite(l, _) | Purpose::Update(l, _) | Purpose::Refer(l, _) | Purpose::Refresh(l) = purpose {
            self.mark_leg(l);
        }
        match purpose {
            Purpose::Invite(l) => {
                if let Some(leg) = self.legs.get_mut(&l) {
                    leg.invite_txn = Some(id);
                    leg.invite_dest = Some(dest);
                }
            }
            Purpose::ReInvite(l, Some(_)) => {
                if let Some(leg) = self.legs.get_mut(&l) {
                    leg.client_reinvite = Some(id);
                }
            }
            Purpose::Update(l, Some(_)) => {
                if let Some(leg) = self.legs.get_mut(&l) {
                    leg.client_update = Some(id);
                }
            }
            // These two only when the next hop had to be resolved first;
            // otherwise `dispatch_leg_request` has the leg and records them.
            Purpose::Refer(l, op) => {
                if let Some(leg) = self.legs.get_mut(&l) {
                    Self::refer_started(leg, id, op);
                }
            }
            Purpose::Refresh(l) => {
                let invite = self.txns.get(&id).is_some_and(|e| e.txn.request.method() == Some(&Method::Invite));
                if let Some(leg) = self.legs.get_mut(&l) {
                    leg.ext.st.refreshing = Some(id);
                    if invite {
                        leg.client_reinvite = Some(id);
                    }
                }
            }
            _ => {}
        }
        self.run(id, outs, now);
        id
    }

    /// Next hop of a request: the leg's flow, else the first Route (loose
    /// routing) or the Request-URI.
    pub(super) fn target_for(&self, req: &SipMessage, flow: Option<Dest>) -> Option<Target> {
        if let Some(f) = flow {
            return Some(Target::Ready(f));
        }
        let hop = req.values("Route").into_iter().next().map(|r| uri_of(&r)).or_else(|| req.uri().map(str::to_string))?;
        uri_target(&hop)
    }

    /// Send a request of a leg: now, or after resolution.
    pub(super) fn dispatch(
        &mut self,
        leg: &Leg,
        req: SipMessage,
        purpose: Purpose,
        stateless: bool,
        next_hop: Option<Dest>,
        now: u64,
    ) -> Result<(), CommandError> {
        let target = match next_hop {
            Some(d) => Target::Ready(d),
            None => self.target_for(&req, leg.flow).ok_or_else(|| CommandError::InvalidArgument("unroutable request URI".into()))?,
        };
        match target {
            Target::Ready(d) => {
                if stateless {
                    self.send_ack_now(leg.id, req, d)
                } else {
                    self.start_client(req, d, purpose, now).map(|_| ())
                }
            }
            Target::Resolve(host, port, proto, secure) => {
                self.next_resolve = self.next_resolve.wrapping_add(1);
                let id = self.next_resolve;
                self.pending_resolve.insert(id, PendingResolve { leg: leg.id, req, purpose, stateless });
                self.resolves.push_back(ResolveRequest { id, host, port, proto, secure });
                Ok(())
            }
        }
    }

    pub(super) fn send_ack_now(&mut self, leg: UaLegId, mut req: SipMessage, d: Dest) -> Result<(), CommandError> {
        let adv = self.local_addr(d.proto).ok_or(CommandError::NoLocalAddress)?;
        let branch = self.branch();
        req.prepend_header("Via", format!("SIP/2.0/{} {adv};branch={branch};rport", d.proto.via_name()));
        let cseq = req.cseq().map_or(0, |c| c.0);
        let bytes: Arc<[u8]> = req.to_bytes().into();
        if let Some(l) = self.legs.get_mut(&leg) {
            l.ack = Some((cseq, bytes.clone(), d));
            self.mark_leg(leg);
        }
        self.send_raw(d, bytes, None);
        Ok(())
    }

    /// The driver resolved a [`ResolveRequest`] (first entry is used).
    pub fn resolved(&mut self, id: u64, result: Result<Vec<Dest>, String>, now: u64) {
        if self.lease_lapsed(now) {
            return;
        }
        let Some(p) = self.pending_resolve.remove(&id) else { return };
        let leg_id = p.leg;
        let dest = match result {
            Ok(mut v) if !v.is_empty() => {
                let first = v.remove(0);
                if matches!(p.purpose, Purpose::Invite(_))
                    && !p.stateless
                    && let Some(l) = self.legs.get_mut(&leg_id)
                {
                    l.ext.fo.alternatives = v;
                    self.mark_leg(leg_id);
                }
                Ok(first)
            }
            Ok(_) => Err("no address".to_string()),
            Err(e) => Err(e),
        };
        let had_leg = self.legs.contains_key(&leg_id);
        let res = match (&dest, had_leg) {
            (Ok(d), true) => {
                if p.stateless {
                    // The leg is in the map, so send_ack_now can record the ACK.
                    self.send_ack_now(leg_id, p.req, *d).map_err(|e| e.to_string())
                } else {
                    let r = self.start_client(p.req, *d, p.purpose, now).map(|_| ()).map_err(|e| e.to_string());
                    if r.is_ok() && matches!(p.purpose, Purpose::Invite(_)) {
                        self.with_leg(leg_id, now, |s, l| s.failover_armed(l, now));
                    }
                    r
                }
            }
            (Ok(_), false) => Ok(()),
            (Err(e), _) => Err(e.clone()),
        };
        if let Err(e) = res {
            let kind = if dest.is_err() { CauseKind::Dns } else { CauseKind::Transport };
            let cause = Cause::new(kind).with_detail(e);
            self.request_failed(leg_id, p.purpose, cause, now);
        }
    }

    /// A transmit with `txn` could not be sent.
    pub fn handle_send_error(&mut self, txn: TxnId, now: u64) {
        self.txn_do(txn, now, Txn::on_transport_error);
    }

    /// A reliable flow closed: drop the affinity so later requests use the
    /// route set / remote target again.
    pub fn handle_flow_closed(&mut self, conn: &Dest) {
        let mut changed = Vec::new();
        for l in self.legs.values_mut() {
            if l.flow.as_ref() == Some(conn) {
                l.flow = None;
                changed.push(l.id);
            }
        }
        for id in changed {
            self.mark_leg(id);
        }
    }

    /// A request could not even be started (DNS, no local address).
    pub(super) fn request_failed(&mut self, leg: UaLegId, purpose: Purpose, cause: Cause, now: u64) {
        self.with_leg(leg, now, |s, l| match purpose {
            Purpose::Invite(_) => {
                let op = l.origin_op;
                s.fail(l, op, cause);
            }
            Purpose::Bye(_) => s.terminate(l, l.bye_cause.clone().unwrap_or(cause)),
            Purpose::ReInvite(_, op) | Purpose::Update(_, op) => {
                l.client_reinvite = None;
                l.client_update = None;
                s.rollback(l);
                s.emit(l, op, UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: None }));
            }
            Purpose::Info(_, op) => s.emit(l, Some(op), UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: None })),
            Purpose::Refresh(_) => s.refresh_failed(l, cause, now),
            Purpose::Refer(_, op) => s.emit(l, Some(op), UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: None })),
            Purpose::Cancel(_) | Purpose::Detached => {}
        });
    }

    /// Run every timer due at `now`.
    pub fn handle_timeout(&mut self, now: u64) {
        if self.lease_lapsed(now) {
            return;
        }
        while let Some(Reverse((at, _, r))) = self.timers.peek().copied() {
            if at > now {
                break;
            }
            self.timers.pop();
            match r {
                TimerRef::Txn(id, kind) => self.txn_do(id, now, |t| t.on_timer(kind, at, now)),
                TimerRef::Leg(id, t) => {
                    self.with_leg(id, now, |s, l| {
                        if l.is_armed(t, at) {
                            l.disarm(t);
                            s.on_leg_timer(l, t, now);
                        }
                    });
                }
            }
        }
    }

    pub(super) fn on_leg_timer(&mut self, leg: &mut Leg, t: LegTimer, now: u64) {
        match t {
            LegTimer::Retransmit2xx => {
                if let Some(p) = &mut leg.pending_2xx {
                    p.interval = p.interval.saturating_mul(2).min(self.cfg.timers.t2);
                    let (d, b, i) = (p.dest, p.bytes.clone(), p.interval);
                    self.send_raw(d, b, None);
                    self.arm_leg(leg, LegTimer::Retransmit2xx, now.saturating_add(i));
                }
            }
            LegTimer::AckTimeout => {
                if leg.pending_2xx.take().is_some() {
                    leg.initial_ack_pending = false;
                    leg.disarm(LegTimer::Retransmit2xx);
                    let cause = Cause::new(CauseKind::NoAck);
                    self.emit(leg, None, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                    leg.bye_after_ack = None;
                    self.send_bye(leg, None, cause, now);
                }
            }
            LegTimer::AnswerDeadline => {
                if let Oa::RemoteOffer(via) = leg.oa {
                    let cause = Cause::new(CauseKind::AnswerTimeout);
                    let fatal = matches!(via, OfferVia::TheirTwoXx | OfferVia::TheirReliable1xx);
                    self.emit(leg, None, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: fatal, retry_after_ms: None }));
                    self.answer_remote_offer(leg, None, now);
                    if via == OfferVia::TheirTwoXx {
                        self.send_bye(leg, Some("Q.850;cause=102".into()), cause, now);
                    } else if via == OfferVia::TheirReliable1xx {
                        self.cancel_leg(leg, Some("Q.850;cause=102".into()), cause, now);
                    }
                }
            }
            LegTimer::NoAnswer => {
                if matches!(leg.phase, Phase::Calling | Phase::Early) {
                    self.cancel_leg(leg, Some("Q.850;cause=19".into()), Cause::sip(CauseKind::Timeout, 408, "No Answer"), now);
                }
            }
            LegTimer::CancelGuard => {
                if leg.phase != Phase::Confirmed {
                    let cause = leg.cancel_cause.clone().unwrap_or_else(|| Cause::new(CauseKind::Cancelled));
                    self.terminate(leg, cause.with_detail("no final response after CANCEL"));
                }
            }
            LegTimer::SessionRefresh => self.st_refresh(leg, now),
            LegTimer::Rel1xxRetransmit => self.rel_retransmit(leg, now),
            LegTimer::Rel1xxGiveUp => self.rel_give_up(leg, now),
            LegTimer::FailoverProbe => self.failover_probe(leg, now),
            LegTimer::ReferGuard => self.refer_guard(leg),
            LegTimer::ReferAnswer => self.refer_answer_timeout(leg, now),
            LegTimer::SessionExpire => self.st_expired(leg, now),
            LegTimer::UasAnswer => {
                if leg.role == Role::Uas && matches!(leg.phase, Phase::Calling | Phase::Early) {
                    let cause = Cause::sip(CauseKind::Timeout, 480, "Temporarily Unavailable").with_detail("application did not answer");
                    self.emit(leg, None, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                    self.uas_final(leg, 480, None, Vec::new(), None, now);
                    self.terminate(leg, cause);
                }
            }
        }
    }
}
