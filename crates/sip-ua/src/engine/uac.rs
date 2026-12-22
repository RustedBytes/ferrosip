//! UAC side: responses to our requests, in-dialog requests we send, CANCEL, rollback.

use super::*;

impl UaEngine {
    pub(super) fn on_txn_response(&mut self, tid: TxnId, purpose: Purpose, resp: SipMessage, now: u64) {
        match purpose {
            Purpose::Invite(leg) => {
                let found = self.with_leg(leg, now, |s, l| {
                    if resp.status().is_some_and(|c| (180..300).contains(&c)) {
                        Self::note_recv_info(l, &resp);
                    }
                    s.uac_invite_response(l, tid, &resp, now);
                });
                if found.is_none() {
                    self.ack_orphan_2xx(tid, &resp);
                }
            }
            Purpose::ReInvite(leg, Some(op)) => {
                let found = self.with_leg(leg, now, |s, l| {
                    if resp.status().is_some_and(|c| (200..300).contains(&c)) {
                        Self::note_recv_info(l, &resp);
                    }
                    s.reinvite_response(l, tid, op, &resp, now);
                });
                if found.is_none() {
                    self.ack_orphan_2xx(tid, &resp);
                }
            }
            Purpose::Update(leg, Some(op)) => {
                self.with_leg(leg, now, |s, l| {
                    if resp.status().is_some_and(|c| (200..300).contains(&c)) {
                        Self::note_recv_info(l, &resp);
                    }
                    s.update_response(l, tid, op, &resp, now);
                });
            }
            Purpose::Bye(leg) => {
                if resp.status().is_some_and(|c| c >= 200) {
                    self.with_leg(leg, now, |s, l| {
                        let cause = l.bye_cause.clone().unwrap_or_else(|| Cause::new(CauseKind::NormalClearing));
                        s.terminate(l, cause);
                    });
                }
            }
            Purpose::Refresh(leg) => {
                self.with_leg(leg, now, |s, l| s.refresh_response(l, tid, &resp, now));
            }
            Purpose::Refer(leg, op) => {
                self.with_leg(leg, now, |s, l| s.refer_response(l, tid, op, &resp, now));
            }
            Purpose::Info(leg, op) => {
                let Some(code) = resp.status().filter(|c| *c >= 200) else { return };
                self.with_leg(leg, now, |s, l| {
                    let status = SipStatus { code, reason: resp.reason().unwrap_or_default().to_string() };
                    if code < 300 {
                        s.emit(l, Some(op), UaEvent::Completed(CompletedEvent { status, sdp: None }));
                    } else {
                        s.op_failed(l, Some(op), &resp, now);
                    }
                });
            }
            Purpose::ReInvite(_, None) | Purpose::Update(_, None) | Purpose::Cancel(_) | Purpose::Detached => {}
        }
    }

    /// A 2xx for an INVITE whose leg is gone: ACK it so the peer stops
    /// retransmitting (the BYE was sent when the leg ended).
    pub(super) fn ack_orphan_2xx(&mut self, tid: TxnId, resp: &SipMessage) {
        if !resp.status().is_some_and(|c| (200..300).contains(&c)) {
            return;
        }
        let Some(e) = self.txns.get(&tid) else { return };
        let (req, dest) = (e.txn.request.clone(), e.txn.dest);
        let ack = self.ack_for(&req, resp, None);
        self.send_with_via(ack, resp, dest);
    }

    /// ACK (or BYE) for a 2xx outside our leg's own dialog state: the dialog
    /// is built from the response itself.
    pub(super) fn ack_for(&self, invite: &SipMessage, resp: &SipMessage, body: Option<Vec<u8>>) -> SipMessage {
        self.dialog_request_from_2xx(invite, resp, Method::Ack, invite.cseq().map_or(1, |c| c.0), body)
    }

    pub(super) fn dialog_request_from_2xx(&self, invite: &SipMessage, resp: &SipMessage, method: Method, cseq: u32, body: Option<Vec<u8>>) -> SipMessage {
        let target = resp.contact_uri().or_else(|| invite.uri().map(str::to_string)).unwrap_or_default();
        let mut routes = resp.values("Record-Route");
        routes.reverse();
        let (ruri, routes) = route_request(&target, &routes);
        let mut m = SipMessage::request(method.clone(), ruri);
        m.push_header("Max-Forwards", "70");
        if let Some(f) = invite.header("From") {
            m.push_header("From", f);
        }
        if let Some(t) = resp.header("To") {
            m.push_header("To", t);
        }
        if let Some(c) = invite.call_id() {
            m.push_header("Call-ID", c);
        }
        m.push_header("CSeq", format!("{cseq} {method}"));
        for r in routes {
            m.push_header("Route", r);
        }
        if let Some(b) = body {
            m.push_header("Content-Type", "application/sdp");
            m.body = b;
        }
        m
    }

    /// Send a transaction-less request (ACK) built from a response; next hop
    /// from its first Route / Request-URI when it is an IP, else `fallback`.
    pub(super) fn send_with_via(&mut self, mut m: SipMessage, _resp: &SipMessage, fallback: Dest) -> Option<Arc<[u8]>> {
        let d = match self.target_for(&m, None) {
            Some(Target::Ready(d)) => d,
            _ => fallback,
        };
        let adv = self.local_addr(d.proto)?;
        let branch = self.branch();
        m.prepend_header("Via", format!("SIP/2.0/{} {adv};branch={branch};rport", d.proto.via_name()));
        let b: Arc<[u8]> = m.to_bytes().into();
        self.send_raw(d, b.clone(), None);
        Some(b)
    }

    /// End a dialog we will not keep (a forked 2xx, or a 2xx after CANCEL):
    /// ACK it, then BYE it (RFC 3261 §13.2.2.4).
    pub(super) fn kill_2xx(&mut self, leg: &mut Leg, tid: TxnId, resp: &SipMessage, now: u64) {
        let tag = resp.to_tag().unwrap_or_default();
        if let Some((_, b, d)) = leg.killed.iter().find(|(t, _, _)| *t == tag) {
            let (b, d) = (b.clone(), *d);
            self.send_raw(d, b, None);
            return;
        }
        let Some(e) = self.txns.get(&tid) else { return };
        let (invite, dest) = (e.txn.request.clone(), e.txn.dest);
        self.stats.forks_terminated = self.stats.forks_terminated.saturating_add(1);
        // A delayed-offer 2xx carries an offer: the ACK must answer it.
        let body = if invite.sdp().is_none() { resp.sdp().map(sdp::reject_all) } else { None };
        let ack = self.ack_for(&invite, resp, body);
        // Remember the ACK for retransmissions, within the same bound as
        // early dialogs (beyond it a retransmitted 2xx is ACKed and BYEd again).
        if let Some(b) = self.send_with_via(ack, resp, dest)
            && leg.killed.len() < self.cfg.max_early_dialogs
        {
            leg.killed.push((tag, b, dest));
        }
        let cseq = invite.cseq().map_or(1, |c| c.0).saturating_add(1);
        let mut bye = self.dialog_request_from_2xx(&invite, resp, Method::Bye, cseq, None);
        bye.push_header("Reason", "SIP;cause=200;text=\"Call completed elsewhere\"");
        let d = match self.target_for(&bye, None) {
            Some(Target::Ready(d)) => d,
            _ => dest,
        };
        // The BYE's outcome does not matter to the leg.
        let _ = self.start_client(bye, d, Purpose::Detached, now);
    }

    pub(super) fn uac_invite_response(&mut self, leg: &mut Leg, tid: TxnId, resp: &SipMessage, now: u64) {
        if leg.invite_txn != Some(tid) {
            // An earlier INVITE (replaced by an authenticated retry).
            if resp.status().is_some_and(|c| (200..300).contains(&c)) {
                self.kill_2xx(leg, tid, resp, now);
            }
            return;
        }
        let Some(code) = resp.status() else { return };
        leg.ext.fo.responded = true;
        if (101..300).contains(&code) {
            leg.ext.fo.reached = true;
        }
        let tag = resp.to_tag();
        let status = SipStatus { code, reason: resp.reason().unwrap_or_default().to_string() };
        if code < 200 {
            if code > 100 {
                let rseq = prack::rseq_of(resp);
                if let Some(t) = tag.as_deref() {
                    if !self.note_early_dialog(leg, t, resp) {
                        return;
                    }
                    if let Some(n) = rseq
                        && !Self::accept_rseq(leg, t, n)
                    {
                        // A retransmission (already PRACKed) or out of order.
                        return;
                    }
                }
                let invite_cseq = resp.cseq().map_or(0, |c| c.0);
                let prack_now = rseq.is_some() && tag.is_some();
                match (leg.oa, resp.sdp().filter(|b| sdp::is_valid(b))) {
                    (Oa::LocalOffer(OfferVia::Invite, _), Some(a)) => {
                        leg.early_answer = Some(a.to_vec());
                        leg.oa = Oa::Stable;
                        leg.negotiated = true;
                        leg.ext.rel.negotiated_early = rseq.is_some();
                        leg.stable_generation = leg.generation;
                    }
                    // Delayed offer: an offer in a reliable 1xx, answered in the PRACK.
                    (Oa::Stable, Some(o)) if !leg.negotiated && prack_now && leg.cancel == CancelState::None => {
                        leg.generation = leg.generation.saturating_add(1);
                        leg.oa = Oa::RemoteOffer(OfferVia::TheirReliable1xx);
                        leg.remote_offer = Some(o.to_vec());
                        leg.ext.rel.hold = Some((tag.clone().unwrap_or_default(), rseq.unwrap_or_default(), invite_cseq));
                        let deadline = now.saturating_add(self.cfg.answer_timeout_ms);
                        self.arm_leg(leg, LegTimer::AnswerDeadline, deadline);
                        if leg.phase == Phase::Calling {
                            leg.set_phase(Phase::Early);
                        }
                        let op = leg.origin_op;
                        self.emit(leg, op, UaEvent::Provisional(ProvisionalEvent { status, remote_tag: tag, sdp: Some(o.to_vec()) }));
                        let ev = RemoteOfferEvent { kind: OfferKind::ReliableProvisional, sdp: Some(o.to_vec()), deadline };
                        self.emit(leg, op, UaEvent::RemoteOffer(ev));
                        return;
                    }
                    _ => {}
                }
                if prack_now && let (Some(t), Some(n)) = (tag.as_deref(), rseq) {
                    self.send_prack(leg, t, n, invite_cseq, None, now);
                }
                if leg.phase == Phase::Calling {
                    leg.set_phase(Phase::Early);
                }
            }
            if leg.cancel == CancelState::Requested {
                self.send_cancel(leg, now);
            } else if code > 100 && leg.cancel == CancelState::None {
                let op = leg.origin_op;
                self.emit(leg, op, UaEvent::Provisional(ProvisionalEvent { status, remote_tag: tag, sdp: resp.sdp().map(<[u8]>::to_vec) }));
            }
            return;
        }
        if code < 300 {
            let Some(tag) = tag else { return };
            if leg.remote_tag.as_deref() == Some(tag.as_str()) {
                // Retransmitted 2xx: our ACK was lost.
                if let Some((c, b, d)) = &leg.ack
                    && resp.cseq().is_some_and(|x| x.0 == *c)
                {
                    let (b, d) = (b.clone(), *d);
                    self.send_raw(d, b, None);
                }
                return;
            }
            // `Requested` too: no provisional came, so the CANCEL never went.
            if leg.remote_tag.is_some() || leg.cancel != CancelState::None || leg.phase == Phase::Terminating {
                self.kill_2xx(leg, tid, resp, now);
                if leg.cancel != CancelState::None && leg.remote_tag.is_none() {
                    // CANCEL lost the race with this 2xx.
                    let cause = leg.cancel_cause.clone().unwrap_or_else(|| Cause::new(CauseKind::Cancelled));
                    self.terminate(leg, cause.with_detail("2xx crossed CANCEL; ACK+BYE sent"));
                }
                return;
            }
            self.confirm_uac(leg, tid, resp, status, now);
            return;
        }
        // 3xx-6xx (the transaction ACKed it).
        if matches!(code, 401 | 407) && self.retry_with_auth(leg, tid, resp, now) {
            return;
        }
        if code == 422 && leg.cancel == CancelState::None && self.retry_after_422(leg, tid, resp, now) {
            return;
        }
        if code == 503 && self.failover(leg, tid, now) {
            return;
        }
        if (300..400).contains(&code) && self.follow_redirect(leg, resp, now) {
            return;
        }
        for t in std::mem::take(&mut leg.early) {
            self.unregister_dialog(leg, &t.tag);
        }
        let reason = resp.header("Reason");
        let cause = if leg.cancel == CancelState::Sent && code == 487 {
            leg.cancel_cause.clone().unwrap_or_else(|| Cause::sip(CauseKind::Cancelled, code, status.reason.clone()))
        } else if matches!(code, 401 | 407) {
            Cause::sip(CauseKind::AuthFailed, code, status.reason.clone())
        } else {
            let mut c = Cause::sip(CauseKind::SipResponse, code, status.reason.clone()).with_reason_header(reason);
            if (300..400).contains(&code) {
                c.contacts = redirect::redirect_contacts(resp);
            }
            c
        };
        let op = leg.origin_op;
        // A 487 to our own CANCEL ends the leg as asked: not a failure.
        if leg.cancel == CancelState::Sent && code == 487 {
            self.terminate(leg, cause);
        } else {
            self.fail(leg, op, cause);
        }
    }

    pub(super) fn confirm_uac(&mut self, leg: &mut Leg, tid: TxnId, resp: &SipMessage, status: SipStatus, now: u64) {
        let tag = resp.to_tag().unwrap_or_default();
        leg.remote_tag = Some(tag.clone());
        leg.remote_hdr = resp.header("To").unwrap_or_default().to_string();
        if let Some(c) = resp.contact_uri() {
            leg.remote_target = c;
        }
        let mut rr = resp.values("Record-Route");
        rr.reverse();
        leg.route_set = rr;
        for t in std::mem::take(&mut leg.early) {
            if t.tag != tag {
                self.unregister_dialog(leg, &t.tag);
            }
        }
        self.register_dialog(leg, &tag);
        leg.set_phase(Phase::Confirmed);
        leg.disarm(LegTimer::NoAnswer);
        // Only needed to resend the INVITE with credentials.
        leg.invite_template = None;
        self.st_on_2xx(leg, resp, now);
        let cseq = self.txns.get(&tid).and_then(|e| e.txn.request.cseq()).map_or(leg.local_cseq, |c| c.0);
        let op = leg.origin_op;
        let answer = resp.sdp().map(<[u8]>::to_vec);
        if leg.negotiated || matches!(leg.oa, Oa::LocalOffer(OfferVia::Invite, _)) {
            if !leg.negotiated && answer.as_deref().is_none_or(|a| !sdp::is_valid(a)) {
                self.send_ack(leg, cseq, None, now);
                let cause = Cause::new(CauseKind::ProtocolViolation).with_detail("2xx without an answer to our offer");
                self.emit(leg, op, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                self.send_bye(leg, Some("Q.850;cause=111".into()), cause, now);
                return;
            }
            leg.oa = Oa::Stable;
            leg.negotiated = true;
            leg.stable_generation = leg.generation;
            self.send_ack(leg, cseq, None, now);
            self.emit(leg, op, UaEvent::Accepted(AcceptedEvent { status, sdp: answer }));
            return;
        }
        // Delayed offer: the 2xx carries the offer, our ACK the answer.
        let Some(offer) = answer.filter(|a| sdp::is_valid(a)) else {
            self.send_ack(leg, cseq, None, now);
            let cause = Cause::new(CauseKind::ProtocolViolation).with_detail("2xx to an offer-less INVITE without an offer");
            self.emit(leg, op, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
            self.send_bye(leg, Some("Q.850;cause=111".into()), cause, now);
            return;
        };
        leg.generation = leg.generation.saturating_add(1);
        leg.oa = Oa::RemoteOffer(OfferVia::TheirTwoXx);
        leg.remote_offer = Some(offer.clone());
        leg.ack_wait = Some(cseq);
        let deadline = now.saturating_add(self.cfg.answer_timeout_ms.min(self.cfg.timers.t64()));
        self.arm_leg(leg, LegTimer::AnswerDeadline, deadline);
        self.emit(leg, op, UaEvent::Accepted(AcceptedEvent { status, sdp: Some(offer.clone()) }));
        self.emit(leg, op, UaEvent::RemoteOffer(RemoteOfferEvent { kind: OfferKind::InviteResponse, sdp: Some(offer), deadline }));
    }

    pub(super) fn retry_with_auth(&mut self, leg: &mut Leg, tid: TxnId, resp: &SipMessage, now: u64) -> bool {
        let Some(creds) = leg.creds.clone() else { return false };
        if leg.auth_attempts >= self.cfg.max_auth_attempts || leg.cancel != CancelState::None || leg.phase == Phase::Terminating {
            return false;
        }
        let Some(uri) = leg.invite_template.as_ref().map(|r| r.uri().unwrap_or_default().to_string()) else { return false };
        let cnonce = self.token();
        let Some((hname, hval)) = auth::authorize(resp, &creds, "INVITE", &uri, &cnonce) else { return false };
        leg.auth_attempts = leg.auth_attempts.saturating_add(1);
        self.resend_invite(leg, tid, now, |m| m.set_header(hname, hval))
    }

    /// Send the leg's INVITE again (new `CSeq` and branch) after editing it:
    /// digest credentials, a larger Session-Expires.
    pub(super) fn resend_invite(&mut self, leg: &mut Leg, tid: TxnId, now: u64, edit: impl FnOnce(&mut SipMessage)) -> bool {
        let Some(mut req) = leg.invite_template.clone() else { return false };
        let Some(cseq) = leg.local_cseq.checked_add(1).filter(|c| *c < 1 << 31) else { return false };
        leg.local_cseq = cseq;
        req.set_header("CSeq", format!("{cseq} INVITE"));
        edit(&mut req);
        leg.invite_template = Some(req.clone());
        for t in std::mem::take(&mut leg.early) {
            self.unregister_dialog(leg, &t.tag);
        }
        leg.set_phase(Phase::Calling);
        let dest = leg.invite_dest.or_else(|| self.txns.get(&tid).map(|e| e.txn.dest));
        let Some(dest) = dest else { return false };
        // The leg is out of the map: register the txn on it directly.
        match self.start_client(req, dest, Purpose::Detached, now) {
            Ok(id) => {
                if let Some(e) = self.txns.get_mut(&id) {
                    e.purpose = Purpose::Invite(leg.id);
                }
                self.mark_txn(id);
                leg.invite_txn = Some(id);
                true
            }
            Err(_) => false,
        }
    }

    /// An in-dialog request with our dialog state (RFC 3261 §12.2.1.1).
    pub(super) fn dialog_request(&self, leg: &Leg, method: Method, cseq: u32) -> SipMessage {
        // A UAC leg in a single early dialog talks on that dialog.
        let early = if leg.remote_tag.is_none() { leg.early.first().filter(|_| leg.early.len() == 1) } else { None };
        let (target, route_set, remote_hdr) = match early {
            Some(e) => (&e.remote_target, &e.route_set, &e.remote_hdr),
            None => (&leg.remote_target, &leg.route_set, &leg.remote_hdr),
        };
        let (ruri, routes) = route_request(target, route_set);
        let mut m = SipMessage::request(method.clone(), ruri);
        m.push_header("Max-Forwards", "70");
        m.push_header("From", leg.local_hdr.as_str());
        m.push_header("To", remote_hdr.as_str());
        m.push_header("Call-ID", leg.call_id.as_str());
        m.push_header("CSeq", format!("{cseq} {method}"));
        for r in routes {
            m.push_header("Route", r);
        }
        if let Some(ua) = &self.cfg.user_agent {
            m.push_header("User-Agent", ua.as_str());
        }
        if matches!(method, Method::Invite | Method::Update) {
            self.push_recv_info(&mut m);
        }
        m
    }

    /// RFC 6086 §5.2.2: our `Recv-Info` (possibly empty) on INVITE/UPDATE
    /// and their 18x/2xx, when the framework is in use.
    pub(super) fn push_recv_info(&self, m: &mut SipMessage) {
        if let Some(p) = &self.cfg.recv_info {
            m.push_header("Recv-Info", p.join(", "));
        }
    }

    /// Remember the peer's `Recv-Info` (an empty one: no packages).
    pub(super) fn note_recv_info(leg: &mut Leg, m: &SipMessage) {
        if m.header("Recv-Info").is_some() {
            leg.peer_recv_info = Some(m.values("Recv-Info").into_iter().filter(|v| !v.is_empty()).collect());
        }
    }

    pub(super) fn next_cseq(leg: &mut Leg) -> Option<u32> {
        let c = leg.local_cseq.checked_add(1).filter(|c| *c < 1 << 31)?;
        leg.local_cseq = c;
        Some(c)
    }

    pub(super) fn send_ack(&mut self, leg: &mut Leg, cseq: u32, body: Option<Vec<u8>>, now: u64) {
        let mut ack = self.dialog_request(leg, Method::Ack, cseq);
        if let Some(b) = body {
            ack.push_header("Content-Type", "application/sdp");
            ack.body = b;
        }
        // The leg is out of the map here: record the ACK on it directly.
        match self.target_for(&ack, leg.flow) {
            Some(Target::Ready(d)) => {
                let Some(adv) = self.local_addr(d.proto) else { return };
                let branch = self.branch();
                ack.prepend_header("Via", format!("SIP/2.0/{} {adv};branch={branch};rport", d.proto.via_name()));
                let bytes: Arc<[u8]> = ack.to_bytes().into();
                leg.ack = Some((cseq, bytes.clone(), d));
                self.send_raw(d, bytes, None);
            }
            Some(Target::Resolve(..)) => {
                let _ = self.dispatch(leg, ack, Purpose::Detached, true, None, now);
            }
            None => {}
        }
    }

    pub(super) fn send_bye(&mut self, leg: &mut Leg, reason: Option<String>, cause: Cause, now: u64) {
        if leg.phase == Phase::Terminating || leg.phase == Phase::Terminated {
            return;
        }
        leg.bye_cause = Some(cause.clone());
        let Some(cseq) = Self::next_cseq(leg) else {
            self.terminate(leg, cause);
            return;
        };
        let mut bye = self.dialog_request(leg, Method::Bye, cseq);
        if let Some(r) = reason {
            bye.push_header("Reason", r);
        }
        leg.set_phase(Phase::Terminating);
        leg.disarm(LegTimer::Retransmit2xx);
        leg.disarm(LegTimer::AckTimeout);
        leg.disarm(LegTimer::AnswerDeadline);
        let id = leg.id;
        if self.dispatch_leg_request(leg, bye, Purpose::Bye(id), None, now).is_err() {
            self.terminate(leg, cause);
        }
    }

    /// `dispatch` for a leg that is out of the map (inside `with_leg`).
    pub(super) fn dispatch_leg_request(
        &mut self,
        leg: &mut Leg,
        req: SipMessage,
        purpose: Purpose,
        next_hop: Option<Dest>,
        now: u64,
    ) -> Result<(), CommandError> {
        let target = match next_hop {
            Some(d) => Some(Target::Ready(d)),
            None => self.target_for(&req, leg.flow),
        };
        match target {
            Some(Target::Ready(d)) => {
                let mut req = req;
                if matches!(req.method(), Some(Method::Invite | Method::Update)) && req.header("Contact").is_none() {
                    if leg.local_contact.is_empty() {
                        leg.local_contact = self.contact_for(d.proto, leg.secure).ok_or(CommandError::NoLocalAddress)?;
                    }
                    req.push_header("Contact", format!("<{}>", leg.local_contact));
                }
                let id = self.start_client(req, d, purpose, now)?;
                match purpose {
                    Purpose::Invite(_) => {
                        leg.invite_txn = Some(id);
                        leg.invite_dest = Some(d);
                    }
                    Purpose::ReInvite(_, Some(_)) => leg.client_reinvite = Some(id),
                    Purpose::Update(_, Some(_)) => leg.client_update = Some(id),
                    Purpose::Refer(_, op) => Self::refer_started(leg, id, op),
                    Purpose::Refresh(_) => {
                        leg.ext.st.refreshing = Some(id);
                        if self.txns.get(&id).is_some_and(|e| e.txn.request.method() == Some(&Method::Invite)) {
                            leg.client_reinvite = Some(id);
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            Some(Target::Resolve(host, port, proto, secure)) => {
                self.next_resolve = self.next_resolve.wrapping_add(1);
                let id = self.next_resolve;
                self.pending_resolve.insert(id, PendingResolve { leg: leg.id, req, purpose, stateless: false });
                self.resolves.push_back(ResolveRequest { id, host, port, proto, secure });
                Ok(())
            }
            None => Err(CommandError::InvalidArgument("unroutable remote target".into())),
        }
    }

    pub(super) fn send_cancel(&mut self, leg: &mut Leg, now: u64) {
        let Some(tid) = leg.invite_txn else { return };
        let Some(e) = self.txns.get(&tid) else { return };
        if e.txn.state == TxState::Calling {
            // RFC 3261 §9.1: wait for a provisional.
            leg.cancel = CancelState::Requested;
            return;
        }
        if e.txn.state != TxState::Proceeding {
            return;
        }
        let (inv, dest) = (e.txn.request.clone(), e.txn.dest);
        let mut c = SipMessage::request(Method::Cancel, inv.uri().unwrap_or_default());
        let top = inv.header("Via").map_or_default(|v| split_values(v).into_iter().next().unwrap_or_else(|| v.to_string()));
        c.push_header("Via", top.as_str());
        for r in inv.header_lines("Route") {
            c.push_header("Route", r);
        }
        c.push_header("Max-Forwards", "70");
        for h in ["From", "To", "Call-ID"] {
            if let Some(v) = inv.header(h) {
                c.push_header(h, v);
            }
        }
        let n = inv.cseq().map_or(1, |x| x.0);
        c.push_header("CSeq", format!("{n} CANCEL"));
        if let Some(r) = &leg.cancel_reason {
            c.push_header("Reason", r.as_str());
        }
        let branch = inv.top_via().and_then(|v| v.branch).unwrap_or_default();
        leg.cancel = CancelState::Sent;
        let id = leg.id;
        self.start_client_prepared(c, dest, Purpose::Cancel(id), ClientKey { branch, method: Method::Cancel }, now);
    }

    pub(super) fn cancel_leg(&mut self, leg: &mut Leg, reason: Option<String>, cause: Cause, now: u64) {
        if leg.cancel != CancelState::None {
            return;
        }
        leg.cancel_reason = reason;
        leg.cancel_cause = Some(cause);
        leg.disarm(LegTimer::NoAnswer);
        let guard = now.saturating_add(self.cfg.timers.t64());
        self.arm_leg(leg, LegTimer::CancelGuard, guard);
        if leg.invite_txn.is_none() {
            // Still resolving: nothing went out.
            let c = leg.cancel_cause.clone().unwrap_or_else(|| Cause::new(CauseKind::Cancelled));
            self.terminate(leg, c);
            return;
        }
        leg.cancel = CancelState::Requested;
        self.send_cancel(leg, now);
    }

    pub(super) fn rollback(&mut self, leg: &mut Leg) {
        leg.oa = Oa::Stable;
    }

    /// An operation's request got a final non-2xx.
    pub(super) fn op_failed(&mut self, leg: &mut Leg, op: Option<OperationId>, resp: &SipMessage, now: u64) {
        let code = resp.status().unwrap_or(500);
        let cause = Cause::sip(CauseKind::SipResponse, code, resp.reason().unwrap_or_default()).with_reason_header(resp.header("Reason"));
        match code {
            // RFC 3261 §12.2.1.2: the dialog is gone.
            481 => self.fail(leg, op, cause),
            408 => {
                self.emit(leg, op, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                self.send_bye(leg, None, cause, now);
            }
            491 => {
                // RFC 3261 §14.1: the Call-ID owner waits 2.1–4 s, the other 0–2 s.
                let wait = if leg.role == Role::Uac {
                    2_100u64.saturating_add(self.rand_below(191).saturating_mul(10))
                } else {
                    self.rand_below(201).saturating_mul(10)
                };
                self.emit(leg, op, UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: Some(wait) }));
            }
            _ => self.emit(leg, op, UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: None })),
        }
    }

    pub(super) fn reinvite_response(&mut self, leg: &mut Leg, tid: TxnId, op: OperationId, resp: &SipMessage, now: u64) {
        let Some(code) = resp.status() else { return };
        if code < 200 {
            return;
        }
        let cseq = resp.cseq().map_or(0, |c| c.0);
        if code < 300 {
            if let Some((c, b, d)) = &leg.ack
                && *c == cseq
            {
                let (b, d) = (b.clone(), *d);
                self.send_raw(d, b, None);
                return;
            }
            if leg.client_reinvite != Some(tid) {
                return;
            }
            leg.client_reinvite = None;
            if let Some(c) = resp.contact_uri() {
                leg.remote_target = c;
            }
            self.send_ack(leg, cseq, None, now);
            let status = SipStatus { code, reason: resp.reason().unwrap_or_default().to_string() };
            if let Some(a) = resp.sdp().filter(|a| sdp::is_valid(a)) {
                leg.oa = Oa::Stable;
                leg.stable_generation = leg.generation;
                leg.ext.local_sdp = leg.ext.offered_sdp.take().or(leg.ext.local_sdp.take());
                self.st_on_2xx(leg, resp, now);
                self.emit(leg, Some(op), UaEvent::Completed(CompletedEvent { status, sdp: Some(a.to_vec()) }));
            } else {
                self.rollback(leg);
                let cause = Cause::new(CauseKind::ProtocolViolation).with_detail("re-INVITE 2xx without an answer");
                self.emit(leg, Some(op), UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                self.send_bye(leg, Some("Q.850;cause=111".into()), cause, now);
            }
            return;
        }
        if leg.client_reinvite != Some(tid) {
            return;
        }
        leg.client_reinvite = None;
        self.rollback(leg);
        self.op_failed(leg, Some(op), resp, now);
    }

    pub(super) fn update_response(&mut self, leg: &mut Leg, tid: TxnId, op: OperationId, resp: &SipMessage, now: u64) {
        let Some(code) = resp.status().filter(|c| *c >= 200) else { return };
        if leg.client_update != Some(tid) {
            return;
        }
        leg.client_update = None;
        if code >= 300 {
            self.rollback(leg);
            self.op_failed(leg, Some(op), resp, now);
            return;
        }
        if let Some(c) = resp.contact_uri() {
            leg.remote_target = c;
        }
        let status = SipStatus { code, reason: resp.reason().unwrap_or_default().to_string() };
        if let Some(a) = resp.sdp().filter(|a| sdp::is_valid(a)) {
            leg.oa = Oa::Stable;
            leg.stable_generation = leg.generation;
            leg.ext.local_sdp = leg.ext.offered_sdp.take().or(leg.ext.local_sdp.take());
            self.st_on_2xx(leg, resp, now);
            self.emit(leg, Some(op), UaEvent::Completed(CompletedEvent { status, sdp: Some(a.to_vec()) }));
        } else {
            self.rollback(leg);
            let cause = Cause::new(CauseKind::ProtocolViolation).with_detail("UPDATE 2xx without an answer");
            self.emit(leg, Some(op), UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: None }));
        }
    }

    pub(super) fn on_txn_failure(&mut self, tid: TxnId, purpose: Purpose, kind: CauseKind, now: u64) {
        let cause = if kind == CauseKind::Timeout { Cause::sip(kind, 408, "Request Timeout") } else { Cause::new(kind) };
        match purpose {
            Purpose::Invite(leg) => {
                self.with_leg(leg, now, |s, l| {
                    if l.role == Role::Uac && matches!(l.phase, Phase::Calling | Phase::Early) {
                        if l.invite_txn != Some(tid) || s.failover(l, tid, now) {
                            return;
                        }
                        let op = l.origin_op;
                        if l.cancel == CancelState::None {
                            s.fail(l, op, cause);
                        } else {
                            let c = l.cancel_cause.clone().unwrap_or(cause);
                            s.terminate(l, c);
                        }
                    } else if l.role == Role::Uas && l.phase != Phase::Confirmed {
                        // Timer H: our non-2xx was never ACKed; the leg already ended.
                    }
                });
            }
            Purpose::ReInvite(leg, Some(op)) | Purpose::Update(leg, Some(op)) => {
                self.with_leg(leg, now, |s, l| {
                    l.client_reinvite = None;
                    l.client_update = None;
                    s.rollback(l);
                    s.emit(l, Some(op), UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                    s.send_bye(l, None, cause, now);
                });
            }
            Purpose::Bye(leg) => {
                self.with_leg(leg, now, |s, l| {
                    let c = l.bye_cause.clone().unwrap_or(cause);
                    s.terminate(l, c);
                });
            }
            Purpose::Refresh(leg) => {
                self.with_leg(leg, now, |s, l| s.refresh_failed(l, cause, now));
            }
            Purpose::Refer(leg, op) => {
                self.with_leg(leg, now, |s, l| {
                    l.ext.refer = ReferState::default();
                    s.emit(l, Some(op), UaEvent::Failed(FailureEvent { cause, leg_failed: false, retry_after_ms: None }));
                });
            }
            Purpose::Info(leg, op) => {
                self.with_leg(leg, now, |s, l| {
                    s.emit(l, Some(op), UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: kind == CauseKind::Timeout, retry_after_ms: None }));
                    if kind == CauseKind::Timeout {
                        s.send_bye(l, None, cause, now);
                    }
                });
            }
            Purpose::ReInvite(_, None) | Purpose::Update(_, None) | Purpose::Cancel(_) | Purpose::Detached => {}
        }
    }
}
