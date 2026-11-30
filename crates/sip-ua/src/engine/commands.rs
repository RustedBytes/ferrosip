//! Commands from the application: `submit`, per-leg commands, originating a call.

use super::*;

impl UaEngine {
    /// Validate and start a command. `Ok` means accepted: the protocol
    /// outcome arrives later as events carrying the returned operation id.
    pub fn submit(&mut self, cmd: UaCommand, now: u64) -> Result<Accepted, CommandError> {
        let op = self.ids.op();
        self.submit_with(op, cmd, now)
    }

    /// `submit` with a caller-allocated operation id.
    pub fn submit_with(&mut self, op: OperationId, cmd: UaCommand, now: u64) -> Result<Accepted, CommandError> {
        if self.lease_lapsed(now) {
            return Err(CommandError::Halted);
        }
        if let UaCommand::Originate(o) = cmd {
            return self.originate(op, *o, now);
        }
        let leg = cmd.leg().ok_or(CommandError::UnknownLeg)?;
        if !self.legs.contains_key(&leg) {
            return Err(CommandError::UnknownLeg);
        }
        self.with_leg(leg, now, |s, l| s.leg_command(l, op, cmd, now)).unwrap_or(Err(CommandError::UnknownLeg)).map(|()| Accepted { op, leg })
    }

    pub(super) fn leg_command(&mut self, leg: &mut Leg, op: OperationId, cmd: UaCommand, now: u64) -> Result<(), CommandError> {
        match cmd {
            UaCommand::Originate(_) => Err(CommandError::InvalidState("originate addresses no leg")),
            UaCommand::Provisional(r) => self.cmd_provisional(leg, op, r, now),
            UaCommand::Accept(r) => self.cmd_accept(leg, op, r, now),
            UaCommand::Reject(r) => {
                if leg.role != Role::Uas || !matches!(leg.phase, Phase::Calling | Phase::Early) {
                    return Err(CommandError::InvalidState("reject needs an unanswered inbound leg"));
                }
                if !(300..=699).contains(&r.code) {
                    return Err(CommandError::InvalidArgument("reject code must be 300..=699".into()));
                }
                check_headers(&r.headers)?;
                let reason = r.reason.filter(|x| is_safe_value(x));
                self.uas_final(leg, r.code, reason.as_deref(), r.headers, None, now);
                let cause = Cause::sip(CauseKind::Local, r.code, reason.unwrap_or_else(|| reason_text(r.code).to_string()));
                self.terminate(leg, cause);
                Ok(())
            }
            UaCommand::Cancel(r) => {
                if leg.role != Role::Uac || !matches!(leg.phase, Phase::Calling | Phase::Early) {
                    return Err(CommandError::InvalidState("cancel needs an unanswered outbound leg"));
                }
                let reason = r.reason.filter(|x| is_safe_value(x));
                self.cancel_leg(leg, reason, Cause::new(CauseKind::Cancelled), now);
                Ok(())
            }
            UaCommand::Hangup(r) => {
                let reason = r.reason.filter(|x| is_safe_value(x));
                self.hangup_leg(leg, reason, r.code, Cause::new(CauseKind::Local), now);
                Ok(())
            }
            UaCommand::Negotiate(r) => self.cmd_negotiate(leg, op, r, now),
            UaCommand::SendInfo(r) => {
                if leg.phase != Phase::Confirmed {
                    return Err(CommandError::InvalidState("INFO needs a confirmed dialog"));
                }
                if !is_safe_value(&r.content_type) {
                    return Err(CommandError::InvalidArgument("content type".into()));
                }
                // RFC 6086 §5.2.5: only a package the peer listed.
                if let Some(p) = &r.package
                    && (!is_safe_value(p) || !leg.peer_recv_info.as_ref().is_some_and(|l| l.iter().any(|x| x.eq_ignore_ascii_case(p))))
                {
                    return Err(CommandError::InvalidArgument(format!("the peer did not list Info Package {p}")));
                }
                check_headers(&r.headers)?;
                let cseq = Self::next_cseq(leg).ok_or(CommandError::InvalidState("CSeq space exhausted"))?;
                let mut m = self.dialog_request(leg, Method::Info, cseq);
                for h in r.headers {
                    m.push_header(h.name, h.value);
                }
                if let Some(p) = r.package {
                    m.push_header("Info-Package", p);
                }
                m.push_header("Content-Type", r.content_type);
                m.body = r.body;
                let id = leg.id;
                self.dispatch_leg_request(leg, m, Purpose::Info(id, op), None, now)
            }
            UaCommand::Refer(r) => self.cmd_refer(leg, op, r, now),
            UaCommand::RespondToRefer(r) => self.cmd_respond_refer(leg, r, now),
            UaCommand::NotifyRefer(r) => self.cmd_notify_refer(leg, r, now),
            UaCommand::SendDtmf(r) => {
                if !crate::dtmf::is_digit(r.dtmf.digit) {
                    return Err(CommandError::InvalidArgument("DTMF digit".into()));
                }
                let body = crate::dtmf::relay_body(&r.dtmf);
                let info = InfoRequest { leg: r.leg, content_type: "application/dtmf-relay".into(), body, headers: Vec::new(), package: None };
                self.leg_command(leg, op, UaCommand::SendInfo(info), now)
            }
            UaCommand::RespondToOffer(r) => {
                if !matches!(leg.oa, Oa::RemoteOffer(_)) {
                    return Err(CommandError::InvalidState("no remote offer outstanding"));
                }
                if r.generation.0 != leg.generation {
                    return Err(CommandError::StaleGeneration);
                }
                if let Some(b) = &r.sdp {
                    check_sdp(b)?;
                }
                let via = leg.oa;
                self.answer_remote_offer(leg, r.sdp.clone(), now);
                if via == Oa::RemoteOffer(OfferVia::TheirTwoXx) && r.sdp.is_none() {
                    let cause = Cause::new(CauseKind::Local).with_detail("offer in 2xx rejected by the application");
                    self.send_bye(leg, None, cause, now);
                }
                if via == Oa::RemoteOffer(OfferVia::TheirReliable1xx) && r.sdp.is_none() {
                    self.cancel_leg(leg, None, Cause::new(CauseKind::Local).with_detail("offer in a reliable provisional rejected by the application"), now);
                }
                Ok(())
            }
        }
    }

    pub(super) fn hangup_leg(&mut self, leg: &mut Leg, reason: Option<String>, code: Option<u16>, cause: Cause, now: u64) {
        match (leg.role, leg.phase) {
            (_, Phase::Terminating | Phase::Terminated) => {}
            (Role::Uas, Phase::Calling | Phase::Early) => {
                let code = code.filter(|c| (300..=699).contains(c)).unwrap_or(480);
                self.uas_final(leg, code, None, Vec::new(), reason, now);
                let c = if cause.kind == CauseKind::Local { Cause::sip(CauseKind::Local, code, reason_text(code)) } else { cause };
                self.terminate(leg, c);
            }
            (Role::Uac, Phase::Calling | Phase::Early) => self.cancel_leg(leg, reason, cause, now),
            (_, Phase::Confirmed) => {
                if leg.role == Role::Uas && leg.initial_ack_pending && leg.pending_2xx.is_some() {
                    // RFC 3261 §15: wait for the ACK of our initial 2xx (or its timeout).
                    leg.bye_cause = Some(cause);
                    leg.bye_after_ack = Some(reason);
                    return;
                }
                if leg.oa == Oa::RemoteOffer(OfferVia::TheirTwoXx) {
                    self.answer_remote_offer(leg, None, now);
                }
                self.close_pending_server(leg, now);
                self.send_bye(leg, reason, cause, now);
            }
        }
    }

    pub(super) fn cmd_provisional(&mut self, leg: &mut Leg, op: OperationId, r: ProvisionalRequest, now: u64) -> Result<(), CommandError> {
        if leg.role != Role::Uas || !matches!(leg.phase, Phase::Calling | Phase::Early) {
            return Err(CommandError::InvalidState("provisional needs an unanswered inbound leg"));
        }
        if !(101..=199).contains(&r.code) {
            return Err(CommandError::InvalidArgument("provisional code must be 101..=199".into()));
        }
        check_headers(&r.headers)?;
        self.uas_provisional(leg, op, r, now)
    }

    pub(super) fn cmd_accept(&mut self, leg: &mut Leg, op: OperationId, r: AcceptRequest, now: u64) -> Result<(), CommandError> {
        if leg.role != Role::Uas || !matches!(leg.phase, Phase::Calling | Phase::Early) {
            return Err(CommandError::InvalidState("accept needs an unanswered inbound leg"));
        }
        check_headers(&r.headers)?;
        if let Some(b) = &r.sdp {
            check_sdp(b)?;
        }
        if leg.ext.rel.pending_offer() {
            // RFC 3262 §3: no 2xx before the PRACK answering our offer.
            return Err(CommandError::OfferPending);
        }
        let (body, next_oa) = match leg.oa {
            Oa::RemoteOffer(OfferVia::Invite) => {
                (Some(r.sdp.ok_or(CommandError::InvalidArgument("the INVITE has an offer: accept needs the answer".into()))?), Oa::Stable)
            }
            // Completed in a reliable 1xx / PRACK: the 2xx needs no SDP.
            Oa::Stable if leg.negotiated && leg.ext.rel.negotiated_early => (r.sdp, Oa::Stable),
            Oa::Stable if leg.negotiated => {
                (Some(r.sdp.or_else(|| leg.early_answer.clone()).ok_or(CommandError::InvalidArgument("answer missing".into()))?), Oa::Stable)
            }
            Oa::Stable => (
                Some(r.sdp.ok_or(CommandError::InvalidArgument("delayed offer: accept needs our offer".into()))?),
                Oa::LocalOffer(OfferVia::OurTwoXx, Some(op)),
            ),
            _ => return Err(CommandError::OfferPending),
        };
        Self::rel_finish(leg);
        let tid = leg.invite_txn.ok_or(CommandError::InvalidState("no INVITE"))?;
        let (req, dest) = self.txns.get(&tid).map(|e| (e.txn.request.clone(), e.txn.dest)).ok_or(CommandError::InvalidState("INVITE transaction gone"))?;
        let mut resp = self.uas_dialog_response(leg, &req, 200, None, &r.headers, body.as_deref());
        resp.push_header("Supported", SUPPORTED.join(", "));
        self.st_response_headers(leg, &mut resp, now);
        let bytes: Arc<[u8]> = resp.to_bytes().into();
        self.reply(tid, resp, now);
        if body.is_some() {
            leg.ext.local_sdp = body;
        }
        leg.remote_offer = None;
        leg.early_answer = None;
        if next_oa == Oa::Stable {
            leg.negotiated = true;
            leg.stable_generation = leg.generation;
        } else {
            leg.generation = leg.generation.saturating_add(1);
        }
        leg.oa = next_oa;
        leg.set_phase(Phase::Confirmed);
        leg.initial_ack_pending = true;
        leg.disarm(LegTimer::UasAnswer);
        let cseq = req.cseq().map_or(0, |c| c.0);
        self.start_2xx_retransmit(leg, cseq, bytes, dest, now);
        Ok(())
    }

    pub(super) fn cmd_negotiate(&mut self, leg: &mut Leg, op: OperationId, r: NegotiateRequest, now: u64) -> Result<(), CommandError> {
        let early_update = leg.phase == Phase::Early
            && r.method == NegotiateMethod::Update
            && leg.negotiated
            && leg.ext.rel.negotiated_early
            && (leg.role == Role::Uas || leg.early.len() == 1);
        if leg.phase != Phase::Confirmed && !early_update {
            return Err(CommandError::InvalidState("negotiate needs a confirmed dialog (or UPDATE in an early dialog after a reliable exchange)"));
        }
        check_sdp(&r.sdp)?;
        let busy = leg.oa != Oa::Stable
            || leg.client_reinvite.is_some()
            || leg.client_update.is_some()
            || leg.server_reinvite.is_some()
            || leg.server_update.is_some()
            || leg.pending_2xx.is_some()
            || leg.ack_wait.is_some();
        if busy {
            return Err(CommandError::OfferPending);
        }
        let (method, via) = match r.method {
            NegotiateMethod::ReInvite => (Method::Invite, OfferVia::ReInvite),
            NegotiateMethod::Update => (Method::Update, OfferVia::Update),
        };
        let cseq = Self::next_cseq(leg).ok_or(CommandError::InvalidState("CSeq space exhausted"))?;
        let mut m = self.dialog_request(leg, method, cseq);
        m.push_header("Allow", ALLOW);
        m.push_header("Supported", SUPPORTED.join(", "));
        self.st_request_headers(leg, &mut m);
        m.push_header("Content-Type", "application/sdp");
        leg.ext.offered_sdp = Some(r.sdp.clone());
        m.body = r.sdp;
        let id = leg.id;
        let purpose = if via == OfferVia::ReInvite { Purpose::ReInvite(id, Some(op)) } else { Purpose::Update(id, Some(op)) };
        leg.generation = leg.generation.saturating_add(1);
        leg.oa = Oa::LocalOffer(via, Some(op));
        if let Err(e) = self.dispatch_leg_request(leg, m, purpose, None, now) {
            leg.oa = Oa::Stable;
            return Err(e);
        }
        Ok(())
    }

    pub(super) fn originate(&mut self, op: OperationId, o: OriginateRequest, now: u64) -> Result<Accepted, CommandError> {
        if self.draining {
            return Err(CommandError::Draining);
        }
        if self.legs.len() >= self.cfg.max_legs {
            self.stats.rejected_overload = self.stats.rejected_overload.saturating_add(1);
            return Err(CommandError::Overloaded);
        }
        let ruri_ok = parse_uri(o.request_uri.as_bytes()).is_some_and(|u| u.scheme.eq_ignore_ascii_case(b"sip") || u.is_sips());
        if !ruri_ok || !is_safe_value(&o.request_uri) || o.request_uri.contains(['<', '>', ' ']) {
            return Err(CommandError::InvalidArgument("request URI".into()));
        }
        if !is_safe_value(&o.from) || parse_uri(uri_of(&o.from).as_bytes()).is_none() || o.from.contains(";tag=") {
            return Err(CommandError::InvalidArgument("From".into()));
        }
        let to = o.to.clone().unwrap_or_else(|| format!("<{}>", o.request_uri));
        if !is_safe_value(&to) || parse_uri(uri_of(&to).as_bytes()).is_none() {
            return Err(CommandError::InvalidArgument("To".into()));
        }
        if o.route_set.iter().any(|r| !is_safe_value(r) || parse_uri(uri_of(r).as_bytes()).is_none()) {
            return Err(CommandError::InvalidArgument("route".into()));
        }
        if o.contact.as_ref().is_some_and(|c| !is_safe_value(c) || parse_uri(c.as_bytes()).is_none()) {
            return Err(CommandError::InvalidArgument("contact".into()));
        }
        check_headers(&o.headers)?;
        let bad_identity = |a: &String| !is_safe_value(a) || (parse_uri(uri_of(a).as_bytes()).is_none());
        if o.asserted_identity.iter().any(bad_identity) {
            return Err(CommandError::InvalidArgument("P-Asserted-Identity".into()));
        }
        if o.privacy.iter().any(|p| !crate::identity::PRIVACY_VALUES.iter().any(|v| v.eq_ignore_ascii_case(p))) {
            return Err(CommandError::InvalidArgument("Privacy".into()));
        }
        if let Some(b) = &o.sdp {
            check_sdp(b)?;
        }
        let id = o.leg.unwrap_or_else(|| self.ids.leg());
        if self.legs.contains_key(&id) {
            return Err(CommandError::InvalidArgument("leg id in use".into()));
        }
        let call_id = self.call_id();
        let local_tag = self.token();
        let secure = parse_uri(o.request_uri.as_bytes()).is_some_and(|u| u.is_sips());
        let route_set: Vec<String> = o.route_set.iter().map(|r| angle(r)).collect();
        let mut leg = Leg {
            status: None,
            peer_recv_info: None,
            id,
            role: Role::Uac,
            phase: Phase::Calling,
            call_id: call_id.clone(),
            local_tag: local_tag.clone(),
            remote_tag: None,
            local_hdr: format!("{};tag={local_tag}", o.from.trim()),
            remote_hdr: strip_tag(&to),
            local_contact: o.contact.clone().unwrap_or_default(),
            remote_target: o.request_uri.clone(),
            route_set,
            local_cseq: 1,
            remote_cseq: None,
            flow: None,
            secure,
            invite_txn: None,
            invite_template: None,
            invite_dest: None,
            early: Vec::new(),
            killed: Vec::new(),
            oa: if o.sdp.is_some() { Oa::LocalOffer(OfferVia::Invite, Some(op)) } else { Oa::Stable },
            negotiated: false,
            early_answer: None,
            remote_offer: None,
            generation: u64::from(o.sdp.is_some()),
            stable_generation: 0,
            seq: 0,
            ack: None,
            ack_wait: None,
            pending_2xx: None,
            server_reinvite: None,
            server_update: None,
            client_reinvite: None,
            client_update: None,
            cancel: CancelState::None,
            cancel_reason: None,
            cancel_cause: None,
            initial_ack_pending: false,
            bye_after_ack: None,
            bye_cause: None,
            creds: o.credentials,
            auth_attempts: 0,
            timers: Vec::new(),
            origin_op: Some(op),
            overloaded: false,
            merged_key: None,
            dialog_tags: Vec::new(),
            ext: LegExt::default(),
        };
        let mut inv = self.dialog_request(&leg, Method::Invite, 1);
        inv.push_header("Allow", ALLOW);
        inv.push_header("Supported", SUPPORTED.join(", "));
        self.st_request_headers(&leg, &mut inv);
        leg.ext.local_sdp.clone_from(&o.sdp);
        leg.ext.fo.contact_generated = o.contact.is_none();
        if let Some(c) = &o.contact {
            inv.push_header("Contact", format!("<{c}>"));
        }
        for h in o.headers {
            inv.push_header(h.name, h.value);
        }
        if let Some(r) = &o.replaces {
            inv.push_header("Replaces", r.to_header());
            inv.push_header("Require", "replaces");
        }
        for a in &o.asserted_identity {
            inv.push_header("P-Asserted-Identity", angle(a));
        }
        if !o.privacy.is_empty() {
            inv.push_header("Privacy", o.privacy.join(";"));
        }
        if let Some(b) = o.sdp {
            inv.push_header("Content-Type", "application/sdp");
            inv.body = b;
        }
        leg.invite_template = Some(inv.clone());
        let timeout = o.no_answer_timeout_ms.unwrap_or(self.cfg.no_answer_timeout_ms);
        self.arm_leg(&mut leg, LegTimer::NoAnswer, now.saturating_add(timeout));
        self.legs.insert(id, leg);
        let leg_ref = self.legs.remove(&id);
        let Some(mut leg) = leg_ref else { return Err(CommandError::UnknownLeg) };
        let res = self.dispatch_leg_request(&mut leg, inv, Purpose::Invite(id), o.next_hop, now);
        match res {
            Ok(()) => {
                self.legs.insert(id, leg);
                self.mark_leg(id);
                Ok(Accepted { op, leg: id })
            }
            Err(e) => {
                self.cleanup(&mut leg, now);
                Err(e)
            }
        }
    }
}
