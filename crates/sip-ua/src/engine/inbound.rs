//! Inbound messages: requests (new INVITEs, in-dialog, CANCEL) and the UAS side of offers and answers.

use super::*;

impl UaEngine {
    /// One received SIP message (datagram or framed stream message).
    pub fn handle_message(&mut self, data: &[u8], src: Dest, now: u64) {
        if self.lease_lapsed(now) {
            return;
        }
        let Ok(msg) = SipMessage::parse(data, &self.cfg.limits) else {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return;
        };
        if msg.is_request() { self.on_request(msg, src, now) } else { self.on_response(msg, now) }
    }

    pub(super) fn on_response(&mut self, resp: SipMessage, now: u64) {
        let (Some(via), Some((_, method))) = (resp.top_via(), resp.cseq()) else { return };
        let Some(branch) = via.branch else { return };
        let Some(&id) = self.client_keys.get(&ClientKey { branch, method }) else { return };
        self.txn_do(id, now, |t| t.on_response(resp, now));
    }

    /// Build a response to `req` (RFC 3261 §8.2.6.2).
    pub(super) fn build_response(&self, req: &SipMessage, code: u16, reason: Option<&str>, to_tag: Option<&str>) -> SipMessage {
        let mut r = SipMessage::response(code, reason.unwrap_or_else(|| reason_text(code)));
        for v in req.header_lines("Via") {
            r.push_header("Via", v);
        }
        if let Some(f) = req.header("From") {
            r.push_header("From", f);
        }
        if let Some(t) = req.header("To") {
            match to_tag {
                Some(tag) if code > 100 && req.to_tag().is_none() => r.push_header("To", format!("{t};tag={tag}")),
                _ => r.push_header("To", t),
            }
        }
        if let Some(c) = req.call_id() {
            r.push_header("Call-ID", c);
        }
        if let Some(c) = req.header("CSeq") {
            r.push_header("CSeq", c);
        }
        if let Some(ua) = &self.cfg.user_agent {
            r.push_header("Server", ua.as_str());
        }
        r
    }

    /// Reply through server transaction `tid`.
    pub(super) fn reply(&mut self, tid: TxnId, mut resp: SipMessage, now: u64) {
        if resp.status() == Some(405) || (resp.status() == Some(200) && resp.header("Allow").is_none()) {
            resp.push_header("Allow", ALLOW);
        }
        self.txn_do(tid, now, |t| t.respond(&resp, now));
    }

    pub(super) fn reply_simple(&mut self, tid: TxnId, code: u16, to_tag: Option<&str>, extra: &[(&str, String)], now: u64) {
        let Some(req) = self.txns.get(&tid).map(|e| e.txn.request.clone()) else { return };
        let mut r = self.build_response(&req, code, None, to_tag);
        for (n, v) in extra {
            r.push_header(*n, v.as_str());
        }
        self.reply(tid, r, now);
    }

    pub(super) fn on_request(&mut self, req: SipMessage, src: Dest, now: u64) {
        let Some(key) = server_key(&req) else { return };
        let Some(method) = req.method().cloned() else { return };
        if let Some(&tid) = self.server_keys.get(&key) {
            self.txn_do(tid, now, |t| t.on_request(req, now));
            return;
        }
        if method == Method::Ack {
            self.on_dialog_ack(req, now);
            return;
        }
        let dest = response_dest(&req, src);
        let tid = self.new_txn_id();
        let txn = Txn::server(tid, req.clone(), dest, self.cfg.timers, now);
        self.server_keys.insert(key.clone(), tid);
        self.txns.insert(tid, TxnEntry { txn, purpose: Purpose::Detached, key: TxnKey::Server(key.clone()) });
        self.mark_txn(tid);
        if method == Method::Cancel {
            self.on_cancel(tid, &req, key, now);
            return;
        }
        if let Some(to_tag) = req.to_tag() {
            let k = (req.call_id().unwrap_or_default().to_string(), to_tag, req.from_tag().unwrap_or_default());
            match self.dialogs.get(&k).copied() {
                Some(leg) => {
                    self.with_leg(leg, now, |s, l| s.on_in_dialog(l, tid, req, now));
                }
                None => self.reply_simple(tid, 481, None, &[], now),
            }
            return;
        }
        match method {
            Method::Invite => self.on_new_invite(tid, req, src, now),
            Method::Options => {
                let tag = self.token();
                self.reply_simple(tid, 200, Some(&tag), &[("Accept", "application/sdp".into())], now);
            }
            Method::Bye | Method::Info | Method::Update | Method::Prack | Method::Notify => self.reply_simple(tid, 481, None, &[], now),
            _ => self.reply_simple(tid, 405, None, &[], now),
        }
    }

    pub(super) fn on_cancel(&mut self, tid: TxnId, req: &SipMessage, key: ServerKey, now: u64) {
        let inv = ServerKey { method: Method::Invite, ..key };
        let Some(itid) = self.server_keys.get(&inv).copied().or_else(|| self.lenient_invite(req)) else {
            self.reply_simple(tid, 481, None, &[], now);
            return;
        };
        self.reply_simple(tid, 200, None, &[], now);
        let Some(Purpose::Invite(leg)) = self.txns.get(&itid).map(|e| e.purpose) else { return };
        let final_sent = self.txns.get(&itid).is_some_and(|e| e.txn.final_sent());
        if final_sent {
            return;
        }
        let reason = req.header("Reason").map(str::to_string);
        self.with_leg(leg, now, |s, l| {
            let tag = l.local_tag.clone();
            s.reply_simple(itid, 487, Some(&tag), &[], now);
            s.emit(l, None, UaEvent::Cancelled);
            let cause = Cause::sip(CauseKind::Cancelled, 487, "Request Terminated").with_reason_header(reason.as_deref());
            s.terminate(l, cause);
        });
    }

    /// With `lenient_matching`: the INVITE server transaction a request with
    /// a non-matching branch belongs to (same Call-ID, From tag, `CSeq`
    /// number and top-Via sent-by as the leg's INVITE).
    pub(super) fn lenient_invite(&self, req: &SipMessage) -> Option<TxnId> {
        if !self.cfg.lenient_matching {
            return None;
        }
        let key = (req.call_id()?.to_string(), req.from_tag()?, req.cseq()?.0);
        let leg = self.legs.get(self.merged.get(&key)?)?;
        let itid = leg.invite_txn?;
        let inv = &self.txns.get(&itid)?.txn.request;
        let same_sender = inv.top_via().map(|v| v.sent_by()) == req.top_via().map(|v| v.sent_by());
        same_sender.then_some(itid)
    }

    pub(super) fn on_new_invite(&mut self, tid: TxnId, req: SipMessage, src: Dest, now: u64) {
        if self.draining || self.legs.len() >= self.cfg.max_legs {
            self.stats.rejected_overload = self.stats.rejected_overload.saturating_add(1);
            let tag = self.token();
            self.reply_simple(tid, 503, Some(&tag), &[("Retry-After", "5".into())], now);
            return;
        }
        let Some(from_tag) = req.from_tag() else {
            self.reply_simple(tid, 400, None, &[], now);
            return;
        };
        let Some(contact) = req.contact_uri() else {
            self.reply_simple(tid, 400, None, &[("Warning", "399 - \"missing Contact\"".into())], now);
            return;
        };
        let call_id = req.call_id().unwrap_or_default().to_string();
        let cseq = req.cseq().map_or(0, |c| c.0);
        let mkey = (call_id.clone(), from_tag.clone(), cseq);
        if let Some(itid) = self.lenient_invite(&req) {
            // The same client resent its INVITE with another branch: answer
            // it like a retransmission, from the original transaction.
            self.remove_txn(tid);
            let dest = response_dest(&req, src);
            if let Some(r) = self.txns.get(&itid).and_then(|e| e.txn.last_response()) {
                self.send_raw(dest, r, None);
            }
            return;
        }
        if self.merged.contains_key(&mkey) {
            // RFC 3261 §8.2.2.2: the same request arrived over another path.
            let tag = self.token();
            self.reply_simple(tid, 482, Some(&tag), &[], now);
            return;
        }
        let unsupported: Vec<String> = req.values("Require").into_iter().filter(|t| !SUPPORTED.iter().any(|s| t.eq_ignore_ascii_case(s))).collect();
        if !unsupported.is_empty() {
            self.reply_simple(tid, 420, None, &[("Unsupported", unsupported.join(", "))], now);
            return;
        }
        if req.header("Session-Expires").and_then(session_timer::parse_se).is_some_and(|(v, _)| v < self.cfg.min_se) {
            self.reply_simple(tid, 422, None, &[("Min-SE", self.cfg.min_se.to_string())], now);
            return;
        }
        let replaces = match self.match_replaces(&req) {
            Ok(r) => r,
            Err(code) => {
                self.reply_simple(tid, code, None, &[], now);
                return;
            }
        };
        let ruri = req.uri().unwrap_or_default().to_string();
        let secure = parse_uri(ruri.as_bytes()).is_some_and(|u| u.is_sips());
        if secure && !src.proto.is_tls() {
            self.reply_simple(tid, 400, None, &[("Warning", "399 - \"SIPS requires TLS\"".into())], now);
            return;
        }
        let offer = if req.body.is_empty() {
            None
        } else if req.sdp().is_none() {
            self.reply_simple(tid, 415, None, &[("Accept", "application/sdp".into())], now);
            return;
        } else if !sdp::is_valid(&req.body) {
            self.reply_simple(tid, 400, None, &[("Warning", "399 - \"malformed SDP\"".into())], now);
            return;
        } else {
            Some(req.body.clone())
        };
        let id = self.ids.leg();
        let local_tag = self.token();
        let to = req.header("To").unwrap_or_default().to_string();
        let local_contact = self.contact_for(src.proto, secure).unwrap_or_default();
        let mut leg = Leg {
            status: None,
            peer_recv_info: None,
            id,
            role: Role::Uas,
            phase: Phase::Calling,
            call_id: call_id.clone(),
            local_tag: local_tag.clone(),
            remote_tag: Some(from_tag.clone()),
            local_hdr: format!("{to};tag={local_tag}"),
            remote_hdr: req.header("From").unwrap_or_default().to_string(),
            local_contact,
            remote_target: contact,
            route_set: req.values("Record-Route"),
            local_cseq: 0,
            remote_cseq: Some(cseq),
            flow: src.proto.is_stream().then_some(src),
            secure,
            invite_txn: Some(tid),
            invite_template: None,
            invite_dest: None,
            early: Vec::new(),
            killed: Vec::new(),
            oa: if offer.is_some() { Oa::RemoteOffer(OfferVia::Invite) } else { Oa::Stable },
            negotiated: false,
            early_answer: None,
            remote_offer: offer.clone(),
            generation: u64::from(offer.is_some()),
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
            creds: None,
            auth_attempts: 0,
            timers: Vec::new(),
            origin_op: None,
            overloaded: false,
            merged_key: Some(mkey.clone()),
            dialog_tags: Vec::new(),
            ext: LegExt::default(),
        };
        Self::note_recv_info(&mut leg, &req);
        if let Some(e) = self.txns.get_mut(&tid) {
            e.purpose = Purpose::Invite(id);
        }
        self.mark_txn(tid);
        self.merged.insert(mkey, id);
        // The Min-SE check above already answered 422 where needed.
        let _ = self.st_on_request(&mut leg, &req);
        leg.ext.rel.peer = if req.has_option("Require", "100rel") {
            PeerRel::Required
        } else if req.has_option("Supported", "100rel") {
            PeerRel::Supported
        } else {
            PeerRel::No
        };
        self.register_dialog(&mut leg, &from_tag);
        self.reply_simple(tid, 100, None, &[], now);
        let at = now.saturating_add(self.cfg.uas_answer_timeout_ms);
        self.arm_leg(&mut leg, LegTimer::UasAnswer, at);
        let ev = InboundInvite {
            request_uri: ruri,
            from: req.header("From").unwrap_or_default().to_string(),
            to,
            call_id,
            source: src,
            headers: req.headers.clone(),
            sdp: offer,
            replaces,
            trusted_source: self.cfg.trust.is_trusted(src.addr.ip()),
            asserted_identity: if self.cfg.trust.is_trusted(src.addr.ip()) { req.values("P-Asserted-Identity") } else { Vec::new() },
            privacy: req
                .header_lines("Privacy")
                .flat_map(|v| v.split(';').map(|t| t.trim().to_string()).collect::<Vec<_>>())
                .filter(|t| !t.is_empty())
                .collect(),
        };
        self.emit(&mut leg, None, UaEvent::IncomingInvite(ev));
        self.legs.insert(id, leg);
        self.mark_leg(id);
        // Apply the overload policy if the event could not be queued.
        self.with_leg(id, now, |_, _| ());
    }

    /// A dialog-creating response of the UAS (1xx/2xx to the initial INVITE).
    pub(super) fn uas_dialog_response(
        &self,
        leg: &Leg,
        req: &SipMessage,
        code: u16,
        reason: Option<&str>,
        headers: &[Header],
        body: Option<&[u8]>,
    ) -> SipMessage {
        let mut r = self.build_response(req, code, reason, Some(&leg.local_tag));
        for rr in req.header_lines("Record-Route") {
            r.push_header("Record-Route", rr);
        }
        if !leg.local_contact.is_empty() {
            r.push_header("Contact", format!("<{}>", leg.local_contact));
        }
        if code >= 200 {
            r.push_header("Allow", ALLOW);
        }
        if code >= 180 && matches!(req.method(), Some(Method::Invite | Method::Update)) {
            self.push_recv_info(&mut r);
        }
        for h in headers {
            r.push_header(h.name.as_str(), h.value.as_str());
        }
        if let Some(b) = body {
            r.push_header("Content-Type", "application/sdp");
            r.body = b.to_vec();
        }
        r
    }

    pub(super) fn uas_final(&mut self, leg: &mut Leg, code: u16, reason: Option<&str>, headers: Vec<Header>, reason_hdr: Option<String>, now: u64) {
        Self::rel_finish(leg);
        let Some(tid) = leg.invite_txn else { return };
        let Some(req) = self.txns.get(&tid).map(|e| e.txn.request.clone()) else { return };
        let mut r = self.build_response(&req, code, reason, Some(&leg.local_tag));
        for h in headers {
            r.push_header(h.name, h.value);
        }
        if let Some(rh) = reason_hdr {
            r.push_header("Reason", rh);
        }
        self.reply(tid, r, now);
        leg.disarm(LegTimer::UasAnswer);
    }

    pub(super) fn on_dialog_ack(&mut self, ack: SipMessage, now: u64) {
        let (Some(call_id), Some(to), Some(from)) = (ack.call_id(), ack.to_tag(), ack.from_tag()) else { return };
        let Some(&leg) = self.dialogs.get(&(call_id.to_string(), to, from)) else { return };
        let cseq = ack.cseq().map_or(0, |c| c.0);
        self.with_leg(leg, now, |s, l| {
            if l.pending_2xx.as_ref().is_none_or(|p| p.cseq != cseq) {
                return;
            }
            l.pending_2xx = None;
            l.initial_ack_pending = false;
            l.disarm(LegTimer::Retransmit2xx);
            l.disarm(LegTimer::AckTimeout);
            let answer = ack.sdp().map(<[u8]>::to_vec);
            if let Oa::LocalOffer(OfferVia::OurTwoXx, op) = l.oa {
                if let Some(a) = answer.filter(|a| sdp::is_valid(a)) {
                    l.oa = Oa::Stable;
                    l.negotiated = true;
                    l.stable_generation = l.generation;
                    s.emit(l, op, UaEvent::Ack(AckEvent { sdp: Some(a) }));
                } else {
                    let cause = Cause::new(CauseKind::ProtocolViolation).with_detail("ACK without the answer to our offer");
                    s.emit(l, op, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
                    s.send_bye(l, Some("Q.850;cause=111".into()), cause, now);
                    return;
                }
            } else {
                s.emit(l, None, UaEvent::Ack(AckEvent { sdp: None }));
            }
            if let Some(reason) = l.bye_after_ack.take() {
                let cause = l.bye_cause.clone().unwrap_or_else(|| Cause::new(CauseKind::Local));
                s.send_bye(l, reason, cause, now);
            }
        });
    }

    pub(super) fn glare_retry_after(&mut self) -> String {
        self.rand_below(10).to_string()
    }

    pub(super) fn on_in_dialog(&mut self, leg: &mut Leg, tid: TxnId, req: SipMessage, now: u64) {
        let Some(method) = req.method().cloned() else { return };
        let Some((cseq, _)) = req.cseq() else { return };
        // RFC 3261 §12.2.2: lower or equal CSeq is out of order.
        if leg.remote_cseq.is_some_and(|r| cseq <= r) {
            self.reply_simple(tid, 500, None, &[("Warning", "399 - \"CSeq out of order\"".into())], now);
            return;
        }
        leg.remote_cseq = Some(cseq);
        match method {
            Method::Bye => {
                self.reply_simple(tid, 200, None, &[], now);
                self.close_pending_server(leg, now);
                let reason = req.header("Reason").map(str::to_string);
                if leg.phase == Phase::Terminating {
                    let cause = leg.bye_cause.clone().unwrap_or_else(|| Cause::new(CauseKind::NormalClearing));
                    self.terminate(leg, cause);
                } else {
                    self.emit(leg, None, UaEvent::RemoteBye(ByeEvent { reason: reason.clone() }));
                    self.terminate(leg, Cause::new(CauseKind::NormalClearing).with_reason_header(reason.as_deref()));
                }
            }
            Method::Invite => self.on_reinvite(leg, tid, req, now),
            Method::Update => self.on_update(leg, tid, req, now),
            Method::Info => {
                let package = req.header("Info-Package").map(|p| p.split(';').next().unwrap_or("").trim().to_string());
                if let Some(p) = &package
                    && !self.cfg.recv_info.as_ref().is_some_and(|l| l.iter().any(|x| x.eq_ignore_ascii_case(p)))
                {
                    // RFC 6086 §5.2.6: not a package we said we accept.
                    let ours = self.cfg.recv_info.as_ref().map_or_default(|l| l.join(", "));
                    self.reply_simple(tid, 469, None, &[("Recv-Info", ours)], now);
                    return;
                }
                self.reply_simple(tid, 200, None, &[], now);
                let ev = InfoEvent {
                    package,
                    content_type: req.content_type().map(str::to_string),
                    body: req.body.clone(),
                    headers: req.headers.clone(),
                    dtmf: crate::dtmf::parse_info(req.content_type(), &req.body),
                    rtp_dtmf_negotiated: leg.ext.rtp_dtmf,
                };
                self.emit(leg, None, UaEvent::Info(ev));
            }
            Method::Options => self.reply_simple(tid, 200, None, &[("Accept", "application/sdp".into())], now),
            Method::Prack => self.on_prack(leg, tid, &req, now),
            Method::Refer => self.on_refer(leg, tid, &req, now),
            Method::Notify => self.on_notify(leg, tid, &req, now),
            _ => self.reply_simple(tid, 501, None, &[], now),
        }
    }

    /// RFC 3261 §15.1.2: answer requests still pending when the dialog ends.
    pub(super) fn close_pending_server(&mut self, leg: &mut Leg, now: u64) {
        if leg.role == Role::Uas && matches!(leg.phase, Phase::Calling | Phase::Early) {
            let tag = leg.local_tag.clone();
            if let Some(t) = leg.invite_txn {
                self.reply_simple(t, 487, Some(&tag), &[], now);
            }
        }
        for t in [leg.server_reinvite.take(), leg.server_update.take()].into_iter().flatten() {
            self.reply_simple(t, 487, None, &[], now);
        }
        leg.pending_2xx = None;
    }

    /// Is an offer from the peer acceptable now? Replies and returns false if not.
    pub(super) fn offer_allowed(&mut self, leg: &Leg, tid: TxnId, now: u64) -> bool {
        // RFC 3261 §14.2 / RFC 3311 §5.2: glare is an offer *we* sent in a
        // request still in progress. Our offer in a 2xx awaiting its ACK is a
        // pending server INVITE instead: 500 + Retry-After below.
        let our_request = matches!(leg.oa, Oa::LocalOffer(v, _) if v != OfferVia::OurTwoXx);
        if our_request || leg.client_reinvite.is_some() || leg.client_update.is_some() {
            self.reply_simple(tid, 491, None, &[], now);
            return false;
        }
        let busy = !matches!(leg.oa, Oa::Stable)
            || leg.server_reinvite.is_some()
            || leg.server_update.is_some()
            || leg.pending_2xx.is_some()
            || leg.ack_wait.is_some();
        // RFC 3311: an early dialog may renegotiate once its first exchange completed.
        let phase_ok = leg.phase == Phase::Confirmed || (leg.phase == Phase::Early && leg.negotiated && leg.ext.rel.hold.is_none());
        if busy || !phase_ok {
            let ra = self.glare_retry_after();
            self.reply_simple(tid, 500, None, &[("Retry-After", ra)], now);
            return false;
        }
        true
    }

    pub(super) fn on_reinvite(&mut self, leg: &mut Leg, tid: TxnId, req: SipMessage, now: u64) {
        Self::note_recv_info(leg, &req);
        if let Some(e) = self.txns.get_mut(&tid) {
            e.purpose = Purpose::ReInvite(leg.id, None);
        }
        self.mark_txn(tid);
        if !self.offer_allowed(leg, tid, now) {
            return;
        }
        if let Err(min) = self.st_on_request(leg, &req) {
            self.reply_simple(tid, 422, None, &[("Min-SE", min.to_string())], now);
            return;
        }
        let offer = if req.body.is_empty() {
            None
        } else if req.sdp().is_some_and(sdp::is_valid) {
            Some(req.body.clone())
        } else {
            self.reply_simple(tid, 488, None, &[], now);
            return;
        };
        self.reply_simple(tid, 100, None, &[], now);
        leg.server_reinvite = Some(tid);
        leg.generation = leg.generation.saturating_add(1);
        leg.oa = Oa::RemoteOffer(OfferVia::ReInvite);
        leg.remote_offer.clone_from(&offer);
        let deadline = now.saturating_add(self.cfg.answer_timeout_ms);
        self.arm_leg(leg, LegTimer::AnswerDeadline, deadline);
        self.emit(leg, None, UaEvent::RemoteOffer(RemoteOfferEvent { kind: OfferKind::ReInvite, sdp: offer, deadline }));
    }

    pub(super) fn on_update(&mut self, leg: &mut Leg, tid: TxnId, req: SipMessage, now: u64) {
        Self::note_recv_info(leg, &req);
        if let Some(e) = self.txns.get_mut(&tid) {
            e.purpose = Purpose::Update(leg.id, None);
        }
        self.mark_txn(tid);
        if req.body.is_empty() {
            // Target / session refresh only (RFC 3311 §5.2, RFC 4028).
            if let Err(min) = self.st_on_request(leg, &req) {
                self.reply_simple(tid, 422, None, &[("Min-SE", min.to_string())], now);
                return;
            }
            if let Some(c) = req.contact_uri() {
                leg.remote_target = c;
            }
            let mut r = self.build_response(&req, 200, None, None);
            r.push_header("Contact", format!("<{}>", leg.local_contact));
            self.st_response_headers(leg, &mut r, now);
            self.reply(tid, r, now);
            return;
        }
        if !self.offer_allowed(leg, tid, now) {
            return;
        }
        if let Err(min) = self.st_on_request(leg, &req) {
            self.reply_simple(tid, 422, None, &[("Min-SE", min.to_string())], now);
            return;
        }
        if !req.sdp().is_some_and(sdp::is_valid) {
            self.reply_simple(tid, 488, None, &[], now);
            return;
        }
        if let Some(c) = req.contact_uri() {
            leg.remote_target = c;
        }
        leg.server_update = Some(tid);
        leg.generation = leg.generation.saturating_add(1);
        leg.oa = Oa::RemoteOffer(OfferVia::Update);
        leg.remote_offer = Some(req.body.clone());
        let deadline = now.saturating_add(self.cfg.answer_timeout_ms);
        self.arm_leg(leg, LegTimer::AnswerDeadline, deadline);
        self.emit(leg, None, UaEvent::RemoteOffer(RemoteOfferEvent { kind: OfferKind::Update, sdp: Some(req.body), deadline }));
    }

    /// Answer (Some) or reject (None) the outstanding remote offer.
    pub(super) fn answer_remote_offer(&mut self, leg: &mut Leg, sdp_body: Option<Vec<u8>>, now: u64) {
        let Oa::RemoteOffer(via) = leg.oa else { return };
        leg.disarm(LegTimer::AnswerDeadline);
        let offer = leg.remote_offer.take();
        match via {
            OfferVia::TheirTwoXx => {
                let cseq = leg.ack_wait.take().unwrap_or(leg.local_cseq);
                let body = match sdp_body {
                    Some(b) => {
                        leg.negotiated = true;
                        leg.stable_generation = leg.generation;
                        leg.ext.local_sdp = Some(b.clone());
                        b
                    }
                    None => sdp::reject_all(offer.as_deref().unwrap_or_default()),
                };
                leg.oa = Oa::Stable;
                self.send_ack(leg, cseq, Some(body), now);
            }
            OfferVia::ReInvite => {
                let Some(tid) = leg.server_reinvite.take() else { return };
                let Some(req) = self.txns.get(&tid).map(|e| e.txn.request.clone()) else {
                    leg.oa = Oa::Stable;
                    return;
                };
                if let Some(b) = sdp_body {
                    let had_offer = offer.is_some();
                    if let Some(c) = req.contact_uri() {
                        leg.remote_target = c;
                    }
                    let mut r = self.uas_dialog_response(leg, &req, 200, None, &[], Some(&b));
                    self.st_response_headers(leg, &mut r, now);
                    leg.ext.local_sdp = Some(b);
                    let cseq = req.cseq().map_or(0, |c| c.0);
                    let dest = self.txns.get(&tid).map(|e| e.txn.dest);
                    let bytes: Arc<[u8]> = r.to_bytes().into();
                    self.reply(tid, r, now);
                    if had_offer {
                        leg.oa = Oa::Stable;
                        leg.stable_generation = leg.generation;
                    } else {
                        leg.oa = Oa::LocalOffer(OfferVia::OurTwoXx, None);
                    }
                    if let Some(d) = dest {
                        self.start_2xx_retransmit(leg, cseq, bytes, d, now);
                    }
                } else {
                    leg.oa = Oa::Stable;
                    leg.ext.st.pending = None;
                    self.reply_simple(tid, 488, None, &[], now);
                }
            }
            OfferVia::Update => {
                let Some(tid) = leg.server_update.take() else { return };
                leg.oa = Oa::Stable;
                if let Some(b) = sdp_body {
                    let Some(req) = self.txns.get(&tid).map(|e| e.txn.request.clone()) else { return };
                    let mut r = self.build_response(&req, 200, None, None);
                    r.push_header("Contact", format!("<{}>", leg.local_contact));
                    self.st_response_headers(leg, &mut r, now);
                    r.push_header("Content-Type", "application/sdp");
                    leg.ext.local_sdp = Some(b.clone());
                    r.body = b;
                    self.reply(tid, r, now);
                    leg.stable_generation = leg.generation;
                } else {
                    leg.ext.st.pending = None;
                    self.reply_simple(tid, 488, None, &[], now);
                }
            }
            OfferVia::TheirReliable1xx => self.answer_reliable_offer(leg, offer, sdp_body, now),
            OfferVia::Invite | OfferVia::OurTwoXx | OfferVia::OurReliable1xx => {}
        }
    }

    pub(super) fn start_2xx_retransmit(&mut self, leg: &mut Leg, cseq: u32, bytes: Arc<[u8]>, dest: Dest, now: u64) {
        let t1 = self.cfg.timers.t1;
        leg.pending_2xx = Some(Pending2xx { cseq, bytes, dest, interval: t1 });
        self.arm_leg(leg, LegTimer::Retransmit2xx, now.saturating_add(t1));
        let t64 = self.cfg.timers.t64();
        self.arm_leg(leg, LegTimer::AckTimeout, now.saturating_add(t64));
    }
}
