//! Bridges: ferrosip calls two parties itself and joins them (RFC 3725
//! third-party call control). Both legs are ferrosip's own (outbound
//! dialogs on the `sip-ua` engine), so it stays in the call: it can hang
//! it up, or move either party to someone else, without a REFER.
//!
//! Setting one up: INVITE A without an offer; A's 200 carries A's offer,
//! answered with an inactive hold answer (A waits in silence). Then the
//! join: INVITE B without an offer; B's 200 carries B's offer, sent to A
//! in a re-INVITE; A's answer goes to B in the ACK. A party is moved the
//! same way: the new party is called and joined with the one kept, and
//! only then the replaced party gets a BYE. A move that fails leaves the
//! call as it was.
//!
//! Once connected, a re-INVITE or UPDATE from one party is passed to the
//! other (its answer comes back), INFO (DTMF) is passed on, REFER is
//! declined, and a BYE from either party ends the call.

use crate::sdp::hold_answer;
use crate::{Calls, Leg};
use sip_core::events::{self as ev, topic};
use sip_core::serde_json::{Value, json};
use sip_ua::{
    Accepted, Cause, CauseKind, CommandError, EventEnvelope, Generation, HangupRequest, InfoRequest, NegotiateMethod, NegotiateRequest, OfferKind,
    OfferResponse, OperationId, OriginateRequest, ReferResponse, RemoteOfferEvent, UaCommand, UaEngine, UaEvent, UaLegId,
};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Side::A => Side::B,
            Side::B => Side::A,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Side::A => "a",
            Side::B => "b",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// A is being called.
    CallingA,
    /// A answered and waits on hold; B is being called.
    CallingB,
    Connected,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::CallingA => "calling_a",
            State::CallingB => "calling_b",
            State::Connected => "connected",
        }
    }
}

/// One party: its leg, and the SDP we last sent it (the other side's media).
struct Party {
    leg: UaLegId,
    uri: String,
    call_id: String,
    sent: Option<Vec<u8>>,
}

enum JoinPhase {
    /// The new party is being called.
    Ringing,
    /// Its offer went to the kept party in a re-INVITE (`op`); `prev` is
    /// what the kept party had before, to go back to if the join fails.
    /// `early`: the offer came in a reliable 1xx (early media), so the
    /// join completes with its 200.
    Offering { op: OperationId, generation: Generation, prev: Option<Vec<u8>>, early: bool },
    /// Early media flows between the two; waiting for its 200.
    Early { prev: Option<Vec<u8>> },
}

/// A party being called to take `side` (B of a new bridge, or a move).
struct Join {
    side: Side,
    party: Party,
    phase: JoinPhase,
    /// Its 200 came.
    answered: bool,
}

/// A party's offer (re-INVITE, UPDATE) passed to the other party (`op`).
struct Relay {
    from: Side,
    generation: Generation,
    op: OperationId,
}

pub struct Bridge {
    id: u64,
    state: State,
    a: Party,
    b: Option<Party>,
    /// B's URI before B is called.
    b_uri: String,
    join: Option<Join>,
    relay: Option<Relay>,
    /// Media to give a party back once its re-INVITE in progress ends
    /// (there can be only one at a time).
    restore: Option<(Side, Vec<u8>)>,
    proxy: Option<String>,
    ring_ms: u64,
    created_unix: u64,
    connected_unix: u64,
}

/// Which party of its bridge a leg is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    Party(Side),
    Joining,
}

/// What a bridge needs from the engine while it handles an event.
pub struct Cx<'a> {
    pub e: &'a mut UaEngine,
    pub legs: &'a mut HashMap<UaLegId, Leg>,
    pub calls: &'a Calls,
    pub now: u64,
}

impl Cx<'_> {
    fn submit(&mut self, c: UaCommand) -> Result<Accepted, CommandError> {
        self.e.submit(c, self.now)
    }

    fn hangup(&mut self, leg: UaLegId) {
        let _ = self.submit(UaCommand::Hangup(HangupRequest { leg, reason: None, code: None }));
    }

    /// Answer the outstanding offer of `leg`; `None` rejects it.
    fn answer(&mut self, leg: UaLegId, generation: Generation, sdp: Option<Vec<u8>>) {
        let _ = self.submit(UaCommand::RespondToOffer(OfferResponse { leg, generation, sdp }));
    }

    /// Call `uri` without an offer (its 2xx brings one), as `from`.
    fn originate(&mut self, bridge: u64, uri: &str, from: &str, proxy: Option<&str>, ring_ms: u64) -> Result<Party, String> {
        let route_set = proxy.map(|p| if p.contains(";lr") { format!("<{p}>") } else { format!("<{p};lr>") }).into_iter().collect();
        let req = OriginateRequest {
            request_uri: uri.to_string(),
            from: format!("<{from}>"),
            route_set,
            no_answer_timeout_ms: Some(ring_ms),
            ..OriginateRequest::default()
        };
        let acc = self.submit(UaCommand::Originate(Box::new(req))).map_err(|e| format!("cannot call {uri}: {e}"))?;
        let call_id = self.e.snapshot(acc.leg).map_or_default(|s| s.call_id);
        self.calls.add(&call_id);
        self.legs.insert(acc.leg, Leg { bridge, call_id: call_id.clone() });
        Ok(Party { leg: acc.leg, uri: uri.to_string(), call_id, sent: None })
    }
}

/// Why a leg ended, in a word or two: `busy`, `no_answer`, `rejected_403`…
fn why(c: &Cause) -> String {
    match (c.kind, c.sip.as_ref().map(|s| s.code)) {
        (CauseKind::SipResponse, Some(486 | 600)) => "busy".into(),
        (CauseKind::SipResponse, Some(408 | 480)) | (CauseKind::Timeout, _) => "no_answer".into(),
        (CauseKind::SipResponse, Some(603)) => "declined".into(),
        (CauseKind::SipResponse, Some(code)) => format!("rejected_{code}"),
        (CauseKind::NormalClearing, _) => "hangup".into(),
        (CauseKind::Transport | CauseKind::Dns, _) => "unreachable".into(),
        (CauseKind::Cancelled, _) => "cancelled".into(),
        (CauseKind::AuthFailed, _) => "auth_failed".into(),
        (CauseKind::NoAck | CauseKind::AnswerTimeout | CauseKind::ProtocolViolation | CauseKind::SessionExpired, _) => "failed".into(),
        (CauseKind::Overload, _) => "overload".into(),
        (CauseKind::Local | CauseKind::SipResponse, _) => "ended".into(),
    }
}

impl Bridge {
    /// Start a bridge: call A.
    pub fn start(cx: &mut Cx<'_>, id: u64, a: &str, b: &str, proxy: Option<String>, ring_ms: u64) -> Result<Self, String> {
        let party = cx.originate(id, a, b, proxy.as_deref(), ring_ms)?;
        let br = Bridge {
            id,
            state: State::CallingA,
            a: party,
            b: None,
            b_uri: b.to_string(),
            join: None,
            relay: None,
            restore: None,
            proxy,
            ring_ms,
            created_unix: sip_core::time::unix_secs(),
            connected_unix: 0,
        };
        br.publish("calling_a", "");
        Ok(br)
    }

    fn party(&self, s: Side) -> Option<&Party> {
        match s {
            Side::A => Some(&self.a),
            Side::B => self.b.as_ref(),
        }
    }

    fn party_mut(&mut self, s: Side) -> Option<&mut Party> {
        match s {
            Side::A => Some(&mut self.a),
            Side::B => self.b.as_mut(),
        }
    }

    fn who(&self, leg: UaLegId) -> Option<Who> {
        if self.a.leg == leg {
            Some(Who::Party(Side::A))
        } else if self.b.as_ref().is_some_and(|b| b.leg == leg) {
            Some(Who::Party(Side::B))
        } else if self.join.as_ref().is_some_and(|j| j.party.leg == leg) {
            Some(Who::Joining)
        } else {
            None
        }
    }

    fn uri(&self, s: Side) -> &str {
        match s {
            Side::A => &self.a.uri,
            Side::B => self.b.as_ref().map_or(&self.b_uri, |b| &b.uri),
        }
    }

    fn publish(&self, state: &'static str, cause: &str) {
        if ev::wants(topic::BRIDGE) {
            ev::publish(&ev::Event::Bridge(ev::Bridge { id: self.id, state, a: self.uri(Side::A).into(), b: self.uri(Side::B).into(), cause: cause.into() }));
        }
    }

    pub fn json(&self) -> Value {
        let duration = if self.connected_unix > 0 { sip_core::time::unix_secs().saturating_sub(self.connected_unix) } else { 0 };
        json!({
            "id": self.id,
            "state": self.state.name(),
            "a": self.uri(Side::A),
            "b": self.uri(Side::B),
            "a_call_id": self.a.call_id,
            "b_call_id": self.b.as_ref().map_or("", |b| b.call_id.as_str()),
            "moving": self.join.as_ref().filter(|_| self.state == State::Connected).map(|j| json!({"party": j.side.name(), "target": j.party.uri})),
            "created_unix": self.created_unix,
            "start_unix": self.connected_unix,
            "duration_secs": duration,
        })
    }

    /// Every leg of the bridge.
    fn legs(&self) -> impl Iterator<Item = UaLegId> + '_ {
        std::iter::once(self.a.leg).chain(self.b.as_ref().map(|b| b.leg)).chain(self.join.as_ref().map(|j| j.party.leg))
    }

    /// End the bridge: BYE (or CANCEL) every leg but `except`.
    pub fn end(&mut self, cx: &mut Cx<'_>, except: Option<UaLegId>, cause: &str) {
        let legs: Vec<_> = self.legs().filter(|l| Some(*l) != except).collect();
        for l in legs {
            cx.hangup(l);
        }
        self.publish("ended", cause);
    }

    /// Replace `side` with `target`: call it, join it with the other
    /// party, then hang up the one replaced.
    pub fn move_party(&mut self, cx: &mut Cx<'_>, side: Side, target: &str) -> Result<(), String> {
        if self.state != State::Connected {
            return Err(format!("bridge {} is not connected yet", self.id));
        }
        if self.join.is_some() {
            return Err(format!("bridge {} is already moving a party", self.id));
        }
        let from = self.uri(side.other()).to_string();
        let party = cx.originate(self.id, target, &from, self.proxy.as_deref(), self.ring_ms)?;
        self.join = Some(Join { side, party, phase: JoinPhase::Ringing, answered: false });
        Ok(())
    }

    /// An engine event for one of this bridge's legs. False: the bridge is over.
    pub fn handle(&mut self, cx: &mut Cx<'_>, env: EventEnvelope) -> bool {
        let Some(who) = self.who(env.leg) else {
            // A leg replaced by a move, on its way out.
            return true;
        };
        let generation = env.generation;
        match (who, env.event) {
            (who, UaEvent::Terminated(t)) => return self.leg_ended(cx, who, env.leg, &t.cause),
            (Who::Joining, UaEvent::RemoteOffer(o)) => return self.join_offer(cx, generation, o),
            (Who::Party(s), UaEvent::RemoteOffer(o)) => return self.party_offer(cx, s, generation, o),
            // A's 200 after its offer was answered in a reliable 1xx.
            (Who::Party(Side::A), UaEvent::Accepted(_)) if self.state == State::CallingA && self.a.sent.is_some() => return self.call_b(cx),
            (Who::Joining, UaEvent::Accepted(_)) => {
                let Some(j) = self.join.as_mut() else { return true };
                j.answered = true;
                if matches!(j.phase, JoinPhase::Early { .. })
                    && let Some(j) = self.join.take()
                {
                    self.finish_join(cx, j);
                }
            }
            (Who::Party(s), UaEvent::Completed(c)) => return self.completed(cx, s, env.op, c.sdp),
            (Who::Party(s), UaEvent::Failed(f)) if !f.leg_failed => return self.op_failed(cx, s, env.op),
            (Who::Party(s), UaEvent::Info(i)) if self.state == State::Connected => {
                if let (Some(other), Some(ct)) = (self.party(s.other()), i.content_type) {
                    let req = InfoRequest { leg: other.leg, content_type: ct, body: i.body, headers: Vec::new(), package: i.package };
                    let _ = cx.submit(UaCommand::SendInfo(req));
                }
            }
            (_, UaEvent::ReferRequested(_)) => {
                let _ = cx.submit(UaCommand::RespondToRefer(ReferResponse { leg: env.leg, accept: false }));
            }
            _ => {}
        }
        true
    }

    /// A leg ended. A party: the bridge ends. The party being joined: the
    /// bridge ends if it was B of a new bridge, else the move failed.
    fn leg_ended(&mut self, cx: &mut Cx<'_>, who: Who, leg: UaLegId, cause: &Cause) -> bool {
        match who {
            Who::Party(s) => {
                self.end(cx, Some(leg), &format!("{}_{}", s.name(), why(cause)));
                false
            }
            Who::Joining => {
                let Some(j) = self.join.take() else { return true };
                if self.state != State::Connected {
                    self.end(cx, Some(leg), &format!("{}_{}", j.side.name(), why(cause)));
                    return false;
                }
                // The kept party may have been sent the new one's media: back
                // to what it had.
                if let JoinPhase::Offering { prev: Some(prev), .. } | JoinPhase::Early { prev: Some(prev) } = j.phase {
                    self.renegotiate(cx, j.side.other(), prev);
                }
                self.publish("connected", &format!("move_failed: {}_{}", j.side.name(), why(cause)));
                true
            }
        }
    }

    /// Send `sdp` to party `s` in a re-INVITE (its answer is not passed on).
    fn renegotiate(&mut self, cx: &mut Cx<'_>, s: Side, sdp: Vec<u8>) {
        let Some(p) = self.party_mut(s) else { return };
        let leg = p.leg;
        p.sent = Some(sdp.clone());
        if cx.submit(UaCommand::Negotiate(NegotiateRequest { leg, method: NegotiateMethod::ReInvite, sdp: sdp.clone() })).is_err() {
            self.restore = Some((s, sdp));
        }
    }

    /// The party being joined sent its offer (in its 200, or in a reliable
    /// 1xx with early media): send it to the party it is joined with.
    fn join_offer(&mut self, cx: &mut Cx<'_>, generation: Generation, o: RemoteOfferEvent) -> bool {
        let Some(j) = self.join.as_ref() else { return true };
        let new = j.party.leg;
        let kept = j.side.other();
        let early = o.kind == OfferKind::ReliableProvisional;
        let (OfferKind::InviteResponse | OfferKind::ReliableProvisional, Some(offer), JoinPhase::Ringing) = (o.kind, o.sdp, &j.phase) else {
            // A second offer: not used.
            cx.answer(new, generation, None);
            return true;
        };
        let Some(k) = self.party(kept) else { return true };
        let (kept_leg, prev) = (k.leg, k.sent.clone());
        let sent = if self.relay.is_some() {
            Err(CommandError::OfferPending)
        } else {
            cx.submit(UaCommand::Negotiate(NegotiateRequest { leg: kept_leg, method: NegotiateMethod::ReInvite, sdp: offer.clone() }))
        };
        match sent {
            Ok(acc) => {
                if let Some(k) = self.party_mut(kept) {
                    k.sent = Some(offer);
                }
                if let Some(j) = self.join.as_mut() {
                    j.phase = JoinPhase::Offering { op: acc.op, generation, prev, early };
                }
            }
            // The engine BYEs the new party; its Terminated ends the join.
            Err(_) => cx.answer(new, generation, None),
        }
        true
    }

    /// An offer from party `s`: A's first one (in its 200) is answered with
    /// hold; a re-INVITE or UPDATE is passed to the other party.
    fn party_offer(&mut self, cx: &mut Cx<'_>, s: Side, generation: Generation, o: RemoteOfferEvent) -> bool {
        let Some(p) = self.party(s) else { return true };
        let leg = p.leg;
        let Some(offer) = o.sdp else {
            // A body-less re-INVITE: offer what it has.
            let sent = p.sent.clone();
            cx.answer(leg, generation, sent);
            return true;
        };
        let joining = self.join.as_ref().is_some_and(|j| matches!(j.phase, JoinPhase::Offering { .. }));
        match self.state {
            // A's offer: answered with hold. In its 200, B is called now; in
            // a reliable 1xx, once the 200 comes.
            State::CallingA if matches!(o.kind, OfferKind::InviteResponse | OfferKind::ReliableProvisional) && self.a.sent.is_none() => {
                let hold = hold_answer(&offer);
                self.a.sent = Some(hold.clone());
                cx.answer(leg, generation, Some(hold));
                if o.kind == OfferKind::InviteResponse {
                    return self.call_b(cx);
                }
            }
            // A re-offers while B rings: still on hold.
            State::CallingB if s == Side::A && !joining => {
                let hold = hold_answer(&offer);
                self.a.sent = Some(hold.clone());
                cx.answer(leg, generation, Some(hold));
            }
            State::Connected if self.relay.is_none() && !joining => {
                let Some(other) = self.party(s.other()).map(|p| p.leg) else { return true };
                match cx.submit(UaCommand::Negotiate(NegotiateRequest { leg: other, method: NegotiateMethod::ReInvite, sdp: offer.clone() })) {
                    Ok(acc) => {
                        if let Some(p) = self.party_mut(s.other()) {
                            p.sent = Some(offer);
                        }
                        self.relay = Some(Relay { from: s, generation, op: acc.op });
                    }
                    Err(_) => cx.answer(leg, generation, None),
                }
            }
            _ => cx.answer(leg, generation, None),
        }
        true
    }

    /// A answered and waits on hold: call B.
    fn call_b(&mut self, cx: &mut Cx<'_>) -> bool {
        self.state = State::CallingB;
        self.publish("calling_b", "");
        let (b, from) = (self.b_uri.clone(), self.a.uri.clone());
        match cx.originate(self.id, &b, &from, self.proxy.as_deref(), self.ring_ms) {
            Ok(party) => {
                self.join = Some(Join { side: Side::B, party, phase: JoinPhase::Ringing, answered: false });
                true
            }
            Err(e) => {
                sip_core::log::log(sip_core::log::L_ERR, &format!("b2bua: bridge {}: {e}", self.id));
                self.end(cx, None, "b_failed");
                false
            }
        }
    }

    /// The joined party takes its side; the one it replaces gets a BYE.
    fn finish_join(&mut self, cx: &mut Cx<'_>, j: Join) {
        let old = match j.side {
            Side::A => Some(std::mem::replace(&mut self.a, j.party)),
            Side::B => self.b.replace(j.party),
        };
        let first = self.state != State::Connected;
        self.state = State::Connected;
        if first {
            self.connected_unix = sip_core::time::unix_secs();
        }
        if let Some(old) = old {
            cx.hangup(old.leg);
        }
        self.publish("connected", if first { "" } else { "moved" });
    }

    /// Our re-INVITE to party `s` got its answer.
    fn completed(&mut self, cx: &mut Cx<'_>, s: Side, op: Option<OperationId>, answer: Option<Vec<u8>>) -> bool {
        if let Some(r) = self.relay.take_if(|r| Some(r.op) == op) {
            if let Some(p) = self.party_mut(r.from) {
                p.sent.clone_from(&answer);
                let leg = p.leg;
                cx.answer(leg, r.generation, answer);
            }
            return true;
        }
        if let Some((_, sdp)) = self.restore.take_if(|r| r.0 == s) {
            self.renegotiate(cx, s, sdp);
            return true;
        }
        let offering = self.join.as_ref().is_some_and(|j| j.side.other() == s && matches!(j.phase, JoinPhase::Offering { op: o, .. } if Some(o) == op));
        if !offering {
            return true;
        }
        let Some(mut j) = self.join.take() else { return true };
        let JoinPhase::Offering { generation, prev, early, .. } = std::mem::replace(&mut j.phase, JoinPhase::Ringing) else { return true };
        let Some(answer) = answer else {
            // No answer: as if the re-INVITE failed.
            cx.answer(j.party.leg, generation, None);
            if self.state != State::Connected {
                self.end(cx, Some(j.party.leg), &format!("{}_media_failed", s.name()));
                return false;
            }
            if let Some(prev) = prev {
                self.renegotiate(cx, s, prev);
            }
            self.publish("connected", &format!("move_failed: {}_media_failed", s.name()));
            return true;
        };
        cx.answer(j.party.leg, generation, Some(answer.clone()));
        j.party.sent = Some(answer);
        if early && !j.answered {
            // Early media now; the join completes with its 200.
            j.phase = JoinPhase::Early { prev };
            self.join = Some(j);
        } else {
            self.finish_join(cx, j);
        }
        true
    }

    /// Our re-INVITE to party `s` failed (the session goes on unchanged).
    fn op_failed(&mut self, cx: &mut Cx<'_>, s: Side, op: Option<OperationId>) -> bool {
        if let Some(r) = self.relay.take_if(|r| Some(r.op) == op) {
            if let Some(leg) = self.party(r.from).map(|p| p.leg) {
                cx.answer(leg, r.generation, None);
            }
            return true;
        }
        // The move it was for is over, and this party kept its media.
        if self.restore.take_if(|r| r.0 == s).is_some() {
            return true;
        }
        let offering = self.join.as_ref().is_some_and(|j| matches!(j.phase, JoinPhase::Offering { op: o, .. } if Some(o) == op));
        if !offering {
            return true;
        }
        let Some(j) = self.join.take() else { return true };
        if let JoinPhase::Offering { generation, prev, .. } = j.phase {
            cx.answer(j.party.leg, generation, None);
            if let Some(p) = self.party_mut(s) {
                p.sent = prev;
            }
        }
        if self.state != State::Connected {
            self.end(cx, Some(j.party.leg), &format!("{}_media_failed", s.name()));
            return false;
        }
        self.publish("connected", &format!("move_failed: {}_media_failed", s.name()));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causes_in_a_word() {
        let sip = |code| Cause::sip(CauseKind::SipResponse, code, "x");
        assert_eq!(why(&sip(486)), "busy");
        assert_eq!(why(&sip(480)), "no_answer");
        assert_eq!(why(&Cause::new(CauseKind::Timeout)), "no_answer");
        assert_eq!(why(&sip(603)), "declined");
        assert_eq!(why(&sip(403)), "rejected_403");
        assert_eq!(why(&Cause::new(CauseKind::NormalClearing)), "hangup");
        assert_eq!(why(&Cause::new(CauseKind::Dns)), "unreachable");
        assert_eq!((Side::A.other(), Side::B.name()), (Side::B, "b"));
    }
}
