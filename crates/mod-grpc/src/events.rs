//! `ferrosip.v1.Events`: the in-process event bus (`sip_core::events`) as a
//! server stream per subscriber.
//!
//! The bus calls subscribers on the SIP threads, so each subscriber only
//! converts the event and `try_send`s it into a bounded queue; when the
//! client reads too slowly the queue fills and events are dropped (and
//! counted in the next event's `dropped`), never waited for.

use crate::pb;
use sip_core::events::{self as ev, Event, topic};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

pub struct EventsSvc {
    /// Events queued per subscriber before new ones are dropped.
    pub buffer: usize,
}

/// The topic bits of a request (empty: everything but SIP messages).
pub fn mask(topics: &[i32]) -> Result<u32, Status> {
    if topics.is_empty() {
        return Ok(topic::ALL & !topic::SIP);
    }
    topics.iter().try_fold(0, |m, &t| {
        let bit = match pb::Topic::try_from(t) {
            Ok(pb::Topic::Registration) => topic::REGISTRATION,
            Ok(pb::Topic::Dialog) => topic::DIALOG,
            Ok(pb::Topic::Destination) => topic::DESTINATION,
            Ok(pb::Topic::Security) => topic::SECURITY,
            Ok(pb::Topic::Sip) => topic::SIP,
            Ok(pb::Topic::Bridge) => topic::BRIDGE,
            Ok(pb::Topic::Unspecified) | Err(_) => return Err(Status::invalid_argument(format!("unknown topic {t}"))),
        };
        Ok(m | bit)
    })
}

/// The value of the first header named `long` or `short` (case-insensitive).
fn header<'a>(msg: &'a [u8], long: &str, short: &str) -> Option<&'a [u8]> {
    msg.split(|&b| b == b'\n').skip(1).take_while(|l| !l.trim_ascii().is_empty()).find_map(|l| {
        let colon = l.iter().position(|&b| b == b':')?;
        let (name, value) = l.split_at(colon);
        let name = name.trim_ascii();
        (name.eq_ignore_ascii_case(long.as_bytes()) || name.eq_ignore_ascii_case(short.as_bytes())).then(|| value.get(1..).unwrap_or_default().trim_ascii())
    })
}

/// Does a SIP message match the trace filter?
pub fn matches(f: &pb::TraceFilter, m: &ev::SipMessage) -> bool {
    if !f.address.is_empty() && m.src.ip().to_string() != f.address && m.dst.ip().to_string() != f.address {
        return false;
    }
    if !f.call_id.is_empty() && header(&m.data, "call-id", "i") != Some(f.call_id.as_bytes()) {
        return false;
    }
    if !f.method.is_empty() {
        // A request's method, or a reply's CSeq method.
        let first = m.data.split(|&b| b == b' ').next().unwrap_or_default();
        let method = if first.starts_with(b"SIP/") { header(&m.data, "cseq", "cseq").and_then(|c| c.split(|&b| b == b' ').nth(1)) } else { Some(first) };
        if !method.is_some_and(|x| x.eq_ignore_ascii_case(f.method.as_bytes())) {
            return false;
        }
    }
    true
}

/// A bus event as the protobuf message.
pub fn to_pb(e: &Event, dropped: u64) -> pb::Event {
    use pb::event::Kind;
    let kind = match e {
        Event::Registration(r) => Kind::Registration(pb::Registration {
            change: match r.change {
                ev::RegChange::Added => pb::registration::Change::Added,
                ev::RegChange::Refreshed => pb::registration::Change::Refreshed,
                ev::RegChange::Removed => pb::registration::Change::Removed,
                ev::RegChange::Expired => pb::registration::Change::Expired,
            }
            .into(),
            aor: r.aor.clone(),
            contact: r.contact.clone(),
            expires: r.expires,
            received: r.received.clone(),
            user_agent: r.user_agent.clone(),
            instance: r.instance.clone(),
            reg_id: r.reg_id,
            ruid: r.ruid.clone(),
            call_id: r.call_id.clone(),
        }),
        Event::Dialog(d) => Kind::Dialog(pb::Dialog {
            state: d.state.into(),
            call_id: d.call_id.clone(),
            from_uri: d.from_uri.clone(),
            to_uri: d.to_uri.clone(),
            from_tag: d.from_tag.clone(),
            to_tag: d.to_tag.clone(),
            request_uri: d.request_uri.clone(),
            end_reason: d.end_reason.into(),
            start_unix: d.start_unix,
            duration_secs: d.duration_secs,
        }),
        Event::Destination(d) => Kind::Destination(pb::Destination { source: d.source.into(), uri: d.uri.clone(), state: d.state.clone(), group: d.group }),
        Event::Security(s) => Kind::Security(pb::Security { source: s.source.into(), ip: s.ip.clone(), reason: s.reason.clone() }),
        Event::Sip(m) => Kind::Sip(pb::SipMessage {
            direction: match m.direction {
                ev::Direction::Received => pb::sip_message::Direction::Received,
                ev::Direction::Sent => pb::sip_message::Direction::Sent,
            }
            .into(),
            proto: m.proto.via_name().to_ascii_lowercase(),
            src: m.src.to_string(),
            dst: m.dst.to_string(),
            data: m.data.to_vec(),
        }),
        Event::Bridge(b) => Kind::Bridge(pb::BridgeEvent { id: b.id, state: b.state.into(), a: b.a.clone(), b: b.b.clone(), cause: b.cause.clone() }),
    };
    pb::Event { time_unix_ms: sip_core::time::unix_ms(), dropped, kind: Some(kind) }
}

/// The stream a subscriber reads; dropping it (the client went away)
/// unsubscribes.
pub struct Feed {
    rx: mpsc::Receiver<Result<pb::Event, Status>>,
    _sub: ev::Subscription,
}

impl tokio_stream::Stream for Feed {
    type Item = Result<pb::Event, Status>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().rx.poll_recv(cx)
    }
}

/// Subscribe to the bus: events of `mask` (SIP messages through `trace`)
/// into a queue of `buffer`.
pub fn feed(mask: u32, trace: pb::TraceFilter, buffer: usize) -> Feed {
    let (tx, rx) = mpsc::channel(buffer.max(1));
    let dropped = Arc::new(AtomicU64::new(0));
    let sub = ev::subscribe(
        mask,
        Arc::new(move |e: &Event| {
            if let Event::Sip(m) = e
                && !matches(&trace, m)
            {
                return;
            }
            let lost = dropped.swap(0, Ordering::Relaxed);
            if tx.try_send(Ok(to_pb(e, lost))).is_err() {
                dropped.fetch_add(lost.saturating_add(1), Ordering::Relaxed);
            }
        }),
    );
    Feed { rx, _sub: sub }
}

#[tonic::async_trait]
impl pb::events_server::Events for EventsSvc {
    type SubscribeStream = Feed;

    async fn subscribe(&self, req: Request<pb::SubscribeRequest>) -> Result<Response<Feed>, Status> {
        let r = req.into_inner();
        Ok(Response::new(feed(mask(&r.topics)?, r.trace.unwrap_or_default(), self.buffer)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_core::Proto;

    fn sip(data: &str) -> ev::SipMessage {
        ev::SipMessage {
            direction: ev::Direction::Received,
            proto: Proto::Udp,
            src: "192.0.2.1:5060".parse().unwrap(),
            dst: "10.0.0.1:5060".parse().unwrap(),
            data: data.replace('\n', "\r\n").as_bytes().into(),
        }
    }

    #[test]
    fn topics_map_to_bus_bits() {
        assert_eq!(mask(&[]).unwrap(), topic::ALL & !topic::SIP, "everything but SIP by default");
        assert_eq!(mask(&[pb::Topic::Dialog as i32, pb::Topic::Sip as i32]).unwrap(), topic::DIALOG | topic::SIP);
        assert!(mask(&[0]).is_err() && mask(&[99]).is_err());
    }

    #[test]
    fn trace_filter_matches_call_id_method_and_address() {
        let inv = sip("INVITE sip:b@x SIP/2.0\nCall-ID: abc\nCSeq: 1 INVITE\n\n");
        let ok = sip("SIP/2.0 200 OK\ni: abc\nCSeq: 1 INVITE\n\n");
        let bye = sip("BYE sip:b@x SIP/2.0\nCall-ID: other\nCSeq: 2 BYE\n\n");
        let f = |call_id: &str, method: &str, address: &str| pb::TraceFilter { call_id: call_id.into(), method: method.into(), address: address.into() };
        let all = f("", "", "");
        assert!(matches(&all, &inv) && matches(&all, &bye));
        let by_call = f("abc", "", "");
        assert!(matches(&by_call, &inv) && matches(&by_call, &ok), "the compact form too");
        assert!(!matches(&by_call, &bye));
        let invites = f("", "invite", "");
        assert!(matches(&invites, &inv) && matches(&invites, &ok), "a reply by its CSeq method");
        assert!(!matches(&invites, &bye));
        assert!(matches(&f("", "", "10.0.0.1"), &inv) && !matches(&f("", "", "10.0.0.2"), &inv));
        let in_body = sip("INVITE sip:b@x SIP/2.0\nCSeq: 1 INVITE\n\nCall-ID: abc\n");
        assert!(!matches(&by_call, &in_body), "only headers, not the body");
    }

    #[tokio::test]
    async fn a_slow_subscriber_loses_events_and_is_told_how_many() {
        use tokio_stream::StreamExt;
        let mut f = feed(topic::SECURITY, pb::TraceFilter::default(), 2);
        let sec = |n: u8| Event::Security(ev::Security { source: "pike", ip: format!("198.51.100.{n}"), reason: "flooding".into() });
        for n in 1..=5 {
            ev::publish(&sec(n));
        }
        let ip = |e: &pb::Event| match &e.kind {
            Some(pb::event::Kind::Security(s)) => s.ip.clone(),
            _ => String::new(),
        };
        let mine = |e: &pb::Event| ip(e).starts_with("198.51.100.");
        let (a, b) = (f.next().await.unwrap().unwrap(), f.next().await.unwrap().unwrap());
        assert!(mine(&a) && mine(&b));
        assert_eq!((ip(&a), ip(&b)), ("198.51.100.1".into(), "198.51.100.2".into()), "the first two fit");
        ev::publish(&sec(6));
        let c = f.next().await.unwrap().unwrap();
        assert_eq!((ip(&c), c.dropped), ("198.51.100.6".into(), 3), "3, 4 and 5 were dropped");
    }
}
