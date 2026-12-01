//! In-process event bus: modules publish what happened (a registration
//! changed, a dialog changed state, a destination went down, a message
//! went by) and subscribers (the gRPC `Events.Subscribe` stream) get it.
//!
//! Publishing costs one relaxed atomic load when nobody listens to the
//! topic: publishers check [`wants`] before building an event, so the SIP
//! path allocates nothing for events nobody asked for.
//!
//! Subscribers run on the publishing thread (a SIP worker, a timer), under a
//! read lock: they must be quick and must not block (hand the event to a
//! bounded queue and drop it when that is full), and must not subscribe or
//! unsubscribe from inside the callback.

use crate::Proto;
use crate::sync::{read, write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

/// Topic bits (a subscription is a set of them).
pub mod topic {
    pub const REGISTRATION: u32 = 1;
    pub const DIALOG: u32 = 1 << 1;
    pub const DESTINATION: u32 = 1 << 2;
    pub const SECURITY: u32 = 1 << 3;
    pub const SIP: u32 = 1 << 4;
    pub const BRIDGE: u32 = 1 << 5;
    pub const ALL: u32 = REGISTRATION | DIALOG | DESTINATION | SECURITY | SIP | BRIDGE;
}

/// What happened to a registered contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegChange {
    Added,
    Refreshed,
    Removed,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub change: RegChange,
    pub aor: String,
    pub contact: String,
    /// Seconds left (0 once removed or expired).
    pub expires: u32,
    pub received: String,
    pub user_agent: String,
    pub instance: String,
    pub reg_id: u32,
    pub ruid: String,
    pub call_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dialog {
    /// `trying`, `early`, `confirmed`, `terminated`.
    pub state: &'static str,
    pub call_id: String,
    pub from_uri: String,
    pub to_uri: String,
    pub from_tag: String,
    pub to_tag: String,
    pub request_uri: String,
    /// Why it ended (`bye`, `timeout`, `failed`, …); empty before.
    pub end_reason: &'static str,
    /// Unix seconds it was confirmed (0: never).
    pub start_unix: u64,
    /// Seconds it lasted, once terminated after being confirmed.
    pub duration_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// The module that watches it: `dispatcher`, `keepalive`.
    pub source: &'static str,
    pub uri: String,
    /// `up`, `down`, or a dispatcher state (`active`, `inactive`, `probing`, `disabled`).
    pub state: String,
    /// Dispatcher set id (0 for keepalive).
    pub group: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Security {
    /// `pike`, …
    pub source: &'static str,
    pub ip: String,
    pub reason: String,
}

/// A call ferrosip set up between two parties (the `b2bua` module).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bridge {
    pub id: u64,
    /// `calling_a`, `calling_b`, `connected`, `ended`.
    pub state: &'static str,
    pub a: String,
    pub b: String,
    /// What just happened: `moved`, `move_failed: b_busy`, `a_hangup`…; empty
    /// for a plain state change.
    pub cause: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Received,
    Sent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipMessage {
    pub direction: Direction,
    pub proto: Proto,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub data: Arc<[u8]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Registration(Registration),
    Dialog(Dialog),
    Destination(Destination),
    Security(Security),
    Sip(SipMessage),
    Bridge(Bridge),
}

impl Event {
    pub fn topic(&self) -> u32 {
        match self {
            Event::Registration(_) => topic::REGISTRATION,
            Event::Dialog(_) => topic::DIALOG,
            Event::Destination(_) => topic::DESTINATION,
            Event::Security(_) => topic::SECURITY,
            Event::Sip(_) => topic::SIP,
            Event::Bridge(_) => topic::BRIDGE,
        }
    }
}

pub type Subscriber = Arc<dyn Fn(&Event) + Send + Sync>;

/// Union of every subscriber's topics.
static WANTED: AtomicU32 = AtomicU32::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn subs() -> &'static RwLock<Vec<(u64, u32, Subscriber)>> {
    static S: OnceLock<RwLock<Vec<(u64, u32, Subscriber)>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Does anyone listen to `topic`? Check before building an event.
#[inline]
pub fn wants(topic: u32) -> bool {
    WANTED.load(Ordering::Relaxed) & topic != 0
}

/// Hand `ev` to every subscriber of its topic.
pub fn publish(ev: &Event) {
    let t = ev.topic();
    if !wants(t) {
        return;
    }
    for (_, mask, f) in read(subs()).iter() {
        if mask & t != 0 {
            f(ev);
        }
    }
}

/// A subscription; dropping it unsubscribes.
pub struct Subscription(u64);

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut g = write(subs());
        g.retain(|(id, _, _)| *id != self.0);
        WANTED.store(g.iter().fold(0, |m, (_, t, _)| m | t), Ordering::Relaxed);
    }
}

/// Call `f` for every event of the `topics` bits until the returned
/// subscription is dropped.
pub fn subscribe(topics: u32, f: Subscriber) -> Subscription {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut g = write(subs());
    g.push((id, topics, f));
    WANTED.fetch_or(topics, Ordering::Relaxed);
    Subscription(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn sec(ip: &str) -> Event {
        Event::Security(Security { source: "pike", ip: ip.into(), reason: "flood".into() })
    }

    #[test]
    fn subscribers_get_their_topics_until_dropped() {
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        let s = subscribe(topic::SECURITY, Arc::new(move |e| crate::sync::lock(&g).push(e.clone())));
        assert!(wants(topic::SECURITY));
        publish(&sec("192.0.2.1"));
        publish(&Event::Destination(Destination { source: "keepalive", uri: "sip:a".into(), state: "up".into(), group: 0 }));
        assert_eq!(*crate::sync::lock(&got), vec![sec("192.0.2.1")], "only its topic");
        drop(s);
        publish(&sec("192.0.2.2"));
        assert_eq!(crate::sync::lock(&got).len(), 1, "nothing after the drop");
    }
}
