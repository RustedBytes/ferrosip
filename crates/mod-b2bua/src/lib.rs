//! `b2bua` — third-party call control. ferrosip calls two parties itself
//! and joins them (RFC 3725), staying in the call as a back-to-back user
//! agent: it can hang the call up, or move either party to someone else,
//! at any time and without asking the phones to do anything (no REFER).
//!
//! ```toml
//! [modules.b2bua]
//! ring_timeout = "30s"
//! ```
//!
//! Commands (also the gRPC `ferrosip.v1.Bridges` service):
//! `b2bua.connect <a> <b> [outbound_proxy]` → the bridge id,
//! `b2bua.move <id> <a|b> <target>`, `b2bua.hangup <id>`, `b2bua.list`.
//!
//! The legs run on the shared UA engine (`sip-ua`). Their in-dialog
//! requests (BYE, re-INVITE, INFO…) are taken before the routing script
//! runs, and the replies to their requests after `tm` has passed on the
//! ones it knows: the routing script needs no changes. See README.md.

mod bridge;
mod sdp;

use bridge::{Bridge, Cx, Side};
use sip_core::schema::{ParamSpec, Ty, UINT, Unit, p};
use sip_core::serde_json::{Value, json};
use sip_core::sync::lock;
use sip_core::{Arg, Ctx, Dest, Module, Outbound, Proto, Registry};
use sip_parser::{HdrFlags, HdrKind};
use sip_ua::runtime::{ResolveThread, SystemResolver};
use sip_ua::{UaConfig, UaEngine, UaLegId};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long the Call-ID of an ended leg is still recognised (its last
/// retransmissions).
const LINGER: Duration = Duration::from_secs(32);

/// The Call-IDs of our legs: their messages are ours. Ended ones linger.
#[derive(Default)]
pub struct Calls {
    ids: Mutex<HashMap<String, Option<Instant>>>,
    count: AtomicUsize,
}

impl Calls {
    fn add(&self, cid: &str) {
        let mut ids = lock(&self.ids);
        ids.insert(cid.to_string(), None);
        self.count.store(ids.len(), Ordering::Relaxed);
    }

    fn ended(&self, cid: &str) {
        if let Some(t) = lock(&self.ids).get_mut(cid) {
            *t = Some(Instant::now());
        }
    }

    fn knows(&self, cid: &[u8]) -> bool {
        self.count.load(Ordering::Relaxed) > 0 && std::str::from_utf8(cid).is_ok_and(|c| lock(&self.ids).contains_key(c.trim()))
    }

    fn reap(&self) {
        let mut ids = lock(&self.ids);
        ids.retain(|_, t| t.is_none_or(|t| t.elapsed() < LINGER));
        self.count.store(ids.len(), Ordering::Relaxed);
    }
}

/// A leg: its bridge and Call-ID.
pub struct Leg {
    bridge: u64,
    call_id: String,
}

/// The engine and the bridges, under one lock.
struct Core {
    engine: UaEngine,
    bridges: HashMap<u64, Bridge>,
    legs: HashMap<UaLegId, Leg>,
}

impl Core {
    fn cx<'a>(engine: &'a mut UaEngine, legs: &'a mut HashMap<UaLegId, Leg>, calls: &'a Calls, now: u64) -> Cx<'a> {
        Cx { e: engine, legs, calls, now }
    }

    /// Hand an engine event to its bridge.
    fn on_event(&mut self, env: sip_ua::EventEnvelope, calls: &Calls, now: u64) {
        let leg = env.leg;
        let bridge = if matches!(env.event, sip_ua::UaEvent::Terminated(_)) {
            self.legs.remove(&leg).map(|l| {
                calls.ended(&l.call_id);
                l.bridge
            })
        } else {
            self.legs.get(&leg).map(|l| l.bridge)
        };
        let Some(id) = bridge else { return };
        let Some(mut br) = self.bridges.remove(&id) else {
            // Its bridge is over: the leg goes too.
            if !matches!(env.event, sip_ua::UaEvent::Terminated(_)) {
                let _ = self.engine.submit(sip_ua::UaCommand::Hangup(sip_ua::HangupRequest { leg, reason: None, code: None }), now);
            }
            return;
        };
        let mut cx = Self::cx(&mut self.engine, &mut self.legs, calls, now);
        if br.handle(&mut cx, env) {
            self.bridges.insert(id, br);
        }
    }
}

struct Cfg {
    contact_user: String,
    ring_timeout_ms: u64,
    max_bridges: usize,
}

impl Default for Cfg {
    fn default() -> Self {
        Self { contact_user: "b2bua".into(), ring_timeout_ms: 30_000, max_bridges: 1000 }
    }
}

pub struct Inner {
    cfg: Cfg,
    core: Mutex<Option<Core>>,
    calls: Calls,
    net: OnceLock<Arc<dyn Outbound>>,
    dns: OnceLock<ResolveThread>,
    start: Instant,
    next_id: AtomicU64,
}

impl Inner {
    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Run `f` on the core, then send what the engine emitted and hand its
    /// events to the bridges (which may emit more).
    fn with<T>(&self, f: impl FnOnce(&mut Core, &Calls, u64) -> Result<T, String>) -> Result<T, String> {
        let now = self.now();
        let mut g = lock(&self.core);
        let core = g.as_mut().ok_or("b2bua: not started yet")?;
        let r = f(core, &self.calls, now);
        self.flush(core, now);
        r
    }

    fn flush(&self, core: &mut Core, now: u64) {
        let Some(net) = self.net.get() else { return };
        loop {
            let mut busy = false;
            while let Some(t) = core.engine.poll_transmit() {
                busy = true;
                if let Err(err) = net.send(&t.dest, &t.data) {
                    sip_core::elog!("b2bua: send to {} failed: {err}", t.dest);
                    if let Some(id) = t.txn {
                        core.engine.handle_send_error(id, now);
                    }
                }
            }
            while let Some(r) = core.engine.poll_resolve() {
                busy = true;
                // On its own thread: the core is locked here. The answer
                // comes back through `resolved`.
                let id = r.id;
                let queued = self.dns.get().ok_or_else(|| "no resolver".to_string()).and_then(|d| d.submit(r));
                if let Err(e) = queued {
                    core.engine.resolved(id, Err(e), now);
                }
            }
            while let Some(env) = core.engine.poll_event() {
                busy = true;
                core.on_event(env, &self.calls, now);
            }
            if !busy {
                return;
            }
        }
    }

    fn resolved(&self, id: u64, res: Result<Vec<Dest>, String>) {
        let _ = self.with(|core, _, now| {
            core.engine.resolved(id, res, now);
            Ok(())
        });
    }

    /// A message of one of our legs.
    fn input(&self, data: &[u8], src: Dest) {
        let _ = self.with(|core, _, now| {
            core.engine.handle_message(data, src, now);
            Ok(())
        });
    }

    fn tick(&self) {
        let _ = self.with(|core, _, now| {
            if core.engine.next_timeout().is_some_and(|t| t <= now) {
                core.engine.handle_timeout(now);
            }
            Ok(())
        });
    }

    pub fn connect(&self, a: &str, b: &str, proxy: Option<String>, ring_ms: Option<u64>) -> Result<u64, String> {
        if sip_core::shutdown::draining() {
            return Err("shutting down: no new calls".into());
        }
        let (a, b) = (sip_uri("a", a)?, sip_uri("b", b)?);
        let proxy = proxy.filter(|p| !p.trim().is_empty()).map(|p| sip_uri("outbound_proxy", &p)).transpose()?;
        let ring_ms = ring_ms.filter(|&m| m > 0).unwrap_or(self.cfg.ring_timeout_ms);
        self.with(|core, calls, now| {
            if core.bridges.len() >= self.cfg.max_bridges {
                return Err(format!("b2bua: {} bridges already (max_bridges)", core.bridges.len()));
            }
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let mut cx = Core::cx(&mut core.engine, &mut core.legs, calls, now);
            let br = Bridge::start(&mut cx, id, &a, &b, proxy, ring_ms)?;
            core.bridges.insert(id, br);
            Ok(id)
        })
    }

    pub fn move_party(&self, id: u64, side: &str, target: &str) -> Result<(), String> {
        let side = match side {
            "a" => Side::A,
            "b" => Side::B,
            s => return Err(format!("{s:?} is not a|b")),
        };
        let target = sip_uri("target", target)?;
        self.with(|core, calls, now| {
            let br = core.bridges.get_mut(&id).ok_or_else(|| format!("no bridge {id}"))?;
            let mut cx = Core::cx(&mut core.engine, &mut core.legs, calls, now);
            br.move_party(&mut cx, side, &target)
        })
    }

    pub fn hangup(&self, id: u64) -> Result<(), String> {
        self.with(|core, calls, now| {
            let mut br = core.bridges.remove(&id).ok_or_else(|| format!("no bridge {id}"))?;
            let mut cx = Core::cx(&mut core.engine, &mut core.legs, calls, now);
            br.end(&mut cx, None, "hangup");
            Ok(())
        })
    }

    pub fn list(&self) -> Value {
        let g = lock(&self.core);
        let mut v: Vec<(u64, Value)> = g.as_ref().map_or_else(Vec::new, |c| c.bridges.iter().map(|(id, b)| (*id, b.json())).collect());
        v.sort_by_key(|(id, _)| *id);
        Value::Array(v.into_iter().map(|(_, j)| j).collect())
    }
}

/// A SIP or SIPS URI (what a party, a target or a proxy must be).
fn sip_uri(what: &str, v: &str) -> Result<String, String> {
    let v = v.trim().trim_start_matches('<').trim_end_matches('>');
    let lower = v.to_ascii_lowercase();
    if !(lower.starts_with("sip:") || lower.starts_with("sips:")) || v.len() < 5 || v.contains(['\r', '\n', '<', '>', ' ', '"']) {
        return Err(format!("{what}: a SIP URI, like sip:alice@example.com"));
    }
    Ok(v.to_string())
}

/// Does a To header carry a tag (an in-dialog request)?
fn has_tag(to: &[u8]) -> bool {
    let h = String::from_utf8_lossy(to);
    let params = h.rsplit_once('>').map_or(&*h, |(_, p)| p);
    params.split(';').skip(1).any(|p| p.split_once('=').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("tag")))
}

#[derive(Default)]
pub struct B2bua {
    cfg: Mutex<Cfg>,
    inner: OnceLock<Arc<Inner>>,
}

impl B2bua {
    /// The running module (after `register`).
    pub fn inner(&self) -> Option<&Arc<Inner>> {
        self.inner.get()
    }
}

fn str_param(p: &[Value], i: usize) -> Result<String, String> {
    sip_core::rpc::str_param(p, i)
}

impl Module for B2bua {
    fn name(&self) -> &'static str {
        "b2bua"
    }

    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("ring_timeout", Ty::Duration(Unit::Ms), "30s", "How long a party may ring before it counts as not answering"),
            p("max_bridges", UINT, "1000", "Bridges at once (beyond: b2bua.connect fails)"),
            p("contact_user", Ty::Str, "b2bua", "User part of ferrosip's Contact in the legs"),
        ])
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        let mut c = lock(&self.cfg);
        let n = |v: &Arg| u64::try_from(v.int()?).map_err(|_| format!("b2bua: {name} must be >= 0"));
        match name {
            "ring_timeout" => c.ring_timeout_ms = n(v)?.max(1000),
            "max_bridges" => c.max_bridges = usize::try_from(n(v)?).unwrap_or(usize::MAX),
            "contact_user" => {
                let u = v.str()?.trim().to_string();
                if u.is_empty() || !u.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b)) {
                    return Err("b2bua: contact_user must be a plain SIP user name".into());
                }
                c.contact_user = u;
            }
            _ => return Err(format!("b2bua: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let cfg = std::mem::take(&mut *lock(&self.cfg));
        let inner = Arc::new(Inner {
            cfg,
            core: Mutex::new(None),
            calls: Calls::default(),
            net: OnceLock::new(),
            dns: OnceLock::new(),
            start: Instant::now(),
            next_id: AtomicU64::new(1),
        });
        let _ = self.inner.set(inner.clone());
        let i = inner.clone();
        reg.rpc.add(
            "b2bua.connect",
            "b2bua.connect <a> <b> [outbound_proxy] [ring_timeout_ms]: call a, then b, and join them; returns the bridge id",
            move |p| {
                let (a, b) = (str_param(p, 0)?, str_param(p, 1)?);
                let proxy = str_param(p, 2).ok();
                let ring = p.get(3).and_then(Value::as_u64);
                i.connect(&a, &b, proxy, ring).map(|id| json!({"id": id}))
            },
        );
        let i = inner.clone();
        reg.rpc.add("b2bua.move", "b2bua.move <id> <a|b> <target>: replace that party with target (the call goes on if target doesn't answer)", move |p| {
            let id = sip_core::rpc::int_param(p, 0).and_then(|n| u64::try_from(n).map_err(|_| "bad bridge id".to_string()))?;
            i.move_party(id, &str_param(p, 1)?, &str_param(p, 2)?).map(|()| json!(0))
        });
        let i = inner.clone();
        reg.rpc.add("b2bua.hangup", "b2bua.hangup <id>: end the bridge (BYE or CANCEL every leg)", move |p| {
            let id = sip_core::rpc::int_param(p, 0).and_then(|n| u64::try_from(n).map_err(|_| "bad bridge id".to_string()))?;
            i.hangup(id).map(|()| json!(0))
        });
        let i = inner.clone();
        reg.rpc.add("b2bua.list", "Bridges in progress: id, state, parties, Call-IDs, times", move |_| Ok(i.list()));
        let i = inner;
        sip_core::stats::gauge("b2bua", "bridges", move || i64::try_from(lock(&i.core).as_ref().map_or(0, |c| c.bridges.len())).unwrap_or(i64::MAX));
        Ok(())
    }

    fn spawn(self: Arc<Self>, net: Arc<dyn Outbound>) -> Result<(), String> {
        let Some(inner) = self.inner.get().cloned() else { return Ok(()) };
        let local = Proto::ALL.into_iter().filter_map(|p| net.advertise(p).map(|a| (p, a))).collect();
        let cfg = UaConfig {
            local,
            contact_user: inner.cfg.contact_user.clone(),
            session_expires: None,
            max_legs: inner.cfg.max_bridges.saturating_mul(3).max(16),
            // The kept party's re-INVITE answer is what the joined party's
            // 200 waits for.
            answer_timeout_ms: 10_000,
            no_answer_timeout_ms: inner.cfg.ring_timeout_ms,
            ..UaConfig::default()
        };
        *lock(&inner.core) = Some(Core { engine: UaEngine::new(cfg), bridges: HashMap::new(), legs: HashMap::new() });
        let _ = inner.net.set(net);
        let weak = Arc::downgrade(&inner);
        let done = move |id, res| {
            if let Some(i) = weak.upgrade() {
                i.resolved(id, res);
            }
        };
        let _ = inner.dns.set(ResolveThread::spawn("b2bua-dns", SystemResolver, done).map_err(|e| format!("cannot start the b2bua-dns thread: {e}"))?);
        std::thread::Builder::new()
            .name("b2bua".into())
            .spawn(move || {
                let mut last_reap = Instant::now();
                loop {
                    std::thread::sleep(Duration::from_millis(10));
                    inner.tick();
                    if last_reap.elapsed() > Duration::from_secs(5) {
                        inner.calls.reap();
                        last_reap = Instant::now();
                    }
                }
            })
            .map_err(|e| format!("cannot start the b2bua thread: {e}"))?;
        Ok(())
    }

    fn claims_requests(&self) -> bool {
        true
    }

    /// An in-dialog request of one of our legs: its Call-ID is ours, it has
    /// a To tag, and no Route (one with a Route is for the proxy, even with
    /// our Call-ID: a leg ferrosip itself routes to a registered phone).
    fn claim_request(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        let Some(i) = self.inner.get() else { return false };
        if i.calls.count.load(Ordering::Relaxed) == 0 || ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return false;
        }
        let ours = ctx.msg.get(HdrKind::CallId).is_some_and(|c| i.calls.knows(c.body))
            && ctx.msg.get(HdrKind::Route).is_none()
            && ctx.msg.get(HdrKind::To).is_some_and(|t| has_tag(t.body));
        if ours {
            i.input(ctx.msg.buf, ctx.src);
        }
        ours
    }

    /// A reply to one of our legs' requests: our Call-ID and only our Via
    /// (a reply with a second Via is one `tm` relays).
    fn on_reply(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        let Some(i) = self.inner.get() else { return false };
        if i.calls.count.load(Ordering::Relaxed) == 0 || ctx.msg.parse_headers(HdrFlags::VIA | HdrFlags::VIA2 | HdrFlags::CALLID).is_err() {
            return false;
        }
        let ours = ctx.msg.via2.is_none() && ctx.msg.get(HdrKind::CallId).is_some_and(|c| i.calls.knows(c.body));
        if ours {
            i.input(ctx.msg.buf, ctx.src);
        }
        ours
    }

    fn shutdown(&self) {
        let Some(inner) = self.inner.get() else { return };
        let ids: Vec<u64> = lock(&inner.core).as_ref().map_or_else(Vec::new, |c| c.bridges.keys().copied().collect());
        for id in &ids {
            let _ = inner.hangup(*id);
        }
        // Give the BYEs a moment to be answered.
        let start = Instant::now();
        while !ids.is_empty() && start.elapsed() < Duration::from_secs(2) && inner.calls.count.load(Ordering::Relaxed) > 0 {
            std::thread::sleep(Duration::from_millis(20));
            if lock(&inner.core).as_ref().is_none_or(|c| c.legs.is_empty()) {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris_and_tags() {
        assert_eq!(sip_uri("a", " <sip:alice@example.com> ").unwrap(), "sip:alice@example.com");
        for bad in ["", "alice", "tel:+1", "sip:a b@c", "sip:a@b>\r\nX: y", "sip:\"x\"@y"] {
            assert!(sip_uri("a", bad).is_err(), "{bad:?}");
        }
        assert!(has_tag(b"<sip:b@x>;tag=abc"));
        assert!(has_tag(b"sip:b@x;TAG=abc"));
        assert!(!has_tag(b"<sip:b@x;tag=uri-param>"));
        assert!(!has_tag(b"<sip:b@x>"));
    }

    #[test]
    fn params() {
        let m = B2bua::default();
        m.set_param("ring_timeout", &Arg::Int(10)).unwrap();
        assert_eq!(lock(&m.cfg).ring_timeout_ms, 1000, "at least a second");
        assert!(m.set_param("contact_user", &Arg::Str("a b".into())).is_err());
        assert!(m.set_param("nope", &Arg::Int(1)).is_err());
    }

    #[test]
    fn call_ids_linger_after_their_leg() {
        let c = Calls::default();
        assert!(!c.knows(b"x"));
        c.add("x");
        assert!(c.knows(b" x "));
        c.ended("x");
        c.reap();
        assert!(c.knows(b"x"), "still recognised for a while");
    }
}
