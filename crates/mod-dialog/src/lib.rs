//! `dialog` — call (INVITE dialog) tracking, the Kamailio `dialog` module.
//!
//! `dlg_manage()` on an initial INVITE creates a dialog keyed by Call-ID
//! and From tag. Its state follows the replies tm *sends upstream* (the
//! winning ones, including tm's own 408/487 — `Tm::on_reply_out`):
//! 1 unconfirmed → 2 early (1xx with To tag) → 3 confirmed (2xx) → 4
//! confirmed by ACK → 5 deleted (BYE, timeout, or a final ≥ 300 before
//! confirmation). In-dialog requests are matched by the `did` cookie the
//! dialog adds to Record-Route and/or by Call-ID + tags in either
//! direction (`dlg_match_mode`). With `dlg_flag`, an INVITE relayed by tm
//! with that flag set creates the dialog too.
//!
//! * Timeouts: `default_timeout` (43200 s), `dlg_set_timeout(secs)`; on
//!   expiry, with `send_bye=1` or `dlg_set_property("timeout-bye")`, BYE is
//!   sent to both sides through tm's UAC API. Unconfirmed dialogs are
//!   dropped after `early_timeout` (300 s).
//! * Keep-alives: `ka_interval` (0 = off) + `dlg_set_property("ka-src" |
//!   "ka-dst")`: in-dialog OPTIONS; a 408/481 ends the dialog (with BYEs).
//! * Profiles: `profiles_with_value` / `profiles_no_value` ("a;b"),
//!   `set_dlg_profile`, `unset_dlg_profile`, `is_in_profile`,
//!   `get_profile_size(profile[, value], $var)`.
//! * Variables: `$dlg_var(name)` (rw), `$dlg(h_id|h_entry|state|callid|
//!   from_uri|from_tag|to_uri|to_tag|start_ts|timeout|lifetime)`.
//! * Events: `event_route[dialog:start]`, `[dialog:end]`, `[dialog:failed]`.
//! * Persistence: `db_url` + `db_mode=1` keeps confirmed dialogs in the
//!   `dialog` table (loaded at startup).
//! * Per-dialog flags (`dlg_setflag`), `dlg_get`, `$dlg_ctx`, `dlg_refer`
//!   (in-dialog REFER) and `dlg_bridge` (INVITE + REFER + BYE).
//! * RPC: `dlg.list[_ctx]`, `dlg.dlg_list[_ctx]`, `dlg.end_dlg`,
//!   `dlg.terminate_dlg`, `dlg.is_alive`, `dlg.bridge_dlg`,
//!   `dlg.profile_get_size`, `dlg.profile_list`, `dlg.stats_active`,
//!   `dlg.set_state`, `dlg.briefing`.
//! * `dlg_set_timeout_by_profile(profile, [value,] timeout)`.

pub mod dlgs;

use bumpalo::Bump;
use mod_txn::{Tm, UacRequest};
use sip_core::module::DynStr;
use sip_core::pv::{PvSpec, Val};
use sip_core::schema::{ParamSpec, Ty, Unit, p, pr};
use sip_core::serde_json::{Value, json};
use sip_core::sync::{lock, read, write};
use sip_core::time::unix_secs;
use sip_core::{Arg, Ctx, Dest, Module, Outbound, Registry, RouteHub, ShardedMap, fx_hash, want_args};
use sip_parser::uri::{name_addr, param, split_list};
use sip_parser::{HdrFlags, HdrKind, Method, Msg, parse_uri};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
mod db;
mod exports;
mod requests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Unconfirmed = 1,
    Early = 2,
    Confirmed = 3,
    ConfirmedAck = 4,
    Deleted = 5,
}

#[derive(Clone, Debug, Default)]
struct Leg {
    tag: String,
    contact: String,
    cseq: u32,
    /// Where requests to this leg go when no route set (its last source).
    src: Option<Dest>,
    /// Route set towards this leg, nearest hop first.
    route: Vec<String>,
}

#[derive(Debug)]
pub struct Dlg {
    h_entry: u32,
    h_id: u32,
    callid: String,
    from_hdr: String,
    to_hdr: String,
    from_uri: String,
    to_uri: String,
    state: State,
    init_ts: u64,
    start_ts: u64,
    /// Lifetime once confirmed (seconds).
    lifetime: u64,
    timeout_at: u64,
    caller: Leg,
    callee: Leg,
    /// 2xx/1xx sources by To tag (from received replies).
    reply_src: HashMap<String, Dest>,
    /// Highest `CSeq` number the callee answered to the caller's side: above
    /// `caller.cseq` when `uac_auth()` renumbered the caller's requests.
    sent_cseq: u32,
    vars: HashMap<String, String>,
    /// Why it ended (`$dlg(end_reason)`): `caller_bye`, `callee_bye`, timeout,
    /// admin, keepalive, failed.
    end_reason: &'static str,
    end_ts: u64,
    profiles: Vec<(String, Option<String>)>,
    timeout_bye: bool,
    ka_src: bool,
    ka_dst: bool,
    next_ka: u64,
    req_uri: String,
    flags: u64,
    /// Script flags (`dlg_setflag`, 0..31).
    sflags: u32,
    /// `timeout-noreset`: in-dialog requests don't restart the timeout.
    timeout_noreset: bool,
    /// `route[name]` run when the dialog times out (`$dlg_ctx(timeout_route)`).
    timeout_route: Option<String>,
}

type DlgRef = Arc<Mutex<Dlg>>;

/// A confirmed dialog that ended (for acc CDRs).
#[derive(Clone, Debug)]
pub struct DlgEnd {
    pub callid: String,
    pub from_uri: String,
    pub to_uri: String,
    pub from_tag: String,
    pub to_tag: String,
    pub start_ts: u64,
    pub end_ts: u64,
    pub vars: HashMap<String, String>,
}

pub type EndHook = Arc<dyn Fn(&DlgEnd) + Send + Sync>;

/// A dialog state change (`pua_dialoginfo`).
#[derive(Clone, Debug)]
pub struct DlgChange {
    /// "trying" (created), "early", "confirmed" or "terminated".
    pub state: &'static str,
    pub callid: String,
    pub from_uri: String,
    pub to_uri: String,
    pub from_tag: String,
    pub to_tag: String,
    /// The R-URI of the initial INVITE.
    pub req_uri: String,
    /// Message flags of the initial INVITE (publish-control flags).
    pub flags: u64,
}

pub type StateHook = Arc<dyn Fn(&DlgChange) + Send + Sync>;
type Key = (Box<str>, Box<str>);

/// The dialog of the message being processed.
#[derive(Clone)]
struct Current(DlgRef);

/// Kamailio's dialog context: settings made while the message has no
/// dialog yet, applied when one is created (`dlg_flag` at `t_relay`).
#[derive(Default)]
struct DlgCtx {
    /// `$dlg_ctx(on)`: create the dialog when tm relays the INVITE.
    on: bool,
    flags: u32,
    timeout: Option<u64>,
    timeout_route: Option<String>,
    timeout_bye: Option<bool>,
    ka_src: Option<bool>,
    ka_dst: Option<bool>,
    noreset: Option<bool>,
}

/// The `did` Record-Route cookie: Kamailio writes `h_entry` and `h_id` as
/// hex with the least significant digit first.
fn rev_hex(mut n: u32) -> String {
    if n == 0 {
        return "0".into();
    }
    let mut s = String::new();
    while n > 0 {
        s.push(char::from_digit(n & 0xf, 16).unwrap_or('0'));
        n >>= 4;
    }
    s
}

fn parse_rev_hex(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    s.iter().rev().try_fold(0u32, |acc, &c| Some((acc << 4) | (c as char).to_digit(16)?))
}

fn did_value(h_entry: u32, h_id: u32) -> String {
    format!("{}.{}", rev_hex(h_entry), rev_hex(h_id))
}

fn parse_did(v: &[u8]) -> Option<(u32, u32)> {
    let mut parts = v.splitn(2, |&c| c == b'.');
    Some((parse_rev_hex(parts.next()?)?, parse_rev_hex(parts.next()?)?))
}

/// Exactly `N` script arguments (the message of [`want_args`] otherwise).
pub(crate) fn args<const N: usize>(a: &[Arg]) -> Result<&[Arg; N], String> {
    a.try_into().map_err(|_| format!("expected {N} argument(s), got {}", a.len()))
}

/// `dlg_bridge`'s INVITE body when none is given: on hold, no media.
const HOLD_SDP: &str = "v=0\r\no=ferrosip-bridge 0 0 IN IP4 0.0.0.0\r\ns=ferrosip\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
m=audio 9 RTP/AVP 8 0\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

/// Our side of a dialog we started (`dlg_bridge`), learned from the 2xx.
#[derive(Clone, Debug)]
struct UacDlg {
    from: String,
    to: String,
    callid: String,
    contact: String,
    /// Route set: the 2xx's Record-Route, reversed.
    route: Vec<String>,
    /// Outbound proxy, when there is no route set.
    op: Option<Dest>,
}

impl UacDlg {
    fn from_2xx(reply: &[u8], op: Option<Dest>) -> Option<Self> {
        let arena = Bump::new();
        let mut m = Msg::parse(reply, &arena).ok()?;
        let i = info(&mut m)?;
        i.ttag.as_ref()?;
        let mut route = i.rr;
        route.reverse();
        Some(UacDlg { from: i.from_hdr, to: i.to_hdr, callid: i.callid, contact: i.contact?, route, op })
    }

    fn req(&self, method: &str, cseq: u32, extra: &str) -> UacRequest {
        let mut headers = format!("From: {}\r\nTo: {}\r\n", self.from, self.to);
        if !self.route.is_empty() {
            let _ = write!(headers, "Route: {}\r\n", self.route.join(","));
        }
        headers.push_str(extra);
        let dst = match self.route.first() {
            Some(r) => sip_core::pvcore::dest_from_uri(name_addr(r.as_bytes()).0),
            None => self.op,
        };
        UacRequest { method: method.into(), ruri: self.contact.clone(), dst, call_id: Some(self.callid.clone()), cseq, headers, ..Default::default() }
    }
}

/// `<uri>` for a header value.
fn angle(u: &str) -> String {
    let u = u.trim();
    if u.starts_with('<') { u.to_string() } else { format!("<{u}>") }
}

/// What dialog handling needs from a request or reply.
#[derive(Debug)]
struct Info {
    callid: String,
    ftag: String,
    ttag: Option<String>,
    from_hdr: String,
    to_hdr: String,
    from_uri: String,
    to_uri: String,
    cseq: u32,
    cseq_method: Method,
    contact: Option<String>,
    rr: Vec<String>,
}

fn info(m: &mut Msg<'_>) -> Option<Info> {
    m.parse_headers(HdrFlags::EOH).ok()?;
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let from = m.get(HdrKind::From)?;
    let to = m.get(HdrKind::To)?;
    let (furi, fparams) = name_addr(from.body);
    let (turi, tparams) = name_addr(to.body);
    let cseq = m.get(HdrKind::CSeq)?.body;
    let mut cs = cseq.split(u8::is_ascii_whitespace).filter(|x| !x.is_empty());
    let num = std::str::from_utf8(cs.next()?).ok()?.parse().ok()?;
    let meth = Method::from_bytes(cs.next()?);
    let contact = m.get(HdrKind::Contact).and_then(|h| split_list(h.body).first().map(|c| s(name_addr(c).0)));
    let rr = m.headers.iter().filter(|h| h.kind == HdrKind::RecordRoute).flat_map(|h| split_list(h.body)).map(|x| s(x.trim_ascii())).collect();
    Some(Info {
        callid: s(m.get(HdrKind::CallId)?.body),
        ftag: s(param(fparams, b"tag")?),
        ttag: param(tparams, b"tag").map(s),
        from_hdr: s(from.body),
        to_hdr: s(to.body),
        from_uri: s(furi),
        to_uri: s(turi),
        cseq: num,
        cseq_method: meth,
        contact,
        rr,
    })
}

/// How many live dialogs are in a profile.
#[derive(Default)]
struct ProfileCount {
    dialogs: usize,
    by_value: HashMap<String, usize>,
}

pub struct Dialog {
    dlgs: ShardedMap<Key, DlgRef>,
    by_hid: ShardedMap<u32, Key>,
    count: AtomicUsize,
    next_id: AtomicU32,
    default_timeout: AtomicU64,
    early_timeout: AtomicU64,
    send_bye: AtomicBool,
    ka_interval: AtomicU64,
    profiles_val: Mutex<HashSet<String>>,
    profiles_noval: Mutex<HashSet<String>>,
    /// Live dialogs per profile, counted as they join and leave: call
    /// limits ask on every INVITE.
    profile_counts: ShardedMap<String, ProfileCount>,
    /// Serializes a dialog's database writes (by `h_id`), so the row is
    /// from the latest snapshot; the dialog itself stays unlocked.
    db_locks: [Mutex<()>; 16],
    db_url: Mutex<Option<String>>,
    db_mode: AtomicU32,
    db: OnceLock<Arc<dyn sip_db::DbConn>>,
    tm: OnceLock<Arc<Tm>>,
    hub: OnceLock<Arc<RouteHub>>,
    net: OnceLock<Arc<dyn Outbound>>,
    end_hooks: std::sync::RwLock<Vec<EndHook>>,
    state_hooks: std::sync::RwLock<Vec<StateHook>>,
    /// `dlg_flag`: message flag that makes tm's relay create the dialog (-1: none).
    dlg_flag: AtomicI32,
    /// 0: by the `did` cookie only, 1: cookie, then SIP ids, 2: SIP ids only.
    match_mode: AtomicU32,
    /// `timeout_noreset` modparam.
    timeout_noreset: AtomicBool,
    rr_param: Mutex<String>,
    db_update_period: AtomicU64,
    /// `db_mode` 2: dialogs to write and rows to delete at the next flush.
    db_dirty: Mutex<HashMap<u32, DlgRef>>,
    db_gone: Mutex<HashSet<u32>>,
    db_flushed: AtomicU64,
    bridge_controller: Mutex<String>,
    bridge_contact: Mutex<Option<String>>,
}

impl Default for Dialog {
    fn default() -> Self {
        Self {
            dlgs: ShardedMap::new(256),
            by_hid: ShardedMap::new(256),
            count: AtomicUsize::new(0),
            next_id: AtomicU32::new(1),
            default_timeout: AtomicU64::new(43200),
            early_timeout: AtomicU64::new(300),
            send_bye: AtomicBool::new(false),
            ka_interval: AtomicU64::new(0),
            profiles_val: Mutex::new(HashSet::new()),
            profiles_noval: Mutex::new(HashSet::new()),
            profile_counts: ShardedMap::new(16),
            db_locks: Default::default(),
            db_url: Mutex::new(None),
            db_mode: AtomicU32::new(0),
            db: OnceLock::new(),
            tm: OnceLock::new(),
            hub: OnceLock::new(),
            net: OnceLock::new(),
            end_hooks: std::sync::RwLock::default(),
            state_hooks: std::sync::RwLock::default(),
            dlg_flag: AtomicI32::new(-1),
            match_mode: AtomicU32::new(1),
            timeout_noreset: AtomicBool::new(false),
            rr_param: Mutex::new("did".into()),
            db_update_period: AtomicU64::new(60),
            db_dirty: Mutex::new(HashMap::new()),
            db_gone: Mutex::new(HashSet::new()),
            db_flushed: AtomicU64::new(0),
            bridge_controller: Mutex::new("sip:controller@ferrosip.invalid".into()),
            bridge_contact: Mutex::new(None),
        }
    }
}

fn stat(name: &str) -> &'static std::sync::atomic::AtomicI64 {
    sip_core::stats::counter("dialog", name)
}

impl Dialog {
    /// Called whenever a confirmed dialog ends (acc CDRs).
    pub fn on_end(&self, h: EndHook) {
        write(&self.end_hooks).push(h);
    }

    /// End a confirmed call (BYE both ways) by Call-ID — cnxcc, RPC.
    pub fn end_by_callid(&self, callid: &str) -> bool {
        let found = self.all().into_iter().find(|d| {
            let g = lock(d);
            g.callid == callid && g.state >= State::Confirmed && g.state != State::Deleted
        });
        match found {
            Some(d) => {
                self.end(&d, None, true, "admin");
                true
            }
            None => false,
        }
    }

    /// Called on every state change (`pua_dialoginfo`).
    pub fn on_state(&self, h: StateHook) {
        write(&self.state_hooks).push(h);
    }

    fn changed(&self, d: &DlgRef, state: &'static str) {
        if sip_core::events::wants(sip_core::events::topic::DIALOG) {
            let ev = {
                let g = lock(d);
                let ended = state == "terminated";
                sip_core::events::Dialog {
                    state,
                    call_id: g.callid.clone(),
                    from_uri: g.from_uri.clone(),
                    to_uri: g.to_uri.clone(),
                    from_tag: g.caller.tag.clone(),
                    to_tag: g.callee.tag.clone(),
                    request_uri: g.req_uri.clone(),
                    end_reason: if ended { g.end_reason } else { "" },
                    start_unix: g.start_ts,
                    duration_secs: if ended && g.start_ts > 0 { g.end_ts.saturating_sub(g.start_ts) } else { 0 },
                }
            };
            sip_core::events::publish(&sip_core::events::Event::Dialog(ev));
        }
        let hooks = read(&self.state_hooks).clone();
        if hooks.is_empty() {
            return;
        }
        let c = {
            let g = lock(d);
            DlgChange {
                state,
                callid: g.callid.clone(),
                from_uri: g.from_uri.clone(),
                to_uri: g.to_uri.clone(),
                from_tag: g.caller.tag.clone(),
                to_tag: g.callee.tag.clone(),
                req_uri: g.req_uri.clone(),
                flags: g.flags,
            }
        };
        for h in hooks {
            h(&c);
        }
    }

    /// Whether `tag` is the leg this dialog follows: another phone of a fork
    /// may answer too, and its leg isn't this call's (§13.2.2.4: the caller
    /// ends it with a BYE of its own).
    fn is_callee(g: &Dlg, tag: &str) -> bool {
        g.state < State::Confirmed || g.callee.tag.is_empty() || g.callee.tag == tag
    }

    fn lookup(&self, callid: &str, ftag: &str, ttag: Option<&str>) -> Option<DlgRef> {
        let k: Key = (callid.into(), ftag.into());
        if let Some(d) = self.dlgs.get_cloned(&k) {
            let ok = ttag.is_none_or(|t| Self::is_callee(&lock(&d), t));
            return ok.then_some(d);
        }
        let t = ttag?;
        let d = self.dlgs.get_cloned(&(callid.into(), t.into()))?;
        // From the callee: its From tag must be the callee's tag.
        let ok = {
            let g = lock(&d);
            g.callee.tag.is_empty() || g.callee.tag == ftag
        };
        ok.then_some(d)
    }

    fn by_id(&self, h_id: u32) -> Option<DlgRef> {
        let k = self.by_hid.get_cloned(&h_id)?;
        self.dlgs.get_cloned(&k)
    }

    fn all(&self) -> Vec<DlgRef> {
        let mut v = Vec::new();
        self.dlgs.for_each_mut(|_, d| v.push(d.clone()));
        v
    }

    fn create(&self, ctx: &mut Ctx<'_, '_>) -> i32 {
        if ctx.msg.method() != Some(Method::Invite) {
            return if ctx.ext::<Current>().is_some() { 1 } else { -1 };
        }
        let Some(i) = info(ctx.msg) else { return -1 };
        if i.ttag.is_some() {
            return if ctx.ext::<Current>().is_some() { 1 } else { -1 };
        }
        let key: Key = (i.callid.as_str().into(), i.ftag.as_str().into());
        if let Some(d) = self.dlgs.get_cloned(&key) {
            ctx.ext.push(Box::new(Current(d)));
            return 1;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let h_entry = (fx_hash(i.callid.as_bytes()) & 0xfff) as u32;
        let dc = ctx.ext::<DlgCtx>();
        let d = Arc::new(Mutex::new(Dlg {
            h_entry,
            h_id: id,
            callid: i.callid,
            from_hdr: i.from_hdr,
            to_hdr: i.to_hdr,
            from_uri: i.from_uri,
            to_uri: i.to_uri,
            state: State::Unconfirmed,
            init_ts: unix_secs(),
            start_ts: 0,
            lifetime: dc.and_then(|c| c.timeout).unwrap_or_else(|| self.default_timeout.load(Ordering::Relaxed)),
            timeout_at: 0,
            caller: Leg { tag: i.ftag, contact: i.contact.unwrap_or_default(), cseq: i.cseq, src: Some(ctx.src), route: i.rr },
            callee: Leg::default(),
            reply_src: HashMap::new(),
            sent_cseq: 0,
            vars: HashMap::new(),
            end_reason: "",
            end_ts: 0,
            profiles: Vec::new(),
            timeout_bye: dc.and_then(|c| c.timeout_bye).unwrap_or(false),
            ka_src: dc.and_then(|c| c.ka_src).unwrap_or(false),
            ka_dst: dc.and_then(|c| c.ka_dst).unwrap_or(false),
            next_ka: 0,
            req_uri: String::from_utf8_lossy(ctx.ruri()).into_owned(),
            flags: ctx.ext::<sip_core::TxnVars>().map_or(0, |t| t.flags),
            sflags: dc.map_or(0, |c| c.flags),
            timeout_noreset: dc.and_then(|c| c.noreset).unwrap_or(false),
            timeout_route: dc.and_then(|c| c.timeout_route.clone()),
        }));
        if self.dlgs.insert_if_absent(key.clone(), d.clone()) {
            self.by_hid.insert(id, key);
            // The Record-Route cookie in-dialog requests are matched by.
            if self.match_mode.load(Ordering::Relaxed) != 2 {
                let p = format!("{}={}", lock(&self.rr_param), did_value(h_entry, id));
                sip_core::rr::add_params(ctx, vec![p]);
            }
            self.count.fetch_add(1, Ordering::Relaxed);
            sip_core::stats::inc(stat("processed_dialogs"));
            self.changed(&d, "trying");
            ctx.ext.push(Box::new(Current(d)));
        } else if let Some(d) = self.dlgs.get_cloned(&key) {
            ctx.ext.push(Box::new(Current(d)));
        }
        1
    }

    fn remove(&self, d: &DlgRef) {
        let (key, id) = {
            let g = lock(d);
            ((Box::<str>::from(g.callid.as_str()), Box::<str>::from(g.caller.tag.as_str())), g.h_id)
        };
        if self.dlgs.remove_if(&key, |x| Arc::ptr_eq(x, d)).is_some() {
            self.by_hid.remove(&id);
            self.count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn event(&self, name: &str, d: &DlgRef, msg: Option<&[u8]>) {
        let (Some(hub), Some(net)) = (self.hub.get(), self.net.get()) else { return };
        if hub.has_event(name) {
            let d = d.clone();
            hub.run_event_with(name, &**net, msg, move |c| c.ext.push(Box::new(Current(d))));
        }
    }

    /// End a dialog (BYE seen, timeout, `dlg.end_dlg`, keep-alive failure).
    fn end(&self, d: &DlgRef, msg: Option<&[u8]>, bye: bool, reason: &'static str) {
        let info = {
            let mut g = lock(d);
            if g.state == State::Deleted {
                return;
            }
            let confirmed = g.state >= State::Confirmed;
            self.leave_profiles(&g);
            g.state = State::Deleted;
            g.end_reason = reason;
            g.end_ts = unix_secs();
            confirmed.then(|| DlgEnd {
                callid: g.callid.clone(),
                from_uri: g.from_uri.clone(),
                to_uri: g.to_uri.clone(),
                from_tag: g.caller.tag.clone(),
                to_tag: g.callee.tag.clone(),
                start_ts: g.start_ts,
                end_ts: unix_secs(),
                vars: g.vars.clone(),
            })
        };
        self.changed(d, "terminated");
        if let Some(info) = info {
            let hooks = read(&self.end_hooks).clone();
            for h in hooks {
                h(&info);
            }
        }
        if bye {
            self.send_bye(d, true, true);
        }
        self.remove(d);
        self.db_delete(d);
        self.event("dialog:end", d, msg);
    }

    fn fail(&self, d: &DlgRef, msg: Option<&[u8]>) {
        {
            let mut g = lock(d);
            if g.state >= State::Confirmed {
                return;
            }
            self.leave_profiles(&g);
            g.state = State::Deleted;
            g.end_reason = "failed";
            g.end_ts = unix_secs();
        }
        self.remove(d);
        sip_core::stats::inc(stat("failed_dialogs"));
        self.changed(d, "terminated");
        self.event("dialog:failed", d, msg);
    }

    /// Is this Record-Route / Route entry one of ours?
    fn ours(&self, rr: &str) -> bool {
        let Some(net) = self.net.get() else { return false };
        let uri = name_addr(rr.as_bytes()).0;
        parse_uri(uri).is_some_and(|u| sip_core::net::is_myself(&**net, &String::from_utf8_lossy(u.host)))
    }

    /// An INVITE with a dialog answered statelessly (`sl_send_reply(404)`
    /// after `dlg_manage()`): no transaction will report the final reply,
    /// so a failure ends the dialog here. Kamailio creates no dialog in
    /// that case; without this it lingered until `early_timeout`.
    fn on_ctx_send(&self, ctx: &Ctx<'_, '_>) {
        let Some(Current(d)) = ctx.ext::<Current>() else { return };
        if ctx.msg.method() != Some(Method::Invite) {
            return;
        }
        let out: &[u8] = ctx.out;
        let code = out.strip_prefix(b"SIP/2.0 ").and_then(|r| std::str::from_utf8(r.get(..3)?).ok()?.parse::<u16>().ok());
        if code.is_some_and(|c| c >= 300) {
            self.fail(d, Some(out));
        }
    }

    /// A reply tm sent upstream.
    fn on_reply_out(&self, reply: &[u8]) {
        if self.count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let arena = Bump::new();
        let Ok(mut m) = Msg::parse(reply, &arena) else { return };
        let Some(code) = m.status() else { return };
        let Some(i) = info(&mut m) else { return };
        if i.cseq_method != Method::Invite {
            return;
        }
        let Some(d) = self.dlgs.get_cloned(&(i.callid.as_str().into(), i.ftag.as_str().into())) else { return };
        match code {
            100..=199 => {
                let early = {
                    let mut g = lock(&d);
                    let e = g.state == State::Unconfirmed && i.ttag.is_some();
                    if e {
                        g.state = State::Early;
                        g.callee.tag = i.ttag.clone().unwrap_or_default();
                    }
                    e
                };
                if early {
                    self.changed(&d, "early");
                }
            }
            200..=299 => {
                let Some(ttag) = i.ttag else { return };
                {
                    let mut g = lock(&d);
                    if g.state >= State::Confirmed {
                        return; // retransmission or a second forked 2xx
                    }
                    // Route set towards the callee: Record-Route entries
                    // added downstream of us (above ours), nearest first.
                    let mut route: Vec<String> = i.rr.iter().take_while(|r| !self.ours(r)).cloned().collect();
                    route.reverse();
                    let src = g.reply_src.get(&ttag).copied();
                    g.callee = Leg { tag: ttag, contact: i.contact.unwrap_or_default(), cseq: 0, src, route };
                    g.state = State::Confirmed;
                    g.start_ts = unix_secs();
                    g.timeout_at = g.start_ts.saturating_add(g.lifetime);
                    g.reply_src.clear();
                }
                self.db_write(&d);
                self.changed(&d, "confirmed");
                self.event("dialog:start", &d, Some(reply));
            }
            _ => self.fail(&d, Some(reply)),
        }
    }

    /// tm got a request (`t_relay`, `t_newtran`): an initial INVITE with
    /// `dlg_flag` set (or `$dlg_ctx(on)`) gets its dialog now.
    fn on_relay(&self, ctx: &mut Ctx<'_, '_>) {
        if ctx.msg.method() != Some(Method::Invite) || ctx.ext::<Current>().is_some() {
            return;
        }
        let flag = self.dlg_flag.load(Ordering::Relaxed);
        let flagged = flag >= 0 && ctx.ext::<sip_core::TxnVars>().is_some_and(|t| t.flags & (1u64 << flag) != 0);
        if flagged || ctx.ext::<DlgCtx>().is_some_and(|c| c.on) {
            self.create(ctx);
        }
    }

    /// `(h_entry, h_id)` from the `did` parameter of one of our Route entries.
    fn did_of(&self, m: &Msg<'_>) -> Option<(u32, u32)> {
        let name = lock(&self.rr_param).clone();
        m.headers.iter().filter(|h| h.kind == HdrKind::Route).flat_map(|h| split_list(h.body)).find_map(|r| {
            let r = r.trim_ascii();
            let u = parse_uri(name_addr(r).0)?;
            let v = u.param(name.as_bytes())?;
            if self.net.get().is_some() && !self.ours(&String::from_utf8_lossy(r)) {
                return None;
            }
            parse_did(v)
        })
    }

    /// The dialog of an in-dialog request, by `dlg_match_mode`.
    fn match_request(&self, m: &Msg<'_>, i: &Info, ttag: &str) -> Option<DlgRef> {
        let mode = self.match_mode.load(Ordering::Relaxed);
        if mode != 2
            && let Some((e, id)) = self.did_of(m)
        {
            let d = self.by_id(id).filter(|d| {
                let g = lock(d);
                g.h_entry == e && g.callid == i.callid && ((g.caller.tag == i.ftag && Self::is_callee(&g, ttag)) || g.callee.tag == i.ftag)
            });
            if d.is_some() {
                return d;
            }
        }
        if mode == 0 {
            return None;
        }
        self.lookup(&i.callid, &i.ftag, Some(ttag))
    }

    /// Requests: in-dialog matching (ACK confirms, BYE ends).
    fn on_request(&self, ctx: &mut Ctx<'_, '_>) {
        if self.count.load(Ordering::Relaxed) == 0 {
            return;
        }
        let Some(i) = info(ctx.msg) else { return };
        let Some(ttag) = i.ttag.as_deref() else { return };
        let Some(d) = self.match_request(ctx.msg, &i, ttag) else { return };
        ctx.ext.push(Box::new(Current(d.clone())));
        let method = ctx.msg.method().unwrap_or(Method::Other);
        let from_caller = lock(&d).caller.tag == i.ftag;
        {
            let mut g = lock(&d);
            let leg = if from_caller { &mut g.caller } else { &mut g.callee };
            if method != Method::Ack && method != Method::Cancel {
                leg.cseq = leg.cseq.max(i.cseq);
            }
            if from_caller
                && let Some(c) = &i.contact
                && method == Method::Invite
            {
                g.caller.contact.clone_from(c);
            }
            // In-dialog requests restart the timeout with the dialog's
            // lifetime (Kamailio's dlg_onroute()), except with the
            // timeout-noreset property or modparam; the ACK that confirms
            // the call always does.
            if g.state >= State::Confirmed && g.state != State::Deleted && !matches!(method, Method::Bye | Method::Cancel) {
                let confirming = method == Method::Ack && g.state == State::Confirmed;
                if confirming || !(g.timeout_noreset || self.timeout_noreset.load(Ordering::Relaxed)) {
                    g.timeout_at = unix_secs().saturating_add(g.lifetime);
                }
            }
            if method == Method::Ack && g.state == State::Confirmed {
                g.state = State::ConfirmedAck;
            }
        }
        if method == Method::Bye {
            let raw = ctx.msg.buf.to_vec();
            self.end(&d, Some(&raw), false, if from_caller { "caller_bye" } else { "callee_bye" });
        }
    }

    fn tick(self: &Arc<Self>) {
        let t = unix_secs();
        let early = self.early_timeout.load(Ordering::Relaxed);
        let ka = self.ka_interval.load(Ordering::Relaxed);
        let send_bye = self.send_bye.load(Ordering::Relaxed);
        for d in self.all() {
            let (state, timed_out, stale, bye, ka_due) = {
                let mut g = lock(&d);
                let due = ka > 0 && (g.ka_src || g.ka_dst) && g.state >= State::Confirmed && t >= g.next_ka;
                if due {
                    g.next_ka = t.saturating_add(ka);
                }
                (
                    g.state,
                    g.state >= State::Confirmed && g.timeout_at <= t,
                    g.state < State::Confirmed && g.init_ts.saturating_add(early) <= t,
                    send_bye || g.timeout_bye,
                    due,
                )
            };
            if state == State::Deleted {
                continue;
            }
            if timed_out {
                sip_core::stats::inc(stat("expired_dialogs"));
                let route = lock(&d).timeout_route.clone();
                if let (Some(r), Some(hub), Some(net)) = (route, self.hub.get(), self.net.get()) {
                    let dd = d.clone();
                    hub.run_route_with(&r, &**net, None, move |c| c.ext.push(Box::new(Current(dd))));
                }
                self.end(&d, None, bye, "timeout");
            } else if stale {
                self.fail(&d, None);
            } else if ka_due {
                self.keepalive(&d);
            }
        }
        let period = self.db_update_period.load(Ordering::Relaxed).max(1);
        if self.db_mode.load(Ordering::Relaxed) == 2 && self.db_flushed.load(Ordering::Relaxed).saturating_add(period) <= t {
            self.db_flushed.store(t, Ordering::Relaxed);
            self.db_flush();
        }
    }

    // ---------------------------------------------------------------- db --

    fn db_delete(&self, d: &DlgRef) {
        let Some(db) = self.db.get() else { return };
        let id = lock(d).h_id;
        match self.db_mode.load(Ordering::Relaxed) {
            1 => drop(db.delete("dialog", &[("hash_id", sip_db::DbVal::Int(i64::from(id)))])),
            2 => {
                lock(&self.db_dirty).remove(&id);
                lock(&self.db_gone).insert(id);
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------- profiles --

    fn profile_size(&self, p: &str, v: Option<&str>) -> usize {
        self.profile_counts.with(p, |c| v.map_or(c.dialogs, |v| c.by_value.get(v).copied().unwrap_or(0))).unwrap_or(0)
    }

    /// Counts a dialog's entry in profile `p`; `alone`: its only one there.
    fn count_profile(&self, p: &str, v: Option<&str>, alone: bool, join: bool) {
        let step = |n: &mut usize| *n = if join { n.saturating_add(1) } else { n.saturating_sub(1) };
        self.profile_counts.alter(p.to_string(), |c| {
            let mut c = c.unwrap_or_default();
            if alone {
                step(&mut c.dialogs);
            }
            if let Some(v) = v {
                let n = c.by_value.entry(v.to_string()).or_default();
                step(n);
                if *n == 0 {
                    c.by_value.remove(v);
                }
            }
            ((c.dialogs > 0 || !c.by_value.is_empty()).then_some(c), ())
        });
    }

    /// `set_dlg_profile`.
    fn join_profile(&self, g: &mut Dlg, p: &str, v: Option<String>) {
        if g.profiles.iter().any(|(n, x)| n == p && *x == v) {
            return;
        }
        if g.state != State::Deleted {
            self.count_profile(p, v.as_deref(), !g.profiles.iter().any(|(n, _)| n == p), true);
        }
        g.profiles.push((p.to_string(), v));
    }

    /// `unset_dlg_profile`: value `v`, or all. Whether it was in it.
    fn quit_profile(&self, g: &mut Dlg, p: &str, v: Option<&str>) -> bool {
        let before = g.profiles.len();
        while let Some(i) = g.profiles.iter().position(|(n, x)| n == p && (v.is_none() || x.as_deref() == v)) {
            let (_, x) = g.profiles.remove(i);
            if g.state != State::Deleted {
                self.count_profile(p, x.as_deref(), !g.profiles.iter().any(|(n, _)| n == p), false);
            }
        }
        g.profiles.len() < before
    }

    /// The dialog ends: it no longer counts (its list stays readable).
    /// Call it before the state becomes `Deleted`, under the same lock.
    fn leave_profiles(&self, g: &Dlg) {
        for (i, (p, v)) in g.profiles.iter().enumerate() {
            let alone = !g.profiles.iter().take(i).any(|(n, _)| n == p);
            self.count_profile(p, v.as_deref(), alone, false);
        }
    }

    /// The dialogs of profile `p` (with value `v`) in state early or later
    /// get `secs` as their timeout.
    fn set_timeout_by_profile(&self, p: &str, v: Option<&str>, secs: u64) -> usize {
        let mut n = 0usize;
        for d in self.all() {
            let hit = {
                let g = lock(&d);
                g.state >= State::Early
                    && g.state != State::Deleted
                    && g.profiles.iter().any(|(name, x)| name == p && v.is_none_or(|v| x.as_deref() == Some(v)))
            };
            if hit {
                Dialog::set_lifetime(&d, secs);
                self.db_write(&d);
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// RPC `dlg.set_state` (Kamailio dialog.c `rpc_dlg_set_state())`: force
    /// the state of a dialog. Meant for 4 (confirmed) → 5 (deleted), which
    /// drops the dialog quietly: no BYE, no `dialog:end`, no CDR, as in
    /// Kamailio, where only the cleanup timer frees it.
    fn force_state(&self, d: &DlgRef, state: State) -> State {
        let old = {
            let mut g = lock(d);
            let old = g.state;
            if state == State::Deleted && old != State::Deleted {
                self.leave_profiles(&g);
            }
            g.state = state;
            if state == State::Deleted {
                g.end_reason = "admin";
                // Kamailio sets both to now for a confirmed dialog.
                if old == State::ConfirmedAck {
                    g.init_ts = unix_secs();
                }
                g.end_ts = unix_secs();
            } else if state >= State::Confirmed && g.timeout_at == 0 {
                // Never confirmed before: its lifetime starts now (else
                // the timer would end it at once).
                g.start_ts = unix_secs();
                g.timeout_at = unix_secs().saturating_add(g.lifetime);
            }
            old
        };
        if state == State::Deleted {
            self.remove(d);
            self.db_delete(d);
        } else {
            self.db_write(d);
        }
        sip_core::log::log(
            sip_core::log::L_NOTICE,
            &format!("dialog callid '{}' - state change forced - old: {} - new: {}", lock(d).callid, old as u8, state as u8),
        );
        old
    }

    /// RPC `dlg.briefing [fmt]` (Kamailio dialog.c `rpc_dlg_briefing())`: per
    /// dialog `h_entry`, `h_id` and the fields `fmt` names (default "ftcFT"):
    /// f `from_uri`, t `to_uri`, c call-id, F `from_tag`, T `to_tag`, I `init_ts`,
    /// S `start_ts`, E `end_ts`, s state.
    fn briefing(&self, fmt: &str) -> Value {
        let mut out = Vec::new();
        for d in self.all() {
            let g = lock(&d);
            let mut o = sip_core::serde_json::Map::new();
            o.insert("h_entry".into(), json!(g.h_entry));
            o.insert("h_id".into(), json!(g.h_id));
            for c in fmt.chars() {
                let (k, v) = match c {
                    'f' => ("from_uri", json!(g.from_uri)),
                    't' => ("to_uri", json!(g.to_uri)),
                    'c' => ("call-id", json!(g.callid)),
                    'F' => ("from_tag", json!(g.caller.tag)),
                    'T' => ("to_tag", json!(g.callee.tag)),
                    'I' => ("init_ts", json!(g.init_ts)),
                    'S' => ("start_ts", json!(g.start_ts)),
                    'E' => ("end_ts", json!(g.end_ts)),
                    's' => ("state", json!(g.state as u8)),
                    _ => continue,
                };
                o.insert(k.into(), v);
            }
            out.push(Value::Object(o));
        }
        Value::Array(out)
    }

    fn check_profile(&self, p: &str, has_value: bool) -> Result<(), String> {
        let with = lock(&self.profiles_val).contains(p);
        let without = lock(&self.profiles_noval).contains(p);
        match (with, without) {
            (false, false) => Err(format!("dialog: no profile {p:?} (profiles_with_value / profiles_no_value)")),
            (true, _) if !has_value => Err(format!("dialog: profile {p:?} needs a value")),
            (false, true) if has_value => Err(format!("dialog: profile {p:?} takes no value")),
            _ => Ok(()),
        }
    }

    fn json(d: &DlgRef) -> Value {
        Self::json_with(d, false)
    }

    /// `dlg.list` entry; `ctx` adds the settings (`dlg.list_ctx`).
    fn json_with(d: &DlgRef, ctx: bool) -> Value {
        let g = lock(d);
        let mut v = json!({"h_entry": g.h_entry, "h_id": g.h_id, "call-id": g.callid, "from_uri": g.from_uri, "from_tag": g.caller.tag,
            "to_uri": g.to_uri, "to_tag": g.callee.tag, "state": g.state as u8, "start_ts": g.start_ts, "timeout": g.timeout_at,
            "caller_contact": g.caller.contact, "callee_contact": g.callee.contact,
            "variables": g.vars, "profiles": g.profiles.iter().map(|(p, v)| json!({p.clone(): v})).collect::<Vec<_>>()});
        if ctx && let Some(o) = v.as_object_mut() {
            o.insert(
                "context".into(),
                json!({"sflags": g.sflags, "lifetime": g.lifetime, "timeout_bye": g.timeout_bye, "ka_src": g.ka_src,
                "ka_dst": g.ka_dst, "timeout_noreset": g.timeout_noreset, "timeout_route": g.timeout_route}),
            );
        }
        v
    }

    /// Dialogs with this Call-ID (and From tag).
    fn by_callid(&self, callid: &str, ftag: Option<&str>) -> Vec<DlgRef> {
        self.all()
            .into_iter()
            .filter(|d| {
                let g = lock(d);
                g.callid == callid && ftag.is_none_or(|t| g.caller.tag == t)
            })
            .collect()
    }

    /// `dlg_get(callid, ftag, ttag)`: the dialog with these ids, in either
    /// direction.
    fn get(&self, callid: &str, ftag: &str, ttag: &str) -> Option<DlgRef> {
        let ok = |d: &DlgRef, f: &str, t: &str| {
            let g = lock(d);
            g.caller.tag == f && g.callee.tag == t && g.state != State::Deleted
        };
        if let Some(d) = self.dlgs.get_cloned(&(callid.into(), ftag.into()))
            && ok(&d, ftag, ttag)
        {
            return Some(d);
        }
        self.dlgs.get_cloned(&(callid.into(), ttag.into())).filter(|d| ok(d, ttag, ftag))
    }

    /// Lifetime of an existing dialog (`dlg_set_timeout`, `$dlg_ctx(timeout)`):
    /// restarted now when confirmed, and later in-dialog requests restart
    /// it with this lifetime (Kamailio's `update_dlg_timeout()`).
    fn set_lifetime(d: &DlgRef, secs: u64) {
        let mut g = lock(d);
        g.lifetime = secs.max(1);
        if g.state >= State::Confirmed {
            g.timeout_at = unix_secs().saturating_add(g.lifetime);
        }
    }
}

/// A unix time or duration as a script / DB integer (saturating).
fn int_of(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn strip_tag(h: &str) -> String {
    match h.split_once(";tag=") {
        Some((head, tag)) => match tag.split_once(';') {
            Some((_, params)) => format!("{head};{params}"),
            None => head.to_string(),
        },
        None => h.to_string(),
    }
}

/// The module instance, for finding the dialog of a request rebuilt by tm
/// (failure route, the code after `await`), which `dlg_manage` never saw.
static INSTANCE: OnceLock<std::sync::Weak<Dialog>> = OnceLock::new();

fn current(ctx: &mut Ctx<'_, '_>) -> Option<DlgRef> {
    if let Some(c) = ctx.ext::<Current>() {
        return Some(c.0.clone());
    }
    // Kamailio finds the dialog through the transaction there; the initial
    // INVITE's Call-ID and From tag name it just as well.
    ctx.ext::<sip_core::module::FakedMsg>()?;
    if ctx.msg.method() != Some(Method::Invite) {
        return None;
    }
    let me = INSTANCE.get()?.upgrade()?;
    let i = info(ctx.msg)?;
    let d = me.dlgs.get_cloned(&(i.callid.as_str().into(), i.ftag.as_str().into()))?;
    ctx.ext.push(Box::new(Current(d.clone())));
    Some(d)
}

type ProfileArgs = (String, Option<DynStr>);

#[cfg(test)]
mod tests;
