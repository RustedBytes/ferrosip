//! S-CSCF: `ims_usrloc_scscf` (IMPU records with contacts, the implicit
//! registration set and the subscription), `ims_registrar_scscf`
//! (`save()` with Cx SAR/SAA, `lookup()`, `impu_registered()`,
//! `term_impu_registered()`; Service-Route and P-Associated-URI in the 200)
//! and `ims_auth` (Cx MAR/MAA: `ims_www_challenge` / `ims_proxy_challenge`
//! and `ims_www_authenticate` / `ims_proxy_authenticate` for SIP Digest and
//! Digest-AKAv1-MD5). Reg-event (RFC 3680): `subscribe_to_reg("location")`
//! answers a SUBSCRIBE for `Event: reg` with a full `reginfo+xml` NOTIFY,
//! then sends partial ones (the changed contacts) on every registration
//! change; `can_subscribe_to_reg` checks the
//! subscriber belongs to the implicit registration set. With `db_mode`, the
//! subscriptions are kept in `subscriber_scscf` (Kamailio's table) and
//! loaded at startup, so their NOTIFYs continue (`CSeq`, version).

use crate::subscription::{self, Subscription};
use crate::{b64, cdp, hex, impu_of, md5_hex, rand_bytes};
use sip_core::module::{DynStr, RC_ERR, rc};
use sip_core::schema::{ParamSpec, Ty, Unit, p};
use sip_core::serde_json::json;
use sip_core::sync::lock;
use sip_core::time::unix_secs;
use sip_core::{Arg, Branch, Ctx, Dest, Module, Outbound, Registry, ShardedMap};
use sip_db::DbVal;
use sip_diameter::codes::*;
use sip_diameter::{Avp, DiameterError, Msg, Peers, find};
use sip_parser::uri::{name_addr, parse_contact, split_list};
use sip_parser::{HdrFlags, HdrKind, Method};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
mod registrar;
#[cfg(test)]
use registrar::*;
mod auth;
mod usrloc;

/// Kamailio's `CSCF_RETURN_ERROR`: the Cx request got no answer (the
/// `$avp(maa_return_code)` / `$avp(saa_return_code)` an error leaves).
const CSCF_RETURN_ERROR: i32 = -2;

// --------------------------------------------------------- ims_usrloc_scscf --

#[derive(Clone, Debug)]
pub struct ScContact {
    pub uri: String,
    pub expires_at: u64,
    pub received: Dest,
    pub path: Option<String>,
    pub callid: String,
    pub cseq: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ImpuRecord {
    pub impu: String,
    pub impi: String,
    pub registered: bool,
    pub contacts: Vec<ScContact>,
    pub sub: Subscription,
    /// The User-Data XML `sub` was parsed from (kept for the database).
    pub user_data: String,
}

#[derive(Default)]
pub struct UsrlocScscf {
    /// Primary IMPU → record; every IMPU of the implicit set → primary.
    records: Mutex<std::collections::HashMap<String, ImpuRecord>>,
    /// Held while a record is read, changed and written back (`update`).
    changing: Mutex<()>,
    alias: Mutex<std::collections::HashMap<String, String>>,
    db_url: Mutex<Option<String>>,
    /// 0 memory only; else write-through to `impu` / `contact`.
    db_mode: AtomicU8,
    db: OnceLock<Arc<dyn sip_db::DbConn>>,
}

const IMPU_COLS: &[&str] = &["impu", "impi", "reg_state", "ims_subscription_data"];
const CONTACT_COLS: &[&str] = &["impu", "contact", "received", "path", "expires", "callid", "cseq"];
/// Kamailio's `subscriber_scscf` columns (`usrloc_db.c` `db_insert_subscriber()`).
const SUB_COLS: &[&str] = &[
    "watcher_uri",
    "watcher_contact",
    "presentity_uri",
    "event",
    "expires",
    "version",
    "local_cseq",
    "call_id",
    "from_tag",
    "to_tag",
    "record_route",
    "sockinfo_str",
];
/// `event` of a reg-event subscription (Kamailio's `IMS_EVENT_REG`).
const IMS_EVENT_REG: i64 = 1;

// -------------------------------------------------------- shared S-CSCF bits --

/// Common Cx parameters (`ims_auth` and `ims_registrar_scscf`).
#[derive(Default)]
pub(crate) struct CxCfg {
    dest_realm: Mutex<String>,
    forced_peer: Mutex<Option<String>>,
    server_name: Mutex<String>,
}

impl CxCfg {
    pub(crate) fn set(&self, name: &str, v: &Arg) -> Result<bool, String> {
        match name {
            "cxdx_dest_realm" => *lock(&self.dest_realm) = v.str()?.into(),
            "cxdx_forced_peer" | "cxdx_dest_host" => *lock(&self.forced_peer) = Some(v.str()?.into()),
            "name" | "scscf_name" => *lock(&self.server_name) = v.str()?.into(),
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(crate) fn base(&self, peers: &Peers, cmd: CmdCode) -> Msg {
        let mut m = Msg::request(cmd, APP_CX);
        m.add(Avp::str(SESSION_ID, None, &peers.session_id("cx")))
            .add(Avp::group(
                VENDOR_SPECIFIC_APPLICATION_ID,
                None,
                vec![Avp::u32(VENDOR_ID, None, VENDOR_3GPP.get()), Avp::u32(AUTH_APPLICATION_ID, None, APP_CX.get())],
            ))
            .add(Avp::u32(AUTH_SESSION_STATE, None, 1));
        m
    }

    pub(crate) fn send(&self, peers: &Peers, m: Msg) -> Result<Msg, DiameterError> {
        let realm = lock(&self.dest_realm).clone();
        let realm = if realm.is_empty() { peers.cfg.realm.clone() } else { realm };
        let host = lock(&self.forced_peer).clone();
        peers.request(m, &realm, host.as_deref())
    }

    /// `send` without blocking: `cb` gets the answer (on a Diameter thread).
    pub(crate) fn send_async(&self, peers: &Peers, m: Msg, cb: sip_diameter::AnswerFn) {
        let realm = lock(&self.dest_realm).clone();
        let realm = if realm.is_empty() { peers.cfg.realm.clone() } else { realm };
        let host = lock(&self.forced_peer).clone();
        peers.request_cb(m, &realm, host.as_deref(), cb);
    }
}

/// IMPI and IMPU of a request: Authorization username / To (REGISTER) or From.
pub(crate) fn identities(ctx: &mut Ctx<'_, '_>, hdr: &[u8]) -> Option<(String, String)> {
    ctx.msg.parse_headers(HdrFlags::EOH).ok()?;
    let kind = if ctx.msg.method() == Some(Method::Register) { HdrKind::To } else { HdrKind::From };
    let impu = impu_of(name_addr(ctx.msg.get(kind)?.body).0)?;
    let impi = ctx
        .msg
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(hdr))
        .and_then(|h| creds_field(&String::from_utf8_lossy(h.body), "username"))
        .unwrap_or_else(|| impu.trim_start_matches("sip:").to_string());
    Some((impi, impu))
}

/// A unix time / counter as a DB integer column (saturating; never wraps
/// to a negative value).
fn db_int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn creds_field(s: &str, k: &str) -> Option<String> {
    // ASCII lower-casing keeps byte offsets, so `at` indexes `s` too. A
    // key holds no '=', so "k=" matches cannot overlap.
    let lower = s.to_ascii_lowercase();
    let pat = format!("{k}=");
    for (at, _) in lower.match_indices(&pat) {
        let before = lower.get(..at).and_then(|p| p.bytes().last());
        if matches!(before, None | Some(b' ' | b',' | b'\t')) {
            let v = s.get(at..)?.get(pat.len()..)?.trim_start();
            return Some(match v.strip_prefix('"') {
                Some(q) => q.split('"').next().unwrap_or_default().to_string(),
                None => v.split([',', ' ']).next().unwrap_or_default().to_string(),
            });
        }
    }
    None
}

// ------------------------------------------------------------------ ims_auth --

#[derive(Clone, Debug)]
struct Vector {
    nonce: String,
    aka: bool,
    /// SIP Digest: HA1 from the HSS. AKA: XRES.
    secret: Vec<u8>,
    expires: u64,
}

pub struct ImsAuth {
    cx: CxCfg,
    algorithm: Mutex<String>,
    qop: Mutex<String>,
    vector_timeout: AtomicU64,
    vectors: ShardedMap<String, Vec<Vector>>,
    peers: OnceLock<Arc<Peers>>,
    tm: OnceLock<Arc<mod_txn::Tm>>,
    hub: OnceLock<Arc<sip_core::RouteHub>>,
}

/// The IMPI that last authenticated in this request (`ims_registrar_scscf`).
pub struct AuthedImpi(pub String);

// ------------------------------------------------------- ims_registrar_scscf --

/// What a reg-event NOTIFY reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegChange {
    /// REGISTER: contacts added, refreshed or removed.
    Registered,
    /// Deregistration by the user.
    Unregistered,
    /// The last contact expired.
    Expired,
}

/// A reg-event subscription (we are the notifier).
#[derive(Clone, Debug)]
struct RegSub {
    impu: String,
    callid: String,
    our_tag: String,
    their_tag: String,
    their_uri: String,
    target: String,
    route: Vec<String>,
    dst: Dest,
    expires_at: u64,
    cseq: u32,
    version: u64,
}

pub struct RegistrarScscf {
    regsubs: Mutex<Vec<RegSub>>,
    tm: OnceLock<Arc<mod_txn::Tm>>,
    cx: CxCfg,
    default_expires: AtomicU64,
    min_expires: AtomicU64,
    max_expires: AtomicU64,
    peers: OnceLock<Arc<Peers>>,
    ul: OnceLock<Arc<UsrlocScscf>>,
    net: OnceLock<Arc<dyn Outbound>>,
    hub: OnceLock<Arc<sip_core::RouteHub>>,
}

/// What `save` read from the REGISTER, for when the SAA comes. It holds
/// the changes only: the record may be another one by then (a second phone
/// of the user registering meanwhile).
#[derive(Clone)]
struct SavePlan {
    /// Contacts this REGISTER removes.
    gone: Vec<String>,
    /// Contacts it adds or refreshes.
    add: Vec<ScContact>,
    callid: String,
    cseq: u32,
    kind: u32,
    impi: String,
    impu: String,
    path: Option<String>,
    t: u64,
}

#[cfg(test)]
mod tests;
