//! auth — SIP digest authentication (RFC 2617, RFC 3261 §22, RFC 8760
//! SHA-256), the equivalent of Kamailio's `auth` + `auth_db` modules with a
//! users file instead of a database table.
//!
//! Script functions (Kamailio names and return codes):
//! * `www_authorize(realm, table)` / `proxy_authorize(realm, table)` — check
//!   the `Authorization` / `Proxy-Authorization` credentials.
//! * `auth_check(realm, table, flags)` — www for REGISTER, proxy otherwise;
//!   flags & 1 also requires the To (REGISTER) / From user to be the
//!   authenticated user (else -8).
//! * `www_challenge(realm, flags)` / `proxy_challenge(realm, flags)` /
//!   `auth_challenge(realm, flags)` — reply 401/407 with a fresh nonce
//!   (flags & 1: offer `qop=auth`, & 2: `qop=auth-int`); `stale=true` when the last check found
//!   an expired/replayed nonce.
//! * `consume_credentials()` — remove the used credentials header before relaying.
//! * `has_credentials(realm)` — the request has credentials for the realm.
//! * `pv_www_authenticate(realm, passwd, flags[, method])` /
//!   `pv_proxy_authenticate(realm, passwd, flags)`, also named
//!   `pv_*_authorize` — check against a password (or HA1, flags & 1) from
//!   the script; `pv_*_authorize(realm)` with one argument takes the user
//!   and password from the `username_spec` / `password_spec` variables.
//! * `auth_get_www_authenticate(realm, flags, pvdest)` — a WWW-Authenticate
//!   challenge into a variable.
//! * `pv_auth_check(realm, passwd, flags, checks)` — pv_*_authenticate on
//!   Authorization (REGISTER) or Proxy-Authorization; checks & 1: the user
//!   must be the From user (To for REGISTER / PUBLISH), else -8.
//! * `auth_algorithm(alg)` — the challenge / default algorithm from now on
//!   (MD5, SHA-256, SHA-512, SHA-512-256).
//!
//! Return codes (Kamailio's): 1 ok, -1 error (malformed, wrong URI, bad
//! nonce), -2 wrong password, -3 unknown user, -4 stale nonce, -5 no
//! credentials, -6 nonce reused (`one_time_nonce`), -8 user mismatch. `realm` may be a literal or `$td` / `$fd` / `$rd` (To / From
//! / R-URI domain).
//!
//! Nonces are stateless (Kamailio style): hex(expiry ms ‖ index ‖ HMAC-SHA256
//! (secret, expiry ‖ index ‖ realm)[..16]), so any worker can verify any nonce.
//! With `qop`, the nonce-count is tracked per nonce index in a shared array
//! of atomics (Kamailio `nc_enabled`): a repeated or lower `nc` is a replay
//! and is answered as stale.
//!
//! Parameters: `users_file`, `nonce_expire` (300 s), `algorithm` ("MD5";
//! e.g. "SHA-256,MD5" offers both; also `SHA-512`, `SHA-512-256`, and
//! each as `-sess`), `use_domain`,
//! `secret` (random), `qop`, `nonce_count`, `one_time_nonce`,
//! `realm_prefix`, `add_authinfo_hdr`, `username_spec`, `password_spec`,
//! `calculate_ha1`.
//! Users file lines: `user password`, `user md5:<HA1 hex>`, `user sha256:<HA1 hex>`.
//!
//! Credentials come from `users_file`, or from a database table when the
//! `auth_db` module is loaded (Kamailio's `auth_db`): the `table` argument
//! of `www_authorize(realm, table)` & co. names the table (`subscriber`),
//! read through sip-db (`db_url` = `text:///dir` or `sqlite:///file`).
//! `auth_db` parameters: `db_url`, `calculate_ha1` (0: use the `ha1` column;
//! 1: compute it from `password`), `use_domain` (match `domain` = realm),
//! `user_column`, `domain_column`, `password_column`, `load_credentials`
//! (`"rpid;email"`: columns copied into `$avp(name)` after a successful check).

use md5::{Digest as _, Md5};
use ring::digest::{SHA256, SHA512, SHA512_256, digest};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use sip_core::module::{DynInt, DynStr, ReplyExtra};
use sip_core::pv::{PvRef, Val, parse_pv};
use sip_core::schema::{ParamSpec, Ty, Unit, p};
use sip_core::sig::{FnSig, Param};
use sip_core::sync::{lock, read, write};
use sip_core::time::unix_ms;
use sip_core::{Arg, Ctx, Module, Registry, want_args};
use sip_parser::uri::name_addr;
use sip_parser::util::trim;
use sip_parser::{HdrFlags, HdrKind, Method, parse_uri};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
mod ephemeral;
#[cfg(test)]
use ephemeral::*;
mod auth_db;
mod digest;
mod exports;
use digest::*;

// Kamailio's auth API codes (`auth_cfg_result_t`).
pub const OK: i32 = 1;
pub const ERROR: i32 = -1;
pub const INVALID_PASSWORD: i32 = -2;
pub const USER_UNKNOWN: i32 = -3;
pub const STALE_NONCE: i32 = -4;
pub const NO_CREDENTIALS: i32 = -5;
pub const NONCE_REUSED: i32 = -6;
pub const USER_MISMATCH: i32 = -8;

/// Nonce-count slots (indices wrap; an evicted slot makes its nonce stale).
const NC_POOL: usize = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Alg {
    Md5,
    Sha256,
    Sha512,
    Sha512_256,
}

/// A digest algorithm (RFC 7616 §3.3): the hash, and whether it is the
/// `-sess` variant, whose HA1 is H(H(user:realm:password):nonce:cnonce).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DigestAlg {
    pub hash: Alg,
    pub sess: bool,
}

#[derive(Clone, Debug)]
enum Secret {
    Password(String),
    Ha1(Alg, String),
}

/// A stored password or HA1. None when there is nothing to check against:
/// with an empty one (a NULL column) anybody could compute the response.
fn stored_secret(v: String, password: bool) -> Option<Secret> {
    if password {
        return (!v.is_empty()).then_some(Secret::Password(v));
    }
    let v = v.trim().to_ascii_lowercase();
    let alg = Alg::of_ha1(&v);
    (v.len() == alg.hex_len() && unhex(v.as_bytes()).is_some()).then_some(Secret::Ha1(alg, v))
}

/// The realm: a literal or a template (`$td`, `$fd`, `$rd`, …), evaluated
/// per request (domains lower-cased so challenge and check always agree).
type Realm = DynStr;

/// Exactly `N` arguments, as an array to destructure.
fn fixed_args<const N: usize>(a: &[Arg]) -> Result<&[Arg; N], String> {
    a.try_into().map_err(|_| format!("expected {N} argument(s), got {}", a.len()))
}

fn realm_spec(a: &Arg) -> Result<Realm, String> {
    a.dyn_str()
}

/// `pv_www_authenticate(realm, passwd, flags[, method])` arguments.
struct PvAuthArgs {
    realm: Realm,
    passwd: Realm,
    flags: sip_core::module::DynInt,
    method: Option<Realm>,
}

/// `pv_auth_check(realm, passwd, flags, checks)` arguments.
struct PvCheckArgs {
    realm: Realm,
    passwd: Realm,
    flags: DynInt,
    checks: DynInt,
}

/// Per-message auth state for challenge/consume after authorize.
#[derive(Default)]
struct AuthState {
    stale: bool,
    /// (offset, len) of the credentials header that was checked.
    used: Option<(usize, usize)>,
    /// (nonce index, nc) already accepted for this request: checking the
    /// same credentials again (another auth.check) isn't a replay.
    nc_ok: Option<(u32, u32)>,
    /// Authentication-Info was added to the reply (`add_authinfo_hdr`).
    authinfo: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Www,
    Proxy,
}

impl Kind {
    fn header(self) -> &'static [u8] {
        match self {
            Kind::Www => b"Authorization",
            Kind::Proxy => b"Proxy-Authorization",
        }
    }
}

/// Finds the secret of (user, realm).
type SecretLookup<'a> = dyn Fn(&mut Ctx<'_, '_>, &str, &[u8]) -> Result<Option<Found>, ()> + 'a;

/// A user's secret plus extra columns to load as AVPs.
type Found = (Secret, Vec<(String, String)>);

/// Database credentials (`auth_db`).
#[derive(Clone, Debug)]
pub struct DbCreds {
    url: String,
    user_col: String,
    domain_col: String,
    password_col: String,
    ha1_col: String,
    calculate_ha1: bool,
    use_domain: bool,
    load: Vec<String>,
}

pub struct Auth {
    /// Replaced by RPC `auth.reload`.
    users: std::sync::RwLock<Option<Arc<HashMap<String, Secret>>>>,
    db: OnceLock<DbCreds>,
    users_file: Mutex<Option<String>>,
    algorithms: Mutex<Vec<DigestAlg>>,
    nonce_expire: AtomicU64,
    secret: Mutex<Option<Vec<u8>>>,
    key: OnceLock<hmac::Key>,
    nc: Box<[AtomicU64]>,
    next_index: AtomicU32,
    /// Challenge qop (flag bits 1 auth, 2 auth-int) when the call sets none.
    qop: AtomicU32,
    /// Track each nonce's nonce-count (Kamailio `nc_enabled`).
    nonce_count: AtomicBool,
    /// Each nonce is accepted once (Kamailio `otn_enabled`).
    one_time_nonce: AtomicBool,
    /// Stripped from a realm taken from the To/From URI.
    realm_prefix: Mutex<String>,
    add_authinfo_hdr: AtomicBool,
    /// `username_spec` / `password_spec`, resolved in `register()`.
    pv_names: Mutex<(Option<String>, Option<String>)>,
    pv_specs: OnceLock<(PvRef, PvRef)>,
    /// `password_spec` holds the plain password (else the HA1).
    calculate_ha1: AtomicBool,
    /// `pv_auth_check()`: the identity check compares hosts too.
    use_domain: AtomicBool,
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            users: std::sync::RwLock::new(None),
            db: OnceLock::new(),
            users_file: Mutex::new(None),
            algorithms: Mutex::new(vec![DigestAlg::MD5]),
            nonce_expire: AtomicU64::new(300),
            secret: Mutex::new(None),
            key: OnceLock::new(),
            nc: (0..NC_POOL).map(|_| AtomicU64::new(u64::MAX)).collect(),
            next_index: AtomicU32::new(1),
            qop: AtomicU32::new(0),
            nonce_count: AtomicBool::new(true),
            one_time_nonce: AtomicBool::new(false),
            realm_prefix: Mutex::new(String::new()),
            add_authinfo_hdr: AtomicBool::new(false),
            pv_names: Mutex::new((None, None)),
            pv_specs: OnceLock::new(),
            calculate_ha1: AtomicBool::new(false),
            use_domain: AtomicBool::new(false),
        }
    }
}

enum NonceCheck {
    Valid(u32),
    Expired,
    Invalid,
}

/// Parsed `Digest k=v, …` credentials (borrowed from the message).
#[derive(Default, Debug)]
struct Creds<'a> {
    username: &'a [u8],
    realm: &'a [u8],
    nonce: &'a [u8],
    uri: &'a [u8],
    response: &'a [u8],
    algorithm: Option<&'a [u8]>,
    cnonce: Option<&'a [u8]>,
    qop: Option<&'a [u8]>,
    nc: Option<&'a [u8]>,
}

impl Auth {
    #[allow(clippy::expect_used, reason = "register() sets the key before any function or RPC that makes or checks nonces is registered")]
    fn key(&self) -> &hmac::Key {
        self.key.get().expect("key set in register()")
    }

    /// The nonce-count slot of nonce `index`; slots are reused modulo [`NC_POOL`].
    fn nc_slot(&self, index: u32) -> Option<&AtomicU64> {
        self.nc.get(index as usize % NC_POOL)
    }

    fn nonce_mac(&self, expires: u64, index: u32, realm: &[u8]) -> [u8; 16] {
        let mut ctx = hmac::Context::with_key(self.key());
        ctx.update(&expires.to_be_bytes());
        ctx.update(&index.to_be_bytes());
        ctx.update(realm);
        let tag = ctx.sign();
        // HMAC-SHA256: 32 bytes, the first 16 kept.
        let mut mac = [0u8; 16];
        mac.iter_mut().zip(tag.as_ref()).for_each(|(m, &t)| *m = t);
        mac
    }

    fn new_nonce(&self, realm: &[u8]) -> String {
        // Saturating: a huge configured lifetime must not wrap into an already-expired nonce.
        let expires = unix_ms().saturating_add(self.nonce_expire.load(Ordering::Relaxed).saturating_mul(1000));
        let index = self.next_index.fetch_add(1, Ordering::Relaxed);
        // Reserve the nonce-count slot: (index, last nc = 0).
        if let Some(slot) = self.nc_slot(index) {
            slot.store(u64::from(index) << 32, Ordering::Relaxed);
        }
        let mut raw = Vec::with_capacity(28);
        raw.extend_from_slice(&expires.to_be_bytes());
        raw.extend_from_slice(&index.to_be_bytes());
        raw.extend_from_slice(&self.nonce_mac(expires, index, realm));
        hex(&raw)
    }

    fn check_nonce(&self, nonce: &[u8], realm: &[u8]) -> NonceCheck {
        let Some(raw) = unhex(nonce).filter(|r| r.len() == 28) else { return NonceCheck::Invalid };
        // 28 bytes: expires(8) index(4) mac(16).
        let Some((expires, rest)) = raw.split_first_chunk() else { return NonceCheck::Invalid };
        let Some((index, mac)) = rest.split_first_chunk() else { return NonceCheck::Invalid };
        let (expires, index) = (u64::from_be_bytes(*expires), u32::from_be_bytes(*index));
        if !ct_eq(mac, &self.nonce_mac(expires, index, realm)) {
            return NonceCheck::Invalid;
        }
        if unix_ms() > expires {
            return NonceCheck::Expired;
        }
        NonceCheck::Valid(index)
    }

    /// RFC 2617 nonce-count: must increase for each use of a nonce.
    fn accept_nc(&self, index: u32, nc: u32) -> bool {
        let Some(slot) = self.nc_slot(index) else { return false };
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur >> 32 != u64::from(index) || u64::from(nc) <= cur & 0xffff_ffff {
                return false; // slot reused by a newer nonce, or a replay
            }
            match slot.compare_exchange_weak(cur, u64::from(index) << 32 | u64::from(nc), Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }

    /// The realm: `spec` evaluated, or for "" the host of the To URI (a
    /// REGISTER's Authorization) or the From URI; then without
    /// `realm_prefix`, which Kamailio strips from every realm it checks or
    /// challenges for (`strip_realm()` in api.c and challenge.c).
    fn realm(&self, spec: &Realm, ctx: &mut Ctx<'_, '_>, kind: Kind) -> Vec<u8> {
        let r = spec.eval(ctx).into_owned();
        let mut realm = if r.is_empty() {
            let hk = if kind == Kind::Www && ctx.msg.method() == Some(Method::Register) { HdrKind::To } else { HdrKind::From };
            let _ = ctx.msg.parse_headers(HdrFlags::of(hk));
            ctx.msg.get(hk).and_then(|h| parse_uri(name_addr(h.body).0)).map_or_default(|u| u.host.to_ascii_lowercase())
        } else if spec.is_static() {
            r.into_bytes()
        } else {
            r.to_ascii_lowercase().into_bytes()
        };
        let prefix = lock(&self.realm_prefix);
        if !prefix.is_empty() && realm.starts_with(prefix.as_bytes()) {
            realm.drain(..prefix.len());
        }
        realm
    }

    /// The stored secret for `user` (and extra columns to load as AVPs).
    fn secret(&self, user: &str, realm: &[u8], table: &str) -> Result<Option<Found>, ()> {
        if let Some(db) = self.db.get() {
            let conn = sip_db::connect(&db.url).map_err(|_| ())?;
            let mut cols: Vec<&str> = vec![if db.calculate_ha1 { &db.password_col } else { &db.ha1_col }];
            cols.extend(db.load.iter().map(String::as_str));
            let mut f: Vec<(&str, sip_db::DbVal)> = vec![(&db.user_col, sip_db::DbVal::Str(user.into()))];
            if db.use_domain {
                f.push((&db.domain_col, sip_db::DbVal::Str(String::from_utf8_lossy(realm).into_owned())));
            }
            let rows = conn.query(table, &cols, &f).map_err(|_| ())?;
            let Some((v, extra)) = rows.rows.first().and_then(|r| r.split_first()) else { return Ok(None) };
            let Some(secret) = stored_secret(v.text(), db.calculate_ha1) else {
                sip_core::log::log(sip_core::log::L_WARN, &format!("auth_db: {user:?} has no usable password in {table}"));
                return Ok(None);
            };
            let extra = db.load.iter().zip(extra).map(|(c, v)| (c.clone(), v.text())).collect();
            return Ok(Some((secret, extra)));
        }
        let users = read(&self.users).clone();
        match users {
            Some(u) => Ok(u.get(user).cloned().map(|s| (s, vec![]))),
            None => Err(()),
        }
    }

    fn authorize(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, table: &str, kind: Kind) -> i32 {
        self.authorize_with(ctx, realm, kind, &|_, user, realm| self.secret(user, realm, table))
    }

    /// `pv_www_authorize` / `pv_proxy_authorize`: the secret is in the
    /// `password_spec` variable, for the user in `username_spec`.
    fn pv_authorize(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, kind: Kind) -> i32 {
        let Some((user_pv, pass_pv)) = self.pv_specs.get() else {
            sip_core::elog!("auth: pv_www_authorize/pv_proxy_authorize need modparam(\"auth\", \"username_spec\" and \"password_spec\")");
            return ERROR;
        };
        let calc = self.calculate_ha1.load(Ordering::Relaxed);
        self.authorize_with(ctx, realm, kind, &|ctx, user, _| {
            let u = user_pv.get(ctx);
            if u.is_null() || !u.as_str().eq_ignore_ascii_case(user) {
                return Ok(None);
            }
            let p = pass_pv.get(ctx);
            let p = if p.is_null() { String::new() } else { p.as_str().into_owned() };
            Ok(stored_secret(p, calc).map(|s| (s, vec![])))
        })
    }

    /// Kamailio's `pv_www_authenticate(realm, passwd, flags[, method])` /
    /// `pv_proxy_authenticate(realm, passwd, flags)` (also named
    /// `pv_*_authorize` with three arguments): the password for the
    /// credentials' user is `passwd`, an HA1 with flag 1. On failure, flags
    /// 2 / 4 / 8 put a challenge (no qop / qop=auth / qop=auth-int) into
    /// `$avp(digest_challenge)`.
    fn pv_authenticate(&self, ctx: &mut Ctx<'_, '_>, a: &PvAuthArgs, kind: Kind) -> i32 {
        let passwd = a.passwd.eval(ctx).into_owned();
        let flags = a.flags.eval(ctx).unwrap_or(0);
        let method = a.method.as_ref().map(|m| m.eval(ctx).into_owned());
        self.pv_authenticate_with(ctx, &a.realm, &passwd, flags, method.as_deref(), kind)
    }

    fn pv_authenticate_with(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, passwd: &str, flags: i64, method: Option<&str>, kind: Kind) -> i32 {
        let ret = self.authorize_full(ctx, realm, kind, method.map(str::as_bytes), &|_, _, _| {
            if flags & 1 == 0 {
                return Ok(Some((Secret::Password(passwd.to_string()), vec![])));
            }
            // An HA1 must have the hash's length (pv_authenticate()).
            match passwd.len() {
                32 | 64 | 128 => Ok(Some((Secret::Ha1(Alg::of_ha1(passwd), passwd.to_ascii_lowercase()), vec![]))),
                _ => Err(()),
            }
        });
        if ret < 0 && flags & 0b1110 != 0 {
            let qop = if flags & 8 != 0 { 2 } else { i64::from(flags & 4 != 0) };
            let realm = self.realm(realm, ctx, kind);
            let stale = ctx.ext::<AuthState>().is_some_and(|s| s.stale);
            let hname = if kind == Kind::Proxy { "Proxy-Authenticate" } else { "WWW-Authenticate" };
            let hf = self.challenge_hdrs(&realm, hname, qop, stale);
            ctx.ext_mut::<sip_core::TxnVars>().avps.entry("digest_challenge".to_string()).or_default().insert(0, sip_core::Val::Str(hf));
        }
        ret
    }

    /// Kamailio's `pv_auth_check(realm, passwd, flags, checks)`
    /// (`auth_mod.c` `pv_auth_check()` / `w_pv_auth_check())`: ACK and CANCEL
    /// pass; REGISTER is checked against Authorization, anything else
    /// against Proxy-Authorization, as pv_*_authenticate with `flags`.
    /// `checks` & 1: the credentials' user must be the From user (To for
    /// REGISTER / PUBLISH, which also need From user = To user, the hosts
    /// too with `use_domain`; PUBLISH also R-URI user = From user), else -8.
    fn pv_auth_check(&self, ctx: &mut Ctx<'_, '_>, a: &PvCheckArgs) -> i32 {
        if matches!(ctx.msg.method(), Some(Method::Ack | Method::Cancel)) {
            return OK;
        }
        let passwd = a.passwd.eval(ctx).into_owned();
        let flags = a.flags.eval(ctx).unwrap_or(0);
        let checks = a.checks.eval(ctx).unwrap_or(0);
        if a.realm.eval(ctx).is_empty() || passwd.is_empty() {
            sip_core::elog!("auth: pv_auth_check: empty realm or password");
            return ERROR;
        }
        let register = ctx.msg.method() == Some(Method::Register);
        let kind = if register { Kind::Www } else { Kind::Proxy };
        let ret = self.pv_authenticate_with(ctx, &a.realm, &passwd, flags, None, kind);
        if ret != OK || checks & 1 == 0 {
            return ret;
        }
        let Some((off, len)) = ctx.ext::<AuthState>().and_then(|s| s.used) else { return ERROR };
        // digest.username.user: the user name before an '@'.
        let creds_user =
            parse_creds(header_value(ctx.msg.buf, off, len)).map_or_default(|c| c.username.split(|&b| b == b'@').next().unwrap_or_default().to_vec());
        let publish = matches!(&ctx.msg.first, sip_parser::FirstLine::Request { method_raw, .. } if method_raw.eq_ignore_ascii_case(b"PUBLISH"));
        let uri_of = |ctx: &mut Ctx<'_, '_>, hk: HdrKind| -> Option<(Vec<u8>, Vec<u8>)> {
            let _ = ctx.msg.parse_headers(HdrFlags::of(hk));
            let u = parse_uri(name_addr(ctx.msg.get(hk)?.body).0)?;
            Some((u.user.unwrap_or_default().to_vec(), u.host.to_vec()))
        };
        let Some(from) = uri_of(ctx, HdrKind::From) else { return ERROR };
        if !(register || publish) {
            return if creds_user == from.0 { OK } else { USER_MISMATCH };
        }
        let Some(to) = uri_of(ctx, HdrKind::To) else { return ERROR };
        let use_domain = self.use_domain.load(Ordering::Relaxed);
        if creds_user != to.0 || from.0 != to.0 || (use_domain && from.1 != to.1) {
            return USER_MISMATCH;
        }
        if publish {
            let Some(ru) = ctx.msg.ruri().and_then(|r| parse_uri(r).map(|u| (u.user.unwrap_or_default().to_vec(), u.host.to_vec()))) else {
                return ERROR;
            };
            if from.0 != ru.0 || (use_domain && from.1 != ru.1) {
                return USER_MISMATCH;
            }
        }
        OK
    }

    /// Kamailio's `auth_algorithm(alg)` (`auth_mod.c` `ki_auth_algorithm())`:
    /// the algorithm of the challenges and of credentials without
    /// `algorithm=` from now on: "MD5" ("" too), "SHA-256", "SHA-512" or
    /// "SHA-512-256" (exact case); anything else is -1.
    fn set_algorithm(&self, alg: &str) -> i32 {
        let hash = match alg {
            "" | "MD5" => Alg::Md5,
            "SHA-256" => Alg::Sha256,
            "SHA-512" => Alg::Sha512,
            "SHA-512-256" => Alg::Sha512_256,
            _ => {
                sip_core::elog!("auth: auth_algorithm: invalid algorithm {alg:?} (MD5, SHA-256, SHA-512 or SHA-512-256)");
                return ERROR;
            }
        };
        *lock(&self.algorithms) = vec![DigestAlg { hash, sess: false }];
        OK
    }

    /// `has_credentials`: Authorization or Proxy-Authorization for the realm.
    fn has_credentials(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm) -> i32 {
        if ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return -1;
        }
        let realm = self.realm(realm, ctx, Kind::Www);
        let found = ctx
            .msg
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(Kind::Www.header()) || h.name.eq_ignore_ascii_case(Kind::Proxy.header()))
            .any(|h| parse_creds(h.body).is_some_and(|c| c.realm == realm.as_slice()));
        if found { 1 } else { -1 }
    }

    /// Digest check with the secret coming from `lookup(user, realm)`.
    fn authorize_with(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, kind: Kind, lookup: &SecretLookup<'_>) -> i32 {
        self.authorize_full(ctx, realm, kind, None, lookup)
    }

    /// `authorize_with()`, with another method for HA2 than the request's.
    fn authorize_full(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, kind: Kind, method: Option<&[u8]>, lookup: &SecretLookup<'_>) -> i32 {
        if ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return ERROR;
        }
        let realm = self.realm(realm, ctx, kind);
        let method = match (method, &ctx.msg.first) {
            (Some(m), _) => m,
            (None, sip_parser::FirstLine::Request { method_raw, .. }) => method_raw,
            _ => return ERROR,
        };
        let ruri = ctx.msg.ruri().unwrap_or_default();
        // Pick the credentials for our realm (a request may carry several).
        let found = ctx.msg.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(kind.header())).find_map(|h| {
            let c = parse_creds(h.body)?;
            (c.realm == realm.as_slice()).then_some((h.start, h.end.checked_sub(h.start)?, c))
        });
        let Some((off, len, c)) = found else { return NO_CREDENTIALS };
        let st = ctx.ext_mut::<AuthState>();
        st.used = Some((off, len));
        st.stale = false;

        let algs = lock(&self.algorithms).clone();
        // Any configured hash, plain or -sess (Kamailio takes MD5-sess
        // credentials whenever MD5 is in use). Without `algorithm=`: MD5
        // when offered, else the first algorithm (Kamailio: the default
        // one, auth_get_digest_alg_info() in api.c).
        let default = match algs.first() {
            Some(first) if !algs.iter().any(|a| a.hash == Alg::Md5) => DigestAlg { hash: first.hash, sess: false },
            _ => DigestAlg::MD5,
        };
        let Some(alg) = c.algorithm.map_or(Some(default), DigestAlg::parse).filter(|a| algs.iter().any(|x| x.hash == a.hash)) else { return ERROR };
        // The digest is bound to the request URI it was computed for.
        if c.uri != ruri {
            return ERROR;
        }
        let index = match self.check_nonce(c.nonce, &realm) {
            NonceCheck::Valid(i) => i,
            NonceCheck::Expired => {
                ctx.ext_mut::<AuthState>().stale = true;
                return STALE_NONCE;
            }
            NonceCheck::Invalid => return ERROR,
        };
        // qop: none, "auth", or "auth-int" (the body is part of HA2).
        let qop: Option<&[u8]> = match c.qop {
            None => None,
            Some(q) if q.eq_ignore_ascii_case(b"auth") => Some(b"auth"),
            Some(q) if q.eq_ignore_ascii_case(b"auth-int") => Some(b"auth-int"),
            Some(_) => return ERROR,
        };
        // qop and -sess need the client nonce (and qop the nonce-count).
        if (qop.is_some() && (c.nc.is_none() || c.cnonce.is_none())) || (alg.sess && c.cnonce.is_none()) {
            return ERROR;
        }
        let Ok(user) = std::str::from_utf8(c.username) else { return ERROR };
        let (secret, extra) = match lookup(ctx, user, &realm) {
            Ok(Some(s)) => s,
            Ok(None) => return USER_UNKNOWN,
            Err(()) => return ERROR,
        };
        let h = alg.hash;
        let base = match &secret {
            Secret::Password(p) => h.h(&[c.username, &realm, p.as_bytes()]),
            // (by length: a 64-digit HA1 is SHA-256 or SHA-512-256)
            Secret::Ha1(a, stored) if a.hex_len() == h.hex_len() => stored.clone(),
            Secret::Ha1(..) => return INVALID_PASSWORD, // stored HA1 is for another algorithm
        };
        let cnonce = c.cnonce.unwrap_or_default();
        let ha1 = alg.ha1(base, c.nonce, cnonce);
        let ha2 = if qop == Some(b"auth-int") {
            let body = ctx.msg.body().unwrap_or_default();
            h.h(&[method, c.uri, h.h(&[body]).as_bytes()])
        } else {
            h.h(&[method, c.uri])
        };
        let nc_raw = c.nc.unwrap_or_default();
        let expected = match qop {
            Some(q) => h.h(&[ha1.as_bytes(), c.nonce, nc_raw, cnonce, q, ha2.as_bytes()]),
            None => h.h(&[ha1.as_bytes(), c.nonce, ha2.as_bytes()]),
        };
        if !ct_eq(expected.as_bytes(), &c.response.to_ascii_lowercase()) {
            return INVALID_PASSWORD;
        }
        // Replays: with one_time_nonce each nonce is taken once (its
        // nonce-count slot is set to the maximum); else, with qop, the
        // nonce-count must grow.
        let otn = self.one_time_nonce.load(Ordering::Relaxed);
        if otn || (qop.is_some() && self.nonce_count.load(Ordering::Relaxed)) {
            let nc = if otn { Some(u32::MAX) } else { std::str::from_utf8(nc_raw).ok().and_then(|n| u32::from_str_radix(n, 16).ok()) };
            let again = nc.is_some_and(|n| ctx.ext::<AuthState>().and_then(|s| s.nc_ok) == Some((index, n)));
            if !again && !nc.is_some_and(|n| self.accept_nc(index, n)) {
                ctx.ext_mut::<AuthState>().stale = true;
                // Kamailio (nonce.c check_nonce()): a one-time nonce used
                // again is "reused" (-6); a replayed nonce-count makes the
                // nonce stale (-4).
                return if otn { NONCE_REUSED } else { STALE_NONCE };
            }
            ctx.ext_mut::<AuthState>().nc_ok = nc.map(|n| (index, n));
        }
        // add_authinfo_hdr: Authentication-Info with rspauth (RFC 2617
        // §3.2.3: HA2 without the method; an empty reply body for auth-int).
        if let Some(q) = qop
            && self.add_authinfo_hdr.load(Ordering::Relaxed)
            && !ctx.ext::<AuthState>().is_some_and(|s| s.authinfo)
        {
            let ha2 = if q == b"auth-int" { h.h(&[b"", c.uri, h.h(&[b""]).as_bytes()]) } else { h.h(&[b"", c.uri]) };
            let rspauth = h.h(&[ha1.as_bytes(), c.nonce, nc_raw, cnonce, q, ha2.as_bytes()]);
            let line = format!(
                "Authentication-Info: qop={}, rspauth=\"{rspauth}\", cnonce=\"{}\", nc={}\r\n",
                String::from_utf8_lossy(q),
                String::from_utf8_lossy(cnonce),
                String::from_utf8_lossy(nc_raw)
            );
            ctx.ext_mut::<ReplyExtra>().headers.extend_from_slice(line.as_bytes());
            ctx.ext_mut::<AuthState>().authinfo = true;
        }
        if !extra.is_empty() {
            let avps = &mut ctx.ext_mut::<sip_core::TxnVars>().avps;
            for (k, v) in extra {
                avps.entry(k).or_default().push(sip_core::Val::Str(v));
            }
        }
        OK
    }

    fn check_identity(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, table: &str, kind: Kind, identity: bool) -> i32 {
        let r = self.authorize(ctx, realm, table, kind);
        if r != OK || !identity {
            return r;
        }
        let Some((off, len)) = ctx.ext::<AuthState>().and_then(|s| s.used) else { return ERROR };
        let user = parse_creds(header_value(ctx.msg.buf, off, len)).map_or_default(|c| c.username.to_vec());
        let hk = if ctx.msg.method() == Some(Method::Register) { HdrKind::To } else { HdrKind::From };
        let id_user = ctx.msg.get(hk).and_then(|h| parse_uri(name_addr(h.body).0)).and_then(|u| u.user).map(<[u8]>::to_vec);
        if id_user.as_deref() == Some(user.as_slice()) { OK } else { USER_MISMATCH }
    }

    /// The challenge header lines, one per algorithm, preferred first (RFC
    /// 8760 §2.4). `flags`: 1 qop=auth, 2 qop=auth-int (which wins over
    /// 1, as in Kamailio's `auth_challenge_helper()`), 16 stale=true, 32 no
    /// `algorithm=` for MD5. Only the flags choose the qop (the `qop`
    /// parameter does not).
    fn challenge_hdrs(&self, realm: &[u8], hname: &str, flags: i64, stale: bool) -> String {
        let realm_s = String::from_utf8_lossy(realm);
        let qop = if flags & 2 != 0 { 2 } else { u32::from(flags & 1 != 0) };
        let stale = stale || flags & 16 != 0;
        let mut out = String::new();
        for alg in lock(&self.algorithms).iter() {
            let _ = write!(out, "{hname}: Digest realm=\"{realm_s}\", nonce=\"{}\"", self.new_nonce(realm));
            match qop {
                1 => out.push_str(", qop=\"auth\""),
                2 => out.push_str(", qop=\"auth-int\""),
                _ => {}
            }
            if !(flags & 32 != 0 && *alg == DigestAlg::MD5) {
                let _ = write!(out, ", algorithm={}", alg.name());
            }
            if stale {
                out.push_str(", stale=true");
            }
            out.push_str("\r\n");
        }
        out
    }

    fn challenge(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, kind: Kind, flags: i64) -> i32 {
        let realm = self.realm(realm, ctx, kind);
        let stale = ctx.ext::<AuthState>().is_some_and(|s| s.stale);
        let (code, reason, hname) = match kind {
            Kind::Www => (401, "Unauthorized", "WWW-Authenticate"),
            Kind::Proxy => (407, "Proxy Authentication Required", "Proxy-Authenticate"),
        };
        let extra = self.challenge_hdrs(&realm, hname, flags, stale);
        if ctx.reply_with(code, reason, extra.as_bytes()).is_ok() { 1 } else { -1 }
    }

    fn load_users(path: &str) -> Result<HashMap<String, Secret>, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("auth users_file {path}: {e}"))?;
        let mut users = HashMap::new();
        for (line, n) in text.lines().zip(1..) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(user), Some(cred), None) = (it.next(), it.next(), it.next()) else {
                return Err(format!("{path}:{n}: expected `user password` or `user md5:|sha256:<HA1>`"));
            };
            let secret = match cred.split_once(':') {
                Some(("md5", h)) if h.len() == 32 && unhex(h.as_bytes()).is_some() => Secret::Ha1(Alg::Md5, h.to_ascii_lowercase()),
                Some(("sha256", h)) if h.len() == 64 && unhex(h.as_bytes()).is_some() => Secret::Ha1(Alg::Sha256, h.to_ascii_lowercase()),
                Some(("md5" | "sha256", _)) => return Err(format!("{path}:{n}: malformed HA1")),
                _ => Secret::Password(cred.to_string()),
            };
            users.insert(user.to_string(), secret);
        }
        Ok(users)
    }
}

/// `auth_db`: credentials from a database table for the auth functions.
pub struct AuthDb {
    cfg: Mutex<DbCreds>,
}

// --------------------------------------------------------- auth_ephemeral --

/// `auth_ephemeral`: time-limited credentials shared with a web service
/// (the TURN REST API scheme): username `expiry:user` (or `user:expiry`
/// with `username_format=0`), password = base64(HMAC-SHA1(secret,
/// username)). Functions `autheph_check(realm)`, `autheph_www(realm)`,
/// `autheph_proxy(realm)` (digest with that password; -1 for an expired
/// username, as Kamailio) and `autheph_authenticate(username, password)`. Parameters:
/// `secret` (repeatable; any matches), `username_format` (1),
/// `sha_algorithm` (0 SHA-1, 1 SHA-256, 2 SHA-384, 3 SHA-512).
pub struct AuthEphemeral {
    secrets: Mutex<Vec<String>>,
    ts_first: std::sync::atomic::AtomicBool,
    alg: AtomicU32,
    auth: OnceLock<Arc<Auth>>,
}

#[cfg(test)]
mod tests;
