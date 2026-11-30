//! The UA engine: legs, dialogs, transactions and timers, sans-IO.
//!
//! Inputs: [`UaEngine::handle_message`], [`UaEngine::submit`],
//! [`UaEngine::handle_timeout`], [`UaEngine::resolved`],
//! [`UaEngine::handle_send_error`]. Outputs are pulled:
//! [`UaEngine::poll_transmit`], [`UaEngine::poll_event`],
//! [`UaEngine::poll_resolve`], [`UaEngine::next_timeout`].
//!
//! One engine is one logical owner: every leg's transitions are serialized
//! by `&mut self`. Run one engine per worker and shard legs between them
//! (e.g. by Call-ID) to scale out; the engine never blocks, never sleeps
//! and never does I/O, so a driver can be built on any runtime.

use crate::api::*;
use crate::auth::{self, Credentials};
use crate::cause::{Cause, CauseKind, SipStatus};
use crate::ids::*;
use crate::msg::{Header, Limits, Method, SipMessage, is_safe_value, is_token, split_values, strip_tag, uri_of};
use crate::sdp;
use crate::txn::{State as TxState, TimerConfig, TimerKind, Txn, TxnOut};
use sip_core::{Dest, Proto};
use sip_parser::parse_uri;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

mod failover;
mod graves;
mod prack;
#[cfg(feature = "recovery")]
pub(crate) mod recovery;
mod redirect;
mod refer;
mod session_timer;

use failover::Failover;
use prack::{EarlyDialog, PeerRel, Prack};
use redirect::Redirects;
use refer::ReferState;
use session_timer::SessionTimer;
mod command_util;
mod commands;
use command_util::*;
mod inbound;
mod ownership;
mod transactions;
mod uac;

/// Engine configuration.
#[derive(Clone, Debug)]
pub struct UaConfig {
    pub timers: TimerConfig,
    pub limits: Limits,
    /// Address advertised in Via/Contact for each transport we can use.
    pub local: Vec<(Proto, SocketAddr)>,
    pub user_agent: Option<String>,
    /// User part of generated Contact URIs.
    pub contact_user: String,
    /// New legs (either direction) beyond this are refused (503 / error).
    pub max_legs: usize,
    /// Undelivered non-critical events beyond this fail the affected leg.
    pub max_pending_events: usize,
    pub max_auth_attempts: u8,
    /// How long the application has to answer a remote offer.
    pub answer_timeout_ms: u64,
    /// Outbound INVITEs are cancelled after this without a 2xx.
    pub no_answer_timeout_ms: u64,
    /// Inbound INVITEs get 480 after this without a final from the application.
    pub uas_answer_timeout_ms: u64,
    /// RFC 4028 session interval to ask for / grant, seconds (None: only
    /// honour the peer's request).
    pub session_expires: Option<u32>,
    /// Smallest session interval we accept (RFC 4028 Min-SE, ≥ 90).
    pub min_se: u32,
    /// RFC 3263: with more resolved targets left, move the initial INVITE
    /// to the next one when nothing answered within this (0: only on
    /// errors, timeouts and 503).
    pub failover_timeout_ms: u64,
    /// Our REFER's subscription must end within this.
    pub refer_timeout_ms: u64,
    /// Follow up to this many 3xx for an outbound INVITE (0: report them
    /// to the application, contacts in the failure cause).
    pub max_redirects: u8,
    /// RFC 3325 trust domain (default: nobody).
    pub trust: crate::identity::TrustPolicy,
    /// Early dialogs (forks) kept per outbound leg; 1xx with further new
    /// tags are ignored. The first 2xx wins; later ones are `ACKed` and `BYEd`.
    pub max_early_dialogs: usize,
    /// Tolerate clients that change the Via branch of a retransmitted
    /// INVITE or of a CANCEL (an RFC 3261 violation): match them to the
    /// inbound INVITE by Call-ID, From tag, `CSeq` and top-Via sent-by, the
    /// RFC 2543 way. Off: such an INVITE gets 482, such a CANCEL 481.
    pub lenient_matching: bool,
    /// Durable mode (feature `recovery`): effects leave the engine only as
    /// `Transition`s (`take_transition`), to be committed before dispatch;
    /// `poll_transmit` / `poll_event` return nothing.
    pub durable: bool,
    /// This engine is one shard of several behind one address: it only
    /// generates Call-IDs that route to itself (`crate::shard`).
    pub shard: Option<crate::shard::Shard>,
    /// RFC 6086: the Info Packages we accept, advertised as `Recv-Info` in
    /// INVITE, re-INVITE and UPDATE and in our 18x/2xx to them; an INFO for
    /// another package is answered 469. `None`: the framework is not used
    /// (no `Recv-Info`; INFO with a package is refused with 469, legacy
    /// INFO without `Info-Package` is accepted either way).
    pub recv_info: Option<Vec<String>>,
    /// Ended legs remembered for `leg_outcome` (oldest dropped first).
    pub max_tombstones: usize,
    /// Keyed operations remembered for `submit_keyed` / `op_outcome`.
    pub max_op_records: usize,
}

impl Default for UaConfig {
    fn default() -> Self {
        Self {
            timers: TimerConfig::default(),
            limits: Limits::default(),
            local: Vec::new(),
            user_agent: Some("ferrosip-ua".into()),
            contact_user: "ua".into(),
            max_legs: 10_000,
            max_pending_events: 4_096,
            max_auth_attempts: 2,
            answer_timeout_ms: 5_000,
            no_answer_timeout_ms: 120_000,
            uas_answer_timeout_ms: 180_000,
            session_expires: Some(1_800),
            min_se: 90,
            failover_timeout_ms: 4_000,
            refer_timeout_ms: 180_000,
            max_redirects: 0,
            trust: crate::identity::TrustPolicy::default(),
            max_early_dialogs: 16,
            lenient_matching: false,
            durable: false,
            shard: None,
            recv_info: None,
            max_tombstones: 10_000,
            max_op_records: 100_000,
        }
    }
}

const ALLOW: &str = "INVITE, ACK, BYE, CANCEL, OPTIONS, INFO, UPDATE, PRACK, REFER, NOTIFY";

/// Extensions we implement (accepted in Require, listed in Supported).
const SUPPORTED: &[&str] = &["100rel", "timer", "replaces"];

/// Headers the application cannot set through `headers` (the engine owns them).
const RESERVED: &[&str] = &[
    "via",
    "from",
    "to",
    "call-id",
    "cseq",
    "contact",
    "content-length",
    "content-type",
    "max-forwards",
    "route",
    "record-route",
    "require",
    "rseq",
    "rack",
    "session-expires",
    "min-se",
    "replaces",
    "p-asserted-identity",
    "p-preferred-identity",
    "privacy",
];

/// One message for the driver to send.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
pub struct Transmit {
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::dest_serde"))]
    pub dest: Dest,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::bytes_serde::arc"))]
    pub data: Arc<[u8]>,
    /// Report a send failure with [`UaEngine::handle_send_error`].
    pub txn: Option<TxnId>,
    /// The owner epoch it was produced under: a fenced driver drops it when
    /// a newer owner has taken over.
    #[cfg_attr(feature = "recovery", serde(default))]
    pub epoch: u64,
}

/// A host the driver must resolve (RFC 3263) off the hot path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveRequest {
    pub id: u64,
    pub host: String,
    pub port: Option<u16>,
    /// The URI's `;transport=` (None: not given).
    pub proto: Option<Proto>,
    /// `sips:` URI.
    pub secure: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
pub enum Role {
    Uac,
    Uas,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
pub enum Phase {
    /// UAC: INVITE sent, nothing but 100 received. UAS: no 1xx sent yet.
    Calling,
    /// A provisional with a to-tag was received / sent.
    Early,
    Confirmed,
    /// BYE / CANCEL sent; waiting for the transaction to finish.
    Terminating,
    Terminated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferState {
    Stable,
    LocalOffer,
    RemoteOffer,
}

/// What `snapshot` reports about a leg (for reconciliation after missed events).
#[derive(Clone, Debug)]
pub struct LegSnapshot {
    pub leg: UaLegId,
    pub role: Role,
    pub phase: Phase,
    pub call_id: String,
    pub dialog: Option<SipDialogId>,
    /// Latest generation issued.
    pub generation: Generation,
    /// Latest generation whose offer/answer completed.
    pub stable_generation: Generation,
    pub offer: OfferState,
    /// Sequence number of the last event emitted for this leg.
    pub last_seq: u64,
    pub remote_target: String,
    /// RFC 4028: (interval seconds, we are the refresher).
    pub session_timer: Option<(u32, bool)>,
    /// RFC 6086: Info Packages the peer accepts (its latest `Recv-Info`).
    pub peer_recv_info: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default)]
pub struct UaStats {
    pub legs: usize,
    pub transactions: usize,
    pub timers: usize,
    pub queued_events: usize,
    pub queued_transmits: usize,
    pub pending_resolves: usize,
    pub malformed: u64,
    pub rejected_overload: u64,
    /// P-Asserted-Identity removed from requests to untrusted next hops.
    pub identity_stripped: u64,
    /// Forked 2xx we `ACKed` and ended with BYE (another fork had won).
    pub forks_terminated: u64,
    /// 1xx ignored because their leg had `max_early_dialogs` already.
    pub early_dialogs_dropped: u64,
    pub events_shed: u64,
    /// The engine halted because its ownership lease ran out.
    pub lease_lapsed: bool,
}

// ------------------------------------------------------------- internals --

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct ClientKey {
    branch: String,
    method: Method,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct ServerKey {
    branch: String,
    sent_by: String,
    method: Method,
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
enum TxnKey {
    Client(ClientKey),
    Server(ServerKey),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
enum Purpose {
    /// The leg's initial INVITE (client or server).
    Invite(UaLegId),
    /// Client: our re-INVITE (with its operation). Server: theirs.
    ReInvite(UaLegId, Option<OperationId>),
    Update(UaLegId, Option<OperationId>),
    Bye(UaLegId),
    Cancel(UaLegId),
    Info(UaLegId, OperationId),
    /// Our session refresh (RFC 4028): UPDATE or re-INVITE.
    Refresh(UaLegId),
    /// Our REFER (RFC 3515).
    Refer(UaLegId, OperationId),
    /// Responses are not needed (fork-loser BYE, stateless replies).
    Detached,
}

#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct TxnEntry {
    txn: Txn,
    purpose: Purpose,
    key: TxnKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
enum LegTimer {
    /// UAS: retransmit the 2xx until ACK (RFC 3261 §13.3.1.4).
    Retransmit2xx,
    /// UAS: 64·T1 without ACK.
    AckTimeout,
    /// The application did not answer a remote offer.
    AnswerDeadline,
    /// UAC: no 2xx in time: CANCEL.
    NoAnswer,
    /// UAC: CANCEL sent, the INVITE never completed.
    CancelGuard,
    /// UAS: the application never sent a final.
    UasAnswer,
    /// RFC 4028: time to refresh (we are the refresher).
    SessionRefresh,
    /// RFC 4028: no refresh in time.
    SessionExpire,
    /// RFC 3262: retransmit our reliable provisional.
    Rel1xxRetransmit,
    /// RFC 3262: no PRACK in 64·T1.
    Rel1xxGiveUp,
    /// RFC 3263: no response from this target yet: try the next.
    FailoverProbe,
    /// RFC 3515: our REFER's subscription never terminated.
    ReferGuard,
    /// RFC 3515: the application did not answer the peer's REFER.
    ReferAnswer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TimerRef {
    Txn(TxnId, TimerKind),
    Leg(UaLegId, LegTimer),
}

/// Where an offer/answer exchange is carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
enum OfferVia {
    /// Our offer in the initial INVITE.
    Invite,
    /// Our offer in a 2xx (delayed offer); the answer comes in the ACK.
    OurTwoXx,
    /// Their offer in the 2xx to our body-less INVITE; the answer goes in the ACK.
    TheirTwoXx,
    ReInvite,
    Update,
    /// UAS: our offer in a reliable 1xx; the answer comes in the PRACK.
    OurReliable1xx,
    /// UAC: their offer in a reliable 1xx; the answer goes in the PRACK.
    TheirReliable1xx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
enum Oa {
    Stable,
    LocalOffer(OfferVia, Option<OperationId>),
    RemoteOffer(OfferVia),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
enum CancelState {
    None,
    /// Asked to cancel before any provisional arrived (RFC 3261 §9.1).
    Requested,
    Sent,
}

/// The ACK of a 2xx: (`CSeq`, bytes, destination).
type AckCache = (u32, Arc<[u8]>, Dest);
/// A forked 2xx we `ACKed` and ended: (To tag, ACK bytes, destination).
type KilledFork = (String, Arc<[u8]>, Dest);

#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct Pending2xx {
    cseq: u32,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::bytes_serde::arc"))]
    bytes: Arc<[u8]>,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::dest_serde"))]
    dest: Dest,
    interval: u64,
}

/// Leg state added by protocol extensions.
#[derive(Debug, Default)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct LegExt {
    st: SessionTimer,
    rel: Prack,
    fo: Failover,
    refer: ReferState,
    redir: Redirects,
    /// The peer's latest SDP offered RFC 4733 telephone-event.
    rtp_dtmf: bool,
    /// The SDP we last sent as an offer or answer (session refresh re-INVITEs).
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::bytes_serde::opt_vec"))]
    local_sdp: Option<Vec<u8>>,
    /// Our offer in a pending `Negotiate`; becomes `local_sdp` when answered.
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::bytes_serde::opt_vec"))]
    offered_sdp: Option<Vec<u8>>,
    /// The cause of the leg's `Terminated` event, for its tombstone.
    #[cfg_attr(feature = "recovery", serde(default))]
    end_cause: Option<Box<Cause>>,
}

#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct Leg {
    id: UaLegId,
    role: Role,
    phase: Phase,
    call_id: String,
    local_tag: String,
    remote_tag: Option<String>,
    /// Our From (UAC) / To (UAS) value, with our tag.
    local_hdr: String,
    /// Their header value; carries their tag once known.
    remote_hdr: String,
    local_contact: String,
    remote_target: String,
    route_set: Vec<String>,
    local_cseq: u32,
    remote_cseq: Option<u32>,
    /// Connection affinity (reliable transports): in-dialog requests reuse it.
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::dest_serde::opt"))]
    flow: Option<Dest>,
    /// Role and phase as other shards see them (sharded runtimes only).
    #[cfg_attr(feature = "recovery", serde(skip))]
    status: Option<std::sync::Arc<crate::shard::LegStatus>>,
    /// RFC 6086: the packages the peer's latest `Recv-Info` listed (`None`:
    /// it never sent one).
    #[cfg_attr(feature = "recovery", serde(default))]
    peer_recv_info: Option<Vec<String>>,
    secure: bool,
    invite_txn: Option<TxnId>,
    /// UAC: the INVITE without Via/CSeq/auth, to rebuild for auth retries.
    invite_template: Option<SipMessage>,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::dest_serde::opt"))]
    invite_dest: Option<Dest>,
    /// UAC: early dialogs (forks) seen so far.
    early: Vec<EarlyDialog>,
    /// 2xx from forks we did not keep: (tag, ACK bytes, dest) to re-ACK retransmissions.
    #[cfg_attr(feature = "recovery", serde(with = "recovery::killed_serde"))]
    killed: Vec<KilledFork>,
    oa: Oa,
    negotiated: bool,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::bytes_serde::opt_vec"))]
    early_answer: Option<Vec<u8>>,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::bytes_serde::opt_vec"))]
    remote_offer: Option<Vec<u8>>,
    generation: u64,
    stable_generation: u64,
    seq: u64,
    /// UAC: the ACK of the last 2xx (cseq, bytes, dest).
    #[cfg_attr(feature = "recovery", serde(with = "recovery::ack_serde"))]
    ack: Option<AckCache>,
    /// UAC: 2xx (cseq) whose ACK waits for the application's answer.
    ack_wait: Option<u32>,
    pending_2xx: Option<Pending2xx>,
    server_reinvite: Option<TxnId>,
    server_update: Option<TxnId>,
    client_reinvite: Option<TxnId>,
    client_update: Option<TxnId>,
    cancel: CancelState,
    cancel_reason: Option<String>,
    cancel_cause: Option<Cause>,
    /// UAS: the 2xx to the initial INVITE is not `ACKed` yet.
    initial_ack_pending: bool,
    /// UAS: BYE as soon as the 2xx is `ACKed`.
    #[allow(clippy::option_option, reason = "three states: no BYE, BYE without a reason, BYE with one")]
    bye_after_ack: Option<Option<String>>,
    bye_cause: Option<Cause>,
    #[cfg_attr(feature = "recovery", serde(with = "crate::recovery::creds_serde"))]
    creds: Option<Credentials>,
    auth_attempts: u8,
    timers: Vec<(LegTimer, u64)>,
    origin_op: Option<OperationId>,
    /// Non-critical events could not be queued: shed this leg.
    #[cfg_attr(feature = "recovery", serde(skip))]
    overloaded: bool,
    /// Merged-request key (UAS).
    merged_key: Option<(String, String, u32)>,
    /// Remote tags registered in the dialog index.
    dialog_tags: Vec<String>,
    ext: LegExt,
}

impl Leg {
    /// Every phase change goes through here (other shards may watch it).
    fn set_phase(&mut self, p: Phase) {
        self.phase = p;
        if let Some(s) = &self.status {
            s.set(self.role, p);
        }
    }

    fn dialog_id(&self) -> Option<SipDialogId> {
        Some(SipDialogId { call_id: self.call_id.clone(), local_tag: self.local_tag.clone(), remote_tag: self.remote_tag.clone()? })
    }

    fn arm(&mut self, t: LegTimer, at: u64) {
        self.timers.retain(|(k, _)| *k != t);
        self.timers.push((t, at));
    }

    fn disarm(&mut self, t: LegTimer) {
        self.timers.retain(|(k, _)| *k != t);
    }

    fn is_armed(&self, t: LegTimer, at: u64) -> bool {
        self.timers.iter().any(|&(k, a)| k == t && a == at)
    }

    fn offer_state(&self) -> OfferState {
        match self.oa {
            Oa::Stable => OfferState::Stable,
            Oa::LocalOffer(..) => OfferState::LocalOffer,
            Oa::RemoteOffer(_) => OfferState::RemoteOffer,
        }
    }
}

#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
struct PendingResolve {
    leg: UaLegId,
    req: SipMessage,
    purpose: Purpose,
    /// An ACK for a 2xx (no transaction).
    stateless: bool,
}

enum Target {
    Ready(Dest),
    Resolve(String, Option<u16>, Option<Proto>, bool),
}

fn is_ip(host: &str) -> Option<IpAddr> {
    host.trim_matches(|c| c == '[' || c == ']').parse().ok()
}

fn default_port(p: Proto) -> u16 {
    match p {
        Proto::Tls => 5061,
        Proto::Ws => 80,
        Proto::Wss => 443,
        Proto::Udp | Proto::Tcp => 5060,
    }
}

fn proto_param(v: &[u8]) -> Option<Proto> {
    let s = std::str::from_utf8(v).ok()?.to_ascii_lowercase();
    Some(match s.as_str() {
        "udp" => Proto::Udp,
        "tcp" => Proto::Tcp,
        "tls" => Proto::Tls,
        "ws" => Proto::Ws,
        "wss" => Proto::Wss,
        _ => return None,
    })
}

/// RFC 3263 inputs of a URI, or the destination when the host is an IP.
fn uri_target(uri: &str) -> Option<Target> {
    let u = parse_uri(uri.as_bytes())?;
    let secure = u.is_sips();
    let proto = u.param(b"transport").and_then(proto_param);
    let host = String::from_utf8_lossy(u.host).into_owned();
    if let Some(ip) = is_ip(&host) {
        let p = proto.unwrap_or(if secure { Proto::Tls } else { Proto::Udp });
        return Some(Target::Ready(Dest::new(p, SocketAddr::new(ip, u.port.unwrap_or(default_port(p))))));
    }
    Some(Target::Resolve(host, u.port, proto, secure))
}

fn is_loose(route: &str) -> bool {
    parse_uri(uri_of(route).as_bytes()).is_some_and(|u| u.param(b"lr").is_some())
}

fn angle(v: &str) -> String {
    let t = v.trim();
    if t.contains('<') { t.to_string() } else { format!("<{t}>") }
}

fn reason_text(code: u16) -> &'static str {
    match code {
        100 => "Trying",
        180 => "Ringing",
        181 => "Call Is Being Forwarded",
        182 => "Queued",
        183 => "Session Progress",
        199 => "Early Dialog Terminated",
        200 => "OK",
        202 => "Accepted",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Moved Temporarily",
        380 => "Alternative Service",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        410 => "Gone",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        416 => "Unsupported URI Scheme",
        421 => "Extension Required",
        422 => "Session Interval Too Small",
        423 => "Interval Too Brief",
        483 => "Too Many Hops",
        484 => "Address Incomplete",
        485 => "Ambiguous",
        489 => "Bad Event",
        493 => "Undecipherable",
        502 => "Bad Gateway",
        504 => "Server Time-out",
        505 => "Version Not Supported",
        513 => "Message Too Large",
        580 => "Precondition Failure",
        600 => "Busy Everywhere",
        604 => "Does Not Exist Anywhere",
        606 => "Not Acceptable",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        415 => "Unsupported Media Type",
        420 => "Bad Extension",
        480 => "Temporarily Unavailable",
        481 => "Call/Transaction Does Not Exist",
        482 => "Loop Detected",
        486 => "Busy Here",
        487 => "Request Terminated",
        488 => "Not Acceptable Here",
        469 => "Bad Info Package",
        491 => "Request Pending",
        500 => "Server Internal Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        603 => "Decline",
        _ => "Unknown",
    }
}

fn check_headers(h: &[Header]) -> Result<(), CommandError> {
    for x in h {
        if !is_token(&x.name) || !is_safe_value(&x.value) {
            return Err(CommandError::InvalidArgument(format!("bad header {:?}", x.name)));
        }
        if RESERVED.iter().any(|r| crate::msg::same_name(r, &x.name)) {
            return Err(CommandError::InvalidArgument(format!("header {} is managed by the engine", x.name)));
        }
    }
    Ok(())
}

fn check_sdp(b: &[u8]) -> Result<(), CommandError> {
    if sdp::is_valid(b) { Ok(()) } else { Err(CommandError::InvalidArgument("body is not SDP".into())) }
}

/// Where responses to `req` (received from `src`) go: RFC 3261 §18.2.2
/// with RFC 3581 rport; reliable transports reuse the connection.
fn response_dest(req: &SipMessage, src: Dest) -> Dest {
    if src.proto.is_stream() {
        return src;
    }
    let port = match req.top_via() {
        Some(v) if !v.rport => v.port.unwrap_or(5060),
        _ => src.addr.port(),
    };
    Dest::new(Proto::Udp, SocketAddr::new(src.addr.ip(), port))
}

fn server_key(req: &SipMessage) -> Option<ServerKey> {
    let via = req.top_via()?;
    let method = match req.method()? {
        Method::Ack => Method::Invite,
        m => m.clone(),
    };
    let sent_by = via.sent_by();
    let branch = match via.branch {
        Some(b) if b.starts_with("z9hG4bK") => b,
        // RFC 2543 peers: match on the request's identity instead.
        _ => format!("2543|{}|{}|{}|{sent_by}", req.call_id()?, req.from_tag().unwrap_or_default(), req.cseq()?.0),
    };
    Some(ServerKey { branch, sent_by, method })
}

/// The sans-IO UA engine.
pub struct UaEngine {
    cfg: UaConfig,
    entropy: Box<dyn Entropy>,
    ids: IdAllocator,
    next_txn: u64,
    next_resolve: u64,
    timer_seq: u64,
    legs: HashMap<UaLegId, Leg>,
    dialogs: HashMap<(String, String, String), UaLegId>,
    /// Sharded runtime: the dialogs of all shards (`Replaces` across shards).
    directory: Option<std::sync::Arc<crate::shard::DialogDirectory>>,
    /// Ownership lease: at this engine-clock time the engine halts by
    /// itself (`set_lease`). Not persisted.
    lease_until: Option<u64>,
    merged: HashMap<(String, String, u32), UaLegId>,
    txns: HashMap<TxnId, TxnEntry>,
    client_keys: HashMap<ClientKey, TxnId>,
    server_keys: HashMap<ServerKey, TxnId>,
    timers: BinaryHeap<Reverse<(u64, u64, TimerRef)>>,
    transmits: VecDeque<Transmit>,
    events: VecDeque<EventEnvelope>,
    resolves: VecDeque<ResolveRequest>,
    pending_resolve: HashMap<u64, PendingResolve>,
    draining: bool,
    stats: UaStats,
    /// Engine-wide event sequence (`EventEnvelope::log_seq`).
    event_seq: u64,
    /// Owner epoch (0: single-node, no fencing).
    epoch: u64,
    /// Keyed operations (`submit_keyed`) and their outcomes.
    ops: HashMap<String, OpRecord>,
    op_keys: HashMap<OperationId, String>,
    /// Ended legs, oldest first.
    tombstones: graves::Graves,
    /// Durable-mode bookkeeping: what changed since the last transition.
    jr: Journal,
}

/// Status of a keyed operation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
pub enum OpStatus {
    /// Accepted; no protocol outcome yet.
    Accepted,
    /// The leg is answered (Originate) or the operation completed.
    Completed {
        code: u16,
    },
    Failed {
        cause: Cause,
    },
    /// The leg ended.
    Ended {
        cause: Cause,
    },
}

/// A keyed operation as recorded.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
pub struct OpRecord {
    pub key: String,
    /// Hash of the command's semantic parameters (`submit_keyed`).
    pub fingerprint: u64,
    pub op: OperationId,
    pub leg: UaLegId,
    pub status: OpStatus,
}

/// What `submit_keyed` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyedAccepted {
    pub op: OperationId,
    pub leg: UaLegId,
    /// The key was already known with the same command: nothing new was
    /// done (no second INVITE); `status` is its outcome so far.
    pub replayed: bool,
    pub status: OpStatus,
}

/// An ended leg, kept for a while so a consumer that missed its events can
/// learn the outcome (cause kind, SIP status, Q.850 and detail; not a 3xx's
/// contacts).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "recovery", derive(serde::Serialize, serde::Deserialize))]
pub struct Tombstone {
    pub leg: UaLegId,
    pub call_id: String,
    pub dialog: Option<SipDialogId>,
    pub cause: Cause,
    /// Sequence number of the leg's last event (its `Terminated`).
    pub last_seq: u64,
}

#[derive(Clone, Debug)]
pub enum LegOutcome {
    Active(LegSnapshot),
    Ended(Tombstone),
    /// Never known here, or forgotten (retention passed).
    Unknown,
}

/// Durable-mode change tracking.
#[derive(Debug, Default)]
struct Journal {
    #[cfg_attr(not(feature = "recovery"), allow(dead_code, reason = "journal positions are only handed out with the recovery feature"))]
    seq: u64,
    legs: std::collections::BTreeSet<UaLegId>,
    txns: std::collections::BTreeSet<TxnId>,
    txns_removed: std::collections::BTreeSet<TxnId>,
    ops: std::collections::BTreeSet<String>,
    ops_removed: std::collections::BTreeSet<String>,
    tombstones: std::collections::BTreeSet<UaLegId>,
    tombstones_removed: std::collections::BTreeSet<UaLegId>,
    /// A commit failed or ownership was revoked: no more effects.
    halted: bool,
}

impl UaEngine {
    pub fn new(cfg: UaConfig) -> Self {
        Self::with_entropy(cfg, Box::new(crate::ids::SystemEntropy::default()), IdAllocator::new())
    }

    /// With a given randomness source and a shared id allocator.
    pub fn with_entropy(cfg: UaConfig, entropy: Box<dyn Entropy>, ids: IdAllocator) -> Self {
        Self {
            cfg,
            entropy,
            ids,
            next_txn: 0,
            next_resolve: 0,
            timer_seq: 0,
            legs: HashMap::new(),
            dialogs: HashMap::new(),
            directory: None,
            lease_until: None,
            merged: HashMap::new(),
            txns: HashMap::new(),
            client_keys: HashMap::new(),
            server_keys: HashMap::new(),
            timers: BinaryHeap::new(),
            transmits: VecDeque::new(),
            events: VecDeque::new(),
            resolves: VecDeque::new(),
            pending_resolve: HashMap::new(),
            draining: false,
            stats: UaStats::default(),
            event_seq: 0,
            epoch: 0,
            ops: HashMap::new(),
            op_keys: HashMap::new(),
            tombstones: graves::Graves::default(),
            jr: Journal::default(),
        }
    }

    pub fn config(&self) -> &UaConfig {
        &self.cfg
    }

    pub fn ids(&self) -> &IdAllocator {
        &self.ids
    }

    // ------------------------------------------------------------ output --

    /// The next message to send. Nothing in durable mode: use `take_transition`.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        if self.cfg.durable || self.jr.halted {
            return None;
        }
        self.transmits.pop_front()
    }

    /// The next event. Nothing in durable mode: use `take_transition`.
    pub fn poll_event(&mut self) -> Option<EventEnvelope> {
        if self.cfg.durable {
            return None;
        }
        self.events.pop_front()
    }

    // ------------------------------------------- outcomes and ownership --

    // ------------------------------------------------------------- query --

    // ------------------------------------------------------------ helpers --

    fn token(&mut self) -> String {
        format!("{:016x}", self.entropy.next_u64())
    }

    /// A new Call-ID; a shard draws until it routes to itself (expected
    /// `count` draws).
    fn call_id(&mut self) -> String {
        let Some(sh) = self.cfg.shard.filter(|s| s.count > 1) else { return self.token() };
        loop {
            let c = self.token();
            if crate::shard::shard_of_call_id(&c, sh.count) == sh.index {
                return c;
            }
        }
    }

    fn branch(&mut self) -> String {
        format!("z9hG4bK{:016x}{:08x}", self.entropy.next_u64(), self.entropy.next_u64() >> 32)
    }

    fn rand_below(&mut self, n: u64) -> u64 {
        self.entropy.next_u64().checked_rem(n).unwrap_or(0)
    }

    fn local_addr(&self, p: Proto) -> Option<SocketAddr> {
        self.cfg.local.iter().find(|(q, _)| *q == p).map(|(_, a)| *a)
    }

    fn contact_for(&self, p: Proto, secure: bool) -> Option<String> {
        let a = self.local_addr(p)?;
        let scheme = if secure && p.is_tls() { "sips" } else { "sip" };
        let tp = match p {
            Proto::Udp => "",
            Proto::Tcp => ";transport=tcp",
            Proto::Tls if secure => "",
            Proto::Tls => ";transport=tls",
            Proto::Ws => ";transport=ws",
            Proto::Wss => ";transport=wss",
        };
        Some(format!("{scheme}:{}@{a}{tp}", self.cfg.contact_user))
    }

    fn schedule(&mut self, at: u64, r: TimerRef) {
        self.timer_seq = self.timer_seq.wrapping_add(1);
        self.timers.push(Reverse((at, self.timer_seq, r)));
    }

    fn arm_leg(&mut self, leg: &mut Leg, t: LegTimer, at: u64) {
        leg.arm(t, at);
        self.schedule(at, TimerRef::Leg(leg.id, t));
    }

    fn emit(&mut self, leg: &mut Leg, op: Option<OperationId>, event: UaEvent) {
        // Every SDP from the peer reaches the application through an event.
        let remote_sdp = match &event {
            UaEvent::IncomingInvite(e) => e.sdp.as_deref(),
            UaEvent::Provisional(e) => e.sdp.as_deref(),
            UaEvent::Accepted(e) => e.sdp.as_deref(),
            UaEvent::Ack(e) => e.sdp.as_deref(),
            UaEvent::RemoteOffer(e) => e.sdp.as_deref(),
            UaEvent::Completed(e) => e.sdp.as_deref(),
            _ => None,
        };
        if let Some(b) = remote_sdp {
            leg.ext.rtp_dtmf = crate::dtmf::sdp_has_telephone_event(b);
        }
        if !event.is_critical() && self.events.len() >= self.cfg.max_pending_events {
            // No room: the leg is failed explicitly instead of dropping
            // this event silently (the Failed/Terminated that follow are
            // critical and always queued; there is at most one per leg).
            self.stats.events_shed = self.stats.events_shed.saturating_add(1);
            leg.overloaded = true;
            return;
        }
        leg.seq = leg.seq.saturating_add(1);
        self.event_seq = self.event_seq.saturating_add(1);
        let status = match &event {
            UaEvent::Accepted(a) => Some((op, OpStatus::Completed { code: a.status.code })),
            UaEvent::Completed(c) => Some((op, OpStatus::Completed { code: c.status.code })),
            UaEvent::Failed(f) => Some((op, OpStatus::Failed { cause: f.cause.clone() })),
            UaEvent::Terminated(t) => {
                leg.ext.end_cause = Some(Box::new(t.cause.clone()));
                Some((leg.origin_op, OpStatus::Ended { cause: t.cause.clone() }))
            }
            _ => None,
        };
        if let Some((Some(o), st)) = status
            && let Some(k) = self.op_keys.get(&o).cloned()
            && let Some(r) = self.ops.get_mut(&k)
        {
            r.status = st;
            if self.cfg.durable {
                self.jr.ops.insert(k);
            }
        }
        let log_seq = self.event_seq;
        self.events.push_back(EventEnvelope { leg: leg.id, seq: leg.seq, log_seq, generation: Generation(leg.generation), op, dialog: leg.dialog_id(), event });
    }

    fn send_raw(&mut self, dest: Dest, data: Arc<[u8]>, txn: Option<TxnId>) {
        if self.jr.halted {
            return;
        }
        self.transmits.push_back(Transmit { dest, data, txn, epoch: self.epoch });
    }

    fn new_txn_id(&mut self) -> TxnId {
        self.next_txn = self.next_txn.wrapping_add(1);
        TxnId(self.next_txn)
    }

    /// Run a closure on a leg taken out of the map; put it back unless it
    /// terminated (then clean up everything that indexes it).
    fn with_leg<R>(&mut self, id: UaLegId, now: u64, f: impl FnOnce(&mut Self, &mut Leg) -> R) -> Option<R> {
        let mut leg = self.legs.remove(&id)?;
        let r = f(self, &mut leg);
        self.mark_leg(id);
        if leg.overloaded && leg.phase != Phase::Terminated {
            leg.overloaded = false;
            let cause = Cause::new(CauseKind::Overload).with_detail("event queue full");
            self.emit(&mut leg, None, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
            self.hangup_leg(&mut leg, Some("Q.850;cause=42".into()), Some(503), cause, now);
        }
        if leg.phase == Phase::Terminated {
            self.cleanup(&mut leg, now);
        } else {
            self.legs.insert(id, leg);
        }
        Some(r)
    }

    fn cleanup(&mut self, leg: &mut Leg, now: u64) {
        self.bury(leg);
        // RFC 3261 §15.1.2: every request of the dialog still waiting for a
        // final gets 487 (a non-INVITE server transaction in Trying has no
        // timer of its own and would otherwise never end).
        let tag = leg.local_tag.clone();
        let pending =
            [leg.invite_txn.filter(|_| leg.role == Role::Uas), leg.server_reinvite.take(), leg.server_update.take(), leg.ext.refer.take_server_pending()];
        for t in pending.into_iter().flatten() {
            let owed = self
                .txns
                .get(&t)
                .is_some_and(|e| matches!(e.txn.kind, crate::txn::Kind::InviteServer | crate::txn::Kind::NonInviteServer) && !e.txn.final_sent());
            if owed {
                self.reply_simple(t, 487, Some(&tag), &[], now);
            }
        }
        for t in leg.dialog_tags.drain(..) {
            let key = (leg.call_id.clone(), leg.local_tag.clone(), t);
            if let Some(dir) = &self.directory {
                dir.remove(&key);
            }
            self.dialogs.remove(&key);
        }
        if let Some(k) = leg.merged_key.take() {
            self.merged.remove(&k);
        }
        leg.timers.clear();
        // A client INVITE still waiting for a final has no timer of its
        // own (timer B stops at the first provisional): drop it with the leg.
        for t in [leg.invite_txn, leg.client_reinvite].into_iter().flatten() {
            let drop_it = self.txns.get(&t).is_some_and(|e| matches!(e.txn.kind, crate::txn::Kind::InviteClient) && e.txn.state == TxState::Proceeding);
            if drop_it {
                self.remove_txn(t);
            }
        }
        self.pending_resolve.retain(|_, p| p.leg != leg.id);
    }

    /// Remember how `leg` ended (bounded).
    fn bury(&mut self, leg: &Leg) {
        if self.cfg.max_tombstones == 0 {
            return;
        }
        let local = Cause::new(CauseKind::Local);
        let cause = leg.ext.end_cause.as_deref().unwrap_or(&local);
        let evicted = self.tombstones.push(leg.id, (&leg.call_id, &leg.local_tag, leg.remote_tag.as_deref()), cause, leg.seq, self.cfg.max_tombstones);
        if self.cfg.durable {
            for old in evicted {
                self.jr.tombstones.remove(&old);
                self.jr.tombstones_removed.insert(old);
            }
        }
        if self.cfg.durable {
            self.jr.tombstones.insert(leg.id);
        }
    }

    fn remove_txn(&mut self, t: TxnId) {
        if self.cfg.durable {
            self.jr.txns.remove(&t);
            self.jr.txns_removed.insert(t);
        }
        if let Some(e) = self.txns.remove(&t) {
            match e.key {
                TxnKey::Client(k) => {
                    self.client_keys.remove(&k);
                }
                TxnKey::Server(k) => {
                    self.server_keys.remove(&k);
                }
            }
        }
    }

    fn terminate(&mut self, leg: &mut Leg, cause: Cause) {
        if leg.phase == Phase::Terminated {
            return;
        }
        leg.set_phase(Phase::Terminated);
        let op = leg.origin_op;
        self.emit(leg, op, UaEvent::Terminated(TerminationEvent { cause }));
    }

    fn fail(&mut self, leg: &mut Leg, op: Option<OperationId>, cause: Cause) {
        self.emit(leg, op, UaEvent::Failed(FailureEvent { cause: cause.clone(), leg_failed: true, retry_after_ms: None }));
        self.terminate(leg, cause);
    }

    fn register_dialog(&mut self, leg: &mut Leg, tag: &str) {
        if !leg.dialog_tags.iter().any(|t| t == tag) {
            leg.dialog_tags.push(tag.to_string());
        }
        let key = (leg.call_id.clone(), leg.local_tag.clone(), tag.to_string());
        self.publish_dialog(leg, &key);
        self.dialogs.insert(key, leg.id);
    }

    /// List a dialog in the shared directory (sharded runtimes).
    fn publish_dialog(&self, leg: &mut Leg, key: &(String, String, String)) {
        if let Some(dir) = &self.directory {
            let status = leg.status.get_or_insert_with(|| std::sync::Arc::new(crate::shard::LegStatus::new(leg.role, leg.phase))).clone();
            dir.insert(key.clone(), self.cfg.shard.map_or(0, |s| s.index), leg.id, status);
        }
    }

    fn unregister_dialog(&mut self, leg: &mut Leg, tag: &str) {
        leg.dialog_tags.retain(|t| t != tag);
        let key = (leg.call_id.clone(), leg.local_tag.clone(), tag.to_string());
        if let Some(dir) = &self.directory {
            dir.remove(&key);
        }
        self.dialogs.remove(&key);
    }

    /// Share this engine's dialogs with the other shards of a runtime
    /// (publishes the ones it already has, e.g. after a restore).
    pub fn set_dialog_directory(&mut self, dir: std::sync::Arc<crate::shard::DialogDirectory>) {
        self.directory = Some(dir);
        let keys: Vec<((String, String, String), UaLegId)> = self.dialogs.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (k, id) in keys {
            if let Some(mut leg) = self.legs.remove(&id) {
                self.publish_dialog(&mut leg, &k);
                self.legs.insert(id, leg);
            }
        }
    }

    // ------------------------------------------------------ transactions --

    // ------------------------------------------------------------ timers --

    // ----------------------------------------------------------- inbound --

    // ------------------------------------------------------- UAC replies --

    // ---------------------------------------------------------- commands --
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_rules() {
        let (r, rs) = route_request("sip:b@10.0.0.2", &["<sip:p1;lr>".into(), "<sip:p2;lr>".into()]);
        assert_eq!(r, "sip:b@10.0.0.2");
        assert_eq!(rs.len(), 2);
        let (r, rs) = route_request("sip:b@10.0.0.2", &["<sip:strict@p1>".into(), "<sip:p2;lr>".into()]);
        assert_eq!(r, "sip:strict@p1");
        assert_eq!(rs, vec!["<sip:p2;lr>".to_string(), "<sip:b@10.0.0.2>".to_string()]);
    }

    #[test]
    fn uri_targets() {
        let Some(Target::Ready(d)) = uri_target("sip:a@10.1.2.3:5070;transport=tcp") else { panic!() };
        assert_eq!((d.proto, d.addr.to_string()), (Proto::Tcp, "10.1.2.3:5070".to_string()));
        let Some(Target::Ready(d)) = uri_target("sips:a@[::1]") else { panic!() };
        assert_eq!((d.proto, d.addr.port()), (Proto::Tls, 5061));
        let Some(Target::Resolve(h, p, pr, s)) = uri_target("sip:example.com") else { panic!() };
        assert_eq!((h.as_str(), p, pr, s), ("example.com", None, None, false));
    }

    #[test]
    fn response_destination() {
        let mut r = SipMessage::request(Method::Bye, "sip:x");
        r.push_header("Via", "SIP/2.0/UDP 10.0.0.1:5080;branch=z9hG4bK1");
        let src = Dest::new(Proto::Udp, "192.0.2.1:40000".parse().unwrap());
        assert_eq!(response_dest(&r, src).addr.to_string(), "192.0.2.1:5080");
        r.set_header("Via", "SIP/2.0/UDP 10.0.0.1:5080;branch=z9hG4bK1;rport");
        assert_eq!(response_dest(&r, src).addr.to_string(), "192.0.2.1:40000");
    }
}
