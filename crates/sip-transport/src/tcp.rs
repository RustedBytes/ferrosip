//! TCP/TLS transport modelled on Kamailio's `tcp_main.c` / `tcp_read.c`.
//!
//! ```text
//!              accept()                        Arc<Conn> + wake
//!  listeners ──────────► tcp-main ─────────────────────────────┐
//!                         (least-loaded reader, max_connections)│
//!                                                               ▼
//!  any thread ── send() ──► conn table ──► direct write   tcp-reader-0..N
//!  (workers, tm timer)      by_id/by_addr  (per-conn lock)  epoll (edge-trig.)
//!                              │           would-block →    read → frame by
//!                              │           queue (wq_max)   Content-Length →
//!                              └─ miss → non-blocking       Handler; flush
//!                                 connect, adopt by reader  queues on EPOLLOUT;
//!                                                           idle-timeout sweep
//! ```
//!
//! Differences from Kamailio, all consequences of threads vs processes:
//! * Kamailio passes fds between `tcp_main` and reader *processes* over unix
//!   sockets and hands idle connections back to `tcp_main`. Threads share
//!   memory, so a connection stays pinned to one reader for its lifetime and
//!   only an `Arc<Conn>` is handed over (once).
//! * The connection table is a sharded map instead of a hash in shm guarded by
//!   a global TCP lock.
//!
//! WebSocket (WS/WSS, RFC 7118) is a layer on the same connections: the reader
//! runs the HTTP upgrade, then de-frames instead of Content-Length framing, and
//! `write()` prepends a frame header. Outbound `ws:`/`wss:` connections are
//! WebSocket clients: `connect()` sends the Upgrade, and SIP messages queue
//! until the 101 arrives (frames masked, RFC 6455 §5.3).

use crate::tls::TlsConfig;
use crate::ws::{self, Handshake, Parsed, WsOpts, op};
use crate::{Scratch, dispatch};
use mio::net::{TcpListener, TcpStream};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, Connection, ServerConnection};
use sip_core::limit::{KeyedLimiter, Limiter, Permit};
use sip_core::sync::lock;
use sip_core::{ConnId, Dest, Handler, Outbound, Proto, ShardedMap, TransportEvent};
use sip_parser::{Frame, stream_frame};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
mod reader;
mod writing;

const WAKER: Token = Token(usize::MAX);
/// Smaller messages are sent uncompressed even with permessage-deflate
/// (allowed per message by RFC 7692; saves CPU where it can't pay off).
const WS_DEFLATE_MIN: usize = 128;

/// Kamailio core parameters of the same names.
#[derive(Clone, Debug)]
pub struct TcpOpts {
    /// `tcp_children`
    pub readers: usize,
    /// `tcp_max_connections`
    pub max_connections: usize,
    /// `tcp_connection_lifetime`: idle connections are closed after this.
    pub connection_lifetime: Duration,
    /// `tcp_conn_wq_max`: per-connection write-queue limit; exceeding it closes.
    pub conn_wq_max: usize,
    /// Maximum size of one SIP message on a stream.
    pub max_msg_size: usize,
    /// WebSocket listener options (Origin allow-list, permessage-deflate).
    pub ws: WsOpts,
    /// `tcp_connect_timeout`: an outbound connection (incl. TLS handshake)
    /// not usable after this is closed and its transactions failed with 477.
    pub connect_timeout: Duration,
    /// `tcp_keepalive` + `tcp_keepidle`: kernel keep-alive probes after this idle time.
    pub keepalive: Option<Duration>,
    /// `tcp_accept_aliases`: honour Via `;alias` (RFC 5923) on incoming requests.
    pub accept_aliases: bool,
    /// `tcp_accept_iplimit`: inbound connections per source IP (0 = no limit).
    pub accept_iplimit: usize,
}

impl Default for TcpOpts {
    fn default() -> Self {
        Self {
            readers: 2,
            max_connections: 4096,
            connection_lifetime: Duration::from_secs(120),
            conn_wq_max: 256 * 1024,
            max_msg_size: 64 * 1024,
            ws: WsOpts::default(),
            connect_timeout: Duration::from_secs(10),
            keepalive: None,
            accept_aliases: false,
            accept_iplimit: 1024,
        }
    }
}

/// One open stream connection, as `TcpService::connections` reports it.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    pub id: ConnId,
    pub proto: Proto,
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
    /// We dialled it.
    pub outbound: bool,
    /// Handshake / WebSocket upgrade done.
    pub established: bool,
    pub age_ms: u64,
    pub idle_ms: u64,
    /// RFC 5923 aliases published for it.
    pub aliases: Vec<SocketAddr>,
    pub tls_version: Option<String>,
    /// TLS server name the client asked for.
    pub sni: Option<String>,
}

enum ConnIo {
    /// Pending bytes not yet accepted by the kernel.
    Plain(Vec<u8>),
    /// rustls keeps its own outgoing buffer (bounded by `set_buffer_limit`).
    Tls(Box<Connection>),
}

pub struct Conn {
    pub id: ConnId,
    pub proto: Proto,
    pub peer: SocketAddr,
    stream: TcpStream,
    /// Write side for plain TCP; whole session for TLS (reads need it too).
    io: Mutex<ConnIo>,
    last_active: AtomicU64,
    closed: AtomicBool,
    /// WS/WSS: set once the 101 has been sent; frames may only flow after it.
    ws_open: AtomicBool,
    /// permessage-deflate negotiated: compress outgoing messages.
    ws_deflate: AtomicBool,
    /// We dialled it.
    outbound: bool,
    /// Usable: TCP connected, TLS handshake finished, and for WS/WSS the
    /// upgrade done (101 sent or received). Until then the connection is
    /// bound by `tcp_connect_timeout`, inbound too: a peer that connects and
    /// never completes its handshake can't hold a slot for the idle lifetime.
    established: AtomicBool,
    created: u64,
    /// RFC 5923 aliases published for this connection.
    aliases: Mutex<Vec<SocketAddr>>,
    reader: usize,
    /// Outbound WS/WSS: our Sec-WebSocket-Key (frames we send are masked).
    ws_key: Option<String>,
    /// Outbound WS/WSS: SIP messages queued until the 101 arrives.
    ws_pending: Mutex<Vec<Vec<u8>>>,
}

impl Conn {
    fn io(&self) -> MutexGuard<'_, ConnIo> {
        lock(&self.io)
    }
}

struct ReaderHandle {
    tx: Sender<Arc<Conn>>,
    waker: Waker,
    load: AtomicUsize,
}

pub struct TcpService {
    opts: TcpOpts,
    /// Swapped whole when the TLS files change ([`TcpService::watch_tls`]):
    /// new handshakes take the new configuration, open connections keep
    /// theirs.
    tls: std::sync::RwLock<Option<Arc<TlsConfig>>>,
    by_id: ShardedMap<ConnId, Arc<Conn>>,
    by_addr: ShardedMap<(Proto, SocketAddr), ConnId>,
    readers: Vec<ReaderHandle>,
    pending: Mutex<Vec<(Poll, Receiver<Arc<Conn>>)>>,
    next_id: AtomicU64,
    /// `tcp_max_connections`: inbound and outbound share one budget.
    slots: Limiter,
    /// `tcp_accept_iplimit`: inbound connections per source IP.
    per_ip: KeyedLimiter<IpAddr>,
    epoch: Instant,
}

/// A fresh frame mask (RFC 6455 §5.3: unpredictable).
fn mask() -> [u8; 4] {
    let mut m = [0u8; 4];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut m).is_err() {
        sip_core::elog!("ws: no system randomness for a frame mask");
    }
    m
}

fn would_block(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::NotConnected)
}

/// Write as much as the kernel takes right now; returns bytes written.
fn write_some(mut s: &TcpStream, buf: &[u8]) -> io::Result<usize> {
    let mut rest = buf;
    while !rest.is_empty() {
        match s.write(rest) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => rest = rest.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if would_block(&e) => break,
            Err(e) => return Err(e),
        }
    }
    // Written: what is no longer left (`rest` is a suffix of `buf`).
    Ok(buf.len().saturating_sub(rest.len()))
}

/// Grow `buf` by up to `n` bytes that `read` fills in; keeps only the bytes
/// `read` reports and returns its result.
fn read_into_tail(buf: &mut Vec<u8>, n: usize, read: impl FnOnce(&mut [u8]) -> io::Result<usize>) -> io::Result<usize> {
    let len = buf.len();
    buf.resize(len.saturating_add(n), 0);
    let r = read(buf.get_mut(len..).unwrap_or_default());
    buf.truncate(len.saturating_add(*r.as_ref().unwrap_or(&0)));
    r
}

fn flush_tls(mut s: &TcpStream, sess: &mut Connection) -> io::Result<()> {
    while sess.wants_write() {
        match sess.write_tls(&mut s) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if would_block(&e) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn flush(conn: &Conn) -> io::Result<()> {
    match &mut *conn.io() {
        ConnIo::Plain(wq) => {
            let n = write_some(&conn.stream, wq)?;
            wq.drain(..n);
            Ok(())
        }
        ConnIo::Tls(sess) => flush_tls(&conn.stream, sess),
    }
}

/// Read what's available into `rbuf` (plaintext for TLS), stopping once it
/// holds `cap` bytes so one sender can't grow it without bound or hold a
/// TLS session lock for an entire flood.
fn read_available(conn: &Conn, rbuf: &mut Vec<u8>, cap: usize) -> io::Result<ReadEnd> {
    let mut s = &conn.stream;
    if !conn.proto.is_tls() {
        loop {
            if rbuf.len() >= cap {
                return Ok(ReadEnd::Full);
            }
            match read_into_tail(rbuf, 16 * 1024, |b| s.read(b)) {
                Ok(0) => return Ok(ReadEnd::Eof),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(ReadEnd::Drained),
                Err(e) => return Err(e),
            }
        }
    }
    let mut io = conn.io();
    let ConnIo::Tls(sess) = &mut *io else { return Err(io::Error::other("TLS connection without a TLS session")) };
    let (mut eof, mut full) = (false, false);
    loop {
        if rbuf.len() >= cap {
            full = true;
            break;
        }
        match sess.read_tls(&mut s) {
            Ok(0) => eof = true,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
        let st = sess.process_new_packets().map_err(|e| {
            #[allow(clippy::let_underscore_must_use, reason = "closing anyway")]
            let _ = flush_tls(&conn.stream, sess); // try to send the alert
            io::Error::new(ErrorKind::InvalidData, e)
        })?;
        let n = st.plaintext_bytes_to_read();
        if n > 0 {
            read_into_tail(rbuf, n, |b| sess.reader().read_exact(b).map(|()| b.len()))?;
        }
        if eof || st.peer_has_closed() {
            eof = true;
            break;
        }
    }
    // Handshake replies, and application data queued before the handshake
    // finished, become sendable here.
    flush_tls(&conn.stream, sess)?;
    Ok(if eof {
        ReadEnd::Eof
    } else if full {
        ReadEnd::Full
    } else {
        ReadEnd::Drained
    })
}

/// How a `read_available` call ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadEnd {
    /// Everything the kernel had was read.
    Drained,
    /// The peer closed its side.
    Eof,
    /// The buffer reached its cap with data still waiting: process, then
    /// read again (edge-triggered polling needs the socket drained).
    Full,
}

struct Local {
    conn: Arc<Conn>,
    rbuf: Vec<u8>,
    start: usize,
    ws: Option<WsLocal>,
}

/// Reader-side WebSocket state.
#[derive(Default)]
struct WsLocal {
    open: bool,
    /// Reassembly buffer for a fragmented message and its opcode (0 = none).
    frag: Vec<u8>,
    frag_op: u8,
    frag_rsv1: bool,
    /// permessage-deflate state for client→server messages.
    inflater: Option<ws::Inflater>,
    inflated: Vec<u8>,
    /// A keep-alive ping is outstanding.
    pinged: bool,
}

impl TcpService {
    /// The TLS configuration new connections take.
    fn tls_now(&self) -> Option<Arc<TlsConfig>> {
        self.tls.read().ok().and_then(|t| t.clone())
    }

    /// Swaps in a new TLS configuration (for new connections).
    pub fn set_tls(&self, tls: TlsConfig) {
        if let Ok(mut t) = self.tls.write() {
            *t = Some(Arc::new(tls));
        }
    }

    /// Reloads the TLS configuration whenever one of its files changes
    /// (checked every `every`): a refreshed CRL or OCSP staple, a renewed
    /// certificate, without a restart. A reload that fails keeps the
    /// configuration in use and is logged; the next change is tried again.
    pub fn watch_tls(self: &Arc<Self>, files: crate::tls::TlsFiles, need_server: bool, every: std::time::Duration) {
        let me = Arc::downgrade(self);
        let paths = crate::tls::files(&files);
        let mut last = crate::tls::stamp(&paths);
        let spawned = std::thread::Builder::new().name("tls-watch".into()).spawn(move || {
            loop {
                std::thread::sleep(every);
                let Some(svc) = me.upgrade() else { return };
                let now = crate::tls::stamp(&paths);
                if now == last {
                    continue;
                }
                last = now;
                match crate::tls::load(&files, need_server) {
                    Ok(t) => {
                        svc.set_tls(t);
                        sip_core::log::log(sip_core::log::L_INFO, "tls: files changed, reloaded");
                    }
                    Err(e) => sip_core::elog!("tls: files changed, but the reload failed (the old ones stay): {e}"),
                }
            }
        });
        if let Err(e) = spawned {
            sip_core::elog!("tls: no watcher thread: {e}");
        }
    }

    pub fn new(opts: TcpOpts, tls: Option<TlsConfig>) -> io::Result<Arc<Self>> {
        let mut readers = Vec::new();
        let mut pending = Vec::new();
        for _ in 0..opts.readers.max(1) {
            let poll = Poll::new()?;
            let waker = Waker::new(poll.registry(), WAKER)?;
            let (tx, rx) = mpsc::channel();
            readers.push(ReaderHandle { tx, waker, load: AtomicUsize::new(0) });
            pending.push((poll, rx));
        }
        let (slots, per_ip) = (Limiter::new(opts.max_connections), KeyedLimiter::new(opts.accept_iplimit));
        Ok(Arc::new(Self {
            opts,
            tls: std::sync::RwLock::new(tls.map(Arc::new)),
            by_id: ShardedMap::new(256),
            by_addr: ShardedMap::new(256),
            readers,
            pending: Mutex::new(pending),
            next_id: AtomicU64::new(1),
            slots,
            per_ip,
            epoch: Instant::now(),
        }))
    }

    /// Graceful shutdown, last step: send TLS `close_notify` (best effort,
    /// non-blocking) and close every connection.
    pub fn close_all(&self) {
        let mut all = Vec::new();
        self.by_id.for_each_mut(|_, c| all.push(c.clone()));
        for conn in all {
            self.kill(&conn);
            if let ConnIo::Tls(sess) = &mut *conn.io() {
                sess.send_close_notify();
                #[allow(clippy::let_underscore_must_use, reason = "closing anyway")]
                let _ = flush_tls(&conn.stream, sess);
            }
            #[allow(clippy::let_underscore_must_use, reason = "closing anyway")]
            let _ = conn.stream.shutdown(Shutdown::Both);
        }
    }

    /// A snapshot of every open stream connection (for `core.connections`).
    /// TLS details come from connections whose session isn't busy right now
    /// (never blocks a sender).
    pub fn connections(&self) -> Vec<ConnInfo> {
        let mut all = Vec::new();
        self.by_id.for_each_mut(|_, c| all.push(c.clone()));
        let now = self.now();
        let mut out: Vec<ConnInfo> = all
            .iter()
            .map(|c| {
                let (tls_version, sni) = match c.io.try_lock().as_deref() {
                    Ok(ConnIo::Tls(sess)) => {
                        let v = sess.protocol_version().map(|v| format!("{v:?}"));
                        let sni = match &**sess {
                            Connection::Server(s) => s.server_name().map(str::to_string),
                            Connection::Client(_) => None,
                        };
                        (v, sni)
                    }
                    _ => (None, None),
                };
                ConnInfo {
                    id: c.id,
                    proto: c.proto,
                    peer: c.peer,
                    local: c.stream.local_addr().ok(),
                    outbound: c.outbound,
                    established: c.established.load(Ordering::Relaxed),
                    age_ms: now.saturating_sub(c.created),
                    idle_ms: now.saturating_sub(c.last_active.load(Ordering::Relaxed)),
                    aliases: c.aliases.lock().map_or_default(|a| a.clone()),
                    tls_version,
                    sni,
                }
            })
            .collect();
        out.sort_by_key(|c| c.id);
        out
    }

    /// Configured limits (for `core.connections`).
    pub fn limits(&self) -> (usize, usize, Duration) {
        (self.opts.max_connections, self.opts.accept_iplimit, self.opts.connection_lifetime)
    }

    pub fn active_connections(&self) -> usize {
        self.slots.in_use()
    }

    /// Milliseconds since start (connection timestamps).
    fn now(&self) -> u64 {
        millis(self.epoch.elapsed())
    }

    fn tune(&self, s: &TcpStream) {
        #[allow(clippy::let_underscore_must_use, reason = "best effort: the socket works without it")]
        let _ = s.set_nodelay(true);
        if let Some(idle) = self.opts.keepalive {
            let ka =
                socket2::TcpKeepalive::new().with_time(idle).with_interval(idle.checked_div(3).unwrap_or_default().max(Duration::from_secs(1))).with_retries(3);
            #[allow(clippy::let_underscore_must_use, reason = "best effort: the socket works without it")]
            let _ = socket2::SockRef::from(s).set_tcp_keepalive(&ka);
        }
    }

    fn new_conn(&self, stream: TcpStream, peer: SocketAddr, proto: Proto, io: ConnIo, outbound: bool) -> Arc<Conn> {
        let reader = self.readers.iter().enumerate().min_by_key(|(_, r)| r.load.load(Ordering::Relaxed)).map_or(0, |(i, _)| i);
        Arc::new(Conn {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            proto,
            peer,
            stream,
            io: Mutex::new(io),
            last_active: AtomicU64::new(self.now()),
            closed: AtomicBool::new(false),
            ws_open: AtomicBool::new(false),
            ws_deflate: AtomicBool::new(false),
            outbound,
            established: AtomicBool::new(!outbound && !proto.is_tls() && !proto.is_ws()),
            created: self.now(),
            aliases: Mutex::new(Vec::new()),
            reader,
            ws_key: None,
            ws_pending: Mutex::new(Vec::new()),
        })
    }

    /// Claim one of the `tcp_max_connections` slots (atomic: concurrent
    /// accepts and connects can't overshoot). Given back on drop unless
    /// `adopt` keeps it for a live connection (then `release` frees it).
    fn reserve(&self) -> Option<Permit<'_>> {
        self.slots.try_acquire()
    }

    /// Publish in the shared table and hand to the owning reader. On failure
    /// (the reader is gone) the connection is killed and its slot, source-IP
    /// unit and reader load are given back, so a dead reader can't leak the
    /// connection budget.
    fn adopt(&self, conn: &Arc<Conn>, slot: Permit<'_>, ip: Option<IpUnit<'_>>) {
        let Some(r) = self.readers.get(conn.reader) else {
            self.kill(conn);
            return;
        };
        r.load.fetch_add(1, Ordering::Relaxed);
        self.by_id.insert(conn.id, conn.clone());
        self.by_addr.insert((conn.proto, conn.peer), conn.id);
        if r.tx.send(conn.clone()).is_err() || r.waker.wake().is_err() {
            self.kill(conn);
            r.load.fetch_sub(1, Ordering::Relaxed);
            return; // `slot` and `ip` drop: both counts go back down
        }
        slot.keep();
        if let Some(ip) = ip {
            ip.keep();
        }
    }

    fn accepted(&self, stream: TcpStream, peer: SocketAddr, proto: Proto) {
        if sip_core::shutdown::draining() {
            return; // shutting down: no new connections (dropping closes it)
        }
        // Per source IP first, so one host can't fill the global budget.
        let Some(ip) = IpUnit::acquire(&self.per_ip, peer.ip()) else {
            sip_core::stats::inc(tcp_stats().rejected_iplimit);
            reject_log(self.opts.max_connections, peer, Some(self.opts.accept_iplimit));
            return;
        };
        let Some(slot) = self.reserve() else {
            sip_core::stats::inc(tcp_stats().rejected);
            reject_log(self.opts.max_connections, peer, None);
            return; // dropping the stream closes it (and `ip` gives its unit back)
        };
        sip_core::stats::inc(tcp_stats().accepted);
        self.tune(&stream);
        let io = match proto {
            p if p.is_tls() => {
                let Some(cfg) = self.tls_now().and_then(|t| t.server_for(stream.local_addr().ok())) else { return };
                match ServerConnection::new(cfg) {
                    Ok(mut c) => {
                        c.set_buffer_limit(Some(self.opts.conn_wq_max));
                        ConnIo::Tls(Box::new(c.into()))
                    }
                    Err(e) => {
                        sip_core::elog!("tls: {e}");
                        return;
                    }
                }
            }
            _ => ConnIo::Plain(Vec::new()),
        };
        let conn = self.new_conn(stream, peer, proto, io, false);
        self.adopt(&conn, slot, Some(ip));
    }

    /// Asynchronous connect (Kamailio `tcp_async`): returns immediately; data
    /// written before the handshake completes is queued and flushed by the
    /// owning reader on EPOLLOUT.
    #[cfg(test)]
    fn connect(&self, proto: Proto, addr: SocketAddr) -> io::Result<Arc<Conn>> {
        self.connect_from(proto, addr, None)
    }

    /// `connect`, with the socket bound to `local` first (port chosen by the
    /// kernel): the listener picked for the destination on a multi-homed host.
    fn connect_from(&self, proto: Proto, addr: SocketAddr, local: Option<IpAddr>) -> io::Result<Arc<Conn>> {
        let slot = self.reserve().ok_or_else(|| io::Error::other("tcp_max_connections reached"))?;
        let io = match proto {
            Proto::Tcp | Proto::Ws => ConnIo::Plain(Vec::new()),
            Proto::Tls | Proto::Wss => {
                let (cfg, profile_name) = self.tls_now().and_then(|t| t.client_for(&addr)).ok_or_else(|| io::Error::other("outbound TLS needs --tls-ca"))?;
                // Verify by the profile's server_name, else by host name if the
                // destination was configured by name, else by IP.
                let name = match profile_name.or_else(|| sip_core::net::tls_name_for(&addr)) {
                    Some(n) => ServerName::try_from(n).map_err(io::Error::other)?,
                    None => ServerName::from(addr.ip()),
                };
                let mut c = ClientConnection::new(cfg, name).map_err(io::Error::other)?;
                c.set_buffer_limit(Some(self.opts.conn_wq_max));
                ConnIo::Tls(Box::new(c.into()))
            }
            Proto::Udp => return Err(io::Error::other("not a stream protocol")),
        };
        let stream = match local.filter(|ip| ip.is_ipv4() == addr.is_ipv4()) {
            None => TcpStream::connect(addr)?,
            Some(ip) => {
                let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
                sock.bind(&SocketAddr::new(ip, 0).into())?;
                sock.set_nonblocking(true)?;
                match sock.connect(&addr.into()) {
                    Ok(()) => {}
                    // Under way, as mio's own connect: the reader finishes it on EPOLLOUT.
                    Err(e) if e.raw_os_error() == Some(EINPROGRESS) || e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                TcpStream::from_std(sock.into())
            }
        };
        self.tune(&stream);
        let mut conn = self.new_conn(stream, addr, proto, io, true);
        if proto.is_ws() {
            // We are the WebSocket client: send the upgrade first; SIP
            // messages wait for the 101 (see process_ws).
            let mut k = [0u8; 16];
            if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut k).is_err() {
                sip_core::elog!("ws: no system randomness for a Sec-WebSocket-Key");
            }
            let key = ws::base64(&k);
            let host = sip_core::net::tls_name_for(&addr).map_or_else(|| addr.to_string(), |n| format!("{n}:{}", addr.port()));
            let req = ws::client_request(&host, "/", &key);
            let Some(fresh) = Arc::get_mut(&mut conn) else { return Err(io::Error::other("new connection already shared")) };
            fresh.ws_key = Some(key);
            self.adopt(&conn, slot, None);
            self.write_parts(&conn, &[req.as_bytes()])?;
            return Ok(conn);
        }
        self.adopt(&conn, slot, None);
        Ok(conn)
    }

    /// The open connection a send to `dst` would use right now.
    pub fn conn_to(&self, dst: &Dest) -> Option<ConnId> {
        self.lookup(dst).map(|c| c.id)
    }

    fn lookup(&self, dst: &Dest) -> Option<Arc<Conn>> {
        let ok = |c: &Arc<Conn>| c.proto == dst.proto && !c.closed.load(Ordering::Acquire);
        if let Some(c) = dst.conn.and_then(|id| self.by_id.get_cloned(&id)).filter(ok) {
            return Some(c);
        }
        let id = self.by_addr.get_cloned(&(dst.proto, dst.addr))?;
        self.by_id.get_cloned(&id).filter(ok)
    }

    /// Mark dead and unpublish (any thread). The owner releases the fd.
    fn kill(&self, conn: &Conn) {
        if !conn.closed.swap(true, Ordering::AcqRel) {
            self.by_id.remove(&conn.id);
            self.by_addr.remove_if(&(conn.proto, conn.peer), |&id| id == conn.id);
            for a in lock(&conn.aliases).drain(..) {
                self.by_addr.remove_if(&(conn.proto, a), |&id| id == conn.id);
            }
        }
    }

    /// RFC 5923: requests to `addr` may reuse connection `id` (opt-in).
    pub fn add_alias(&self, id: ConnId, addr: SocketAddr) {
        if !self.opts.accept_aliases {
            return;
        }
        let Some(conn) = self.by_id.get_cloned(&id) else { return };
        let mut al = lock(&conn.aliases);
        // kill() sets `closed` before draining the aliases under this lock:
        // checking it here means a racing kill can't leave a by_addr entry
        // pointing at a dead connection.
        if conn.closed.load(Ordering::Acquire) {
            return;
        }
        if addr != conn.peer && !al.contains(&addr) && al.len() < 8 {
            al.push(addr);
            self.by_addr.insert((conn.proto, addr), id);
        }
    }

    pub fn accepts_aliases(&self) -> bool {
        self.opts.accept_aliases
    }

    /// Owner-only: release and tell the modules (tm fails transactions on a
    /// connection that never came up; usrloc drops contacts on lost conns).
    fn close(&self, conn: &Conn, reg: &Registry, handler: &dyn Handler) {
        self.release(conn, reg);
        let ev = TransportEvent::Closed {
            conn: Dest { proto: conn.proto, addr: conn.peer, conn: Some(conn.id), no_connect: false },
            outbound: conn.outbound,
            established: conn.established.load(Ordering::Acquire),
        };
        if sip_core::panic::catch(|| handler.transport_event(&ev)).is_err() {
            sip_core::elog!("tcp: panic in a module's handler for the close of {}", conn.peer);
        }
    }

    /// Owner-only: deregister and close.
    fn release(&self, conn: &Conn, reg: &Registry) {
        self.kill(conn);
        let fd = conn.stream.as_raw_fd();
        #[allow(clippy::let_underscore_must_use, reason = "closing anyway")]
        let _ = reg.deregister(&mut SourceFd(&fd));
        if let ConnIo::Tls(sess) = &mut *conn.io() {
            sess.send_close_notify();
            #[allow(clippy::let_underscore_must_use, reason = "closing anyway")]
            let _ = flush_tls(&conn.stream, sess);
        }
        #[allow(clippy::let_underscore_must_use, reason = "closing anyway")]
        let _ = conn.stream.shutdown(Shutdown::Both);
        self.slots.release();
        if !conn.outbound {
            self.per_ip.release(&conn.peer.ip());
        }
        if let Some(r) = self.readers.get(conn.reader) {
            r.load.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn start(
        self: &Arc<Self>,
        mut listeners: Vec<(TcpListener, Proto)>,
        net: Arc<dyn Outbound>,
        handler: Arc<dyn Handler>,
        worker_base: usize,
    ) -> Result<Vec<JoinHandle<()>>, String> {
        let pending = std::mem::take(&mut *lock(&self.pending));
        let mut hs = Vec::new();
        for (i, (poll, rx)) in pending.into_iter().enumerate() {
            let (svc, net, h) = (self.clone(), net.clone(), handler.clone());
            hs.push(
                thread::Builder::new()
                    .name(format!("tcp-reader-{i}"))
                    .spawn(move || svc.reader_loop(poll, rx, net, h, worker_base.saturating_add(i)))
                    .map_err(|e| format!("cannot start TCP reader thread {i}: {e}"))?,
            );
        }
        if !listeners.is_empty() {
            let poll = Poll::new().map_err(|e| format!("cannot create the TCP accept poller: {e}"))?;
            for (i, (l, proto)) in listeners.iter_mut().enumerate() {
                poll.registry().register(l, Token(i), Interest::READABLE).map_err(|e| format!("cannot register the {proto:?} listener: {e}"))?;
            }
            let svc = self.clone();
            hs.push(
                thread::Builder::new()
                    .name("tcp-main".into())
                    .spawn(move || svc.main_loop(poll, listeners))
                    .map_err(|e| format!("cannot start the TCP accept thread: {e}"))?,
            );
        }
        Ok(hs)
    }
}

/// Decompress (if RSV1) and validate one complete WebSocket message.
fn complete_message<'b>(
    data: &'b [u8],
    opcode: u8,
    compressed: bool,
    inflater: Option<&mut ws::Inflater>,
    inflated: &'b mut Vec<u8>,
    max: usize,
) -> Result<&'b [u8], (u16, &'static str)> {
    let msg: &'b [u8] = match (compressed, inflater) {
        (true, Some(inf)) => {
            inf.inflate(data, max, inflated)?;
            inflated
        }
        (true, None) => return Err((ws::close::PROTOCOL_ERROR, "compressed frame without permessage-deflate")),
        (false, _) => data,
    };
    // RFC 6455 §8.1: a TEXT message that isn't UTF-8 fails the connection.
    if opcode == op::TEXT && std::str::from_utf8(msg).is_err() {
        return Err((ws::close::INVALID_DATA, "TEXT message is not valid UTF-8"));
    }
    Ok(msg)
}

/// One inbound connection's unit of its source IP's budget
/// (`tcp_accept_iplimit`); given back on drop unless kept by `adopt`.
struct IpUnit<'a> {
    lim: &'a KeyedLimiter<IpAddr>,
    ip: IpAddr,
}

impl<'a> IpUnit<'a> {
    fn acquire(lim: &'a KeyedLimiter<IpAddr>, ip: IpAddr) -> Option<Self> {
        // `then`, not `then_some`: the guard must only exist if a unit was
        // taken (an eagerly built guard would release one on drop).
        lim.try_acquire(&ip).then(|| Self { lim, ip })
    }

    /// Now owned by the connection; `release` gives it back on close.
    fn keep(self) {
        // Skip `Drop` (which would release the unit); only borrows inside.
        let _kept = std::mem::ManuallyDrop::new(self);
    }
}

impl Drop for IpUnit<'_> {
    fn drop(&mut self) {
        self.lim.release(&self.ip);
    }
}

struct TcpStats {
    accepted: &'static std::sync::atomic::AtomicI64,
    rejected: &'static std::sync::atomic::AtomicI64,
    rejected_iplimit: &'static std::sync::atomic::AtomicI64,
}

fn tcp_stats() -> &'static TcpStats {
    static S: std::sync::OnceLock<TcpStats> = std::sync::OnceLock::new();
    S.get_or_init(|| TcpStats {
        accepted: sip_core::stats::counter("tcp", "accepted"),
        rejected: sip_core::stats::counter("tcp", "rejected"),
        rejected_iplimit: sip_core::stats::counter("tcp", "rejected_iplimit"),
    })
}

/// "`max_connections` reached" at most once a second (a connection flood
/// would otherwise flood the log too), with the number rejected meanwhile.
/// A duration in whole milliseconds, saturating.
fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn reject_log(max: usize, peer: SocketAddr, per_ip: Option<usize>) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    static SKIPPED: AtomicU64 = AtomicU64::new(0);
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let now = millis(EPOCH.get_or_init(Instant::now).elapsed()).saturating_add(1000);
    let last = LAST.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 1000 || LAST.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        SKIPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let why = match per_ip {
        Some(n) => format!("accept_iplimit ({n} per address)"),
        None => format!("max_connections ({max})"),
    };
    match SKIPPED.swap(0, Ordering::Relaxed) {
        0 => sip_core::elog!("tcp: {why} reached, rejecting {peer}"),
        n => sip_core::elog!("tcp: {why} reached, rejecting {peer} ({n} more rejected since the last message)"),
    }
}

#[cfg(test)]
mod tests;

/// The read, framing and WebSocket paths, driven synchronously on loopback
/// connections (no reader thread) unless a test says otherwise.
#[cfg(test)]
mod io_tests;

/// `EINPROGRESS`: a non-blocking `connect` has started (`ErrorKind::InProgress`
/// is not stable yet; Linux and the BSDs number it differently).
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const EINPROGRESS: i32 = 36;
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
const EINPROGRESS: i32 = 115;
