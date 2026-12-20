use super::*;
use sip_core::Ctx;

struct NullNet;

impl Outbound for NullNet {
    fn send(&self, _: &Dest, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn advertise(&self, _: Proto) -> Option<SocketAddr> {
        None
    }
}

/// Records messages and close events; can refuse or panic on the
/// WebSocket handshake hook and panic on close events.
#[derive(Default)]
struct Rec {
    msgs: Mutex<Vec<String>>,
    closed: Mutex<Option<Sender<TransportEvent>>>,
    panic_in_ws_hook: bool,
    panic_on_close: bool,
}

impl Handler for Rec {
    fn handle(&self, ctx: &mut Ctx<'_, '_>) {
        lock(&self.msgs).push(String::from_utf8_lossy(ctx.msg.buf).into_owned());
    }
    fn transport_event(&self, ev: &TransportEvent) {
        assert!(!self.panic_on_close, "module bug");
        if let Some(tx) = &*lock(&self.closed) {
            tx.send(*ev).unwrap();
        }
    }
    fn ws_handshake(&self, _: &dyn Outbound, _: &[u8], _: Dest) -> bool {
        assert!(!self.panic_in_ws_hook, "hook bug");
        true
    }
}

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const UPGRADE: &str = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: sip\r\n\r\n";
const OPTIONS: &str = "OPTIONS sip:a@b SIP/2.0\r\nVia: SIP/2.0/WS 127.0.0.1;branch=z9hG4bK1\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: c\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";

/// A connection published in `t` (ours: the accepted end, non-blocking)
/// and the peer's end (blocking, 5 s read timeout).
fn pair(t: &TcpService, proto: Proto, io: ConnIo, outbound: bool, ws_key: Option<&str>) -> (Local, std::net::TcpStream) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (ours, from) = l.accept().unwrap();
    ours.set_nonblocking(true).unwrap();
    let mut conn = t.new_conn(TcpStream::from_std(ours), from, proto, io, outbound);
    Arc::get_mut(&mut conn).unwrap().ws_key = ws_key.map(str::to_string);
    t.adopt(&conn, t.reserve().unwrap(), None);
    let ws = proto.is_ws().then(WsLocal::default);
    (Local { conn, rbuf: Vec::new(), start: 0, ws }, peer)
}

fn plain(t: &TcpService, proto: Proto) -> (Local, std::net::TcpStream) {
    pair(t, proto, ConnIo::Plain(Vec::new()), false, None)
}

/// Append `bytes` as if read from the socket and process them; false = close.
fn feed(t: &TcpService, l: &mut Local, h: &Rec, bytes: &[u8]) -> bool {
    l.rbuf.extend_from_slice(bytes);
    t.process(l, &NullNet, h, &mut Scratch::default(), 0)
}

fn read_n(peer: &mut std::net::TcpStream, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    peer.read_exact(&mut b).unwrap();
    b
}

/// An HTTP head, up to and including the blank line.
fn read_head(peer: &mut std::net::TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.extend(read_n(peer, 1));
    }
    String::from_utf8(head).unwrap()
}

/// Block until our end of the connection has something to read.
fn wait_readable(s: &TcpStream) {
    let mut poll = Poll::new().unwrap();
    let fd = s.as_raw_fd();
    poll.registry().register(&mut SourceFd(&fd), Token(0), Interest::READABLE).unwrap();
    let mut events = Events::with_capacity(4);
    poll.poll(&mut events, Some(Duration::from_secs(5))).unwrap();
    assert!(!events.is_empty(), "nothing to read within 5 s");
    poll.registry().deregister(&mut SourceFd(&fd)).unwrap();
}

fn masked(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    ws::encode(fin, opcode, payload, Some([1, 2, 3, 4]), &mut f);
    f
}

/// An inbound WebSocket connection past its upgrade.
fn ws_open(t: &TcpService, h: &Rec) -> (Local, std::net::TcpStream) {
    let (mut l, mut peer) = plain(t, Proto::Ws);
    assert!(feed(t, &mut l, h, UPGRADE.as_bytes()));
    assert!(read_head(&mut peer).starts_with("HTTP/1.1 101 "));
    (l, peer)
}

#[test]
fn websocket_fragmentation_errors_close_with_a_status_code() {
    let t = TcpService::new(TcpOpts { max_msg_size: 200, ..TcpOpts::default() }, None).unwrap();
    let h = Rec::default();
    let cases: &[(&str, Vec<Vec<u8>>, u16)] = &[
        ("continuation without a message", vec![masked(true, op::CONT, b"x")], ws::close::PROTOCOL_ERROR),
        ("a new message inside a fragmented one", vec![masked(false, op::TEXT, b"a"), masked(true, op::TEXT, b"b")], ws::close::PROTOCOL_ERROR),
        ("fragments adding up past max_msg_size", vec![masked(false, op::TEXT, &[b'a'; 150]), masked(true, op::CONT, &[b'a'; 51])], ws::close::TOO_BIG),
        ("a reassembled TEXT message that isn't UTF-8", vec![masked(false, op::TEXT, &[0xc3]), masked(true, op::CONT, &[0x28])], ws::close::INVALID_DATA),
    ];
    for (what, frames, code) in cases {
        let (mut l, mut peer) = ws_open(&t, &h);
        let (last, first) = frames.split_last().unwrap();
        for f in first {
            assert!(feed(&t, &mut l, &h, f), "{what}: the first frames are fine");
        }
        assert!(!feed(&t, &mut l, &h, last), "{what}: closes");
        let [a, b] = code.to_be_bytes();
        assert_eq!(read_n(&mut peer, 4), [0x88, 2, a, b], "{what}: a CLOSE frame with the status code");
    }
    assert!(lock(&h.msgs).is_empty());
    // The same fragments within the limits make one message.
    let (mut l, _peer) = ws_open(&t, &h);
    let (a, b) = OPTIONS.as_bytes().split_at(10);
    assert!(feed(&t, &mut l, &h, &[masked(false, op::TEXT, a), masked(false, op::CONT, &b[..5]), masked(true, op::CONT, &b[5..])].concat()));
    assert_eq!(*lock(&h.msgs), [OPTIONS]);
}

#[test]
fn writes_to_a_dead_or_unready_websocket_fail() {
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let h = Rec::default();
    let (l, _peer) = plain(&t, Proto::Ws);
    assert_eq!(t.write(&l.conn, b"OPTIONS").unwrap_err().kind(), ErrorKind::NotConnected, "inbound, before the upgrade");
    // The 101 can't be sent: the upgrade fails.
    let (mut l, _peer) = plain(&t, Proto::Ws);
    t.kill(&l.conn);
    assert!(!feed(&t, &mut l, &h, UPGRADE.as_bytes()));
    // A PING whose PONG can't be sent closes the connection.
    let (mut l, _peer) = ws_open(&t, &h);
    t.kill(&l.conn);
    assert!(!feed(&t, &mut l, &h, &masked(true, op::PING, b"p")));
    assert_eq!(t.write(&l.conn, b"x").unwrap_err().kind(), ErrorKind::NotConnected, "a dead connection takes no writes");
}

#[test]
fn a_panicking_handshake_hook_closes_only_that_connection() {
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let h = Rec { panic_in_ws_hook: true, ..Rec::default() };
    let (mut l, mut peer) = plain(&t, Proto::Ws);
    peer.write_all(UPGRADE.as_bytes()).unwrap();
    wait_readable(&l.conn.stream);
    assert!(t.read_and_process(&mut l, &NullNet, &h, &mut Scratch::default(), 0), "close");
    assert!(!l.conn.ws_open.load(Ordering::Acquire));
}

fn switching_protocols() -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: sip\r\n\r\n",
        ws::accept_key(KEY)
    )
}

#[test]
fn outbound_websocket_queues_until_the_101() {
    let t = TcpService::new(TcpOpts { conn_wq_max: 64, ..TcpOpts::default() }, None).unwrap();
    let h = Rec::default();
    let client = |t: &TcpService| pair(t, Proto::Ws, ConnIo::Plain(Vec::new()), true, Some(KEY));
    let (mut l, mut peer) = client(&t);
    t.write(&l.conn, b"OPTIONS").unwrap();
    assert!(t.write(&l.conn, &[b'x'; 58]).is_err(), "the queue is bounded by tcp_conn_wq_max");
    assert!(feed(&t, &mut l, &h, switching_protocols().as_bytes()));
    assert!(l.conn.established.load(Ordering::Acquire));
    let mut f = read_n(&mut peer, 13);
    let Parsed::Frame(hdr) = ws::parse_frame(&mut f, 100, true, false) else { panic!("not a masked frame: {f:?}") };
    assert_eq!(hdr.payload(&f), b"OPTIONS", "the queued message goes out masked");
    // A server that refuses the upgrade.
    let (mut l, _peer) = client(&t);
    assert!(!feed(&t, &mut l, &h, b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"));
    // The queued messages can't be sent after the 101.
    let (mut l, _peer) = client(&t);
    t.write(&l.conn, b"OPTIONS").unwrap();
    t.kill(&l.conn);
    assert!(!feed(&t, &mut l, &h, switching_protocols().as_bytes()));
}

#[test]
fn crlf_ping_gets_a_pong_unless_the_connection_is_dead() {
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let h = Rec::default();
    let (mut l, mut peer) = plain(&t, Proto::Tcp);
    assert!(feed(&t, &mut l, &h, b"\r\n\r\n"));
    assert_eq!(read_n(&mut peer, 2), b"\r\n");
    t.kill(&l.conn);
    assert!(!feed(&t, &mut l, &h, b"\r\n\r\n"));
}

#[test]
fn a_reset_connection_is_a_read_error() {
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let (l, peer) = plain(&t, Proto::Tcp);
    socket2::SockRef::from(&peer).set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer); // RST
    wait_readable(&l.conn.stream);
    assert_eq!(read_available(&l.conn, &mut Vec::new(), 1024).err().map(|e| e.kind()), Some(ErrorKind::ConnectionReset));
}

#[test]
fn tls_reads_stop_at_the_cap_and_connections_show_version_and_sni() {
    use crate::tls::test_pki::{handshake, pki};
    let cfg = crate::tls::load(&pki(), true).unwrap();
    let t = TcpService::new(TcpOpts::default(), Some(cfg.clone())).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut cli: Connection = ClientConnection::new(cfg.client.clone().unwrap(), name.clone()).unwrap().into();
    let mut srv: Connection = ServerConnection::new(cfg.server.clone().unwrap()).unwrap().into();
    handshake(&mut cli, &mut srv).unwrap();
    let (l, mut peer) = pair(&t, Proto::Tls, ConnIo::Tls(Box::new(srv)), false, None);
    let dialled: Connection = ClientConnection::new(cfg.client.clone().unwrap(), name).unwrap().into();
    let (_out, _peer2) = pair(&t, Proto::Tls, ConnIo::Tls(Box::new(dialled)), true, None);
    let info = t.connections();
    assert_eq!((info[0].tls_version.as_deref(), info[0].sni.as_deref()), (Some("TLSv1_3"), Some("localhost")));
    assert_eq!((info[1].tls_version.as_deref(), info[1].sni.as_deref(), info[1].outbound), (None, None, true), "no SNI on our own client side");

    cli.writer().write_all(&[b'a'; 100]).unwrap();
    while cli.wants_write() {
        cli.write_tls(&mut peer).unwrap();
    }
    wait_readable(&l.conn.stream);
    let mut rbuf = Vec::new();
    assert!(read_available(&l.conn, &mut rbuf, 1).unwrap() == ReadEnd::Full, "stops at the cap");
    assert_eq!(rbuf, [b'a'; 100], "a whole record is decrypted");
    assert!(read_available(&l.conn, &mut rbuf, 1024).unwrap() == ReadEnd::Drained);

    socket2::SockRef::from(&peer).set_linger(Some(Duration::ZERO)).unwrap();
    drop(peer); // RST
    wait_readable(&l.conn.stream);
    assert_eq!(read_available(&l.conn, &mut rbuf, 1024).err().map(|e| e.kind()), Some(ErrorKind::ConnectionReset));
}

#[test]
fn adopting_with_its_reader_gone_gives_everything_back() {
    let t = TcpService::new(TcpOpts { readers: 1, ..TcpOpts::default() }, None).unwrap();
    drop(std::mem::take(&mut *lock(&t.pending))); // the reader's receiving end
    let (l, _peer) = plain(&t, Proto::Tcp);
    assert!(l.conn.closed.load(Ordering::Acquire));
    assert_eq!(t.active_connections(), 0, "slot given back");
    assert!(t.connections().is_empty(), "not published");
    assert_eq!(t.readers[0].load.load(Ordering::Relaxed), 0);
}

#[test]
fn a_panicking_close_handler_still_releases_the_connection() {
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let (l, _peer) = plain(&t, Proto::Tcp);
    assert_eq!(t.active_connections(), 1);
    let poll = Poll::new().unwrap();
    t.close(&l.conn, poll.registry(), &Rec { panic_on_close: true, ..Rec::default() });
    assert_eq!(t.active_connections(), 0);
    assert!(t.connections().is_empty());
}

/// A new connection is dialled from the address it is given (the listener
/// chosen for the destination on a multi-homed host).
#[test]
fn a_connection_is_dialled_from_the_chosen_address() {
    let peer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let dst = Dest::new(Proto::Tcp, peer.local_addr().unwrap());
    t.send_from(&dst, b"OPTIONS sip:x SIP/2.0\r\n\r\n", Some("127.0.0.2".parse().unwrap())).unwrap();
    let (_, from) = peer.accept().unwrap();
    assert_eq!(from.ip(), "127.0.0.2".parse::<IpAddr>().unwrap());
}

#[test]
fn connect_refusals() {
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(t.connect(Proto::Udp, addr).err().map(|e| e.to_string()).as_deref(), Some("not a stream protocol"));
    assert_eq!(t.connect(Proto::Tls, addr).err().map(|e| e.to_string()).as_deref(), Some("outbound TLS needs --tls-ca"));
    assert_eq!(t.active_connections(), 0, "refused connects keep no slot");
    let full = TcpService::new(TcpOpts { max_connections: 0, ..TcpOpts::default() }, None).unwrap();
    assert_eq!(full.connect(Proto::Tcp, addr).err().map(|e| e.to_string()).as_deref(), Some("tcp_max_connections reached"));
}

#[test]
fn the_reader_closes_unpollable_and_finished_connections() {
    let t = TcpService::new(TcpOpts { readers: 1, ..TcpOpts::default() }, None).unwrap();
    let (tx, rx) = mpsc::channel();
    let h = Arc::new(Rec { closed: Mutex::new(Some(tx)), ..Rec::default() });
    // The reader thread runs until the test binary exits.
    t.start(Vec::new(), Arc::new(NullNet), h, 0).unwrap();
    let closed = |id: ConnId| match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
        TransportEvent::Closed { conn, established, .. } => {
            assert_eq!(conn.conn, Some(id));
            established
        }
    };
    // An id that collides with the waker's token can't be registered.
    t.next_id.store(u64::try_from(usize::MAX).unwrap(), Ordering::Relaxed);
    let (l, _peer) = plain(&t, Proto::Tcp);
    assert!(closed(l.conn.id), "an inbound TCP connection is established from the start");
    // A peer that hangs up.
    let (l, peer) = plain(&t, Proto::Tcp);
    assert_eq!(l.conn.id, 0, "ids wrap");
    drop(peer);
    closed(l.conn.id);
    assert_eq!(t.active_connections(), 0);
}
