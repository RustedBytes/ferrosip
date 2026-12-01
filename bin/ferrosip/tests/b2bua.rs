//! Third-party call control against a running proxy: the gRPC `Bridges`
//! service and the `b2bua` module, with phones simulated on UDP sockets.
//! ferrosip calls A (no offer), holds it, calls B, joins them with a
//! re-INVITE to A, moves B to C, and ends the call when A hangs up; a busy
//! B ends a new bridge, a busy move target leaves the call as it was.
#![cfg(feature = "grpc")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects, reason = "test helpers")]

use mod_grpc::pb;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Proxy(Child, PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

const NOT_FOUND: &str = "route main(msg: Request) {\n    reply(NotFound)\n}\n";

/// A registrar and proxy that record-routes: phones registered here are
/// called through it, and their in-dialog requests come back through it.
const PROXY: &str = r"import location, route_set

route main(msg: Request) {
    if msg.has_to_tag {
        if route_set.follow() {
            relay(msg)
        }
        if msg.method == ACK && txn.exists() {
            relay(msg)
        }
        drop
    }
    match msg.method {
        REGISTER => location.save(msg)
        CANCEL | ACK => {
            if txn.exists() {
                relay(msg)
            }
            drop
        }
        _ => {
            guard location.lookup() else reply(NotFound)
            route_set.record()
            relay(msg)
        }
    }
}
";

fn start(name: &str, sip: u16, grpc: u16, routing: &str) -> Proxy {
    let d = std::env::temp_dir().join(format!("ferrosip-b2bua-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let toml = format!(
        "[core]\nworkers = 2\nrpc_socket = \"none\"\n\n[[listen]]\nproto = \"udp\"\naddr = \"127.0.0.1:{sip}\"\n\n\
[modules.grpc]\nlisten = \"127.0.0.1:{grpc}\"\n\n[modules.b2bua]\nring_timeout = \"5s\"\n\n[routing]\nentry = \"main.fsr\"\n"
    );
    std::fs::write(d.join("ferrosip.toml"), toml).unwrap();
    std::fs::write(d.join("main.fsr"), routing).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ferrosip"))
        .current_dir(&d)
        .args(["--config", "ferrosip.toml"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let err = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = Vec::new();
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(l) if l.contains("grpc: listening on") => break,
            Ok(l) => seen.push(l),
            Err(e) => panic!("ferrosip didn't start ({e}):\n{}", seen.join("\n")),
        }
    }
    Proxy(child, d)
}

/// What a phone saw: a request (method, body, the whole message).
#[derive(Debug)]
struct Seen {
    method: String,
    body: String,
    raw: String,
}

fn header<'a>(m: &'a str, name: &str) -> &'a str {
    m.split("\r\n")
        .skip(1)
        .take_while(|l| !l.is_empty())
        .find_map(|l| l.split_once(':').filter(|(n, _)| n.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
        .unwrap_or_default()
}

fn body(m: &str) -> &str {
    m.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

fn sdp(port: u16) -> String {
    format!("v=0\r\no=phone {port} 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n")
}

/// The dialog a phone answered: enough to send its own BYE.
#[derive(Clone, Default)]
struct Dialog {
    call_id: String,
    local: String,
    remote: String,
    target: String,
    /// The INVITE's Record-Route: the BYE's Route.
    route: String,
    peer: Option<SocketAddr>,
}

/// A reply to request `m`: its Via, From, Call-ID and `CSeq`, `to`, a
/// Contact, `extra` header lines, and an SDP `body`.
fn reply(m: &str, status: &str, to: &str, contact: SocketAddr, extra: &str, body: Option<&str>) -> String {
    let mut r = format!("SIP/2.0 {status}\r\n");
    for h in ["via", "from", "call-id", "cseq"] {
        for l in m.split("\r\n").skip(1).take_while(|l| !l.is_empty()) {
            if l.split(':').next().unwrap_or_default().trim().eq_ignore_ascii_case(h) {
                r.push_str(l);
                r.push_str("\r\n");
            }
        }
    }
    let _ = write!(r, "To: {to}\r\nContact: <sip:phone@{contact}>\r\n{extra}");
    match body {
        Some(b) => {
            let _ = write!(r, "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{b}", b.len());
        }
        None => r.push_str("Content-Length: 0\r\n\r\n"),
    }
    r
}

/// A phone on a UDP socket: answers INVITEs (200 with an SDP on `port`, or
/// `reject`), re-INVITEs (200 with a new SDP each time), BYEs, and reports
/// every request it gets. An `early` phone puts its offer in a reliable 183
/// and sends its 200 (without SDP) once the PRACK came.
struct Phone {
    sock: UdpSocket,
    addr: SocketAddr,
    seen: mpsc::Receiver<Seen>,
    dialog: Arc<Mutex<Dialog>>,
}

impl Phone {
    fn new(port: u16, reject: Option<u16>) -> Self {
        Self::with(port, reject, false)
    }

    fn with(port: u16, reject: Option<u16>, early: bool) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let (tx, seen) = mpsc::channel();
        let dialog = Arc::new(Mutex::new(Dialog::default()));
        let (s, d) = (sock.try_clone().unwrap(), dialog.clone());
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            let mut answers = 0u16;
            let mut done: Vec<String> = Vec::new();
            let mut pending_ok: Option<(String, SocketAddr)> = None;
            loop {
                let Ok((n, from)) = s.recv_from(&mut buf) else { return };
                let m = String::from_utf8_lossy(&buf[..n]).into_owned();
                if m.starts_with("SIP/2.0") {
                    continue;
                }
                let method = m.split(' ').next().unwrap_or_default().to_string();
                let key = format!("{} {}", header(&m, "call-id"), header(&m, "cseq"));
                let first = !done.contains(&key);
                if first {
                    done.push(key);
                    let _ = tx.send(Seen { method: method.clone(), body: body(&m).to_string(), raw: m.clone() });
                }
                if method == "ACK" {
                    continue;
                }
                let to = header(&m, "to");
                let to = if to.contains("tag=") { to.to_string() } else { format!("{to};tag=ph{port}") };
                let (status, sdp) = match (method.as_str(), reject) {
                    ("INVITE", Some(code)) if !header(&m, "to").contains("tag=") => (format!("{code} Busy Here"), None),
                    ("INVITE", _) => {
                        if first {
                            answers += 1;
                        }
                        (String::from("200 OK"), Some(sdp(port + 2 * (answers - 1))))
                    }
                    _ => (String::from("200 OK"), None),
                };
                if method == "INVITE" && !header(&m, "to").contains("tag=") && reject.is_none() {
                    let contact = header(&m, "contact").trim_matches(['<', '>']).to_string();
                    *d.lock().unwrap() = Dialog {
                        call_id: header(&m, "call-id").into(),
                        local: to.clone(),
                        remote: header(&m, "from").into(),
                        target: contact,
                        route: header(&m, "record-route").into(),
                        peer: Some(from),
                    };
                }
                let me = s.local_addr().unwrap();
                if early && method == "INVITE" && !header(&m, "to").contains("tag=") {
                    if first {
                        let offer = sdp.unwrap_or_default();
                        let ringing = reply(&m, "183 Session Progress", &to, me, "Require: 100rel\r\nRSeq: 1\r\n", Some(&offer));
                        let _ = s.send_to(ringing.as_bytes(), from);
                        pending_ok = Some((reply(&m, "200 OK", &to, me, "", None), from));
                    }
                    continue;
                }
                let r = reply(&m, &status, &to, me, "", sdp.as_deref());
                let _ = s.send_to(r.as_bytes(), from);
                if method == "PRACK"
                    && let Some((ok, at)) = pending_ok.take()
                {
                    let _ = s.send_to(ok.as_bytes(), at);
                }
            }
        });
        Phone { sock, addr, seen, dialog }
    }

    fn uri(&self, user: &str) -> String {
        format!("sip:{user}@{}", self.addr)
    }

    /// The next request of `method` (others are skipped).
    fn expect(&self, method: &str) -> Seen {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match self.seen.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(s) if s.method == method => return s,
                Ok(_) => {}
                Err(e) => panic!("{} got no {method}: {e}", self.addr),
            }
        }
    }

    /// Nothing of `method` within `ms`.
    fn quiet(&self, method: &str, ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while let Ok(s) = self.seen.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            assert_ne!(s.method, method, "{} got an unexpected {method}:\n{}", self.addr, s.raw);
        }
    }

    /// Register as `user@example.com` at `registrar`.
    fn register(&self, user: &str, registrar: SocketAddr) {
        let me = self.addr;
        let m = format!(
            "REGISTER sip:example.com SIP/2.0\r\nVia: SIP/2.0/UDP {me};branch=z9hG4bK-reg{}\r\nMax-Forwards: 70\r\nFrom: <sip:{user}@example.com>;tag=r1\r\n\
To: <sip:{user}@example.com>\r\nCall-ID: reg-{user}\r\nCSeq: 1 REGISTER\r\nContact: <sip:{user}@{me}>\r\nExpires: 300\r\nContent-Length: 0\r\n\r\n",
            me.port()
        );
        self.sock.send_to(m.as_bytes(), registrar).unwrap();
    }

    /// Hang up: a BYE in the dialog it answered.
    fn bye(&self) {
        let d = self.dialog.lock().unwrap().clone();
        let me = self.addr;
        let m = format!(
            "BYE {} SIP/2.0\r\nVia: SIP/2.0/UDP {me};branch=z9hG4bK-bye{}\r\nMax-Forwards: 70\r\n{}From: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 9 BYE\r\nContent-Length: 0\r\n\r\n",
            d.target,
            me.port(),
            if d.route.is_empty() { String::new() } else { format!("Route: {}\r\n", d.route) },
            d.local,
            d.remote,
            d.call_id
        );
        self.sock.send_to(m.as_bytes(), d.peer.unwrap()).unwrap();
    }
}

async fn next_bridge(events: &mut tonic::Streaming<pb::Event>, id: u64) -> pb::BridgeEvent {
    loop {
        let e = tokio::time::timeout(Duration::from_secs(8), events.message()).await.unwrap_or_else(|_| panic!("no event of bridge {id}")).unwrap().unwrap();
        if let Some(pb::event::Kind::Bridge(b)) = e.kind
            && b.id == id
        {
            return b;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridges_connect_move_and_end_calls() {
    let (sip, grpc) = (free_port(), free_port());
    let _proxy = start("direct", sip, grpc, NOT_FOUND);
    let ch = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{grpc}")).unwrap().connect().await.unwrap();
    let mut bridges = pb::bridges_client::BridgesClient::new(ch.clone());
    let mut events = pb::events_client::EventsClient::new(ch)
        .subscribe(pb::SubscribeRequest { topics: vec![pb::Topic::Bridge.into()], ..Default::default() })
        .await
        .unwrap()
        .into_inner();

    let (a, b, c, busy) = (Phone::new(4000, None), Phone::new(5000, None), Phone::new(6000, None), Phone::new(7000, Some(486)));

    // Connect A and B.
    let req = pb::CreateBridgeRequest { a: a.uri("alice"), b: b.uri("bob"), ..Default::default() };
    let id = bridges.create(req).await.unwrap().into_inner().id;
    assert!(id > 0);
    assert_eq!(next_bridge(&mut events, id).await.state, "calling_a");
    let inv = a.expect("INVITE");
    assert!(inv.body.is_empty(), "A is asked for its offer: {}", inv.raw);
    assert!(header(&inv.raw, "from").contains(&b.uri("bob")), "A sees who it's connected to: {}", inv.raw);
    let ack = a.expect("ACK");
    assert!(ack.body.contains("a=inactive") && ack.body.contains("m=audio 9 RTP/AVP 0"), "A waits on hold: {}", ack.body);
    assert_eq!(next_bridge(&mut events, id).await.state, "calling_b");
    let inv = b.expect("INVITE");
    assert!(inv.body.is_empty() && header(&inv.raw, "from").contains(&a.uri("alice")), "{}", inv.raw);
    let reinv = a.expect("INVITE");
    assert!(reinv.body.contains("m=audio 5000 "), "A gets B's media: {}", reinv.body);
    let ack = b.expect("ACK");
    assert!(ack.body.contains("m=audio 4002 "), "B gets A's answer: {}", ack.body);
    let ev = next_bridge(&mut events, id).await;
    assert_eq!((ev.state.as_str(), ev.cause.as_str(), ev.b.as_str()), ("connected", "", b.uri("bob").as_str()));
    let list = bridges.list(pb::ListBridgesRequest {}).await.unwrap().into_inner().bridges;
    let br = list.iter().find(|x| x.id == id).unwrap();
    assert_eq!(br.state, "connected");
    assert!(!br.a_call_id.is_empty() && !br.b_call_id.is_empty() && br.start_unix > 0);

    // A move to a busy target: nothing changes.
    let mv = |party: pb::Party, target: String| pb::MoveRequest { id, party: party.into(), target };
    bridges.r#move(mv(pb::Party::Callee, busy.uri("dave"))).await.unwrap();
    busy.expect("INVITE");
    let ev = next_bridge(&mut events, id).await;
    assert_eq!((ev.state.as_str(), ev.cause.as_str()), ("connected", "move_failed: b_busy"));
    a.quiet("INVITE", 300);
    b.quiet("BYE", 0);

    // Move B to C: C joins A, then B gets its BYE.
    bridges.r#move(mv(pb::Party::Callee, c.uri("carol"))).await.unwrap();
    let inv = c.expect("INVITE");
    assert!(header(&inv.raw, "from").contains(&a.uri("alice")), "{}", inv.raw);
    let reinv = a.expect("INVITE");
    assert!(reinv.body.contains("m=audio 6000 "), "A gets C's media: {}", reinv.body);
    let ack = c.expect("ACK");
    assert!(ack.body.contains("m=audio 4004 "), "C gets A's new answer: {}", ack.body);
    b.expect("BYE");
    let ev = next_bridge(&mut events, id).await;
    assert_eq!((ev.state.as_str(), ev.cause.as_str(), ev.b.as_str()), ("connected", "moved", c.uri("carol").as_str()));

    // Errors.
    let code = |r: Result<tonic::Response<pb::MoveResponse>, tonic::Status>| r.unwrap_err().code();
    assert_eq!(code(bridges.r#move(pb::MoveRequest { id: 999, party: pb::Party::Caller.into(), target: c.uri("x") }).await), tonic::Code::NotFound);
    assert_eq!(code(bridges.r#move(mv(pb::Party::Caller, "carol".into())).await), tonic::Code::InvalidArgument);

    // A hangs up: C gets a BYE, the bridge is over.
    a.bye();
    c.expect("BYE");
    let ev = next_bridge(&mut events, id).await;
    assert_eq!((ev.state.as_str(), ev.cause.as_str()), ("ended", "a_hangup"));
    assert!(bridges.list(pb::ListBridgesRequest {}).await.unwrap().into_inner().bridges.iter().all(|x| x.id != id));

    // A busy B ends a new bridge: A, which had answered, gets a BYE.
    let req = pb::CreateBridgeRequest { a: a.uri("alice"), b: busy.uri("dave"), ..Default::default() };
    let id2 = bridges.create(req).await.unwrap().into_inner().id;
    a.expect("INVITE");
    busy.expect("INVITE");
    a.expect("BYE");
    let mut ev = next_bridge(&mut events, id2).await;
    while ev.state != "ended" {
        ev = next_bridge(&mut events, id2).await;
    }
    assert_eq!(ev.cause, "b_busy");

    // End: both parties get a BYE.
    let req = pb::CreateBridgeRequest { a: a.uri("alice"), b: b.uri("bob"), ..Default::default() };
    let id3 = bridges.create(req).await.unwrap().into_inner().id;
    a.expect("ACK");
    b.expect("ACK");
    let mut ev = next_bridge(&mut events, id3).await;
    while ev.state != "connected" {
        ev = next_bridge(&mut events, id3).await;
    }
    bridges.end(pb::EndRequest { id: id3 }).await.unwrap();
    a.expect("BYE");
    b.expect("BYE");
    assert_eq!(next_bridge(&mut events, id3).await.cause, "hangup");
    assert_eq!(bridges.end(pb::EndRequest { id: id3 }).await.unwrap_err().code(), tonic::Code::NotFound);

    // Offers in reliable 183s (100rel). A's is answered with hold in the
    // PRACK, and B is called after A's 200. B's goes to A at once (early
    // media: A hears B's ringback), and the bridge connects with B's 200.
    let (ea, eb) = (Phone::with(4200, None, true), Phone::with(5200, None, true));
    let req = pb::CreateBridgeRequest { a: ea.uri("alice"), b: eb.uri("bob"), ..Default::default() };
    let id4 = bridges.create(req).await.unwrap().into_inner().id;
    ea.expect("INVITE");
    let prack = ea.expect("PRACK");
    assert!(prack.body.contains("a=inactive"), "A's offer answered with hold: {}", prack.raw);
    assert!(ea.expect("ACK").body.is_empty());
    eb.expect("INVITE");
    let reinv = ea.expect("INVITE");
    assert!(reinv.body.contains("m=audio 5200 "), "A gets B's early media: {}", reinv.body);
    let prack = eb.expect("PRACK");
    assert!(prack.body.contains("m=audio 4202 "), "B gets A's answer in the PRACK: {}", prack.raw);
    assert!(eb.expect("ACK").body.is_empty());
    let mut ev = next_bridge(&mut events, id4).await;
    while ev.state != "connected" {
        ev = next_bridge(&mut events, id4).await;
    }
    assert_eq!(ev.cause, "");
    eb.bye();
    ea.expect("BYE");
    assert_eq!(next_bridge(&mut events, id4).await.cause, "b_hangup");
}

/// Phones registered with ferrosip, called through ferrosip itself (the
/// outbound proxy): the legs' INVITEs go through the routing script, which
/// record-routes; a phone's BYE comes back with a Route, is routed by the
/// script to the leg's Contact (ferrosip again), and only then taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridges_reach_phones_registered_here() {
    let (sip, grpc) = (free_port(), free_port());
    let _proxy = start("registered", sip, grpc, PROXY);
    let ch = tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{grpc}")).unwrap().connect().await.unwrap();
    let mut bridges = pb::bridges_client::BridgesClient::new(ch.clone());
    let mut events = pb::events_client::EventsClient::new(ch)
        .subscribe(pb::SubscribeRequest { topics: vec![pb::Topic::Bridge.into()], ..Default::default() })
        .await
        .unwrap()
        .into_inner();
    let registrar: SocketAddr = format!("127.0.0.1:{sip}").parse().unwrap();
    let (a, b) = (Phone::new(4100, None), Phone::new(5100, None));
    a.register("alice", registrar);
    b.register("bob", registrar);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let req = pb::CreateBridgeRequest {
        a: "sip:alice@example.com".into(),
        b: "sip:bob@example.com".into(),
        outbound_proxy: format!("sip:127.0.0.1:{sip}"),
        ..Default::default()
    };
    let id = bridges.create(req).await.unwrap().into_inner().id;
    let inv = a.expect("INVITE");
    assert!(header(&inv.raw, "record-route").contains(&format!("127.0.0.1:{sip}")), "through the proxy: {}", inv.raw);
    a.expect("ACK");
    b.expect("INVITE");
    assert!(a.expect("INVITE").body.contains("m=audio 5100 "));
    assert!(b.expect("ACK").body.contains("m=audio 4102 "));
    let mut ev = next_bridge(&mut events, id).await;
    while ev.state != "connected" {
        ev = next_bridge(&mut events, id).await;
    }

    // B hangs up through the proxy; A gets a BYE through it too.
    b.bye();
    let bye = a.expect("BYE");
    assert!(header(&bye.raw, "via").contains(&format!("127.0.0.1:{sip}")), "relayed by the proxy: {}", bye.raw);
    let ev = next_bridge(&mut events, id).await;
    assert_eq!((ev.state.as_str(), ev.cause.as_str()), ("ended", "b_hangup"));
}
