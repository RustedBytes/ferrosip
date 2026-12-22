//! The gRPC API against a running proxy: Control (token, commands, errors),
//! Events (registrations and a traced call), health, and `grpc.decide`
//! asking a Router service this test runs (relay with a rewritten request,
//! reject, router down).
#![cfg(feature = "grpc")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects, reason = "test helpers")]

use mod_grpc::pb;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tonic::transport::Channel;

const TOKEN: &str = "t0ken";
const READ_TOKEN: &str = "r3ad";

const ROUTING: &str = r#"import grpc, location

route main(msg: Request) {
    if msg.method == REGISTER {
        location.save()
    }
    guard msg.method == INVITE else reply(MethodNotAllowed)
    let d = await grpc.decide("inbound")
    if d.ok && d.action == "relay" {
        relay(msg)
    }
    if d.ok && d.action == "reject" {
        reply(Forbidden, d.reason)
    }
    reply(ServiceUnavailable, "router: {d.error}")
}
"#;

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

/// ferrosip with a UDP listener, the gRPC server, `router` and this
/// routing; returns once the gRPC server listens.
fn start(name: &str, sip: u16, grpc: u16, router: u16, routing: &str) -> Proxy {
    let d = std::env::temp_dir().join(format!("ferrosip-grpc-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let toml = format!(
        "[core]\nworkers = 2\nrpc_socket = \"none\"\n\n[[listen]]\nproto = \"udp\"\naddr = \"127.0.0.1:{sip}\"\n\n\
[modules.grpc]\nlisten = \"127.0.0.1:{grpc}\"\ntoken = \"{TOKEN}\"\nread_token = \"{READ_TOKEN}\"\nrouter = \"http://127.0.0.1:{router}\"\nrouter_timeout = \"1s\"\n\n\
[routing]\nentry = \"main.fsr\"\n"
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
            Err(e) => panic!("ferrosip didn't start its gRPC server ({e}):\n{}", seen.join("\n")),
        }
    }
    Proxy(child, d)
}

fn with_token<T>(m: T) -> tonic::Request<T> {
    bearer(m, TOKEN)
}

fn bearer<T>(m: T, token: &str) -> tonic::Request<T> {
    let mut r = tonic::Request::new(m);
    r.metadata_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    r
}

async fn channel(port: u16) -> Channel {
    tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}")).unwrap().connect().await.unwrap()
}

/// The test's Router: requests to `blocked` are rejected, the rest relayed
/// to `callee` with a new R-URI and an extra header.
struct TestRouter {
    callee: SocketAddr,
    seen: tokio::sync::mpsc::UnboundedSender<pb::RouteRequest>,
}

#[tonic::async_trait]
impl pb::router_server::Router for TestRouter {
    async fn decide(&self, req: tonic::Request<pb::RouteRequest>) -> Result<tonic::Response<pb::RouteDecision>, tonic::Status> {
        let r = req.into_inner();
        let _ = self.seen.send(r.clone());
        if r.request_uri.contains("slow") {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        let d = if r.request_uri.contains("blocked") {
            pb::RouteDecision { action: pb::route_decision::Action::Reject.into(), code: 403, reason: "blocked by router".into(), ..Default::default() }
        } else {
            pb::RouteDecision {
                action: pb::route_decision::Action::Relay.into(),
                request_uri: format!("sip:bob@{}", self.callee),
                destination: format!("sip:{}", self.callee),
                add_headers: vec![pb::Header { name: "X-Route".into(), value: "gw1".into() }],
                ..Default::default()
            }
        };
        Ok(tonic::Response::new(d))
    }
}

fn sip_msg(lines: &str) -> Vec<u8> {
    format!("{}\r\nContent-Length: 0\r\n\r\n", lines.trim_end().replace('\n', "\r\n")).into_bytes()
}

fn register(caller: &UdpSocket, call_id: &str) -> Vec<u8> {
    let at = caller.local_addr().unwrap();
    sip_msg(&format!(
        "REGISTER sip:example.com SIP/2.0\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-{call_id}\nMax-Forwards: 70\n\
From: <sip:alice@example.com>;tag=r1\nTo: <sip:alice@example.com>\nCall-ID: {call_id}\nCSeq: 1 REGISTER\n\
Contact: <sip:alice@{at}>\nExpires: 300"
    ))
}

fn invite(caller: &UdpSocket, user: &str, call_id: &str) -> Vec<u8> {
    let at = caller.local_addr().unwrap();
    sip_msg(&format!(
        "INVITE sip:{user}@example.com SIP/2.0\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-{call_id}\nMax-Forwards: 70\n\
From: <sip:alice@example.com>;tag=i1\nTo: <sip:{user}@example.com>\nCall-ID: {call_id}\nCSeq: 1 INVITE\nContact: <sip:alice@{at}>"
    ))
}

/// The next datagram that isn't a 100 Trying. A refusal of an INVITE is
/// answered with an ACK, as a phone does: the proxy would send it again otherwise.
fn recv(s: &UdpSocket) -> String {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, from) = s.recv_from(&mut buf).unwrap_or_else(|e| panic!("nothing received on {:?}: {e}", s.local_addr()));
        let m = String::from_utf8_lossy(&buf[..n]).into_owned();
        if m.starts_with("SIP/2.0 ") && m.as_bytes()[8] >= b'3' && m.contains("CSeq: 1 INVITE\r\n") {
            let same: Vec<&str> = m.lines().filter(|l| ["Via:", "From:", "To:", "Call-ID:"].iter().any(|h| l.starts_with(h))).collect();
            let ack = format!("ACK sip:refused@example.com SIP/2.0\nMax-Forwards: 70\n{}\nCSeq: 1 ACK", same.join("\n"));
            s.send_to(&sip_msg(&ack), from).unwrap();
        }
        if !m.starts_with("SIP/2.0 100 ") {
            return m;
        }
    }
}

fn udp() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_control_events_health_and_decide() {
    let (sip, grpc, router_port) = (free_port(), free_port(), free_port());
    let callee = udp();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let router = pb::router_server::RouterServer::new(TestRouter { callee: callee.local_addr().unwrap(), seen: seen_tx });
    let router_listener = tokio::net::TcpListener::bind(("127.0.0.1", router_port)).await.unwrap();
    let router_task = tokio::spawn(
        tonic::transport::Server::builder().add_service(router).serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(router_listener)),
    );
    let _proxy = tokio::task::spawn_blocking(move || start("main", sip, grpc, router_port, ROUTING)).await.unwrap();
    let ch = channel(grpc).await;

    // Control: the token is required; commands run; errors map to codes.
    let mut control = pb::control_client::ControlClient::new(ch.clone());
    let e = control.list_methods(pb::ListMethodsRequest {}).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::Unauthenticated);
    let methods = control.list_methods(with_token(pb::ListMethodsRequest {})).await.unwrap().into_inner().methods;
    assert!(methods.iter().any(|m| m.name == "core.info" && !m.help.is_empty()), "{methods:?}");
    let info = control.call(with_token(pb::CallRequest { method: "core.info".into(), params_json: String::new() })).await.unwrap().into_inner();
    let info: sip_core::serde_json::Value = sip_core::serde_json::from_str(&info.result_json).unwrap();
    assert!(info.is_object(), "{info}");
    let e = control.call(with_token(pb::CallRequest { method: "no.such".into(), params_json: String::new() })).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::NotFound);
    let e = control.call(with_token(pb::CallRequest { method: "core.info".into(), params_json: "[1,".into() })).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::InvalidArgument);
    // The read-only token reads, and nothing else.
    let read = |method: &str| bearer(pb::CallRequest { method: method.into(), params_json: String::new() }, READ_TOKEN);
    assert!(control.call(read("core.info")).await.is_ok());
    assert!(control.list_methods(bearer(pb::ListMethodsRequest {}, READ_TOKEN)).await.is_ok());
    for m in ["cfg.reload", "stats.reset_statistics"] {
        assert_eq!(control.call(read(m)).await.unwrap_err().code(), tonic::Code::PermissionDenied, "{m}");
    }

    // Health, without a token (for probes).
    let mut health = tonic_health::pb::health_client::HealthClient::new(ch.clone());
    let st = health.check(tonic_health::pb::HealthCheckRequest { service: "ferrosip.v1.Control".into() }).await.unwrap().into_inner();
    assert_eq!(st.status, tonic_health::pb::health_check_response::ServingStatus::Serving as i32);

    // Events: a REGISTER shows up as the messages (traced by Call-ID) and
    // as a new registration.
    let mut events = pb::events_client::EventsClient::new(ch.clone());
    let req = pb::SubscribeRequest {
        topics: vec![pb::Topic::Registration.into(), pb::Topic::Sip.into()],
        trace: Some(pb::TraceFilter { call_id: "grpc-reg-1".into(), ..Default::default() }),
        ..Default::default()
    };
    let mut stream = events.subscribe(with_token(req)).await.unwrap().into_inner();
    let caller = udp();
    let proxy: SocketAddr = format!("127.0.0.1:{sip}").parse().unwrap();
    let c = std::sync::Arc::new(caller.try_clone().unwrap());
    let reply = tokio::task::spawn_blocking(move || {
        c.send_to(&register(&c, "grpc-reg-1"), proxy).unwrap();
        recv(&c)
    })
    .await
    .unwrap();
    assert!(reply.starts_with("SIP/2.0 200 "), "{reply}");
    let (mut got_reg, mut got_in, mut got_out) = (None, false, false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while got_reg.is_none() || !got_in || !got_out {
        let ev = tokio::time::timeout_at(deadline, stream.message()).await.expect("events in time").unwrap().unwrap();
        match ev.kind.unwrap() {
            pb::event::Kind::Registration(r) => got_reg = Some(r),
            pb::event::Kind::Sip(m) => {
                let text = String::from_utf8_lossy(&m.data).into_owned();
                assert!(text.contains("Call-ID: grpc-reg-1"), "the trace filter: {text}");
                match pb::sip_message::Direction::try_from(m.direction).unwrap() {
                    pb::sip_message::Direction::Received => got_in |= text.starts_with("REGISTER "),
                    pb::sip_message::Direction::Sent => got_out |= text.starts_with("SIP/2.0 200 "),
                    pb::sip_message::Direction::Unspecified => panic!("no direction"),
                }
                assert_eq!(m.proto, "udp");
            }
            other => panic!("not subscribed: {other:?}"),
        }
    }
    let r = got_reg.unwrap();
    assert_eq!((r.change, r.aor.as_str(), r.expires, r.call_id.as_str()), (pb::registration::Change::Added.into(), "alice", 300, "grpc-reg-1"));
    assert_eq!(r.contact, format!("sip:alice@{}", caller.local_addr().unwrap()));
    drop(stream);

    // Registrations: the same contact, typed; the read-only token may list,
    // not remove.
    let mut regs = pb::registrations_client::RegistrationsClient::new(ch.clone());
    let all = regs.list(bearer(pb::ListRegistrationsRequest::default(), READ_TOKEN)).await.unwrap().into_inner().aors;
    let alice = all.iter().find(|a| a.aor == "alice").expect("alice is registered");
    let c0 = &alice.contacts[0];
    assert_eq!((c0.uri.clone(), c0.call_id.as_str(), c0.cseq), (format!("sip:alice@{}", caller.local_addr().unwrap()), "grpc-reg-1", 1));
    assert!(c0.expires_secs > 290 && c0.expires_secs <= 300 && !c0.ruid.is_empty(), "{c0:?}");
    let one = regs.list(with_token(pb::ListRegistrationsRequest { aor: "alice".into() })).await.unwrap().into_inner().aors;
    assert_eq!((one.len(), one[0].contacts.len()), (1, 1));
    assert!(regs.list(with_token(pb::ListRegistrationsRequest { aor: "nobody".into() })).await.unwrap().into_inner().aors.is_empty());
    let rm = |aor: &str| pb::RemoveRegistrationRequest { aor: aor.into() };
    assert_eq!(regs.remove(bearer(rm("alice"), READ_TOKEN)).await.unwrap_err().code(), tonic::Code::PermissionDenied);

    // Stats: the registration counted, once and as a stream.
    let mut stats = pb::stats_client::StatsClient::new(ch.clone());
    let snap = stats.get(bearer(pb::GetStatsRequest { spec: "usrloc:".into() }, READ_TOKEN)).await.unwrap().into_inner();
    let users = snap.stats.iter().find(|x| x.name == "registered_users").expect("usrloc:registered_users");
    assert_eq!((users.value, users.counter), (1, false));
    let mut watch = stats.watch(with_token(pb::WatchStatsRequest { spec: "usrloc:registered_users".into(), interval_ms: 100 })).await.unwrap().into_inner();
    let first = watch.message().await.unwrap().unwrap();
    assert_eq!((first.stats.len(), first.stats[0].value), (1, 1));
    assert_eq!(regs.remove(with_token(rm("alice"))).await.unwrap().into_inner().removed, 1);
    assert_eq!(regs.remove(with_token(rm("alice"))).await.unwrap_err().code(), tonic::Code::NotFound);
    let mut gone = watch.message().await.unwrap().unwrap();
    while gone.stats[0].value != 0 {
        gone = watch.message().await.unwrap().unwrap();
    }
    assert_eq!(gone.stats[0].delta, -1, "the change since the previous snapshot");
    drop(watch);

    // Events resume: a client that reconnects gets what it missed.
    let regs_only = || pb::SubscribeRequest { topics: vec![pb::Topic::Registration.into()], ..Default::default() };
    let mut s1 = events.subscribe(with_token(regs_only())).await.unwrap().into_inner();
    let reg_again = |call_id: &'static str| {
        let c = std::sync::Arc::new(caller.try_clone().unwrap());
        tokio::task::spawn_blocking(move || {
            c.send_to(&register(&c, call_id), proxy).unwrap();
            recv(&c)
        })
    };
    assert!(reg_again("grpc-reg-2").await.unwrap().starts_with("SIP/2.0 200 "));
    let last = s1.message().await.unwrap().unwrap();
    assert!(last.seq > 0 && last.epoch > 0 && !last.gap, "{last:?}");
    drop(s1);
    assert!(reg_again("grpc-reg-3").await.unwrap().starts_with("SIP/2.0 200 "), "while the client is away");
    let req = pb::SubscribeRequest { resume_after: last.seq, epoch: last.epoch, ..regs_only() };
    let mut s2 = events.subscribe(with_token(req)).await.unwrap().into_inner();
    let missed = tokio::time::timeout(Duration::from_secs(5), s2.message()).await.expect("the missed event").unwrap().unwrap();
    let Some(pb::event::Kind::Registration(r)) = &missed.kind else { panic!("{missed:?}") };
    assert_eq!((r.call_id.as_str(), missed.gap, missed.epoch), ("grpc-reg-3", false, last.epoch));
    assert!(missed.seq > last.seq);
    drop(s2);

    // grpc.decide: relayed where the router says, rewritten as it says.
    let c = std::sync::Arc::new(caller.try_clone().unwrap());
    let callee = std::sync::Arc::new(callee);
    let (k, cl) = (c.clone(), callee.clone());
    let at_callee = tokio::task::spawn_blocking(move || {
        k.send_to(&invite(&k, "bob", "grpc-inv-1"), proxy).unwrap();
        recv(&cl)
    })
    .await
    .unwrap();
    let asked = seen.recv().await.unwrap();
    assert_eq!((asked.method.as_str(), asked.context.as_str(), asked.call_id.as_str()), ("INVITE", "inbound", "grpc-inv-1"));
    assert_eq!((asked.from_uri.as_str(), asked.request_uri.as_str()), ("sip:alice@example.com", "sip:bob@example.com"));
    assert!(asked.headers.iter().any(|h| h.name == "Max-Forwards" && h.value == "70"));
    assert!(at_callee.starts_with(&format!("INVITE sip:bob@{} SIP/2.0\r\n", callee.local_addr().unwrap())), "{at_callee}");
    assert!(at_callee.contains("\r\nX-Route: gw1\r\n"), "{at_callee}");

    // A rejection.
    let k = c.clone();
    let reply = tokio::task::spawn_blocking(move || {
        k.send_to(&invite(&k, "blocked", "grpc-inv-2"), proxy).unwrap();
        recv(&k)
    })
    .await
    .unwrap();
    assert!(reply.starts_with("SIP/2.0 403 blocked by router\r\n"), "{reply}");

    // The router takes longer than router_timeout: the script gets
    // ok = false and why.
    let k = c.clone();
    let reply = tokio::task::spawn_blocking(move || {
        k.send_to(&invite(&k, "slow", "grpc-inv-3"), proxy).unwrap();
        recv(&k)
    })
    .await
    .unwrap();
    assert!(reply.starts_with("SIP/2.0 503 router: timeout\r\n"), "{reply}");
    router_task.abort();
}

/// The reply to `req` (copies Via, Record-Route, From, To with a tag,
/// `Call-ID` and `CSeq`) with our Contact.
fn answer(req: &str, status: &str, contact: SocketAddr) -> Vec<u8> {
    let mut lines = vec![format!("SIP/2.0 {status}")];
    for l in req.split("\r\n").skip(1).take_while(|l| !l.is_empty()) {
        let name = l.split(':').next().unwrap_or_default().trim().to_ascii_lowercase();
        match name.as_str() {
            "via" | "record-route" | "from" | "call-id" | "cseq" => lines.push(l.to_string()),
            "to" if l.contains(";tag=") => lines.push(l.to_string()),
            "to" => lines.push(format!("{l};tag=ua{}", contact.port())),
            _ => {}
        }
    }
    lines.push(format!("Contact: <sip:ua@{contact}>\r\nContent-Length: 0\r\n"));
    lines.join("\r\n").into_bytes()
}

/// The next request on `s` with this method (anything else is skipped).
fn expect_request(s: &UdpSocket, method: &str) -> (String, SocketAddr) {
    let mut buf = vec![0u8; 65535];
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        let Ok((n, from)) = s.recv_from(&mut buf) else { continue };
        let m = String::from_utf8_lossy(&buf[..n]).into_owned();
        if m.starts_with(&format!("{method} ")) {
            return (m, from);
        }
    }
    panic!("no {method} on {:?}", s.local_addr());
}

const CALLS_ROUTING: &str = r#"import dialog, route_set

route main(msg: Request) {
    if msg.has_to_tag {
        guard route_set.follow() else reply(NotFound, "Not here")
        relay(msg)
    }
    guard msg.method == INVITE else reply(MethodNotAllowed)
    dialog.manage()
    route_set.record()
    msg.dst_uri = "sip:{msg.ruri.host}:{msg.ruri.port}"
    relay(msg)
}
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_calls_list_transfer_hangup_and_originate() {
    let (sip, grpc) = (free_port(), free_port());
    let proxy_handle = tokio::task::spawn_blocking(move || start("calls", sip, grpc, free_port(), CALLS_ROUTING)).await.unwrap();
    let proxy_pid = proxy_handle.0.id();
    let mut calls = pb::calls_client::CallsClient::new(channel(grpc).await);
    let proxy: SocketAddr = format!("127.0.0.1:{sip}").parse().unwrap();
    let (caller, callee) = (std::sync::Arc::new(udp()), std::sync::Arc::new(udp()));
    let (ca, ce) = (caller.local_addr().unwrap(), callee.local_addr().unwrap());

    // A call through the proxy: INVITE, answered by the callee.
    let (k, c) = (caller.clone(), callee.clone());
    tokio::task::spawn_blocking(move || {
        let inv = sip_msg(&format!(
            "INVITE sip:bob@{ce} SIP/2.0\nVia: SIP/2.0/UDP {ca};branch=z9hG4bK-call1\nMax-Forwards: 70\n\
From: <sip:alice@example.com>;tag=a1\nTo: <sip:bob@example.com>\nCall-ID: grpc-call-1\nCSeq: 1 INVITE\nContact: <sip:alice@{ca}>"
        ));
        k.send_to(&inv, proxy).unwrap();
        let (req, from) = expect_request(&c, "INVITE");
        c.send_to(&answer(&req, "200 OK", ce), from).unwrap();
        assert!(recv(&k).starts_with("SIP/2.0 200 OK\r\n"));
    })
    .await
    .unwrap();

    let list = calls.list(with_token(pb::ListCallsRequest::default())).await.unwrap().into_inner().calls;
    assert_eq!(list.len(), 1, "{list:?}");
    let call = &list[0];
    assert_eq!((call.call_id.as_str(), call.state.as_str(), call.from_tag.as_str()), ("grpc-call-1", "confirmed", "a1"));
    assert_eq!((call.from_uri.as_str(), call.to_uri.as_str()), ("sip:alice@example.com", "sip:bob@example.com"));
    assert!(call.start_unix > 0 && !call.to_tag.is_empty());
    let other = calls.list(with_token(pb::ListCallsRequest { call_id: "nope".into() })).await.unwrap().into_inner().calls;
    assert!(other.is_empty());

    // Blind transfer of the callee.
    let t = pb::TransferRequest { call_id: "grpc-call-1".into(), party: pb::Party::Callee.into(), target: "sip:carol@example.com".into() };
    calls.transfer(with_token(t)).await.unwrap();
    let c = callee.clone();
    let refer = tokio::task::spawn_blocking(move || {
        let (req, from) = expect_request(&c, "REFER");
        c.send_to(&answer(&req, "202 Accepted", ce), from).unwrap();
        req
    })
    .await
    .unwrap();
    assert!(refer.starts_with(&format!("REFER sip:ua@{ce} SIP/2.0\r\n")), "{refer}");
    assert!(refer.contains("\r\nRefer-To: <sip:carol@example.com>\r\n"), "{refer}");

    // Hang up: a BYE to each side; then the call is gone.
    calls.hangup(with_token(pb::HangupRequest { call_id: "grpc-call-1".into() })).await.unwrap();
    let (k, c) = (caller.clone(), callee.clone());
    tokio::task::spawn_blocking(move || {
        for s in [&k, &c] {
            let (req, from) = expect_request(s, "BYE");
            assert!(req.contains("Call-ID: grpc-call-1\r\n"), "{req}");
            s.send_to(&answer(&req, "200 OK", s.local_addr().unwrap()), from).unwrap();
        }
    })
    .await
    .unwrap();
    let e = calls.hangup(with_token(pb::HangupRequest { call_id: "grpc-call-1".into() })).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::NotFound);
    assert!(calls.list(with_token(pb::ListCallsRequest::default())).await.unwrap().into_inner().calls.is_empty());

    // Click-to-dial: the agent is called, then REFERred to bob, then left.
    let agent = std::sync::Arc::new(udp());
    let ag = agent.local_addr().unwrap();
    let o = pb::OriginateRequest { from: format!("sip:agent@{ag}"), to: "sip:bob@example.com".into(), outbound_proxy: String::new() };
    calls.originate(with_token(o)).await.unwrap();
    let a = agent.clone();
    let refer = tokio::task::spawn_blocking(move || {
        let (inv, from) = expect_request(&a, "INVITE");
        assert!(inv.starts_with(&format!("INVITE sip:agent@{ag} SIP/2.0\r\n")), "{inv}");
        a.send_to(&answer(&inv, "200 OK", ag), from).unwrap();
        expect_request(&a, "ACK");
        let (refer, from) = expect_request(&a, "REFER");
        a.send_to(&answer(&refer, "202 Accepted", ag), from).unwrap();
        expect_request(&a, "BYE");
        refer
    })
    .await
    .unwrap();
    assert!(refer.contains("\r\nRefer-To: <sip:bob@example.com>\r\n"), "{refer}");
    let bad = pb::OriginateRequest { from: "agent".into(), to: "sip:bob@example.com".into(), outbound_proxy: String::new() };
    assert_eq!(calls.originate(with_token(bad)).await.unwrap_err().code(), tonic::Code::InvalidArgument);

    // The read-only token lists calls but can't act on them.
    assert!(calls.list(bearer(pb::ListCallsRequest::default(), READ_TOKEN)).await.is_ok());
    let e = calls.hangup(bearer(pb::HangupRequest { call_id: "x".into() }, READ_TOKEN)).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::PermissionDenied);
    let o = pb::OriginateRequest { from: "sip:a@b".into(), to: "sip:c@d".into(), outbound_proxy: String::new() };
    assert_eq!(calls.originate(bearer(o, READ_TOKEN)).await.unwrap_err().code(), tonic::Code::PermissionDenied);

    // SIGTERM while a call is ringing (unanswered: ferrosip keeps draining):
    // health turns NOT_SERVING at once, and no new call can be originated.
    let k = caller.clone();
    tokio::task::spawn_blocking(move || {
        let inv = sip_msg(&format!(
            "INVITE sip:bob@{ce} SIP/2.0\nVia: SIP/2.0/UDP {ca};branch=z9hG4bK-call2\nMax-Forwards: 70\n\
From: <sip:alice@example.com>;tag=a2\nTo: <sip:bob@example.com>\nCall-ID: grpc-call-2\nCSeq: 1 INVITE\nContact: <sip:alice@{ca}>"
        ));
        k.send_to(&inv, proxy).unwrap();
    })
    .await
    .unwrap();
    let c = callee.clone();
    tokio::task::spawn_blocking(move || expect_request(&c, "INVITE")).await.unwrap();
    let st = Command::new("kill").args(["-TERM", &proxy_pid.to_string()]).status().unwrap();
    assert!(st.success());
    let mut health = tonic_health::pb::health_client::HealthClient::new(channel(grpc).await);
    let not_serving = tonic_health::pb::health_check_response::ServingStatus::NotServing as i32;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let st = health.check(tonic_health::pb::HealthCheckRequest { service: String::new() }).await.unwrap().into_inner().status;
        if st == not_serving {
            break;
        }
        assert!(Instant::now() < deadline, "still {st} after SIGTERM");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let st = health.check(tonic_health::pb::HealthCheckRequest { service: "ferrosip.v1.Calls".into() }).await.unwrap().into_inner().status;
    assert_eq!(st, not_serving);
    let o = pb::OriginateRequest { from: "sip:a@b".into(), to: "sip:c@d".into(), outbound_proxy: String::new() };
    assert_eq!(calls.originate(with_token(o)).await.unwrap_err().code(), tonic::Code::Unavailable);
}

const FAILOVER_ROUTING: &str = r#"import grpc

route main(msg: Request) {
    if msg.method == CANCEL {
        relay(msg)
    }
    guard msg.method == INVITE else reply(MethodNotAllowed)
    msg.dst_uri = "sip:{msg.ruri.host}:{msg.ruri.port}"
    let res = await txn.relay(msg)
    let code = 408
    match res {
        Final(r) if r.code < 300 => exit
        Final(r) => {
            code = r.code
        }
        Timeout => {}
    }
    // The first hop failed: the router picks the next one.
    let d = await grpc.decide("failover {code}")
    if d.ok && d.action == "relay" {
        relay(msg)
    }
    reply(ServiceUnavailable, "no failover: {d.error}")
}
"#;

fn invite_to(caller: &UdpSocket, ruri: &str, call_id: &str) -> Vec<u8> {
    let at = caller.local_addr().unwrap();
    sip_msg(&format!(
        "INVITE {ruri} SIP/2.0\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-{call_id}\nMax-Forwards: 70\n\
From: <sip:alice@example.com>;tag=f-{call_id}\nTo: <sip:bob@example.com>\nCall-ID: {call_id}\nCSeq: 1 INVITE\nContact: <sip:alice@{at}>"
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_decide_after_a_failed_relay_picks_the_next_hop() {
    let (sip, grpc, router_port) = (free_port(), free_port(), free_port());
    let (first, second) = (std::sync::Arc::new(udp()), std::sync::Arc::new(udp()));
    let (h1, h2) = (first.local_addr().unwrap(), second.local_addr().unwrap());
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let router = pb::router_server::RouterServer::new(TestRouter { callee: h2, seen: seen_tx });
    let router_listener = tokio::net::TcpListener::bind(("127.0.0.1", router_port)).await.unwrap();
    let router_task = tokio::spawn(
        tonic::transport::Server::builder().add_service(router).serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(router_listener)),
    );
    let _proxy = tokio::task::spawn_blocking(move || start("failover", sip, grpc, router_port, FAILOVER_ROUTING)).await.unwrap();
    let proxy: SocketAddr = format!("127.0.0.1:{sip}").parse().unwrap();
    let caller = std::sync::Arc::new(udp());

    // The first hop is busy; the router sends the call to the second,
    // which answers: the caller sees only that 200.
    let (k, a, b) = (caller.clone(), first.clone(), second.clone());
    let (at_second, final_reply) = tokio::task::spawn_blocking(move || {
        k.send_to(&invite_to(&k, &format!("sip:bob@{h1}"), "fo-1"), proxy).unwrap();
        let (inv, from) = expect_request(&a, "INVITE");
        a.send_to(&answer(&inv, "486 Busy Here", h1), from).unwrap();
        let (inv2, from2) = expect_request(&b, "INVITE");
        b.send_to(&answer(&inv2, "200 OK", h2), from2).unwrap();
        (inv2, recv(&k))
    })
    .await
    .unwrap();
    let asked = seen.recv().await.unwrap();
    assert_eq!((asked.context.as_str(), asked.call_id.as_str()), ("failover 486", "fo-1"));
    assert!(at_second.starts_with(&format!("INVITE sip:bob@{h2} SIP/2.0\r\n")), "{at_second}");
    assert!(at_second.contains("\r\nX-Route: gw1\r\n"), "{at_second}");
    assert!(final_reply.starts_with("SIP/2.0 200 OK\r\n"), "the 486 was held, not sent: {final_reply}");

    // The caller cancels while the router is still deciding: the held 486
    // goes at once, and the late decision changes nothing.
    let (k, a, b) = (caller.clone(), first.clone(), second.clone());
    let got = tokio::task::spawn_blocking(move || {
        let inv = invite_to(&k, &format!("sip:slow@{h1}"), "fo-2");
        k.send_to(&inv, proxy).unwrap();
        let (req, from) = expect_request(&a, "INVITE");
        a.send_to(&answer(&req, "486 Busy Here", h1), from).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let at = k.local_addr().unwrap();
        let cancel = sip_msg(&format!(
            "CANCEL sip:slow@{h1} SIP/2.0\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-fo-2\nMax-Forwards: 70\n\
From: <sip:alice@example.com>;tag=f-fo-2\nTo: <sip:bob@example.com>\nCall-ID: fo-2\nCSeq: 1 CANCEL"
        ));
        k.send_to(&cancel, proxy).unwrap();
        let mut got = vec![recv(&k), recv(&k)];
        got.sort();
        // Nothing reaches the second hop, even after the router answers.
        b.set_read_timeout(Some(Duration::from_millis(2500))).unwrap();
        let mut buf = [0u8; 2048];
        assert!(b.recv(&mut buf).is_err(), "no INVITE after the CANCEL");
        got
    })
    .await
    .unwrap();
    assert!(got[0].starts_with("SIP/2.0 200 OK\r\n") && got[0].contains("CSeq: 1 CANCEL"), "{got:?}");
    assert!(got[1].starts_with("SIP/2.0 486 Busy Here\r\n") && got[1].contains("CSeq: 1 INVITE"), "{got:?}");
    router_task.abort();
}

/// Routing from shared tables that a gRPC client fills: `routes` maps the
/// called user to a next hop, `bans` refuses callers.
const TABLE_ROUTING: &str = r#"shared table routes: Map<Str, Str>
shared table bans: Map<Str, Bool>

route main(msg: Request) {
    guard msg.method == INVITE else reply(MethodNotAllowed)
    if bans.contains(msg.from.user) {
        reply(Forbidden)
    }
    let hop = routes.get(msg.ruri.user)
    guard hop != "" else reply(NotFound)
    msg.dst_uri = hop
    relay(msg)
}
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_tables_are_pushed_in_bulk_and_route_calls() {
    let (sip, grpc, router) = (free_port(), free_port(), free_port());
    let _proxy = start("tables", sip, grpc, router, TABLE_ROUTING);
    let ch = channel(grpc).await;
    let mut tables = pb::tables_client::TablesClient::new(ch);
    let names: Vec<_> = tables.list(with_token(pb::ListTablesRequest {})).await.unwrap().into_inner().tables.into_iter().map(|t| t.name).collect();
    assert!(names.contains(&"routes".to_string()) && names.contains(&"bans".to_string()), "{names:?}");

    let (caller, callee) = (udp(), udp());
    let hop = format!("sip:{}", callee.local_addr().unwrap());
    let entry = |key: &str, v: &str| pb::Entry { key: key.into(), value: Some(pb::entry::Value::Str(v.into())), ttl_secs: None };
    // Many entries, in batches: MERGE applies each as it comes.
    let mut batches: Vec<pb::PushEntriesRequest> = (0..5)
        .map(|b| pb::PushEntriesRequest { entries: (0..2000).map(|i| entry(&format!("u{b}-{i}"), "sip:192.0.2.1")).collect(), ..Default::default() })
        .collect();
    batches[0].table = "routes".into();
    batches[4].entries.push(entry("bob", &hop));
    let r = tables.push(with_token(tokio_stream::iter(batches))).await.unwrap().into_inner();
    assert_eq!((r.set, r.deleted, r.removed), (10_001, 0, 0));

    let proxy: SocketAddr = format!("127.0.0.1:{sip}").parse().unwrap();
    // Where the INVITE went: to the callee (its text), or answered (the reply).
    let call = |user: &'static str, call_id: &'static str| {
        let (c, k) = (caller.try_clone().unwrap(), callee.try_clone().unwrap());
        tokio::task::spawn_blocking(move || {
            c.send_to(&invite(&c, user, call_id), proxy).unwrap();
            k.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
            let mut buf = vec![0u8; 65535];
            // Retransmissions of earlier calls (the callee never answers) are skipped.
            while let Ok(n) = k.recv(&mut buf) {
                let m = String::from_utf8_lossy(&buf[..n]).into_owned();
                if m.contains(&format!("Call-ID: {call_id}\r\n")) {
                    return Ok(m);
                }
            }
            Err(recv(&c))
        })
    };
    let at_callee = call("bob", "tbl-1").await.unwrap().expect("routed by the pushed table");
    assert!(at_callee.starts_with("INVITE ") && at_callee.contains("Call-ID: tbl-1"), "{at_callee}");

    let got = tables.get(with_token(pb::GetEntriesRequest { table: "routes".into(), keys: vec!["bob".into(), "nobody".into()] })).await.unwrap().into_inner();
    assert_eq!(got.entries.len(), 1);
    assert_eq!(got.entries[0].value, Some(pb::entry::Value::Str(hop.clone())));

    // REPLACE: the table becomes exactly the push; bob is gone.
    let only = pb::PushEntriesRequest { table: "routes".into(), mode: pb::PushMode::Replace.into(), entries: vec![entry("carol", &hop)] };
    let r = tables.push(with_token(tokio_stream::iter(vec![only]))).await.unwrap().into_inner();
    assert_eq!((r.set, r.removed), (1, 10_001));
    let all = tables.get(with_token(pb::GetEntriesRequest { table: "routes".into(), keys: vec![] })).await.unwrap().into_inner().entries;
    assert_eq!(all.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(), vec!["carol"]);
    let reply = call("bob", "tbl-2").await.unwrap().expect_err("not routed");
    assert!(reply.starts_with("SIP/2.0 404 "), "{reply}");

    // A ban (an .fsr Bool is 1), then lifted by a push without a value.
    let ban = |v: Option<pb::entry::Value>| pb::PushEntriesRequest {
        table: "bans".into(),
        entries: vec![pb::Entry { key: "alice".into(), value: v, ttl_secs: Some(60) }],
        ..Default::default()
    };
    tables.push(with_token(tokio_stream::iter(vec![ban(Some(pb::entry::Value::Int(1)))]))).await.unwrap();
    let reply = call("carol", "tbl-3").await.unwrap().expect_err("banned");
    assert!(reply.starts_with("SIP/2.0 403 "), "{reply}");
    let r = tables.push(with_token(tokio_stream::iter(vec![ban(None)]))).await.unwrap().into_inner();
    assert_eq!(r.deleted, 1);
    assert!(call("carol", "tbl-4").await.unwrap().is_ok(), "the ban is lifted");

    // Errors.
    let code = |r: Result<tonic::Response<pb::PushEntriesResponse>, tonic::Status>| r.unwrap_err().code();
    let to = |table: &str| pb::PushEntriesRequest { table: table.into(), entries: vec![entry("k", "v")], ..Default::default() };
    assert_eq!(code(tables.push(with_token(tokio_stream::iter(vec![to("nope")]))).await), tonic::Code::NotFound);
    assert_eq!(code(tables.push(with_token(tokio_stream::iter(vec![to("")]))).await), tonic::Code::InvalidArgument);
    assert_eq!(code(tables.push(with_token(tokio_stream::iter(vec![to("routes"), to("bans")]))).await), tonic::Code::InvalidArgument);
    assert_eq!(code(tables.push(bearer(tokio_stream::iter(vec![to("routes")]), READ_TOKEN)).await), tonic::Code::PermissionDenied);
    assert!(tables.list(bearer(pb::ListTablesRequest {}, READ_TOKEN)).await.is_ok(), "the read-only token may read");
}
