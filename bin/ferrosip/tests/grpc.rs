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

/// ferrosip with a UDP listener, the gRPC server and `router`; returns once
/// the gRPC server listens.
fn start(name: &str, sip: u16, grpc: u16, router: u16) -> Proxy {
    let d = std::env::temp_dir().join(format!("ferrosip-grpc-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let toml = format!(
        "[core]\nworkers = 2\nrpc_socket = \"none\"\n\n[[listen]]\nproto = \"udp\"\naddr = \"127.0.0.1:{sip}\"\n\n\
[modules.grpc]\nlisten = \"127.0.0.1:{grpc}\"\ntoken = \"{TOKEN}\"\nrouter = \"http://127.0.0.1:{router}\"\nrouter_timeout = \"1s\"\n\n\
[routing]\nentry = \"main.fsr\"\n"
    );
    std::fs::write(d.join("ferrosip.toml"), toml).unwrap();
    std::fs::write(d.join("main.fsr"), ROUTING).unwrap();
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
    let mut r = tonic::Request::new(m);
    r.metadata_mut().insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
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

/// The next datagram that isn't a 100 Trying.
fn recv(s: &UdpSocket) -> String {
    let mut buf = vec![0u8; 65535];
    loop {
        let n = s.recv(&mut buf).unwrap_or_else(|e| panic!("nothing received on {:?}: {e}", s.local_addr()));
        let m = String::from_utf8_lossy(&buf[..n]).into_owned();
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
    let _proxy = tokio::task::spawn_blocking(move || start("main", sip, grpc, router_port)).await.unwrap();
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
