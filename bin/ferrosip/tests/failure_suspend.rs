//! Suspending in a `failure_route` (a Kamailio `.cfg`): `async_sleep`
//! there resumes in the same failure context and may relay again; a
//! suspension nobody resumes sends the best reply after the timeout.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects, reason = "test helpers")]

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct Proxy(Child, PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn start(cfg: &str) -> Proxy {
    let d = std::env::temp_dir().join(format!("ferrosip-failure-suspend-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("k.cfg"), cfg).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ferrosip"))
        .current_dir(&d)
        .args(["-f", "k.cfg", "--rpc-socket", "none"])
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
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(l) if l.contains("listening on") => break,
            Ok(l) => seen.push(l),
            Err(e) => panic!("ferrosip didn't start ({e}):\n{}", seen.join("\n")),
        }
    }
    Proxy(child, d)
}

fn udp() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

fn invite(from: &UdpSocket, user: &str, call_id: &str) -> Vec<u8> {
    let at = from.local_addr().unwrap();
    format!(
        "INVITE sip:{user}@example.com SIP/2.0\r\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-{call_id}\r\nMax-Forwards: 70\r\n\
From: <sip:alice@example.com>;tag=f1\r\nTo: <sip:{user}@example.com>\r\nCall-ID: {call_id}\r\nCSeq: 1 INVITE\r\n\
Contact: <sip:alice@{at}>\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The reply to `req`: its Via, From, To (with a tag), `Call-ID` and `CSeq`.
fn answer(req: &str, status: &str) -> Vec<u8> {
    let mut lines = vec![format!("SIP/2.0 {status}")];
    for l in req.split("\r\n").skip(1).take_while(|l| !l.is_empty()) {
        let name = l.split(':').next().unwrap_or_default().trim().to_ascii_lowercase();
        match name.as_str() {
            "via" | "from" | "call-id" | "cseq" => lines.push(l.to_string()),
            "to" => lines.push(format!("{l};tag=t1")),
            _ => {}
        }
    }
    lines.push("Content-Length: 0\r\n".into());
    lines.join("\r\n").into_bytes()
}

/// The next INVITE on `s`, and where it came from.
fn next_invite(s: &UdpSocket) -> (String, SocketAddr) {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, from) = s.recv_from(&mut buf).unwrap_or_else(|e| panic!("no INVITE on {:?}: {e}", s.local_addr()));
        let m = String::from_utf8_lossy(&buf[..n]).into_owned();
        if m.starts_with("INVITE ") {
            return (m, from);
        }
    }
}

/// The next final reply on `s` (provisionals skipped).
fn final_reply(s: &UdpSocket) -> String {
    let mut buf = vec![0u8; 65535];
    loop {
        let n = s.recv(&mut buf).unwrap_or_else(|e| panic!("no final on {:?}: {e}", s.local_addr()));
        let m = String::from_utf8_lossy(&buf[..n]).into_owned();
        if !m.starts_with("SIP/2.0 1") {
            return m;
        }
    }
}

#[test]
fn a_failure_route_can_suspend_and_relay_again_or_time_out() {
    let (first, second, caller) = (udp(), udp(), udp());
    let (h1, h2) = (first.local_addr().unwrap(), second.local_addr().unwrap());
    let sip = free_port();
    let cfg = format!(
        "children=2\nlisten=udp:127.0.0.1:{sip}\nloadmodule \"tm\"\nloadmodule \"sl\"\nloadmodule \"async\"\n\
modparam(\"tm\", \"fr_inv_timer\", 1500)\n\
request_route {{\n    t_on_failure(\"next\");\n    $du = \"sip:{h1}\";\n    t_relay();\n}}\n\
failure_route[next] {{\n    if ($rU == \"stuck\") {{\n        t_suspend();\n        exit;\n    }}\n    async_sleep(1);\n    $du = \"sip:{h2}\";\n    t_relay();\n}}\n"
    );
    let _proxy = start(&cfg);
    let proxy: SocketAddr = format!("127.0.0.1:{sip}").parse().unwrap();

    // 486 from the first hop; after the sleep, the second answers.
    caller.send_to(&invite(&caller, "bob", "fs-1"), proxy).unwrap();
    let (inv, from) = next_invite(&first);
    first.send_to(&answer(&inv, "486 Busy Here"), from).unwrap();
    let t0 = Instant::now();
    let (inv2, from2) = next_invite(&second);
    assert!(t0.elapsed() >= Duration::from_millis(900), "async_sleep(1) waited: {:?}", t0.elapsed());
    assert!(inv2.contains("Call-ID: fs-1\r\n"), "{inv2}");
    second.send_to(&answer(&inv2, "200 OK"), from2).unwrap();
    let r = final_reply(&caller);
    assert!(r.starts_with("SIP/2.0 200 OK\r\n"), "the 486 was held: {r}");

    // A suspension nobody resumes: the held 486 goes after the timeout.
    caller.send_to(&invite(&caller, "stuck", "fs-2"), proxy).unwrap();
    let (inv, from) = next_invite(&first);
    let t0 = Instant::now();
    first.send_to(&answer(&inv, "486 Busy Here"), from).unwrap();
    let r = final_reply(&caller);
    assert!(r.starts_with("SIP/2.0 486 Busy Here\r\n") && r.contains("Call-ID: fs-2\r\n"), "{r}");
    assert!(t0.elapsed() >= Duration::from_millis(1400), "after fr_inv_timer: {:?}", t0.elapsed());
}
