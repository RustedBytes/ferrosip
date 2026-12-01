//! sipflood against itself: its UAS answers, its bench counts every reply,
//! over UDP, TCP and (with the test certificates) TLS.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_sipflood");

/// A free port on 127.0.0.1 (for this protocol family; good enough for a test).
fn port(udp: bool) -> u16 {
    if udp {
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    } else {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }
}

struct Uas(Child);

impl Drop for Uas {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn uas(dest: &str, extra: &[&str]) -> Uas {
    let c = Command::new(BIN).args(["uas", dest]).args(extra).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    Uas(c)
}

/// Runs a bench of `n` requests; its summary line.
fn bench(dest: &str, n: &str, extra: &[&str]) -> String {
    let out = Command::new(BIN).args(["bench", dest, n, "20"]).args(extra).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn bench_gets_a_200_for_every_request_over_udp_and_tcp() {
    for (proto, udp) in [("udp", true), ("tcp", false)] {
        let dest = format!("{proto}:127.0.0.1:{}", port(udp));
        let _u = uas(&dest, &[]);
        let line = bench(&dest, "300", &[]);
        assert!(line.starts_with("300 OPTIONS over"), "{line}");
        assert!(line.contains("200: 300, other: 0, lost: 0"), "{proto}: {line}");
    }
}

#[test]
fn bench_sends_the_method_and_user_it_is_given() {
    let dest = format!("udp:127.0.0.1:{}", port(true));
    let _u = uas(&dest, &[]);
    let line = bench(&dest, "50", &["MESSAGE", "alice"]);
    assert!(line.starts_with("50 MESSAGE over") && line.contains("200: 50,"), "{line}");
}

#[test]
fn bench_over_tls_with_the_test_certificates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/tls");
    let (cert, key, ca) = (root.join("server.pem"), root.join("server.key.pem"), root.join("ca.pem"));
    if !(cert.exists() && key.exists() && ca.exists()) {
        // CI generates them before the tests; a fresh checkout may not have them.
        eprintln!("skipped: no test certificates in {} (etc/tls/gen-certs.sh)", root.display());
        return;
    }
    let dest = format!("tls:127.0.0.1:{}", port(false));
    let _u = uas(&dest, &["--cert", cert.to_str().unwrap(), "--key", key.to_str().unwrap()]);
    let line = bench(&dest, "100", &["--ca", ca.to_str().unwrap()]);
    assert!(line.contains("200: 100, other: 0, lost: 0"), "{line}");
}

#[test]
fn usage_errors() {
    let out = Command::new(BIN).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("usage: sipflood"));
    let out = Command::new(BIN).args(["uas", "tls:127.0.0.1:1"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "a TLS UAS needs a certificate");
    let out = Command::new(BIN).args(["bench", "nonsense"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("destination"));
}
