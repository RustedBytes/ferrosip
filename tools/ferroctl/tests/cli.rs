//! ferroctl against a fake control socket: what it sends, what it prints,
//! its exit status; and the local `fmt` and `webui-hash` commands.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test helpers")]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ferroctl-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs ferroctl `args` against a socket that answers `reply`; returns the
/// request it got, ferroctl's exit status, stdout and stderr.
fn rpc(name: &str, args: &[&str], reply: Value) -> (Value, i32, String, String) {
    let d = tmp(name);
    let sock = d.join("rpc.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&s).read_line(&mut line).unwrap();
        let req: Value = serde_json::from_str(&line).unwrap();
        let mut resp = reply;
        resp["id"] = req["id"].clone();
        writeln!(&s, "{resp}").unwrap();
        req
    });
    let out = Command::new(env!("CARGO_BIN_EXE_ferroctl")).arg("-s").arg(&sock).args(args).output().unwrap();
    let req = server.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);
    (req, out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn sends_the_method_and_typed_params_and_prints_the_result() {
    let (req, code, out, _) = rpc("ok", &["ul.dump", "5", "true", "{\"a\":1}", "alice"], json!({"jsonrpc": "2.0", "result": {"n": 2}}));
    assert_eq!(req["method"], "ul.dump");
    assert_eq!(req["params"], json!([5, true, {"a": 1}, "alice"]));
    assert_eq!(code, 0);
    assert_eq!(out, "{\n  \"n\": 2\n}\n");
}

#[test]
fn a_param_whose_text_json_would_change_is_sent_as_typed() {
    // A long digit string (a Call-ID, a table key) or "1.50" stays exactly as written.
    let (req, ..) = rpc("digits", &["dlg.get", "123456789012345678901234", "1.50", "-0", "1e3", "\"quoted\"", "42"], json!({"jsonrpc": "2.0", "result": null}));
    assert_eq!(req["params"], json!(["123456789012345678901234", "1.50", "-0", "1e3", "\"quoted\"", 42]));
}

#[test]
fn an_rpc_error_exits_1_with_its_message() {
    let (_, code, out, err) = rpc("err", &["nope"], json!({"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found"}}));
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, "error: Method not found\n");
}

#[test]
fn usage_and_connection_errors() {
    let out = Command::new(env!("CARGO_BIN_EXE_ferroctl")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("usage: ferroctl"));
    let out = Command::new(env!("CARGO_BIN_EXE_ferroctl")).args(["-s", "/nonexistent/ferroctl.sock", "core.version"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("connect /nonexistent/ferroctl.sock"));
}

#[test]
fn webui_hash_salts_and_hashes() {
    let out = Command::new(env!("CARGO_BIN_EXE_ferroctl")).args(["webui-hash", "pw"]).output().unwrap();
    let line = String::from_utf8(out.stdout).unwrap();
    let parts: Vec<&str> = line.trim_end().split(':').collect();
    assert_eq!((parts.len(), parts[0], parts[1].len(), parts[2].len()), (3, "sha256", 24, 64), "{line}");
    let want = ring::digest::digest(&ring::digest::SHA256, format!("{}pw", parts[1]).as_bytes());
    let hex: String = want.as_ref().iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    });
    assert_eq!(parts[2], hex);
    let again = Command::new(env!("CARGO_BIN_EXE_ferroctl")).args(["webui-hash", "pw"]).output().unwrap();
    assert_ne!(String::from_utf8(again.stdout).unwrap(), line, "a new salt each time");
    // From stdin; an empty password is refused.
    let mut c = Command::new(env!("CARGO_BIN_EXE_ferroctl")).arg("webui-hash").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).starts_with("sha256:"));
    let mut c = Command::new(env!("CARGO_BIN_EXE_ferroctl")).arg("webui-hash").stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(b"\n").unwrap();
    let out = c.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("empty password"));
}

#[test]
fn fmt_files_check_and_stdin() {
    let d = tmp("fmt");
    let messy = "request_route {\nsl_send_reply(\"200\", \"OK\");\n}\n";
    std::fs::write(d.join("a.cfg"), messy).unwrap();
    let run = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_ferroctl")).current_dir(&d).args(args).output().unwrap();
    let out = run(&["fmt", "--check", "a.cfg"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "would reformat a.cfg\n");
    let out = run(&["fmt", "a.cfg"]);
    assert_eq!((out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned()), (Some(0), "formatted a.cfg\n".to_string()));
    let formatted = std::fs::read_to_string(d.join("a.cfg")).unwrap();
    assert_ne!(formatted, messy);
    assert_eq!(run(&["fmt", "--check", "a.cfg"]).status.code(), Some(0), "formatting is stable");
    assert_eq!(run(&["fmt", "missing.cfg"]).status.code(), Some(2));
    assert_eq!(run(&["fmt", "--bogus"]).status.code(), Some(2));
    let mut c = Command::new(env!("CARGO_BIN_EXE_ferroctl")).arg("fmt").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(messy.as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), formatted, "stdin → stdout");
    let _ = std::fs::remove_dir_all(&d);
}
