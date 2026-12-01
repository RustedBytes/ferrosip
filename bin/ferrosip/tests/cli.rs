//! The command line: options, `check`, `schema`, `fmt`, `--explain` and
//! `--lowered`, and the errors a mistyped command gets.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

use std::path::{Path, PathBuf};
use std::process::Command;

/// Exit status, stdout and stderr of `ferrosip args…` run in `dir`.
fn ferrosip(dir: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ferrosip")).current_dir(dir).args(args).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// A directory with `files` written into it.
fn dir(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ferrosip-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for (f, text) in files {
        std::fs::write(d.join(f), text).unwrap();
    }
    d
}

const TOML: &str = r#"[core]
workers = 2

[[listen]]
proto = "udp"
addr = "127.0.0.1:5060"

[modules.txn]
fr_timer = "5s"

[routing]
entry = "main.fsr"
"#;

const FSR: &str = r"route main(msg: Request) {
    guard msg.max_forwards > 0 else reply(TooManyHops)
    relay(msg)
}
";

#[test]
fn version_help_and_unknown_options() {
    let d = std::env::temp_dir();
    let (ok, out, _) = ferrosip(&d, &["--version"]);
    assert!(ok && out.starts_with(&format!("ferrosip {} (features: ", env!("CARGO_PKG_VERSION"))), "{out}");
    let (ok, out, _) = ferrosip(&d, &["--help"]);
    assert!(ok && out.starts_with("usage: ferrosip") && out.contains("--config FILE"), "{out}");
    let (ok, _, err) = ferrosip(&d, &["--bogus"]);
    assert!(!ok && err.contains("unknown option --bogus") && err.contains("usage:"), "{err}");
    let (ok, _, err) = ferrosip(&d, &["-n"]);
    assert!(!ok && err.contains("-n needs a value"), "{err}");
    let (ok, _, err) = ferrosip(&d, &["-n", "many"]);
    assert!(!ok && err.contains("-n: invalid digit"), "{err}");
    let (ok, _, err) = ferrosip(&d, &["-a", "not-an-ip"]);
    assert!(!ok && err.contains("-a: "), "{err}");
    let (ok, _, err) = ferrosip(&d, &["--debug", "chatty"]);
    assert!(!ok && err.contains("--debug: level name or number"), "{err}");
    let (ok, _, err) = ferrosip(&d, &["--tls-sni", "host"]);
    assert!(!ok && err.contains("--tls-sni expects NAME=CERT,KEY"), "{err}");
    for flag in ["--explain", "--set"] {
        let args: &[&str] = if flag == "--set" { &[flag, "a=b"] } else { &[flag] };
        let (ok, _, err) = ferrosip(&d, args);
        assert!(!ok && err.contains("need --config ferrosip.toml"), "{flag}: {err}");
    }
}

#[test]
fn check_a_toml_and_fsr_configuration() {
    let d = dir("check", &[("ferrosip.toml", TOML), ("main.fsr", FSR)]);
    let (ok, out, err) = ferrosip(&d, &["check", "--config", "ferrosip.toml"]);
    assert!(ok, "{out}{err}");
    // --set and --overlay change values, and --explain says where each came from.
    std::fs::write(d.join("prod.toml"), "[modules.txn]\nfr_timer = \"7s\"\n").unwrap();
    let (ok, out, err) = ferrosip(&d, &["check", "--config", "ferrosip.toml", "--overlay", "prod.toml", "--explain"]);
    assert!(ok, "{err}");
    let line = out.lines().find(|l| l.contains("fr_timer")).unwrap_or_default();
    assert!(line.contains("7s") && line.contains("prod.toml"), "{out}");
    let (ok, out, err) = ferrosip(&d, &["check", "--config", "ferrosip.toml", "--set", "modules.txn.fr_timer=9s", "--explain"]);
    assert!(ok, "{err}");
    assert!(out.lines().any(|l| l.contains("fr_timer") && l.contains("9s")), "{out}");
    // --lowered prints the .cfg the routing compiles to.
    let (ok, out, err) = ferrosip(&d, &["check", "--config", "ferrosip.toml", "--lowered"]);
    assert!(ok && out.contains("request_route {") && out.contains("t_relay()"), "{out}{err}");
    // A parameter that doesn't exist fails the check and names it.
    let (ok, out, err) = ferrosip(&d, &["check", "--config", "ferrosip.toml", "--set", "modules.txn.no_such_param=1"]);
    assert!(!ok && format!("{out}{err}").contains("no_such_param"), "{out}{err}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn check_reports_routing_errors_with_their_position() {
    let d = dir("bad", &[("ferrosip.toml", TOML), ("main.fsr", "route main(msg: Request) {\n    relay(msg, nope: 1)\n}\n")]);
    let (ok, out, err) = ferrosip(&d, &["check", "--config", "ferrosip.toml"]);
    let text = format!("{out}{err}");
    assert!(!ok && text.contains("main.fsr:2:"), "{text}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn check_a_kamailio_style_cfg() {
    let cfg = "#!define GW \"sip:10.0.0.1\"\nchildren=2\nloadmodule \"sl\"\nloadmodule \"tm\"\nrequest_route {\n    $du = GW;\n    t_relay();\n}\n";
    let d = dir("cfg", &[("k.cfg", cfg)]);
    let (ok, out, err) = ferrosip(&d, &["-c", "-f", "k.cfg"]);
    assert!(ok, "{out}{err}");
    let (ok, out, err) = ferrosip(&d, &["-c", "-f", "missing.cfg"]);
    assert!(!ok && format!("{out}{err}").contains("missing.cfg"), "{out}{err}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn schema_prints_module_parameters() {
    let d = std::env::temp_dir();
    let (ok, out, _) = ferrosip(&d, &["schema", "sl"]);
    assert!(ok && out.starts_with("[modules.stateless (Kamailio sl)]"), "{out}");
    let (ok, out, _) = ferrosip(&d, &["schema", "--markdown", "tm"]);
    assert!(ok && out.starts_with("# ferrosip.toml reference") && out.contains("fr_timer"), "{out}");
    let (ok, _, err) = ferrosip(&d, &["schema", "nosuchmod"]);
    assert!(!ok && err.contains("no schema for nosuchmod"), "{err}");
    let (ok, out, _) = ferrosip(&d, &["schema"]);
    assert!(ok && out.contains("[modules.txn") && out.contains("[modules.stateless"), "every module");
}

#[test]
fn fmt_checks_and_rewrites_fsr_files() {
    let messy = "route main(msg: Request) {\nrelay(msg)\n}\n";
    let d = dir("fmt", &[("a.fsr", messy), ("b.fsr", FSR)]);
    let (ok, out, err) = ferrosip(&d, &["fmt", "--check", "a.fsr"]);
    assert!(!ok && format!("{out}{err}").contains("a.fsr"), "unformatted: {out}{err}");
    let (ok, out, err) = ferrosip(&d, &["fmt", "--check", "b.fsr"]);
    assert!(ok, "{out}{err}");
    let (ok, out, err) = ferrosip(&d, &["fmt", "a.fsr"]);
    assert!(ok, "{out}{err}");
    assert_eq!(std::fs::read_to_string(d.join("a.fsr")).unwrap(), "route main(msg: Request) {\n    relay(msg)\n}\n");
    let (ok, out, err) = ferrosip(&d, &["fmt", "--check", "."]);
    assert!(ok, "a directory: every .fsr in it: {out}{err}");
    let _ = std::fs::remove_dir_all(&d);
}
