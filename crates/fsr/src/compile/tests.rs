use super::*;
use sip_core::sig::{arg, opt, sig};

const TIMEOUT: &[sip_core::sig::Param] = &[arg("timeout", ArgTy::Duration(Unit::Ms))];
const URI: &[sip_core::sig::Param] = &[opt("uri", ArgTy::Uri)];
const TEXT: &[sip_core::sig::Param] = &[arg("text", ArgTy::Str)];
const TO: &[sip_core::sig::Param] = &[opt("to", ArgTy::Uri)];
const AWAIT: &[sip_core::sig::Param] = &[sip_core::sig::opt_or("to", ArgTy::Uri, ""), opt("timeout", ArgTy::Duration(Unit::Ms))];

fn env() -> Env {
    let mut e = Env::default();
    e.add(
        "txn",
        [
            sig("t_relay", "relay", TO, Ret::Action, "relay statefully"),
            sig("t_relay_await", "relay_await", AWAIT, Ret::Bool, ""),
            sig("t_set_fr", "set_timeout", TIMEOUT, Ret::Void, ""),
        ],
    );
    e.add("location", [sig("save", "save", &[], Ret::Action, "").fixed(&["location"]), sig("lookup", "lookup", URI, Ret::Bool, "").fixed(&["location"])]);
    e.add("nat", [sig("nat_uac_test", "is_behind", &[], Ret::Bool, "").fixed(&["19"]), sig("fix_nated_contact", "fix_contact", &[], Ret::Void, "")]);
    e.add("log", [sig("xlog", "info", TEXT, Ret::Void, "").fixed(&["L_INFO"]).allowed(ctx::ANY)]);
    e.add("registrar", [sig("save", "save", &[], Ret::Action, "").fixed(&["location"]).allowed(ctx::REQUEST)]);
    e.features.insert("nat".into(), Feature::Bool(true));
    e
}

fn lower(src: &str) -> String {
    match crate::compile_source("t.fsr", src, &env()) {
        Ok(o) => {
            let cfg = crate::print::to_cfg(&o.ast);
            sip_script::parse(&cfg).unwrap_or_else(|e| panic!("lowered output doesn't parse: {e}\n{cfg}"));
            cfg
        }
        Err(e) => panic!("{e}"),
    }
}

fn errors(src: &str) -> String {
    match crate::compile_source("t.fsr", src, &env()) {
        Ok(o) => panic!("compiled:\n{}", crate::print::to_cfg(&o.ast)),
        Err(e) => e.to_string(),
    }
}

#[test]
fn huge_durations_saturate() {
    // Lexing saturates at u64::MAX ms; lowering clamps that to i64::MAX, never -1.
    let cfg = lower("route main(msg: Request) {\n    let t = 999999999999999999d\n    if t > 0s { relay(msg) }\n}\n");
    assert!(cfg.contains(&i64::MAX.to_string()) && !cfg.contains("= -1") && !cfg.contains("(-1)"), "{cfg}");
}

#[test]
fn lowers_a_registrar() {
    let cfg = lower(
        r#"import location, nat
import { features } from config
flag NATED

route main(msg: Request) {
    guard msg.max_forwards > 0 else reply(483)
    guard msg.is_sane() else drop
    if features.nat && nat.is_behind(msg) {
        msg.set(NATED)
        nat.fix_contact(msg)
    }
    match msg.method {
        REGISTER => location.save(msg)
        INVITE | MESSAGE => invite(msg)
        OPTIONS => reply(200)
        _ => reply(405)
    }
}

fn invite(msg: Request) -> Action {
    let found = location.lookup(msg.ruri) else return reply(404)
    msg.headers["X-Hops"] = "{msg.src.ip}:{msg.src.port}x"
    log.info("to {msg.ruri} via $5\n")
    relay(msg)
}
"#,
    );
    for want in [
        "if (!mf_process_maxfwd_header(70)) {\n        send_reply(483, \"Too Many Hops\");\n        exit;",
        "if (!sanity_check()) {\n        drop;",
        "if (nat_uac_test(\"19\")) {\n        setflag(31);\n        fix_nated_contact();",
        "if ($rm == \"REGISTER\") {\n        if (!save(\"location\")) {\n            sl_reply_error();\n        }\n        exit;",
        "} else if (($rm == \"INVITE\") || ($rm == \"MESSAGE\")) {\n        route(invite);\n        exit;\n    } else if ($rm == \"OPTIONS\") {",
        "send_reply(405, \"Method Not Allowed\");",
        "route[invite] {\n    if (lookup(\"location\", $ru)) {\n        $(avp(l__invite__found)[*]) = 1;\n    } else {\n        $(avp(l__invite__found)[*]) = (-1);\n    }\n    if ($avp(l__invite__found) <= 0) {\n        send_reply(404, \"Not Found\");\n        exit;",
        "remove_hf(\"X-Hops\");\n    append_hf(\"X-Hops: $si:$(sp)x\\r\\n\");",
        "xlog(\"L_INFO\", \"to $ru via $$5\\n\");",
        "if (!t_relay()) {\n        sl_reply_error();\n    }\n    exit;",
    ] {
        assert!(cfg.contains(want), "missing:\n{want}\n--- in:\n{cfg}");
    }
}

#[test]
fn functions_with_parameters_and_bools() {
    let cfg = lower(
        r#"route main(msg: Request) {
    if allowed(msg, 3) { reply(200) }
    reply(403, "No")
}
fn allowed(msg: Request, n: Int) -> Bool {
    let ok = n > 2 && msg.ruri.user =~ "^\\+1"
    return ok
}
"#,
    );
    assert!(cfg.contains("$(avp(p__allowed__n)[*]) = 3;\n    if (route(allowed)) {"), "{cfg}");
    assert!(cfg.contains("if (($avp(p__allowed__n) > 2) && ($rU =~ \"^\\\\+1\")) {"), "{cfg}");
    assert!(cfg.contains("if ($avp(l__allowed__ok) > 0) {\n        return 1;\n    } else {\n        return (-1);"), "{cfg}");
    assert!(cfg.contains("send_reply(403, \"No\");"), "{cfg}");
}

#[test]
fn on_reply_and_ranges() {
    let cfg = lower(
        r#"route main(msg: Request) { relay(msg) }
on reply(r: Reply) where r.code in 180..183 {
    if r.has_sdp { log.info("early media") }
}
"#,
    );
    assert!(cfg.contains("reply_route {\n    if (($rs >= 180) && ($rs <= 183)) {\n        if (has_body(\"application/sdp\")) {"), "{cfg}");
}

#[test]
fn type_errors_have_positions() {
    let e = errors(
        r#"import location
route main(msg: Request) {
    msg.ruri.usr = "bob"
    txn.relay(msg, timeout: "abc")
    location.lookup(msg, 5)
    let x = 1
    x = "a"
    msg.set(NOPE)
    reply("x")
    msg.method == FOO
}
on reply(r: Reply) {
    r.ruri = "sip:x"
    registrar.save(r)
    reply(200)
}
"#,
    );
    for want in [
        "t.fsr:3:5: msg has no field \"ruri.usr\" (did you mean \"ruri.user\"?)",
        "t.fsr:4:20: txn.relay() has no argument \"timeout\"",
        "t.fsr:5:26: expected a URI (Str), found Int",
        "t.fsr:7:9: x is Int, found Str",
        "t.fsr:8:13: NOPE is not defined",
        "t.fsr:9:11: a reply code is an Int, found Str",
        "t.fsr:10:19: FOO is not defined",
        "t.fsr:13:5: msg.ruri can't be changed on a reply",
        "t.fsr:14:5: add `import registrar` at the top",
        "t.fsr:14:15: registrar.save() can't be used in `on reply`",
        "t.fsr:15:5: reply() answers a request; not in `on reply`",
    ] {
        assert!(e.contains(want), "missing {want:?} in:\n{e}");
    }
}

#[test]
fn await_and_match_on_the_result() {
    let cfg = lower(
        r#"import location
route main(msg: Request) {
    if msg.method == INVITE { invite(msg) }
    reply(405)
}
fn invite(msg: Request) -> Action {
    let found = location.lookup(msg.ruri) else return reply(404)
    let res = await txn.relay(msg, timeout: 30s)
    match res {
        Final(r) if r.code in 200..299 => forward(r)
        Final(r) if r.code == 486 => voicemail(msg)
        Timeout | Final(_) => reply(480)
    }
}
fn voicemail(msg: Request) -> Action {
    msg.ruri.user = "vm-" + msg.ruri.user
    relay(msg)
}
"#,
    );
    for want in [
        "t_relay_await(\"\", 30000);\n    $(avp(l__invite__res__rc)[*]) = $rc;\n    $(avp(l__invite__res__code)[*]) = $T_reply_code;\n    $(avp(l__invite__res__reason)[*]) = $T_reply_reason;\n    $(avp(l__invite__res__timeout)[*]) = $T_timeout;\n",
        "if (!($avp(l__invite__res__timeout) > 0) && (($avp(l__invite__res__code) >= 200) && ($avp(l__invite__res__code) <= 299))) {\n        exit;",
        "} else if (!($avp(l__invite__res__timeout) > 0) && ($avp(l__invite__res__code) == 486)) {\n        route(voicemail);\n        exit;",
        "} else if (($avp(l__invite__res__timeout) > 0) || !($avp(l__invite__res__timeout) > 0)) {\n        t_reply(480, \"Temporarily Unavailable\");\n        exit;",
        // voicemail runs after `await`: no sl_reply_error, the best reply goes up.
        "route[voicemail] {\n    $rU = \"vm-\" + $rU;\n    t_relay();\n    exit;\n}",
    ] {
        assert!(cfg.contains(want), "missing:\n{want}\n--- in:\n{cfg}");
    }
}

#[test]
fn await_result_tells_a_relay_that_failed_at_once() {
    let cfg = lower(
        "route main(msg: Request) {\n    let res = await txn.relay(msg)\n    match res {\n        Final(r) if !r.sent => log.info(\"at once\")\n        Final(r) if r.code < 300 => {}\n        _ => log.info(\"failed\")\n    }\n    exit\n}\n",
    );
    assert!(
        cfg.contains("$(avp(l__main__res__rc)[*]) = $rc;\n")
            && cfg.contains("if (!($avp(l__main__res__timeout) > 0) && !($avp(l__main__res__rc) > 0)) {\n        xlog("),
        "{cfg}"
    );
    let e =
        errors("route main(msg: Request) {\n    let res = await txn.relay(msg)\n    match res {\n        Final(r) if r.snt => {}\n        _ => {}\n    }\n}\n");
    assert!(e.contains("the final reply has code, reason and sent, not snt"), "{e}");
}

#[test]
fn await_errors() {
    let e = errors(
        r"route main(msg: Request) {
    if msg.method == INVITE {
        let res = await txn.relay(msg)
    }
    let res = await txn.relay(msg)
    match res {
        Final(r) if r.code == 200 => forward(r)
        Final(r) => reply(r.code)
    }
    let x = res.code
}
fn check(msg: Request) -> Bool {
    await txn.relay(msg)
    return true
}
",
    );
    // A code from a value is fine after await (t_reply checks it at run time).
    assert!(!e.contains("reply() needs a literal code"), "{e}");
    for want in [
        "t.fsr:6:11: this match doesn't handle every result: add Timeout (or `_`)",
        "t.fsr:10:13: res is an `await` result: match it",
        "t.fsr:13:5: `await` can't be in a function returning Bool",
    ] {
        assert!(e.contains(want), "missing {want:?} in:\n{e}");
    }
}

#[test]
fn needs_main_and_known_modules() {
    let e = errors("import locaton\nroute other(msg: Request) { drop }\n");
    assert!(e.contains("unknown module \"locaton\" (did you mean \"location\"?)"), "{e}");
    assert!(e.contains("no `route main(msg: Request)`"), "{e}");
}

#[test]
fn flags_avoid_used_bits() {
    let mut env = env();
    env.used_flags.extend([31, 30]);
    let o = crate::compile_source("t.fsr", "flag A\nflag B\nroute main(msg: Request) { msg.set(A) drop }", &env).map_err(|e| e.to_string()).unwrap();
    assert_eq!(o.flags.get("A"), Some(&29));
    assert_eq!(o.flags.get("B"), Some(&28));
}

#[test]
fn flags_with_a_fixed_bit() {
    let src =
        "flag A\nflag ACC = 31\nflag LOW = 0\nroute main(msg: Request) {\n    msg.set(ACC)\n    msg.set(A)\n    if msg.is(LOW) { msg.reset(LOW) }\n    drop\n}";
    let o = crate::compile_source("t.fsr", src, &env()).map_err(|e| e.to_string()).unwrap();
    assert_eq!((o.flags["ACC"], o.flags["LOW"], o.flags["A"]), (31, 0, 30));
    let out = lower(src);
    assert!(out.contains("setflag(31);") && out.contains("setflag(30);") && out.contains("if (isflagset(0)) {\n        resetflag(0);"), "{out}");
    let e = errors("flag A = 3\nflag B = 3\nflag C = 32\nroute main(msg: Request) { drop }");
    assert!(e.contains("flag bit 3 is already A") && e.contains("flag bit 32 is out of range (0..31)"), "{e}");
}

#[test]
fn branch_flags() {
    // Their own bits: a message flag and a branch flag may share one.
    let src = "flag ACC = 6\nbranch flag NATB = 6\nbranch flag AUTO\nroute main(msg: Request) {\n    msg.set(ACC)\n    msg.set(NATB)\n    msg.set(NATB, branch: 0)\n    if msg.is(AUTO) { msg.reset(NATB) }\n    drop\n}";
    let o = crate::compile_source("t.fsr", src, &env()).map_err(|e| e.to_string()).unwrap();
    assert_eq!((o.flags["ACC"], o.branch_flags["NATB"], o.branch_flags["AUTO"]), (6, 6, 31));
    let out = lower(src);
    assert!(out.contains("setflag(6);\n    setbflag(6);\n    setbflag(6, 0);\n    if (isbflagset(31)) {\n        resetbflag(6);"), "{out}");
    let e = errors(
        "flag A\nbranch flag A\nbranch flag B = 1\nbranch flag C = 1\nbranch flag D = 40\nroute main(msg: Request) {\n    msg.set(B, branch: x)\n    msg.set(A, branch: 0)\n    drop\n}",
    );
    for want in [
        "flag A declared twice",
        "branch flag bit 1 is already B",
        "branch flag bit 40 is out of range (0..31)",
        "the branch is a number",
        "`branch:` is for a branch flag",
    ] {
        assert!(e.contains(want), "{want}: {e}");
    }
}
