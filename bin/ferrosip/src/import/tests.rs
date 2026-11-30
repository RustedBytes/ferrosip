use super::*;

/// Import a script (modules loaded as written) and compile the result.
fn import(cfg: &str) -> String {
    let pp = sip_script::preprocess::preprocess_str("t.cfg", cfg, &[]).unwrap();
    let ast = sip_script::parse(&pp.text).unwrap();
    let (text, _) = routing(&ast, "t.cfg", &[], &pp.values).unwrap();
    let env = crate::fsr_env(BTreeMap::default());
    if let Err(e) = fsr::compile_source("main.fsr", &text, &env) {
        panic!("the import doesn't compile:\n{e}\n--- import:\n{text}");
    }
    text
}

fn has(text: &str, wants: &[&str]) {
    for w in wants {
        assert!(text.contains(w), "missing:\n{w}\n--- in:\n{text}");
    }
}

#[test]
fn typed_where_exact_raw_elsewhere() {
    let t = import(
        r#"loadmodule "tm"
loadmodule "sl"
loadmodule "rr"
loadmodule "usrloc"
loadmodule "registrar"
loadmodule "textops"
request_route {
    if (is_method("REGISTER")) {
        if (!save("location")) { sl_reply_error(); }
        exit;
    }
    if ($rm == "INVITE" && !has_totag()) { record_route(); }
    $ru = "sip:" + $rU + "@10.0.0.1";
    $avp(x) = $(ru{s.len});
    if ($var(n)) { $var(n) = $var(n) | 4; }
    if (!lookup("location")) { sl_send_reply("404", "Not Found"); exit; }
    if (!t_relay()) { sl_reply_error(); }
    exit;
}
"#,
    );
    has(
        &t,
        &[
            "import location, route_set\n",
            "if msg.method == REGISTER {\n        location.save()\n    }",
            "if msg.method == INVITE && !msg.has_to_tag {\n        route_set.record()\n    }",
            "msg.ruri = \"sip:\" + msg.ruri.user + \"@10.0.0.1\"",
            "pv(\"$avp(x)\") = pv(\"$(ru\\{s.len\\})\")",
            "if pv(\"$var(n)\") {\n        pv(\"$var(n)\") = kamailio.bitor(pv(\"$var(n)\"), 4)",
            "if !location.lookup() {\n        reply(NotFound)\n    }",
            "    txn.relay()\n}",
        ],
    );
}

#[test]
fn routes_switches_and_handlers() {
    let t = import(
        r#"loadmodule "tm"
loadmodule "sl"
loadmodule "xlog"
request_route {
    if (!route(CHECK)) { drop; }
    switch ($rU) {
        case "a":
        case "b":
            $var(x) = 1;
            break;
        case "c":
            $var(x) = 2;
        case "d":
            $var(x) = 3;
            break;
        default:
            $var(x) = 0;
    }
    t_on_failure("MISSED");
    route(RELAY);
}
route[CHECK] {
    if ($si == "10.0.0.9") { return(-1); }
    if ($rU == "stop") { return(0); }
}
route[RELAY] {
    t_relay();
}
failure_route[MISSED] {
    if (t_is_canceled()) { exit; }
    $ru = "sip:vm@10.0.0.2";
    route(RELAY);
}
onreply_route {
    xlog("L_INFO", "reply $rs\n");
}
event_route[tm:local-request] {
    xlog("L_INFO", "local\n");
}
"#,
    );
    has(
        &t,
        &[
            "if !check(msg) {\n        drop\n    }",
            "let switch_1 = msg.ruri.user",
            "if switch_1 == \"a\" || switch_1 == \"b\" {\n        pv(\"$var(x)\") = 1\n    } else if switch_1 == \"c\" {\n        pv(\"$var(x)\") = 2\n        pv(\"$var(x)\") = 3\n    } else if switch_1 == \"d\" {",
            "    } else {\n        pv(\"$var(x)\") = 0\n    }",
            "kamailio.call(\"t_on_failure\", \"MISSED\")",
            "    relay_route(msg)\n}",
            "// route[CHECK]\nfn check(msg: Request) -> Bool {\n    if msg.src.ip == \"10.0.0.9\" {\n        return false\n    }\n    if msg.ruri.user == \"stop\" {\n        exit\n    }\n    return true\n}",
            "on kamailio.failure_route(msg: Request, name: \"MISSED\") {",
            // xlog("L_INFO", …) is xinfo(…): log.info.
            "on reply(msg: Reply) {\n    log.info(\"reply {msg.code}\\n\")\n}",
            "on kamailio.event_route(name: \"tm:local-request\") {",
        ],
    );
}

/// Core `max_branches` (Kamailio's `sr_dst_max_branches`) becomes tm's
/// `max_branches`, where ferrosip keeps it; a tm modparam wins.
#[test]
fn core_max_branches_goes_to_tm() {
    let toml = |cfg: &str| {
        let pp = sip_script::preprocess::preprocess_str("t.cfg", cfg, &[]).unwrap();
        let ast = sip_script::parse(&pp.text).unwrap();
        toml_of(&ast, &pp.core, "routes/main.fsr").text
    };
    let t = toml("max_branches=4\nloadmodule \"tm\"\nrequest_route { exit; }\n");
    has(&t, &["[modules.tm]\nmax_branches = 4   # core max_branches\n"]);
    assert!(!t.contains("# max_branches"), "{t}");
    let t = toml("max_branches=4\nloadmodule \"sl\"\nrequest_route { exit; }\n");
    has(&t, &["# max_branches = 4  (Kamailio core setting; no effect in ferrosip)"]);
}

#[test]
fn routes_named_in_strings_keep_their_name() {
    let t = import(
        "loadmodule \"tm\"\nloadmodule \"rtimer\"\nmodparam(\"rtimer\", \"exec\", \"timer=t;route=TICK\")\nrequest_route { exit; }\nroute[TICK] { xlog(\"L_INFO\", \"tick\\n\"); }\n",
    );
    // (and it gets the message: rtimer runs it with a faked one)
    has(&t, &["fn TICK(msg: Request) {"]);
}

#[test]
fn flags_by_their_define() {
    let t = import(
        r#"#!define FLT_ACC 1
#!define FLT_NATS 5
#!define FLB_NATB 6
#!define MAX 6
#!define ONE 1
loadmodule "tm"
loadmodule "xlog"
request_route {
    if (is_method("INVITE")) { setflag(FLT_ACC); }
    if (isflagset(FLT_NATS)) { setbflag(FLB_NATB); resetflag(FLT_NATS); }
    if (isflagset(6) || isflagset(9)) { exit; }
    setflag(40);
    route(NOMSG);
    t_on_reply("R");
    t_relay();
}
route[NOMSG] { setflag(FLT_ACC); }
onreply_route[R] { if (isflagset(FLT_ACC)) { resetflag(FLT_ACC); } }
event_route[tm:local-request] { setflag(FLT_ACC); }
"#,
    );
    has(
        &t,
        &[
            // a FLT_ define first, the one define with a value, else FLAG_n
            "flag FLT_ACC = 1\nflag FLT_NATS = 5\nflag MAX = 6\nflag FLAG_9 = 9\nbranch flag FLB_NATB = 6\n",
            "if msg.method == INVITE {\n        msg.set(FLT_ACC)\n    }",
            "if msg.is(FLT_NATS) {\n        msg.set(FLB_NATB)\n        msg.reset(FLT_NATS)\n    }",
            "if msg.is(MAX) || msg.is(FLAG_9) {",
            // out of range, no message: raw
            "kamailio.call(\"setflag\", 40)",
            "on kamailio.onreply_route(msg: Reply, name: \"R\") {\n    if msg.is(FLT_ACC) {\n        msg.reset(FLT_ACC)\n    }",
            "on kamailio.event_route(name: \"tm:local-request\") {\n    kamailio.call(\"setflag\", 1)",
        ],
    );
}

#[test]
fn branch_flags_by_their_define() {
    let t = import(
        r#"#!define FLT_X 6
#!define FLB_NATB 6
#!define FLB_SIPPING 7
#!define FLT_ACC 1
loadmodule "tm"
request_route {
    if (isflagset(FLT_X)) { setbflag(FLB_NATB); }
    if (isbflagset(FLB_NATB) || isbflagset(9)) { resetbflag(FLB_SIPPING, 0); }
    setbflag(FLT_ACC);
    setbflag(40);
    route(NOMSG);
    t_relay();
}
route[NOMSG] { setbflag(FLB_NATB); }
event_route[tm:local-request] { setbflag(FLB_NATB); }
"#,
    );
    has(
        &t,
        &[
            // a FLB_ define first, never a FLT_ one; else BFLAG_n
            "flag FLT_X = 6\nbranch flag BFLAG_1 = 1\nbranch flag FLB_NATB = 6\nbranch flag FLB_SIPPING = 7\nbranch flag BFLAG_9 = 9\n",
            "    msg.set(BFLAG_1)\n",
            "if msg.is(FLT_X) {\n        msg.set(FLB_NATB)\n    }",
            "if msg.is(FLB_NATB) || msg.is(BFLAG_9) {\n        msg.reset(FLB_SIPPING, branch: 0)\n    }",
            // out of range, no message: raw
            "kamailio.call(\"setbflag\", 40)",
            "on kamailio.event_route(name: \"tm:local-request\") {\n    kamailio.call(\"setbflag\", 6)",
        ],
    );
}

#[test]
fn core_functions_and_reply_error_that_goes_on() {
    let t = import(
        r#"loadmodule "tm"
loadmodule "sl"
loadmodule "usrloc"
loadmodule "registrar"
request_route {
    set_reply_no_connect();
    force_rport();
    if (is_method("REGISTER")) {
        if (!save("location")) { send_reply_error(); }
        exit;
    }
    if (!t_newtran()) { send_reply_error(); exit; }
    if (!t_relay()) { send_reply_error(); }
    exit;
}
"#,
    );
    has(
        &t,
        &[
            // force_rport is the core's: typed without siputils loaded
            "import location, sip, stateless\n",
            "    sip.reply_no_connect()\n    sip.force_rport()\n",
            "if !location.save_and_continue() {\n            stateless.reply_error_and_continue()\n        }\n        exit",
            "if !txn.create() {\n        stateless.reply_error_and_continue()\n        exit\n    }",
            "if !kamailio.call(\"t_relay\") {\n        stateless.reply_error_and_continue()\n    }\n    exit\n}",
        ],
    );
}

/// The stock route(RELAY) shape: conditional arming behind
/// `t_is_set`, `if (!t_relay()) { send_reply_error(); }`, `exit`.
const RELAY_ROUTE: &str = r#"loadmodule "tm"
loadmodule "sl"
request_route {
    if (is_method("INVITE")) { $avp(x) = "1"; }
    route(RELAY);
    exit;
}
route[RELAY] {
    if (is_method("INVITE|BYE")) {
        if(!t_is_set("branch_route")) t_on_branch("B");
    }
    if (is_method("INVITE")) {
        if(!t_is_set("failure_route")) t_on_failure("MISSED");
    }
    if (!t_relay()) {
        send_reply_error();
    }
    exit;
}
failure_route[MISSED] {
    if (t_is_canceled()) { exit; }
    if (t_check_status("486|408")) {
        $ru = "sip:vm@10.0.0.2";
        route(RELAY);
    }
}
branch_route[B] { xlog("L_INFO", "branch\n"); }
"#;

#[test]
fn failure_routes_as_await() {
    let t = import(RELAY_ROUTE);
    has(
        &t,
        &[
            "if msg.method == INVITE {\n        let res = await txn.relay(msg)\n        match res {\n            Final(r) if !r.sent => stateless.reply_error_and_continue()\n            Final(r) if r.code < 300 => {}\n            _ => missed(msg)\n        }\n        exit\n    }\n    if !kamailio.call(\"t_relay\") {\n        stateless.reply_error_and_continue()\n    }\n    exit\n}",
            // branch arming stays: branch_route is its own handler
            "kamailio.call(\"t_on_branch\", \"B\")",
            "// failure_route[MISSED]: runs after `await txn.relay` (a negative final or a timeout)\nfn missed(msg: Request) {\n    if txn.is_canceled() {\n        exit\n    }\n    if txn.code == BusyHere || txn.code == RequestTimeout {\n        msg.ruri = \"sip:vm@10.0.0.2\"\n        relay_route(msg)\n    }\n}",
            "on kamailio.branch_route(msg: Request, name: \"B\")",
        ],
    );
    assert!(!t.contains("t_on_failure") && !t.contains("failure_route(") && !t.contains("\"failure_route\""), "{t}");
    // The plain shapes: unconditional, unguarded, no error handling.
    let t = import(
        "loadmodule \"tm\"\nrequest_route {\n    t_on_failure(\"F\");\n    t_relay();\n    exit;\n}\nfailure_route[F] {\n    t_reply(\"404\", \"Not Found\");\n    exit;\n}\n",
    );
    has(
        &t,
        &[
            "route main(msg: Request) {\n    let res = await txn.relay(msg)\n    match res {\n        Final(r) if !r.sent => {}\n        Final(r) if r.code < 300 => {}\n        _ => f(msg)\n    }\n    exit\n}",
            // reply() is t_reply after await, as in the failure route
            "fn f(msg: Request) {\n    reply(NotFound)\n}",
        ],
    );
}

#[test]
fn failure_routes_that_stay_handlers() {
    let base = RELAY_ROUTE;
    let cases: [(&str, &str, &str); 8] = [
        // something between the arming and the relay
        ("if (!t_relay()) {", "append_hf(\"X: 1\\r\\n\");\n    if (!t_relay()) {", "another call in between"),
        // no exit after: the code after t_relay runs before the final
        ("    exit;\n}\nfailure_route", "    return;\n}\nfailure_route", "no exit after the relay"),
        // a second t_on_failure anywhere
        ("branch_route[B] {", "onreply_route[R] { t_on_failure(\"MISSED\"); }\nbranch_route[B] {", "a second arming"),
        // t_is_set("failure_route") elsewhere (a branch_route would see it set)
        ("xlog(\"L_INFO\", \"branch\\n\");", "if (t_is_set(\"failure_route\")) { xlog(\"L_INFO\", \"armed\\n\"); }", "t_is_set elsewhere"),
        // the route is used for its value
        ("    route(RELAY);\n    exit;\n}\nroute[RELAY]", "    if (route(RELAY)) { exit; }\n    exit;\n}\nroute[RELAY]", "used as a condition"),
        // called from a branch route (no await there)
        ("branch_route[B] { ", "branch_route[B] { if ($rU == \"x\") { route(RELAY); } ", "called from a branch route"),
        // an error handler other than send_reply_error / sl_reply_error
        ("        send_reply_error();\n", "        sl_send_reply(\"500\", \"Oops\");\n", "another error reply"),
        // a condition with an effect
        (
            "if (is_method(\"INVITE\")) {\n        if(!t_is_set(\"failure_route\"))",
            "if (is_method(\"INVITE\") && $var(n) == 1 && lookup(\"location\")) {\n        if(!t_is_set(\"failure_route\"))",
            "a condition with a call",
        ),
    ];
    for (from, to, why) in cases {
        assert!(base.contains(from), "{why}: {from}");
        let cfg = base.replace(from, to);
        let cfg = if why == "a condition with a call" {
            cfg.replace("loadmodule \"sl\"", "loadmodule \"sl\"\nloadmodule \"usrloc\"\nloadmodule \"registrar\"")
        } else {
            cfg
        };
        let t = import(&cfg);
        assert!(!t.contains("await") && t.contains("on kamailio.failure_route(msg: Request, name: \"MISSED\")"), "{why}:\n{t}");
    }
}

#[test]
fn xlog_levels_headers_and_numbers() {
    let t = import(
        r#"loadmodule "tm"
loadmodule "xlog"
loadmodule "sanity"
loadmodule "maxfwd"
request_route {
    if (!mf_process_maxfwd_header("10")) { exit; }
    if (!sanity_check("17895", "7")) {
        xlog("Malformed SIP request from $si:$sp\n");
        exit;
    }
    if ($hdr(Event) == "message-summary") { xlog("L_INFO", "mwi $hdr(Event) cseq $cs port $rp\n"); }
    if ($hdr(Max-Forwards) > 5 || $hdr(Via[1]) == "x") { xlog("L_DBG", "dbg\n"); }
    if (xlog("L_WARN", "w\n")) { xlog("L_NOTICE", "n\n"); }
    xlog("$var(lvl)", "dyn\n");
    xlog("L_ERR", "e\n");
    t_on_reply("R");
    t_relay();
}
onreply_route[R] { xlog("L_ALERT", "reply $rs from $si:$sp\n"); }
"#,
    );
    has(
        &t,
        &[
            "if !sip.process(10) {",
            "if !sip.check(17895, 7) {\n        log.error(\"Malformed SIP request from {msg.src.ip}:{msg.src.port}\\n\")",
            "if msg.headers[\"Event\"] == \"message-summary\" {\n        log.info(\"mwi {msg.headers[\"Event\"]} cseq {msg.cseq} port {msg.ruri.port}\\n\")",
            // compared with a number, an indexed header: raw
            "if pv(\"$hdr(Max-Forwards)\") > 5 || pv(\"$hdr(Via[1])\") == \"x\" {\n        log.debug(\"dbg\\n\")",
            // a log call tested for its value, a level in a variable: raw
            "if kamailio.call(\"xlog\", \"L_WARN\", \"w\\n\") {\n        log.notice(\"n\\n\")",
            "kamailio.call(\"xlog\", \"{pv(\"$var(lvl)\")}\", \"dyn\\n\")",
            "log.error(\"e\\n\")",
            "log.alert(\"reply {msg.code} from {msg.src.ip}:{msg.src.port}\\n\")",
        ],
    );
}

#[test]
fn reply_code_tests_by_name() {
    let t = import(
        r#"loadmodule "tm"
loadmodule "sl"
loadmodule "xlog"
request_route {
    if ($T_reply_code == 486 || t_check_status("486")) { exit; }
    t_on_failure("F");
    t_on_reply("R");
    t_relay();
}
failure_route[F] {
    if (t_check_status("486|408")) { exit; }
    if (t_check_status("3[0-9][0-9]")) { exit; }
    if (t_check_status("5[0-9][0-9]|486|499")) { exit; }
    if (t_check_status("4[0-8][0-9]")) { exit; }
    if (!t_check_status("401|407")) { exit; }
    if ($T_reply_code == 486 || $T_reply_code != "408" || $T_reply_code >= 500) { exit; }
    if ($T_reply_code =~ "^6") { exit; }
    xlog("L_INFO", "failed: $T_reply_code $T_reply_reason\n");
}
onreply_route[R] {
    if ($rs == 180) { xlog("L_INFO", "ringing $rr from $fu\n"); }
    if (t_check_status("1[0-9][0-9]") && $rs < 200) { exit; }
}
"#,
    );
    has(
        &t,
        &[
            // a request route: nothing changes
            "if pv(\"$T_reply_code\") == 486 || kamailio.call(\"t_check_status\", \"486\") {",
            "if txn.code == BusyHere || txn.code == RequestTimeout {",
            "if txn.code in 300..399 {",
            "if txn.code in 500..599 || txn.code == BusyHere || txn.code == 499 {",
            "if txn.status_is(\"4[0-8][0-9]\") {",
            "if !(txn.code == Unauthorized || txn.code == ProxyAuthenticationRequired) {",
            "if txn.code == BusyHere || txn.code != RequestTimeout || txn.code >= 500 {",
            "if pv(\"$T_reply_code\") =~ \"^6\" {",
            "\"failed: {txn.code} {txn.reason}\\n\"",
            "if msg.code == Ringing {",
            "\"ringing {msg.reason} from {msg.from.uri}\\n\"",
            "if txn.code in 100..199 && msg.code < 200 {",
        ],
    );
}

#[test]
fn reply_code_regexes_by_range() {
    let t = import(
        r#"loadmodule "tm"
request_route {
    if ($rs =~ "[12][0-9][0-9]") { exit; }
    t_on_failure("F");
    t_on_reply("R");
    t_relay();
}
failure_route[F] {
    if ($T_reply_code =~ "[1-3][0-9][0-9]") { exit; }
    if ($T_reply_code =~ "[15][0-9][0-9]") { exit; }
    if ($T_reply_code =~ "486") { exit; }
    if ($T_reply_code !~ "486|5[0-9][0-9]") { exit; }
    if ($T_reply_code =~ "4") { exit; }
    if ($T_reply_code =~ "4..") { exit; }
    if ($T_reply_code =~ ".*") { exit; }
    if ($T_reply_code =~ "[^1][0-9][0-9]") { exit; }
}
onreply_route[R] {
    if (status =~ "[12][0-9][0-9]") { exit; }
    if ($rs !~ "[3-6][0-9][0-9]") { exit; }
    if ($rs !~ "180") { exit; }
}
"#,
    );
    has(
        &t,
        &[
            // a request route: no reply code
            "if pv(\"$rs\") =~ \"[12][0-9][0-9]\" {",
            "if txn.code in 100..399 {",
            "if txn.code in 100..199 || txn.code in 500..599 {",
            "if txn.code == BusyHere {",
            "if !(txn.code == BusyHere || txn.code in 500..599) {",
            // unanchored `=~`: shorter patterns match inside a code
            "if pv(\"$T_reply_code\") =~ \"4\" {",
            "if pv(\"$T_reply_code\") =~ \"4..\" {",
            "if pv(\"$T_reply_code\") =~ \".*\" {",
            "if pv(\"$T_reply_code\") =~ \"[^1][0-9][0-9]\" {",
            "if msg.code in 100..299 {",
            "if !(msg.code in 300..699) {",
            "if msg.code != Ringing {",
        ],
    );
}

fn replies(body: &str) -> String {
    import(&format!("loadmodule \"tm\"\nloadmodule \"sl\"\n{body}"))
}

#[test]
fn native_replies() {
    let t = replies(
        "request_route {\n    if ($rU == \"a\") { sl_send_reply(\"486\", \"Busy Here\"); exit; }\n    if ($rU == \"b\") { sl_send_reply(\"404\", \"Not here\"); exit; }\n    if ($rU == \"c\") { send_reply(499, \"x\"); exit; }\n    if ($rU == \"d\") { sl_send_reply(\"404\", \"$rU gone\"); exit; }\n    route(R);\n}\nroute[R] { sl_send_reply(\"483\", \"too many hops\"); exit; }\n",
    );
    has(
        &t,
        &[
            "        reply(BusyHere)\n",
            "        reply(NotFound, \"Not here\")\n",
            "        reply(499, \"x\")\n",
            "        reply(NotFound, \"{msg.ruri.user} gone\")\n",
            "fn r(msg: Request) {\n    reply(TooManyHops, \"too many hops\")\n}",
        ],
    );
    assert!(!t.contains("kamailio.call(\"") && !t.contains("exit\n"), "{t}");
}

#[test]
fn replies_that_stay_raw() {
    // A transaction may exist before the stateless reply.
    let t = replies("request_route {\n    if (is_method(\"INVITE\")) { t_newtran(); }\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n");
    has(&t, &["kamailio.call(\"sl_send_reply\", \"404\", \"Not Found\")\n    exit"]);
    // send_reply is stateful where there is a transaction, as reply() is.
    let t = replies("request_route {\n    t_newtran();\n    send_reply(\"404\", \"Not Found\");\n    exit;\n}\n");
    has(&t, &["    reply(NotFound)\n"]);
    // Not in a failure route, nor in a route it calls.
    let t =
        replies("request_route {\n    t_on_failure(\"F\");\n    t_relay();\n}\nfailure_route[F] {\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n");
    has(&t, &["kamailio.call(\"sl_send_reply\", \"404\", \"Not Found\")\n    exit"]);
    let t = replies("request_route {\n    route(R);\n}\nroute[R] { sl_send_reply(\"404\", \"Not Found\"); exit; }\nfailure_route[F] { route(R); }\n");
    has(&t, &["kamailio.call(\"sl_send_reply\", \"404\", \"Not Found\")\n    exit"]);
    // A variable code; no exit after it.
    let t = replies("request_route {\n    $var(c) = 404;\n    sl_send_reply(\"$var(c)\", \"Not Found\");\n    exit;\n}\n");
    has(&t, &["kamailio.call(\"sl_send_reply\", \"{pv(\"$var(c)\")}\", \"Not Found\")\n    exit"]);
    let t = replies("request_route {\n    sl_send_reply(\"100\", \"Trying\");\n    t_relay();\n}\n");
    has(&t, &["kamailio.call(\"sl_send_reply\", \"100\", \"Trying\")"]);
}

#[test]
fn failure_t_replies() {
    // reply() lowers to t_reply in failure code: the same reply.
    let t = replies(
        "request_route {\n    t_on_failure(\"F\");\n    t_relay();\n}\nfailure_route[F] {\n    if ($rU == \"a\") { t_reply(\"404\", \"Not found\"); exit; }\n    if ($rU == \"b\") { t_reply(\"486\", \"Busy Here\"); exit; }\n    if ($rU == \"c\") { t_reply(\"404\", \"Gone away\"); exit; }\n    if ($rU == \"d\") { t_reply(\"$var(c)\", \"x\"); exit; }\n    if ($rU == \"e\") { t_reply(\"180\", \"Ringing\"); exit; }\n    route(R);\n}\nroute[R] { t_reply(\"503\", \"Service Unavailable\"); exit; }\n",
    );
    has(
        &t,
        &[
            // any other spelling of the standard phrase is sent as written
            "        reply(NotFound, \"Not found\")\n",
            "        reply(BusyHere)\n",
            "        reply(NotFound, \"Gone away\")\n",
            "fn r(msg: Request) {\n    reply(ServiceUnavailable)\n}",
            // a variable code, a provisional one: raw
            "kamailio.call(\"t_reply\", \"{pv(\"$var(c)\")}\", \"x\")\n        exit",
            "kamailio.call(\"t_reply\", \"180\", \"Ringing\")\n        exit",
        ],
    );
    // Request, branch and onreply code: t_reply stays as it is.
    for (route, call) in [
        ("request_route {\n    t_newtran();\n    t_reply(\"404\", \"Not Found\");\n    exit;\n}\n", "request_route"),
        (
            "request_route {\n    t_on_branch(\"B\");\n    t_relay();\n}\nbranch_route[B] {\n    t_reply(\"404\", \"Not Found\");\n    exit;\n}\n",
            "branch_route",
        ),
        (
            "request_route {\n    t_on_reply(\"O\");\n    t_relay();\n}\nonreply_route[O] {\n    t_reply(\"404\", \"Not Found\");\n    exit;\n}\n",
            "onreply_route",
        ),
        (
            "request_route {\n    route(R);\n    t_on_failure(\"F\");\n    t_relay();\n}\nfailure_route[F] { route(R); }\nroute[R] { t_reply(\"404\", \"Not Found\"); exit; }\n",
            "shared route",
        ),
    ] {
        let t = replies(route);
        assert!(!t.contains("reply(NotFound"), "{call}:\n{t}");
    }
    // The exact standard phrase is left out of a stateless reply too, a
    // different case is not.
    let t = replies(
        "request_route {\n    if ($rU == \"a\") { sl_send_reply(\"404\", \"Not Found\"); exit; }\n    sl_send_reply(\"404\", \"not found\");\n    exit;\n}\n",
    );
    has(&t, &["        reply(NotFound)\n", "    reply(NotFound, \"not found\")\n"]);
}

/// Whether the import names the reply in `cfg` (else it stays raw).
fn named(body: &str, want: &str) -> bool {
    let t = replies(body);
    if t.contains(want) {
        return true;
    }
    assert!(t.contains("kamailio.call(\"sl_send_reply\""), "neither named nor raw:\n{t}");
    false
}

#[test]
fn stateless_replies_where_no_transaction_can_exist() {
    let r = "reply(NotFound)";
    // Before t_newtran in the same route: named; after it: raw.
    assert!(named(
        "request_route {\n    if ($rU == \"a\") {\n        sl_send_reply(\"404\", \"Not Found\");\n        exit;\n    }\n    t_newtran();\n    t_relay();\n}\n",
        r
    ));
    assert!(!named(
        "request_route {\n    t_newtran();\n    if ($rU == \"a\") {\n        sl_send_reply(\"404\", \"Not Found\");\n        exit;\n    }\n    t_relay();\n}\n",
        r
    ));
    // In a condition the call has run in both branches.
    assert!(!named("request_route {\n    if (!t_newtran()) {\n        $var(x) = 1;\n    }\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n", r));
    // A branch that makes one and always ends (stock kamailio.cfg's
    // lookup failure); a switch whose cases all exit.
    let cfg = "request_route {\n    if ($rU == \"vm\") {\n        t_newtran();\n        switch ($rc) {\n            case -1:\n                send_reply(\"404\", \"Not Found\");\n                exit;\n            default:\n                send_reply(\"500\", \"x\");\n                exit;\n        }\n    }\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n";
    assert!(named(cfg, "    reply(NotFound)\n}"));
    // … but one that falls through: raw.
    assert!(!named("request_route {\n    if ($rU == \"vm\") {\n        t_newtran();\n    }\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n", r));
    // A switch case that falls out of the switch with one.
    assert!(!named(
        "request_route {\n    switch ($rU) {\n        case \"a\":\n            t_newtran();\n            break;\n        default:\n            exit;\n    }\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n",
        r
    ));
    // A loop makes one on a later pass.
    assert!(!named(
        "request_route {\n    while ($var(i) < 3) {\n        if ($var(i) == 1) {\n            sl_send_reply(\"404\", \"Not Found\");\n            exit;\n        }\n        t_newtran();\n        $var(i) = $var(i) + 1;\n    }\n    exit;\n}\n",
        r
    ));
    // t_check_trans doesn't make one.
    assert!(named("request_route {\n    if (t_check_trans()) {\n        $var(x) = 1;\n    }\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\n", r));
}

#[test]
fn transactions_through_called_routes() {
    let r = "reply(NotFound)";
    // A route that may make one and return: raw after the call.
    assert!(!named(
        "request_route {\n    route(R);\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\nroute[R] {\n    if ($rU == \"a\") { t_newtran(); }\n}\n",
        r
    ));
    // One that always exits after making it (route[PRESENCE]): named.
    assert!(named(
        "request_route {\n    route(P);\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\nroute[P] {\n    if (!is_method(\"PUBLISH\")) { return; }\n    if (!t_newtran()) { sl_reply_error(); exit; }\n    t_reply(\"200\", \"OK\");\n    exit;\n}\n",
        r
    ));
    // A route called once with one and once without: raw inside it.
    assert!(!named(
        "request_route {\n    if ($rU == \"a\") { route(R); }\n    t_newtran();\n    route(R);\n}\nroute[R] { sl_send_reply(\"404\", \"Not Found\"); exit; }\n",
        r
    ));
    assert!(named(
        "request_route {\n    if ($rU == \"a\") { route(R); }\n    route(R);\n    t_relay();\n}\nroute[R] { if ($rU == \"b\") { sl_send_reply(\"404\", \"Not Found\"); exit; } }\n",
        r
    ));
    // Recursion ends, and a route that only recurses never returns.
    assert!(named(
        "request_route {\n    route(A);\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\nroute[A] {\n    if ($var(n) > 0) { $var(n) = $var(n) - 1; route(B); }\n}\nroute[B] { route(A); }\n",
        r
    ));
    assert!(!named(
        "request_route {\n    route(A);\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\nroute[A] {\n    if ($var(n) > 0) { $var(n) = $var(n) - 1; route(B); }\n}\nroute[B] { t_newtran(); route(A); }\n",
        r
    ));
    // Never reached (stock kamailio.cfg without ACTIVE: route[CHECKACTIVE]
    // drops): it never runs, so naming it changes nothing.
    assert!(named("request_route {\n    route(C);\n    sl_send_reply(\"404\", \"Not Found\");\n    exit;\n}\nroute[C] { t_newtran(); drop; }\n", r));
}

#[test]
fn modparam_values() {
    assert_eq!(typed_value(&Ty::Bool, &RawArg::Int(1)).as_deref(), Some("true"));
    assert_eq!(typed_value(&Ty::Duration(Unit::Ms), &RawArg::Int(30000)).as_deref(), Some("\"30s\""));
    assert_eq!(typed_value(&Ty::Duration(Unit::Sec), &RawArg::Int(7200)).as_deref(), Some("\"2h\""));
    assert_eq!(typed_value(&Ty::Duration(Unit::Ms), &RawArg::Int(1500)).as_deref(), Some("\"1500ms\""));
    assert_eq!(typed_value(&Ty::Enum(&[("off", "0"), ("write-back", "2")]), &RawArg::Int(2)).as_deref(), Some("\"write-back\""));
    assert_eq!(typed_value(&Ty::Int { min: 0, max: 5 }, &RawArg::Int(9)), None);
    assert_eq!(listen_entry("udp:10.0.0.1:5060 advertise 1.2.3.4:5060"), Some(("udp".into(), "10.0.0.1:5060".into(), Some("1.2.3.4:5060".into()))));
    assert_eq!(listen_entry("10.0.0.1"), Some(("udp".into(), "10.0.0.1:5060".into(), None)));
    assert_eq!(listen_entry("tls:10.0.0.1:5061"), Some(("tls".into(), "10.0.0.1:5061".into(), None)));
    assert_eq!(log_level("3"), Some("debug"));
    assert_eq!(log_level("-1"), Some("err"));
}
#[test]
fn int_casts_add_instead_of_concatenating() {
    let (fsr, _) = import_both(
        "request_route {\n    $var(n) = (int)\"41\" + 1;\n    $var(e) = (int)$hdr(Expires) + 5;\n    $var(z) = (int)\"-3\";\n    $var(s) = (str)$var(n) + \"x\";\n    exit;\n}\n",
    );
    assert!(fsr.contains("pv(\"$var(n)\") = 41 + 1"), "{fsr}");
    assert!(fsr.contains("pv(\"$var(e)\") = 0 + pv(\"$hdr(Expires)\") + 5"), "{fsr}");
    assert!(fsr.contains("pv(\"$var(z)\") = -3"), "{fsr}");
    assert!(fsr.contains("pv(\"$var(s)\") = \"\" + pv(\"$var(n)\") + \"x\""), "{fsr}");
}

#[test]
fn listen_without_a_protocol_is_udp_and_tcp() {
    let listens = |cfg: &str| -> Vec<(String, String)> {
        let toml: toml::Value = toml::from_str(&import_both(&format!("{cfg}\nrequest_route {{ exit; }}\n")).1).unwrap();
        toml.get("listen")
            .and_then(|l| l.as_array())
            .map_or_default(|a| a.iter().map(|l| (l["proto"].as_str().unwrap().to_string(), l["addr"].as_str().unwrap().to_string())).collect())
    };
    let both = vec![("udp".to_string(), "10.0.0.1:5060".to_string()), ("tcp".to_string(), "10.0.0.1:5060".to_string())];
    assert_eq!(listens("listen=10.0.0.1"), both);
    assert_eq!(listens("disable_tcp=no\nlisten=10.0.0.1"), both);
    assert_eq!(listens("listen=10.0.0.1\ndisable_tcp=yes"), both[..1], "disable_tcp anywhere in the file");
    assert_eq!(listens("listen=udp:10.0.0.1"), both[..1], "a named protocol is only that one");
    assert!(!has_listen_proto("[::1]:5060") && has_listen_proto("\"tcp:[::1]:5060\""));
}

/// The `.fsr` text and ferrosip.toml an import writes (no file header).
fn import_both(cfg: &str) -> (String, String) {
    let pp = sip_script::preprocess::preprocess_str("t.cfg", cfg, &[]).unwrap();
    let ast = sip_script::parse(&pp.text).unwrap();
    let (text, _) = routing(&ast, "t.cfg", &[], &pp.values).unwrap();
    (text, toml_of(&ast, &pp.core, "routes/main.fsr").text)
}

const HEADER: &str = "// Imported from t.cfg by `ferrosip import`.\n// What has no typed form is written with pv(\"$…\"), kamailio.call(…) and\n// kamailio.*_route handlers: `ferrosip lint -W raw_kamailio` lists them.\n\n";

#[test]
fn imports_loops_switch_fallthrough_and_core_settings_exactly() {
    let (fsr, toml) = import_both(
        r#"debug=2
children=4
listen=udp:127.0.0.1:5060
loadmodule "sl"
loadmodule "tm"
loadmodule "textops"
modparam("tm", "fr_timer", 5000)
request_route {
    if ($rm == "OPTIONS") {
        sl_send_reply("200", "OK");
        exit;
    }
    $var(i) = 0;
    while ($var(i) < 3) {
        $var(i) = $var(i) + 1;
    }
    switch ($rU) {
        case "a":
            append_hf("X-A: 1\r\n");
            break;
        case "b":
        case "c":
            xlog("bc\n");
        default:
            route(R);
    }
    if (!t_relay()) { sl_reply_error(); }
    exit;
}
route[R] {
    if (is_present_hf("X-B")) { return(-1); }
    return 1;
}
"#,
    );
    assert_eq!(
        fsr,
        HEADER.to_string()
            + r#"import text

route main(msg: Request) {
    if msg.method == OPTIONS {
        reply(OK)
    }
    pv("$var(i)") = 0
    while pv("$var(i)") < 3 {
        pv("$var(i)") = pv("$var(i)") + 1
    }
    let switch_1 = msg.ruri.user
    if switch_1 == "a" {
        text.append_header("X-A: 1\r\n")
    } else if switch_1 == "b" || switch_1 == "c" {
        kamailio.call("xlog", "bc\n")
        r(msg)
    } else {
        r(msg)
    }
    txn.relay()
}

// route[R]
fn r(msg: Request) {
    if text.has_header("X-B") {
        return
    }
    return
}
"#
    );
    assert_eq!(
        toml,
        "[core]\nlog_level = \"info\"\nworkers = 4\n\n[[listen]]\nproto = \"udp\"\naddr = \"127.0.0.1:5060\"\n\n[modules.sl]\n\n[modules.tm]\nfr_timer = \"5s\"\n\n[modules.textops]\n\n[routing]\nentry = \"routes/main.fsr\"\n"
    );
}

#[test]
fn imports_routes_by_how_their_value_is_used() {
    let (fsr, _) = import_both(
        r#"loadmodule "sl"
loadmodule "tm"
loadmodule "textops"
request_route {
    if (route(CHECK)) {
        sl_send_reply("403", "Forbidden");
        exit;
    }
    if (!route(CHECK2)) { drop; }
    route(ZERO);
    t_relay();
}
route[CHECK] {
    if (is_present_hf("X-Bad")) { return 1; }
    return -1;
}
route[CHECK2] {
    if ($si == "10.0.0.1") { return(1); }
    return(-1);
}
route[ZERO] {
    if (is_present_hf("X-Z")) { return(0); }
}
"#,
    );
    assert_eq!(
        fsr,
        HEADER.to_string()
            + r#"import text

route main(msg: Request) {
    if check(msg) {
        reply(Forbidden)
    }
    if !check2(msg) {
        drop
    }
    zero(msg)
    kamailio.call("t_relay")
}

// route[CHECK]
fn check(msg: Request) -> Bool {
    if text.has_header("X-Bad") {
        return true
    }
    return false
}

// route[CHECK2]
fn check2(msg: Request) -> Bool {
    if msg.src.ip == "10.0.0.1" {
        return true
    }
    return false
}

// route[ZERO]
fn zero(msg: Request) {
    if text.has_header("X-Z") {
        exit
    }
}
"#
    );
    let env = crate::fsr_env(BTreeMap::default());
    fsr::compile_source("main.fsr", &fsr, &env).unwrap();
}

#[test]
fn listen_values() {
    /// The value of `listen=`, and the (proto, addr, advertise) it gives.
    type Case<'a> = (&'a str, (&'a str, &'a str, Option<&'a str>));
    let cases: [Case; 9] = [
        ("10.0.0.1", ("udp", "10.0.0.1:5060", None)),
        ("udp:10.0.0.1", ("udp", "10.0.0.1:5060", None)),
        ("tcp:10.0.0.1:5080", ("tcp", "10.0.0.1:5080", None)),
        ("tls:10.0.0.1", ("tls", "10.0.0.1:5061", None)),
        ("udp:[2001:db8::1]:5070", ("udp", "[2001:db8::1]:5070", None)),
        ("udp:[2001:db8::1]", ("udp", "[2001:db8::1]:5060", None)),
        ("tls:[::1]", ("tls", "[::1]:5061", None)),
        ("udp:eth0:5060 advertise \"203.0.113.1:5060\"", ("udp", "eth0:5060", Some("203.0.113.1:5060"))),
        ("\"udp:10.0.0.1:5060\" ADVERTISE 1.2.3.4", ("udp", "10.0.0.1:5060", Some("1.2.3.4"))),
    ];
    for (v, (p, a, adv)) in cases {
        assert_eq!(listen_entry(v), Some((p.to_string(), a.to_string(), adv.map(str::to_string))), "{v}");
    }
}

#[test]
fn helper_conversions() {
    for (n, want) in [("-9", "alert"), ("-5", "alert"), ("-4", "crit"), ("-2", "crit"), ("0", "warn"), ("1", "notice"), ("2", "info"), ("4", "debug")] {
        assert_eq!(log_level(n), Some(want), "debug={n}");
    }
    assert_eq!(log_level("x"), None);
    for (n, unit, want) in [
        (0, Unit::Ms, "0"),
        (-5, Unit::Sec, "-5"),
        (90, Unit::Sec, "\"90s\""),
        (120, Unit::Sec, "\"2m\""),
        (86_400, Unit::Sec, "\"1d\""),
        (1001, Unit::Ms, "\"1001ms\""),
        (i64::MAX, Unit::Sec, "\"9223372036854775807ms\""),
    ] {
        assert_eq!(dur(n, unit), want, "{n} {unit:?}");
    }
    assert_eq!(typed_value(&Ty::Bool, &RawArg::Str("Off".into())).as_deref(), Some("false"));
    assert_eq!(typed_value(&Ty::Bool, &RawArg::Int(2)).as_deref(), Some("true"));
    assert_eq!(typed_value(&Ty::Bool, &RawArg::Str("maybe".into())), None);
    assert_eq!(typed_value(&Ty::Str, &RawArg::Str("a\"b".into())).as_deref(), Some("'a\"b'"), "a TOML literal string");
    assert_eq!(typed_value(&Ty::Duration(Unit::Sec), &RawArg::Str("1h".into())).as_deref(), Some("\"1h\""));
    assert_eq!(typed_value(&Ty::Enum(&[("off", "0"), ("on", "1")]), &RawArg::Str("on".into())).as_deref(), Some("\"on\""));
    assert_eq!(typed_value(&Ty::Enum(&[("off", "0")]), &RawArg::Int(5)), None);
    assert_eq!(typed_value(&Ty::Str, &RawArg::Pv("$var(x)".into())), None);
    for (from, want) in [("ROUTE-1", "route_1"), ("1st", "r1st"), ("", "r"), ("a:b", "a_b")] {
        assert_eq!(snake(from), want);
    }
    assert_eq!(esc("a\"b\\c{d}\n\t"), "a\\\"b\\\\c\\{d\\}\\n\\t");
}

#[test]
fn reply_code_patterns() {
    let cases = [
        ("486", Some("c == BusyHere")),
        ("486|408", Some("c == BusyHere || c == RequestTimeout")),
        ("3[0-9][0-9]", Some("c in 300..399")),
        ("[1-2][0-9][0-9]", Some("c in 100..299")),
        ("[135]\\d\\d", Some("c in 100..199 || c in 300..399 || c in 500..599")),
        ("499", Some("c == 499")),
        ("4[0-8][0-9]", None),
        ("[0-9][0-9][0-9]", None),
        ("7[0-9][0-9]", None),
        ("48", None),
        ("[3-1][0-9][0-9]", None),
    ];
    for (pat, want) in cases {
        assert_eq!(code_pattern(pat, "c").map(|(t, _)| t).as_deref(), want, "{pat}");
    }
    assert_eq!(class_digits("1-35"), Some(vec![1, 2, 3, 5]));
    assert_eq!(class_digits("a"), None);
}
