use super::*;

fn run(text: &str) -> Vec<Finding> {
    let file = crate::parse(text).unwrap();
    let src = Source { name: "t.fsr".into(), ns: String::new(), text: text.into(), file };
    lint(&[src], &Env::default()).findings
}

fn names(text: &str) -> Vec<&'static str> {
    run(text).iter().map(|f| f.lint).collect()
}

fn apply(text: &str, lint: &str) -> String {
    let mut out = text.to_string();
    let mut fixes: Vec<Fix> = run(text).into_iter().filter(|f| f.lint == lint).flat_map(|f| f.fixes).collect();
    fixes.sort_by_key(|f| std::cmp::Reverse(f.start));
    for f in fixes {
        out.replace_range(f.start..f.end, &f.text);
    }
    out
}

#[test]
fn unused_variables_and_bindings() {
    let src = "route main(msg: Request) {\n    let a = 1\n    let b = 2\n    let _c = 3\n    log.info(\"{b}\")\n    for x in [1, 2] { exit }\n}\n";
    assert_eq!(names(src), vec!["unused_variable", "unused_variable"]);
    let fixed = apply(src, "unused_variable");
    assert!(fixed.contains("let _a = 1") && fixed.contains("for _x in"), "{fixed}");
    // Assignment is not a read; sibling scopes are separate.
    let src = "route main(msg: Request) {\n    if true { let a = 1\n log.info(\"{a}\") } else { let a = 2\n a = 3 }\n}\n";
    let f = run(src);
    assert_eq!(f.iter().filter(|f| f.lint == "unused_variable").count(), 1);
    let src = "route main(msg: Request) {\n    let r = await txn.relay(msg, timeout: 5s)\n    match r {\n        Final(x) => exit\n        Timeout => drop\n    }\n}\n";
    assert_eq!(apply(src, "unused_variable").matches("Final(_)").count(), 1);
}

#[test]
fn sql_values_need_quote() {
    let t = "import sql\nroute main(msg: Request) {\n    let c = \"\"\n    let n = 5\n    if sql.query_value(\"db\", \"SELECT a FROM t WHERE u = '{msg.ruri.user}' AND v = {sql.quote(msg.from.user)} LIMIT {n}\", c) {\n        reply(200)\n    }\n    reply(404)\n}\n";
    let f = run(t);
    let hits: Vec<&Finding> = f.iter().filter(|f| f.lint == "sql_injection").collect();
    assert_eq!(hits.len(), 2, "{f:?}");
}

#[test]
fn number_interpolation_in_a_regex() {
    let t = "route main(msg: Request) {\n    if msg.ruri.user =~ \"^[0-9]{4}$\" {\n        reply(200)\n    }\n    reply(404)\n}\n";
    assert!(names(t).contains(&"number_interpolation"), "{:?}", names(t));
    let fixed = apply(t, "number_interpolation");
    assert!(fixed.contains(r#""^[0-9]\{4\}$""#), "{fixed}");
    assert!(!names(&fixed).contains(&"number_interpolation"));
}

#[test]
fn style_fixes() {
    let src =
        "route main(msg: Request) {\n    if x == true { exit }\n    if y != true { exit }\n    reply(404, \"Not Found\")\n    reply(499)\n    return\n}\n";
    let n = names(src);
    assert!(
        n.contains(&"bool_comparison") && n.contains(&"redundant_reply_reason") && n.contains(&"unknown_reply_reason") && n.contains(&"needless_return"),
        "{n:?}"
    );
    let fixed = apply(src, "bool_comparison");
    assert!(fixed.contains("if x { exit }") && fixed.contains("if !y { exit }"), "{fixed}");
    assert!(apply(src, "redundant_reply_reason").contains("reply(404)\n"));
    assert!(!apply(src, "needless_return").contains("return"));
    let src = "route main(msg: Request) {\n    if a {\n        if b || c {\n            exit\n        }\n    } else {\n    }\n}\n";
    assert!(names(src).contains(&"empty_block"));
    let src = "route main(msg: Request) {\n    if a {\n        if b || c {\n            exit\n        }\n    }\n}\n";
    assert!(apply(src, "collapsible_if").contains("if a && (b || c) {\n            exit\n        }"));
    let src = "route main(msg: Request) {\n    if a { exit } else {\n        if b { drop }\n    }\n}\n";
    assert!(apply(src, "collapsible_else_if").contains("} else if b { drop }"));
}

#[test]
fn items_and_imports() {
    let src = "import txn, location, nat\nflag A\nflag B\nshared table t: Map<Str, Int>\nroute main(msg: Request) {\n    msg.set(A)\n    location.lookup(msg.ruri)\n}\nfn helper(msg: Request) { exit }\n";
    let n = names(src);
    for want in ["needless_import", "unused_import", "unused_flag", "unused_state", "table_without_ttl", "unused_function"] {
        assert!(n.contains(&want), "{want} in {n:?}");
    }
    let fixed = apply(src, "unused_import");
    assert!(fixed.starts_with("import txn, location\n"), "{fixed}");
    assert!(apply(&fixed, "needless_import").starts_with("import location\n"));
    assert!(apply("import nat\nroute main(msg: Request) { exit }\n", "unused_import").starts_with("route main"));
}

#[test]
fn loops_matches_and_conditions() {
    let src = "route main(msg: Request) {\n    while true { log.info(\"x\") }\n    while true { while true { break }\n }\n    while true { if a { break } }\n    if false { exit }\n}\n";
    let n = names(src);
    assert_eq!(n.iter().filter(|n| **n == "infinite_loop").count(), 2, "{n:?}");
    assert!(n.contains(&"constant_condition"));
    let src = "route main(msg: Request) {\n    match msg.method {\n        INVITE => exit\n        INVITE => drop\n        _ => exit\n        BYE => exit\n    }\n}\n";
    assert_eq!(names(src).iter().filter(|n| **n == "unreachable_arm").count(), 2);
}

#[test]
fn pedantic_ones() {
    let src = "route main(msg: Request) {\n    let r = await txn.relay(msg)\n    msg.ruri = \"sip:x@10.1.2.3:5060\"\n    log.info(\"{r}\")\n}\non timer(every: 50ms) { log.info(\"t\") }\n";
    let n = names(src);
    assert!(n.contains(&"relay_without_timeout") && n.contains(&"hardcoded_address") && n.contains(&"timer_too_frequent"), "{n:?}");
    assert_eq!(has_ipv4("v1.2.3.4.5"), None);
    assert_eq!(has_ipv4("a 192.168.0.1:5060"), Some("192.168.0.1"));
}

#[test]
fn allow_comments() {
    assert_eq!(parse_allow("// lint: allow(unused_variable, open_relay)"), Some(vec!["unused_variable".into(), "open_relay".into()]));
    assert_eq!(parse_allow("# lint: allow(redundant_default)"), Some(vec!["redundant_default".into()]));
    assert_eq!(parse_allow("// allow it"), None);
    let file = crate::parse("route main(msg: Request) {\n    // lint: allow(unused_variable)\n    let a = 1\n}\n").unwrap();
    let text = "route main(msg: Request) {\n    // lint: allow(unused_variable)\n    let a = 1\n}\n";
    let r = lint(&[Source { name: "t".into(), ns: String::new(), text: text.into(), file }], &Env::default());
    assert_eq!(r.allows.len(), 1);
    assert!(r.allows[0].start <= r.findings[0].start && r.findings[0].end <= r.allows[0].end);
}

#[test]
fn a_check_on_the_source_address_restricts() {
    let text = "import ip\nroute main(msg: Request) {\n    guard ip.in_subnet(msg.src.ip, \"10.0.0.0/8\") else reply(403)\n    relay(msg)\n}\n";
    let file = crate::parse(text).unwrap();
    let r = lint(&[Source { name: "t".into(), ns: String::new(), text: text.into(), file }], &Env::default());
    assert!(r.facts.iter().any(|f| f.what == "@src_check"), "{:?}", r.facts.iter().map(|f| &f.what).collect::<Vec<_>>());
}

#[test]
fn typed_max_forwards_and_sanity_checks_count() {
    use sip_core::sig::{Ret, sig};
    let mut env = Env::default();
    env.add("sip", [sig("mf_process_maxfwd_header", "process", &[], Ret::Bool, ""), sig("sanity_check", "check", &[], Ret::Bool, "")]);
    let text = "import sip\nroute main(msg: Request) {\n    if !sip.process(10) { reply(483) }\n    if !sip.check() { exit }\n    relay(msg)\n}\n";
    let file = crate::parse(text).unwrap();
    let r = lint(&[Source { name: "t".into(), ns: String::new(), text: text.into(), file }], &env);
    let what: Vec<&String> = r.facts.iter().map(|f| &f.what).collect();
    assert!(what.iter().any(|w| *w == "@max_forwards") && what.iter().any(|w| *w == "@sanity"), "{what:?}");
}

#[test]
fn catalogue_is_consistent() {
    let mut seen = BTreeSet::new();
    for l in LINTS {
        assert!(seen.insert(l.name), "{} twice", l.name);
        assert!(["fsr", "cfg", "routing", "toml"].contains(&l.on));
    }
}
/// Every fix applied, later ones first, overlapping ones skipped (as
/// `ferrosip lint --fix` does in one round).
fn apply_all(text: &str) -> String {
    let mut out = text.to_string();
    let mut fixes: Vec<Fix> = run(text).into_iter().flat_map(|f| f.fixes).collect();
    fixes.sort_by_key(|f| std::cmp::Reverse((f.start, f.end)));
    let mut floor = usize::MAX;
    for f in fixes {
        if f.end <= floor {
            out.replace_range(f.start..f.end, &f.text);
            floor = f.start;
        }
    }
    out
}

#[test]
fn fixes_give_exact_text() {
    let cases = [
        ("unused_variable", "route main(msg: Request) {\n    let a = 1\n    exit\n}\n", "route main(msg: Request) {\n    let _a = 1\n    exit\n}\n"),
        ("needless_return", "fn f(msg: Request) {\n    drop\n    return\n}\n", "fn f(msg: Request) {\n    drop\n}\n"),
        ("empty_block", "route main(msg: Request) {\n    if a { exit } else {\n    }\n}\n", "route main(msg: Request) {\n    if a { exit }\n}\n"),
        (
            "collapsible_if",
            "route main(msg: Request) {\n    if a || b {\n        if c { exit }\n    }\n}\n",
            "route main(msg: Request) {\n    if (a || b) && c { exit }\n}\n",
        ),
        (
            "collapsible_else_if",
            "route main(msg: Request) {\n    if a { exit } else {\n        if b { drop } else { exit }\n    }\n}\n",
            "route main(msg: Request) {\n    if a { exit } else if b { drop } else { exit }\n}\n",
        ),
        (
            "bool_comparison",
            "route main(msg: Request) {\n    if a == false && (b || c) == true && false != d && (x < 1) == false { exit }\n}\n",
            "route main(msg: Request) {\n    if !a && (b || c) && d && !(x < 1) { exit }\n}\n",
        ),
        (
            "redundant_reply_reason",
            "route main(msg: Request) {\n    reply(NotFound, \"Not Found\")\n    reply(404, \"Gone away\")\n}\n",
            "route main(msg: Request) {\n    reply(NotFound)\n    reply(404, \"Gone away\")\n}\n",
        ),
        (
            "number_interpolation",
            "route main(msg: Request) {\n    if msg.ruri.user =~ \"^[0-9]\\{3\\}x{2}$\" { exit }\n}\n",
            "route main(msg: Request) {\n    if msg.ruri.user =~ \"^[0-9]\\{3\\}x\\{2\\}$\" { exit }\n}\n",
        ),
        (
            "unused_import",
            "import location, nat, auth\nroute main(msg: Request) {\n    location.lookup()\n    auth.check()\n}\n",
            "import location, auth\nroute main(msg: Request) {\n    location.lookup()\n    auth.check()\n}\n",
        ),
        ("needless_import", "import log\nroute main(msg: Request) {\n    log.info(\"x\")\n}\n", "route main(msg: Request) {\n    log.info(\"x\")\n}\n"),
    ];
    for (lint, src, want) in cases {
        assert_eq!(apply(src, lint), want, "{lint}");
    }
}

#[test]
fn several_names_of_one_import_need_two_rounds() {
    let src = "import txn, nat, auth\nroute main(msg: Request) {\n    exit\n}\n";
    let once = apply_all(src);
    assert_eq!(once, "import nat\nroute main(msg: Request) {\n    exit\n}\n", "the fix of `nat` overlaps the others: it waits");
    assert_eq!(apply_all(&once), "route main(msg: Request) {\n    exit\n}\n");
}

#[test]
fn findings_have_spans_on_their_code() {
    let src = "import nat\nflag F\nroute main(msg: Request) {\n    let v = 1\n    while true { log.info(\"x\") }\n    if false { exit }\n}\nfn helper(msg: Request) { exit }\n";
    let spans: Vec<(&str, &str)> = run(src).iter().map(|f| (f.lint, src.get(f.start..f.end).unwrap_or_default())).collect();
    for want in [
        ("unused_import", "nat"),
        ("unused_flag", "F"),
        ("unused_variable", "v"),
        ("infinite_loop", "true"),
        ("constant_condition", "false"),
        ("unused_function", "helper"),
    ] {
        assert!(spans.contains(&want), "{want:?} in {spans:?}");
    }
}
