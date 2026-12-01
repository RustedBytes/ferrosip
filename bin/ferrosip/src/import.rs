//! `ferrosip import kamailio.cfg`: a Kamailio-style `.cfg` → `ferrosip.toml`
//! (core settings, listeners, modules and their parameters) and
//! `routes/main.fsr` (the routing).
//!
//! The aim is the same behaviour, so the translation is exact first and
//! typed where that is still exact:
//! - `$ru`, `$rU`, `$fu`… → `msg.ruri`, `msg.ruri.user`, `msg.from.uri`… in
//!   request code; method tests → `msg.method == INVITE`;
//! - a module function whose `.fsr` signature takes the same arguments in
//!   that context → its typed call (`location.lookup("location")`);
//!   `if (!f(…)) { sl_reply_error(); } exit;` with an Action `f` → `f(…)`,
//!   which lowers to exactly that;
//! - `sl_send_reply(code, reason); exit;` / `send_reply(…); exit;` with a
//!   literal code, in request code → `reply(NotFound[, reason])` (for
//!   `sl_send_reply` only where no transaction can exist yet: not after
//!   `t_newtran`, `t_relay`… on any path to it, through called routes too);
//! - `setflag(FLT_ACC)` / `isflagset` / `resetflag` → `msg.set(FLT_ACC)` …
//!   with `flag FLT_ACC = 1` (the same bit), `setbflag(FLB_NATB)` …
//!   likewise with `branch flag FLB_NATB = 6`; `xlog` with a literal level →
//!   `log.error(…)` / `log.info(…)` (xlog's `xerr` / `xinfo`);
//! - `t_on_failure("F")` right before `t_relay()` + `exit` → `let res =
//!   await txn.relay(msg)` + a `match` that calls `failure_route[F]` (now a
//!   function) where Kamailio would run it (`AwaitRelay::plan`);
//! - everything else goes through the escape hatch: `pv("$avp(x)")`,
//!   `kamailio.call("fn", …)`, `kamailio.myself`, and
//!   `on kamailio.failure_route(msg: Request, name: "X")` for routes armed by
//!   name. `ferrosip lint -W raw_kamailio` lists what is left to type.
//!
//! `#!ifdef` blocks are resolved with the `--define`s given (one variant).
//! Comments are not carried over (the preprocessor drops them).

use crate::config;
use sip_core::schema::{self, ParamSpec, Ty, Unit};
use sip_core::sig::{ArgTy, FnSig, Ret, ctx};
use sip_script::{Ast, BinOp, Expr, RawArg, Stmt};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
mod toml_out;
use toml_out::*;
mod translate;
mod txn_flow;
use txn_flow::*;
mod relay;

const USAGE: &str = "usage: ferrosip import KAMAILIO.cfg [-o DIR] [--define NAME[=VALUE]]… [--force]
  Writes DIR/ferrosip.toml and DIR/routes/main.fsr (DIR: ./imported), then checks them.
  --define    resolve #!ifdef blocks as `ferrosip check --define` would (repeatable)
  --force     overwrite files that exist";

// ------------------------------------------------------------- the routing ---

/// `.fsr` operator strength, loosest first (docs/fsr.md).
const P_OR: u8 = 1;
const P_AND: u8 = 2;
const P_CMP: u8 = 3;
const P_ADD: u8 = 5;
const P_MUL: u8 = 6;
const P_UNARY: u8 = 7;
const P_ATOM: u8 = 9;

/// Typed message fields (request code only): Kamailio pv → `.fsr` path.
const FIELDS: &[(&str, &str, bool)] = &[
    ("$ru", "ruri", true),
    ("$rU", "ruri.user", true),
    ("$rd", "ruri.host", true),
    ("$du", "dst_uri", true),
    ("$fu", "from.uri", false),
    ("$fU", "from.user", false),
    ("$fd", "from.host", false),
    ("$ft", "from.tag", false),
    ("$fn", "from.display", false),
    ("$tu", "to.uri", false),
    ("$tU", "to.user", false),
    ("$td", "to.host", false),
    ("$tt", "to.tag", false),
    ("$ci", "call_id", false),
    ("$ua", "user_agent", false),
    ("$rb", "body", false),
    ("$si", "src.ip", false),
];

/// Names `.fsr` code can't use for a function.
const RESERVED: &[&str] = &[
    "route", "fn", "on", "let", "if", "else", "while", "for", "in", "match", "guard", "return", "drop", "exit", "break", "true", "false", "await", "import",
    "flag", "shared", "table", "dialog", "var", "test", "reply", "relay", "forward", "pv", "now", "kamailio", "msg", "main", "features",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Main,
    Sub,
    Failure,
    Branch,
    OnReply,
    Reply,
    Event,
}

struct RouteInfo {
    fsr: String,
    /// It gets the request as `msg` (every caller has one).
    has_msg: bool,
    /// `ctx` bits it may run in.
    ctx: u8,
    /// Called for its value (`if (route(X))`).
    bool_ret: bool,
}

/// What the body being translated has.
#[derive(Clone, Copy)]
struct Scope {
    has_msg: bool,
    /// A request (not a reply): typed fields and `msg.method`.
    request: bool,
    ctx: u8,
    bool_ret: bool,
}

struct Typed {
    ns: String,
    fsr: &'static str,
    sig: FnSig,
}

struct Tr {
    routes: BTreeMap<String, RouteInfo>,
    by_name: BTreeMap<&'static str, Vec<Typed>>,
    imports: BTreeSet<String>,
    notes: Vec<String>,
    switches: usize,
    /// `sl_send_reply` line in request code → a transaction may exist
    /// there (`sl_send_reply` then differs from `reply()`); missing: not
    /// reached from the request route.
    txn_at: BTreeMap<usize, bool>,
    /// Counts for the summary: typed / escape-hatch uses.
    typed: usize,
    raw: usize,
    /// The script's `#!define`s (name, value): names for flag numbers.
    consts: Vec<(String, String)>,
    /// Message flags used, by bit: `flag NAME = bit` declarations.
    flags: BTreeMap<i64, String>,
    /// Branch flags used, by bit: `branch flag NAME = bit`.
    bflags: BTreeMap<i64, String>,
    /// The failure route imported as `await txn.relay` + `match`.
    await_relay: Option<AwaitRelay>,
}

/// `t_on_failure("F")` + `t_relay()` + `exit` imported as `let res = await
/// txn.relay(msg)` and a `match` that calls `failure_route[F]` (now a
/// function) where Kamailio would run it (`AwaitRelay::plan` says when).
struct AwaitRelay {
    /// The failure route's Kamailio name and its `.fsr` function.
    route: String,
    fsr: String,
    /// The line of the `t_on_failure` call (there is one).
    arm_line: usize,
}

/// The statements `t_on_failure` + `t_relay` + `exit` at `ss[i..]`.
struct RelaySite<'a> {
    /// `if (is_method("INVITE")) { t_on_failure("F"); }`: the condition.
    cond: Option<&'a Expr>,
    /// The failure route armed, and the `t_on_failure` line.
    route: &'a str,
    arm_line: usize,
    /// Behind `if (!t_is_set("failure_route"))`.
    guarded: bool,
    /// The `t_relay()` statement, and what runs when it fails at once
    /// (`if (!t_relay()) { send_reply_error(); }`: the `send_reply_error`).
    relay: &'a Stmt,
    on_error: &'a [Stmt],
}

/// Kamailio's literal xlog levels and the `.fsr` log function (its
/// Kamailio name: `xinfo` …, the same as `xlog("L_INFO", …)`).
const LOG_LEVELS: &[(&str, &str)] = &[
    ("L_ALERT", "xalert"),
    ("L_BUG", "xbug"),
    ("L_CRIT", "xcrit"),
    ("L_ERR", "xerr"),
    ("L_WARN", "xwarn"),
    ("L_NOTICE", "xnotice"),
    ("L_INFO", "xinfo"),
    ("L_DBG", "xdbg"),
];

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '{' => o.push_str("\\{"),
            '}' => o.push_str("\\}"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o
}

fn wrap(t: (String, u8), min: u8) -> String {
    if t.1 < min { format!("({})", t.0) } else { t.0 }
}

fn is_ident(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn snake(s: &str) -> String {
    let mut o: String = s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect();
    if o.starts_with(|c: char| c.is_ascii_digit()) || o.is_empty() {
        o.insert(0, 'r');
    }
    o
}

/// Every string a config holds (function arguments, modparam values): a
/// route named in one is called by name, so it keeps its exact name.
fn strings_of(ast: &Ast) -> BTreeSet<String> {
    fn expr(e: &Expr, out: &mut BTreeSet<String>) {
        match e {
            Expr::Call { args, .. } => {
                for a in args {
                    if let RawArg::Str(s) = a {
                        out.insert(s.clone());
                    }
                }
            }
            Expr::Not(x) | Expr::Neg(x) | Expr::Defined(x) => expr(x, out),
            Expr::Bin(_, a, b) => {
                expr(a, out);
                expr(b, out);
            }
            _ => {}
        }
    }
    fn stmts(ss: &[Stmt], out: &mut BTreeSet<String>) {
        for s in ss {
            match s {
                Stmt::If(c, a, b) => {
                    expr(c, out);
                    stmts(a, out);
                    stmts(b, out);
                }
                Stmt::While(c, b) => {
                    expr(c, out);
                    stmts(b, out);
                }
                Stmt::Switch(e, cases) => {
                    expr(e, out);
                    for (v, b) in cases {
                        if let Some(v) = v {
                            expr(v, out);
                        }
                        stmts(b, out);
                    }
                }
                Stmt::Assign(_, e, _) | Stmt::Expr(e) | Stmt::Return(Some(e)) => expr(e, out),
                _ => {}
            }
        }
    }
    let mut out = BTreeSet::new();
    for (_, b) in all_bodies(ast) {
        stmts(b, &mut out);
    }
    // Modparam values name routes inside (`timer=t;route=NAME`).
    for p in &ast.modparams {
        if let RawArg::Str(s) = &p.value {
            out.extend(s.split([';', '=', ',', ' ', '|']).map(str::to_string));
        }
    }
    out
}

/// Calls that may make the request's transaction (mod-txn's functions that
/// create one, relay, or suspend, and the modules' that suspend it). Not
/// here: `t_check_trans` / `t_precheck_trans` (for a request that goes on
/// they leave none; a retransmission they match ends the script), the
/// `t_on_*` / `t_set_*` settings, the `t_is_*` / `t_branch_*` /
/// `t_check_status` tests, `t_release`, `t_load_contacts` /
/// `t_next_contacts` (contacts only), and `t_uac_send` (a new request's
/// transaction, not this one's).
const TXN_CREATING: &[&str] = &[
    "t_newtran",
    "t_relay",
    "t_relay_to_udp",
    "t_relay_to_tcp",
    "t_relay_to_tls",
    "t_relay_await",
    "t_forward_nonack",
    "t_forward_nonack_udp",
    "t_forward_nonack_tcp",
    "t_forward_nonack_tls",
    "t_forward_nonack_sctp",
    // In Kamailio it creates the transaction when there is none.
    "t_reply",
    "t_suspend",
    "t_continue",
    "ts_store",
    "evapi_async_relay",
    "http_async_query",
    "I_perform_user_authorization_request",
    "I_perform_location_information_request",
    "ims_www_challenge",
    "ims_proxy_challenge",
    "Ro_CCR",
    "Rx_AAR",
    "Rx_AAR_Register",
];

/// Same, for a name that only creates one in a given module: (module, fn).
const TXN_CREATING_IN: &[(&str, &str)] = &[("ims_registrar_scscf", "save")];

/// Where a statement list can go on from, and whether a transaction may
/// exist then (`None`: it can't get there).
#[derive(Clone, Copy, Default)]
struct Flow {
    /// Past its end.
    fall: Option<bool>,
    /// Out of the route (`return`, or a `break` with nothing to break).
    ret: Option<bool>,
    /// Out of the enclosing `switch` / `while` (`break`).
    brk: Option<bool>,
}

/// "May a transaction exist here?" over the request route and the routes
/// it calls, for each `sl_send_reply` there (by line).
struct TxnFlow<'a> {
    creating: Box<dyn Fn(&str) -> bool + 'a>,
    bodies: BTreeMap<&'a str, &'a [Stmt]>,
    /// A route's "may return with a transaction" when entered without one
    /// (`None`: it never returns).
    returns: BTreeMap<&'a str, Option<bool>>,
    /// A route's state on entry: the join over its calls.
    entry: BTreeMap<&'a str, Option<bool>>,
    /// `sl_send_reply` line → a transaction may exist there.
    sites: BTreeMap<usize, bool>,
}

/// A reply-code variable typed in this scope: `txn.code` / `txn.reason` in
/// failure, reply and branch code (where `.fsr` has them), `msg.code` /
/// `msg.reason` on a reply. The flag: an Int.
fn code_pv(p: &str, sc: Scope) -> Option<(&'static str, bool)> {
    let txn = sc.ctx != 0 && sc.ctx & !(ctx::FAILURE | ctx::REPLY | ctx::BRANCH) == 0;
    let reply = sc.has_msg && !sc.request;
    match p {
        "$T_reply_code" if txn => Some(("txn.code", true)),
        "$T_reply_reason" if txn => Some(("txn.reason", false)),
        "$rs" if reply => Some(("msg.code", true)),
        "$rr" if reply => Some(("msg.reason", false)),
        _ => None,
    }
}

/// A reply-code pattern (`486|408`, `3[0-9][0-9]`, `[12][0-9][0-9]`) as
/// comparisons on `var`: exact codes by name, whole hundreds as ranges
/// (consecutive ones as one); `None` for any other pattern. Every
/// alternative is three positions long, so anchored (`t_check_status`) or
/// not (`=~`) it matches a whole three-digit code alike.
fn code_pattern(pat: &str, var: &str) -> Option<(String, u8)> {
    let mut parts = Vec::new();
    for alt in pat.split('|') {
        if let [b'1'..=b'6', _, _] = alt.as_bytes()
            && alt.bytes().all(|b| b.is_ascii_digit())
        {
            parts.push(format!("{var} == {}", code_name(alt.parse().ok()?)));
            continue;
        }
        // The hundreds: a digit or a class of them; then any two digits.
        let (hundreds, rest) = if let Some(r) = alt.strip_prefix('[') {
            let (class, rest) = r.split_once(']')?;
            (class_digits(class)?, rest)
        } else {
            let mut cs = alt.chars();
            (vec![cs.next()?.to_digit(10)?], cs.as_str())
        };
        if !matches!(rest, "[0-9][0-9]" | "\\d\\d" | "[0-9]\\d" | "\\d[0-9]") || hundreds.iter().any(|d| !(1..=6).contains(d)) {
            return None;
        }
        // Runs of consecutive hundreds (1..=6, checked above) as one range.
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for &d in &hundreds {
            match runs.last_mut() {
                Some((_, last)) if last.checked_add(1) == Some(d) => *last = d,
                _ => runs.push((d, d)),
            }
        }
        for (from, to) in runs {
            parts.push(format!("{var} in {}..{}", from.saturating_mul(100), to.saturating_mul(100).saturating_add(99)));
        }
    }
    Some(match parts.len() {
        1 => (parts.remove(0), P_CMP),
        _ => (parts.join(" || "), P_OR),
    })
}

/// The digits of a regex character class (`12`, `1-3`), sorted; `None`
/// for anything else in it.
fn class_digits(class: &str) -> Option<Vec<u32>> {
    let mut c = class.chars();
    let mut out = Vec::new();
    while let Some(first) = c.next() {
        let a = first.to_digit(10)?;
        // `a-z`: a range of digits.
        if let Some(r) = c.as_str().strip_prefix('-') {
            c = r.chars();
            let z = c.next()?.to_digit(10)?;
            if z < a {
                return None;
            }
            out.extend(a..=z);
        } else {
            out.push(a);
        }
    }
    out.sort_unstable();
    out.dedup();
    (!out.is_empty()).then_some(out)
}

/// A plain decimal number written as text (`"17895"`).
fn int_text(x: &str) -> bool {
    !x.is_empty() && x.len() <= 18 && x.bytes().all(|b| b.is_ascii_digit())
}

/// A status code by name where it has one.
fn code_name(c: i64) -> String {
    fsr::msg::status_name(c).map_or(c.to_string(), str::to_string)
}

fn cmp_sym(op: BinOp) -> Option<&'static str> {
    Some(match op {
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Lt => "<",
        BinOp::Gt => ">",
        BinOp::Le => "<=",
        BinOp::Ge => ">=",
        _ => return None,
    })
}

fn kind_ctx(k: Kind) -> (u8, bool) {
    match k {
        Kind::Main | Kind::Sub => (ctx::REQUEST, true),
        Kind::Failure => (ctx::FAILURE, true),
        Kind::Branch => (ctx::BRANCH, true),
        Kind::OnReply | Kind::Reply => (ctx::REPLY, false),
        Kind::Event => (ctx::EVENT, false),
    }
}

fn contains_break(ss: &[Stmt]) -> bool {
    ss.iter().any(|s| match s {
        Stmt::Break => true,
        Stmt::If(_, a, b) => contains_break(a) || contains_break(b),
        Stmt::Switch(_, cases) => cases.iter().any(|(_, b)| contains_break(b)),
        _ => false,
    })
}

/// The routing as `.fsr` text (formatted), and notes.
/// `consts`: the script's `#!define`s with their values (flag names).
fn routing(ast: &Ast, source: &str, defines: &[(String, String)], consts: &[(String, String)]) -> Result<(String, Tr), String> {
    type Routes = Vec<(String, Vec<Stmt>)>;
    let mut tr = Tr::new(ast, consts);
    let mut items: Vec<String> = Vec::new();
    // request_route
    let mut b = String::new();
    let sc = Scope { has_msg: true, request: true, ctx: ctx::REQUEST, bool_ret: false };
    tr.body(&ast.request_route, sc, &mut b);
    items.push(format!("route main(msg: Request) {{\n{b}}}\n"));
    for (name, body) in &ast.routes {
        // Every route was declared from `ast.routes`.
        let Some(r) = tr.routes.get(name) else { continue };
        let sc = Scope { has_msg: r.has_msg, request: true, ctx: r.ctx, bool_ret: r.bool_ret };
        let (fsr, params, ret) = (r.fsr.clone(), if r.has_msg { "msg: Request" } else { "" }, if r.bool_ret { " -> Bool" } else { "" });
        let mut b = String::new();
        tr.body(body, sc, &mut b);
        let header = if fsr == *name { String::new() } else { format!("// route[{name}]\n") };
        items.push(format!("{header}fn {fsr}({params}){ret} {{\n{b}}}\n"));
    }
    let handlers: [(&str, &str, &Routes, Kind); 4] = [
        ("failure_route", "msg: Request, ", &ast.failure_routes, Kind::Failure),
        ("branch_route", "msg: Request, ", &ast.branch_routes, Kind::Branch),
        ("onreply_route", "msg: Reply, ", &ast.onreply_routes, Kind::OnReply),
        ("event_route", "", &ast.event_routes, Kind::Event),
    ];
    for (kind, param, list, k) in handlers {
        for (name, body) in list {
            // The failure route `await` runs: a function, called after it.
            if let Some(a) = tr.await_relay.as_ref().filter(|a| k == Kind::Failure && a.route == *name) {
                let fsr = a.fsr.clone();
                let sc = Scope { has_msg: true, request: true, ctx: ctx::FAILURE, bool_ret: false };
                let mut b = String::new();
                tr.body(body, sc, &mut b);
                items.push(format!(
                    "// failure_route[{name}]: runs after `await txn.relay` (a negative final or a timeout)\nfn {fsr}(msg: Request) {{\n{b}}}\n"
                ));
                continue;
            }
            let (c, has_msg) = kind_ctx(k);
            // An onreply_route has the reply as `msg: Reply`.
            let request = k != Kind::OnReply;
            let sc = Scope { has_msg: has_msg || !request, request, ctx: c, bool_ret: false };
            let mut b = String::new();
            tr.body(body, sc, &mut b);
            items.push(format!("on kamailio.{kind}({param}name: \"{}\") {{\n{b}}}\n", esc(name)));
        }
    }
    if let Some(r) = &ast.reply_route {
        let sc = Scope { has_msg: true, request: false, ctx: ctx::REPLY, bool_ret: false };
        let mut b = String::new();
        tr.body(r, sc, &mut b);
        items.push(format!("on reply(msg: Reply) {{\n{b}}}\n"));
    }
    let defs = if defines.is_empty() { String::new() } else { format!(" with {}", defines.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")) };
    let mut text = format!(
        "// Imported from {source}{defs} by `ferrosip import`.\n// What has no typed form is written with pv(\"$…\"), kamailio.call(…) and\n// kamailio.*_route handlers: `ferrosip lint -W raw_kamailio` lists them.\n\n"
    );
    if !tr.imports.is_empty() {
        let _ = writeln!(text, "import {}\n", tr.imports.iter().cloned().collect::<Vec<_>>().join(", "));
    }
    if !tr.flags.is_empty() || !tr.bflags.is_empty() {
        // The bits Kamailio uses (module parameters such as acc's log_flag
        // or usrloc's nat_bflag name them).
        for (bit, name) in &tr.flags {
            let _ = writeln!(text, "flag {name} = {bit}");
        }
        for (bit, name) in &tr.bflags {
            let _ = writeln!(text, "branch flag {name} = {bit}");
        }
        text.push('\n');
    }
    text.push_str(&items.join("\n"));
    let parsed = fsr::parse(&text).map_err(|e| {
        format!("internal error: the generated .fsr doesn't parse:\n{}\n--- generated:\n{text}", fsr::render_error("main.fsr", &text, e.span, &e.msg))
    })?;
    Ok((fsr::fmt::format(&parsed), tr))
}

// --------------------------------------------------------- ferrosip.toml ---

struct TomlOut {
    text: String,
    notes: Vec<String>,
}

// ------------------------------------------------------------------ main ---

pub fn main(args: &[String]) -> Result<i32, String> {
    let mut file = None;
    let mut out_dir = PathBuf::from("imported");
    let mut defines = Vec::new();
    let mut force = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            "-o" => {
                out_dir = it.next().ok_or("-o needs a directory")?.into();
            }
            "--define" => {
                let d = it.next().ok_or("--define needs NAME[=VALUE]")?;
                let (n, v) = d.split_once('=').unwrap_or((d, ""));
                defines.push((n.to_string(), v.to_string()));
            }
            "--force" => force = true,
            a if !a.starts_with('-') && file.is_none() => file = Some(a.to_string()),
            a => return Err(format!("unknown option {a:?}\n{USAGE}")),
        }
    }
    let file = file.ok_or(USAGE)?;
    let pp = sip_script::preprocess::preprocess_file(&file, &defines)?;
    let ast = sip_script::parse(&pp.text).map_err(|e| pp.locate_error(&e))?;
    let source = Path::new(&file).file_name().map_or(file.clone(), |f| f.to_string_lossy().into_owned());
    let (fsr_text, tr) = routing(&ast, &source, &defines, &pp.values)?;
    let toml = toml_of(&ast, &pp.core, "routes/main.fsr");
    let (toml_path, fsr_path) = (out_dir.join("ferrosip.toml"), out_dir.join("routes").join("main.fsr"));
    for p in [&toml_path, &fsr_path] {
        if p.exists() && !force {
            return Err(format!("{} exists (--force to overwrite)", p.display()));
        }
    }
    std::fs::create_dir_all(out_dir.join("routes")).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let header = format!("# Imported from {source} by `ferrosip import`. Routing: routes/main.fsr.\n\n");
    std::fs::write(&toml_path, header + &toml.text).map_err(|e| format!("{}: {e}", toml_path.display()))?;
    std::fs::write(&fsr_path, &fsr_text).map_err(|e| format!("{}: {e}", fsr_path.display()))?;
    let mut notes: Vec<String> = tr.notes.into_iter().chain(toml.notes).collect();
    notes.sort();
    notes.dedup();
    eprintln!("ferrosip import: wrote {} and {}", toml_path.display(), fsr_path.display());
    eprintln!(
        "  {} routes, {} typed forms, {} escape-hatch uses (`ferrosip lint -W raw_kamailio --config {}` lists them)",
        [1, ast.routes.len(), ast.failure_routes.len(), ast.branch_routes.len(), ast.onreply_routes.len(), ast.event_routes.len()].iter().sum::<usize>(),
        tr.typed,
        tr.raw,
        toml_path.display()
    );
    for n in &notes {
        eprintln!("  note: {n}");
    }
    // Check the result, as `ferrosip check --config` would.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out =
        std::process::Command::new(exe).args(["check", "--config"]).arg(&toml_path).env("FERROSIP_IMPORT_CHECK", "1").output().map_err(|e| e.to_string())?;
    let err = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        eprintln!("ferrosip import: {}: config OK", toml_path.display());
        Ok(0)
    } else {
        eprintln!("ferrosip import: the imported configuration does not pass `ferrosip check`:\n{}", err.trim_end());
        Ok(1)
    }
}

#[cfg(test)]
mod tests;
