//! Type checking and lowering: `.fsr` → `sip_script::Ast`, the tree a
//! Kamailio-style `.cfg` parses to (and the engine compiles).
//!
//! One pass checks and lowers together and collects every error. Values:
//! - locals and extra fn parameters are AVPs (`$avp(l__<fn>__<x>)`), so
//!   they live as long as the transaction (they survive `await`);
//! - true/false are 1/-1 in variables; conditions use calls and
//!   comparisons directly;
//! - a call that handles the message (an `Action`) ends the route
//!   (`exit` after it); a failed one answers with `sl_reply_error()`.

#![allow(clippy::too_many_arguments, reason = "lowering threads the same context (function, spans, output) through every step")]

use crate::ast::{self, BinOp, Expr, ExprKind, Pat, Span, Stmt, StmtKind, StrPart, UnOp};
use crate::msg::{self, FieldTy};
use sip_core::schema::{Unit, suggest};
use sip_core::sig::{ArgTy, FnSig, Ret, ctx};
use sip_script as S;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
mod blocks;
mod calls;
mod declare;
mod exprs;
mod matching;

#[derive(Clone, Debug, PartialEq)]
pub struct Diag {
    pub file: String,
    pub span: Span,
    pub msg: String,
}

/// A `[feature]` value (`import { features } from config`).
#[derive(Clone, Debug, PartialEq)]
pub enum Feature {
    Bool(bool),
    Int(i64),
    Str(String),
}

/// What the compiler knows about the outside world.
#[derive(Default)]
pub struct Env {
    /// Namespace (`txn`, `location`, `log`…) → `.fsr` name → signature.
    pub namespaces: BTreeMap<String, BTreeMap<String, FnSig>>,
    pub features: BTreeMap<String, Feature>,
    /// Flag numbers ferrosip.toml parameters already use.
    pub used_flags: BTreeSet<u32>,
    /// Compile `test` blocks too (`ferrosip test`); else they're skipped.
    pub tests: bool,
    /// (namespace, `.fsr` name) → the module the function belongs to (a
    /// call loads it: `ims_registrar_scscf.save()`, not registrar's).
    pub modules: BTreeMap<(String, String), String>,
    /// Tables ferrosip.toml already declares (htable specs): a `shared
    /// table` of that name types it instead of declaring it again.
    pub toml_tables: BTreeSet<String>,
}

impl Env {
    /// Group signatures by namespace (`default_ns`: the module's ferrosip
    /// name, unless the signature names another).
    /// `add`, remembering the module of each function.
    pub fn add_from(&mut self, module: &str, default_ns: &str, sigs: impl IntoIterator<Item = FnSig>) {
        for s in sigs {
            if s.fsr.is_empty() {
                continue;
            }
            let ns = s.ns.unwrap_or(default_ns).to_string();
            self.modules.entry((ns.clone(), s.fsr.to_string())).or_insert_with(|| module.to_string());
            self.namespaces.entry(ns).or_default().entry(s.fsr.to_string()).or_insert(s);
        }
    }

    pub fn add(&mut self, default_ns: &str, sigs: impl IntoIterator<Item = FnSig>) {
        for s in sigs {
            if s.fsr.is_empty() {
                continue;
            }
            let ns = s.ns.unwrap_or(default_ns).to_string();
            self.namespaces.entry(ns).or_default().entry(s.fsr.to_string()).or_insert(s);
        }
    }
}

pub struct Output {
    pub ast: S::Ast,
    /// Flag name → number.
    pub flags: BTreeMap<String, u32>,
    /// Branch flag name → number (`branch flag`).
    pub branch_flags: BTreeMap<String, u32>,
    /// `test` blocks (with `Env::tests`), in source order.
    pub tests: Vec<TestDef>,
}

/// A `test "name" { … }`: its route, and the functions it mocks.
#[derive(Clone, Debug)]
pub struct TestDef {
    pub name: String,
    pub route: String,
    /// `file:line` of the test.
    pub at: String,
    /// (function, what it returns): `location.lookup = false`.
    pub mocks: Vec<(String, i64)>,
}

/// One parsed source file and its namespace (`""` for the entry).
pub struct Source {
    pub name: String,
    pub ns: String,
    pub text: String,
    pub file: ast::File,
}

#[derive(Clone, Debug, PartialEq)]
enum Ty {
    Int,
    Str,
    Bool,
    Duration,
    Method,
    Transport,
    Request,
    Reply,
    /// An `await` result: `Final(r)` / `Timeout`.
    Result,
    /// `r` in `Final(r)`: the transaction's final reply.
    Final,
    /// Event parameters: `d: Dialog`, `req: HttpRequest`, `e: Destination`,
    /// `e: Source`.
    Dialog,
    Http,
    Dest,
    Source,
    /// `req: DiameterRequest` (`on diameter.request`), `ans:
    /// DiameterAnswer` (`on diameter.response`).
    DiamReq,
    DiamAns,
    /// An awaited call's result (`let r = await http.get(url)`).
    Record(&'static sip_core::sig::AwaitTy),
    Action,
    Void,
    Flag,
    /// A `branch flag` (setbflag …).
    BranchFlag,
    /// A Kamailio value (`pv("$avp(x)")`, `kamailio.call(…)`): Str or Int
    /// at run time, checked by nobody (the escape hatch).
    Any,
    /// Already reported.
    Error,
}

impl Ty {
    fn name(&self) -> String {
        match self {
            Ty::Int => "Int".into(),
            Ty::Str => "Str".into(),
            Ty::Bool => "Bool".into(),
            Ty::Duration => "Duration".into(),
            Ty::Method => "Method".into(),
            Ty::Transport => "Transport".into(),
            Ty::Request => "Request".into(),
            Ty::Reply => "Reply".into(),
            Ty::Result => "Result".into(),
            Ty::Final => "Reply".into(),
            Ty::Dialog => "Dialog".into(),
            Ty::Http => "HttpRequest".into(),
            Ty::Dest => "Destination".into(),
            Ty::Source => "Source".into(),
            Ty::DiamReq => "DiameterRequest".into(),
            Ty::DiamAns => "DiameterAnswer".into(),
            Ty::Record(a) => a.name.into(),
            Ty::Action => "Action".into(),
            Ty::Void => "nothing".into(),
            Ty::Flag => "Flag".into(),
            Ty::BranchFlag => "branch Flag".into(),
            Ty::Any => "a Kamailio value".into(),
            Ty::Error => "?".into(),
        }
    }
}

/// A lowered value.
#[derive(Clone)]
struct V {
    e: S::Expr,
    ty: Ty,
}

impl V {
    fn err() -> V {
        V { e: S::Expr::Int(0), ty: Ty::Error }
    }
}

/// A user function (or route) and what lowering needs about it.
struct UserFn {
    route: String,
    params: Vec<(String, Ty)>,
    ret: Ty,
    /// `ctx` bits it can run in (from the call graph).
    ctx: u8,
    is_main: bool,
    /// Its first parameter is the request (else it's a helper that
    /// doesn't touch one: event handlers can call it).
    has_msg: bool,
}

struct Local {
    avp: String,
    ty: Ty,
}

struct Fx<'a> {
    src: &'a Source,
    /// The user-function key (`ns::name`) being lowered.
    key: String,
    ctx: u8,
    /// The message parameter's name and type.
    msg_name: String,
    msg_ty: Ty,
    locals: HashMap<String, Local>,
    after_await: bool,
    /// Block nesting (1 = the function's own body).
    depth: usize,
    /// The handler's event (`dialog.ended`…), `""` in routes.
    event: &'static str,
}

pub struct Compiler<'e> {
    env: &'e Env,
    diags: Vec<Diag>,
    fns: BTreeMap<String, UserFn>,
    flags: BTreeMap<String, u32>,
    branch_flags: BTreeMap<String, u32>,
    temps: usize,
    /// Namespaces brought in with `import a, b`.
    imported: BTreeSet<String>,
    /// `import { features } from config` names.
    config_names: BTreeSet<String>,
    /// `shared table` name → value type (Bool, Int, Str, Counter).
    tables: BTreeMap<String, TableVal>,
    /// `dialog var` name → type.
    dlg_vars: BTreeMap<String, Ty>,
    /// Modules and parameters the routing needs (timers, tables).
    modules: Vec<String>,
    modparams: Vec<S::ModParam>,
    timers: usize,
    tests: Vec<TestDef>,
    /// The call being lowered is the operand of an `await`.
    awaiting: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum TableVal {
    Bool,
    Int,
    Str,
    Counter,
}

impl TableVal {
    fn ty(self) -> Ty {
        match self {
            TableVal::Bool => Ty::Bool,
            TableVal::Int | TableVal::Counter => Ty::Int,
            TableVal::Str => Ty::Str,
        }
    }
}

/// An event a handler can be written for.
struct Event {
    /// `.fsr` name (`on dialog.ended`).
    name: &'static str,
    /// The event route it lowers to (`""`: `reply_route` / a timer route).
    route: &'static str,
    /// The parameter's type name (`""`: none).
    param: &'static str,
    /// The module that raises it (loaded with the routing).
    module: &'static str,
}

/// A Kamailio route kind written as `on kamailio.<kind>(…, name: "X")`.
#[derive(Clone, Copy)]
struct KRoute {
    event: &'static str,
    ctx: u8,
    /// The message parameter's type (`""`: none).
    param: &'static str,
}

const KROUTES: &[KRoute] = &[
    KRoute { event: "kamailio.failure_route", ctx: ctx::FAILURE, param: "Request" },
    KRoute { event: "kamailio.branch_route", ctx: ctx::BRANCH, param: "Request" },
    KRoute { event: "kamailio.onreply_route", ctx: ctx::REPLY, param: "Reply" },
    KRoute { event: "kamailio.event_route", ctx: ctx::EVENT, param: "" },
];

fn kamailio_route(event: &str) -> Option<KRoute> {
    KROUTES.iter().find(|k| k.event == event).copied()
}

const EVENTS: &[Event] = &[
    Event { name: "reply", route: "", param: "Reply", module: "" },
    Event { name: "dialog.started", route: "dialog:start", param: "Dialog", module: "dialog" },
    Event { name: "dialog.ended", route: "dialog:end", param: "Dialog", module: "dialog" },
    Event { name: "dialog.failed", route: "dialog:failed", param: "Dialog", module: "dialog" },
    Event { name: "http", route: "xhttp:request", param: "HttpRequest", module: "xhttp" },
    Event { name: "timer", route: "", param: "", module: "rtimer" },
    Event { name: "balancer.up", route: "dispatcher:dst-up", param: "Destination", module: "dispatcher" },
    Event { name: "balancer.down", route: "dispatcher:dst-down", param: "Destination", module: "dispatcher" },
    Event { name: "keepalive.up", route: "keepalive:dst-up", param: "Destination", module: "keepalive" },
    Event { name: "keepalive.down", route: "keepalive:dst-down", param: "Destination", module: "keepalive" },
    Event { name: "limits.blocked", route: "pike:blocked", param: "Source", module: "pike" },
    Event { name: "diameter.request", route: "diameter:request", param: "DiameterRequest", module: "ims_diameter_server" },
    Event { name: "diameter.response", route: "diameter:response", param: "DiameterAnswer", module: "ims_diameter_server" },
];

/// Fields of the event parameters: (type, field, pseudo-variable, type).
const EVENT_FIELDS: &[(&str, &str, &str, FieldTy)] = &[
    ("Dialog", "call_id", "$dlg(callid)", FieldTy::Str),
    ("Dialog", "from_uri", "$dlg(from_uri)", FieldTy::Str),
    ("Dialog", "to_uri", "$dlg(to_uri)", FieldTy::Str),
    ("Dialog", "from_tag", "$dlg(from_tag)", FieldTy::Str),
    ("Dialog", "to_tag", "$dlg(to_tag)", FieldTy::Str),
    ("Dialog", "state", "$dlg(state)", FieldTy::Int),
    ("Dialog", "started_at", "$dlg(start_ts)", FieldTy::Int),
    ("Dialog", "timeout", "$dlg(timeout)", FieldTy::Int),
    ("Dialog", "duration", "$dlg(duration)", FieldTy::Int),
    ("Dialog", "end_reason", "$dlg(end_reason)", FieldTy::Str),
    ("Dialog", "code", "$rs", FieldTy::Int),
    ("HttpRequest", "method", "$hm", FieldTy::Str),
    ("HttpRequest", "url", "$hu", FieldTy::Str),
    ("HttpRequest", "path", "$hp", FieldTy::Str),
    ("HttpRequest", "query", "$hq", FieldTy::Str),
    ("HttpRequest", "body", "$rb", FieldTy::Str),
    ("Destination", "uri", "$ru", FieldTy::Str),
    ("Source", "ip", "$si", FieldTy::Str),
    ("Source", "port", "$sp", FieldTy::Int),
    ("DiameterRequest", "command", "$diameter_command", FieldTy::Int),
    ("DiameterRequest", "application", "$diameter_application", FieldTy::Int),
    ("DiameterRequest", "avps", "$diameter_request", FieldTy::Str),
    ("DiameterRequest", "answer_avps", "$diameter_response", FieldTy::Str),
    ("DiameterAnswer", "avps", "$diameter_response", FieldTy::Str),
];

fn line_of(src: &Source, span: Span) -> usize {
    crate::lexer::line_col(&src.text, span.start).0
}

/// A duration (ms, or s) as a script integer. Durations saturate when
/// lexed (`99999999999d`); they stay at the top instead of wrapping negative.
fn clamp_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn key(ns: &str, name: &str) -> String {
    if ns.is_empty() { name.to_string() } else { format!("{ns}::{name}") }
}

fn s_str(s: &str) -> S::Expr {
    S::Expr::Str(s.replace('$', "$$"))
}

fn not(e: S::Expr) -> S::Expr {
    match const_bool(&e) {
        Some(b) => truth(!b),
        None => S::Expr::Not(Box::new(e)),
    }
}

/// A constant condition (`1 == 1` / `1 == 0`).
fn truth(b: bool) -> S::Expr {
    bin(S::BinOp::Eq, S::Expr::Int(1), S::Expr::Int(i64::from(b)))
}

fn const_bool(e: &S::Expr) -> Option<bool> {
    match e {
        S::Expr::Bin(S::BinOp::Eq, a, b) => match (a.as_ref(), b.as_ref()) {
            (S::Expr::Int(1), S::Expr::Int(x)) => Some(*x == 1),
            _ => None,
        },
        _ => None,
    }
}

/// `a && b` / `a || b`, folding constants (`features.x`).
fn logic(op: S::BinOp, a: S::Expr, b: S::Expr) -> S::Expr {
    match (op, const_bool(&a), const_bool(&b)) {
        (S::BinOp::And, Some(false), _) | (S::BinOp::And, _, Some(false)) => truth(false),
        (S::BinOp::Or, Some(true), _) | (S::BinOp::Or, _, Some(true)) => truth(true),
        (_, Some(_), _) => b,
        (_, _, Some(_)) => a,
        _ => bin(op, a, b),
    }
}

fn bin(op: S::BinOp, a: S::Expr, b: S::Expr) -> S::Expr {
    S::Expr::Bin(op, Box::new(a), Box::new(b))
}

fn call(name: &str, args: Vec<S::RawArg>, line: usize) -> S::Expr {
    S::Expr::Call { name: name.to_string(), args, line }
}

fn sop(op: BinOp) -> Option<S::BinOp> {
    Some(match op {
        BinOp::Or => S::BinOp::Or,
        BinOp::And => S::BinOp::And,
        BinOp::Eq => S::BinOp::Eq,
        BinOp::Ne => S::BinOp::Ne,
        BinOp::Lt => S::BinOp::Lt,
        BinOp::Le => S::BinOp::Le,
        BinOp::Gt => S::BinOp::Gt,
        BinOp::Ge => S::BinOp::Ge,
        BinOp::Match => S::BinOp::Match,
        BinOp::Add => S::BinOp::Add,
        BinOp::Sub => S::BinOp::Sub,
        BinOp::Mul => S::BinOp::Mul,
        BinOp::Div => S::BinOp::Div,
        BinOp::Mod => S::BinOp::Mod,
        BinOp::In => return None,
    })
}

impl<'e> Compiler<'e> {
    pub fn new(env: &'e Env) -> Self {
        Compiler {
            env,
            diags: Vec::new(),
            fns: BTreeMap::new(),
            flags: BTreeMap::new(),
            branch_flags: BTreeMap::new(),
            temps: 0,
            imported: BTreeSet::new(),
            config_names: BTreeSet::new(),
            tables: BTreeMap::new(),
            dlg_vars: BTreeMap::new(),
            modules: Vec::new(),
            modparams: Vec::new(),
            timers: 0,
            tests: Vec::new(),
            awaiting: false,
        }
    }

    fn err(&mut self, src: &Source, span: Span, msg: impl Into<String>) {
        self.diags.push(Diag { file: src.name.clone(), span, msg: msg.into() });
    }

    fn temp(&mut self) -> String {
        self.temps = self.temps.saturating_add(1);
        format!("$avp(t__{})", self.temps)
    }

    /// Compile every source (the entry first) into one route tree.
    pub fn compile(mut self, sources: &[Source]) -> Result<Output, Vec<Diag>> {
        self.declare(sources);
        self.contexts(sources);
        let mut out = S::Ast::default();
        // Event route → its handlers' code, in source order.
        let mut events: Vec<(String, Vec<S::Stmt>)> = Vec::new();
        for src in sources {
            for item in &src.file.items {
                match &item.kind {
                    ast::ItemKind::Route(f) | ast::ItemKind::Fn(f) => {
                        let k = key(&src.ns, &f.name.text);
                        let Some(uf) = self.fns.get(&k) else { continue };
                        let (route, is_main, ctx) = (uf.route.clone(), uf.is_main, uf.ctx);
                        let mut fx = Self::fx(src, &k, uf, f, ctx);
                        let body = self.block(&mut fx, &f.body.stmts);
                        if is_main {
                            out.request_route = body;
                        } else {
                            out.routes.push((route, body));
                        }
                    }
                    ast::ItemKind::On(on) => self.handler(src, on, &mut out, &mut events),
                    ast::ItemKind::Test(name, body) if self.env.tests => self.test(src, name, body, item.span, &mut out),
                    _ => {}
                }
            }
        }
        for (route, mut body) in events {
            if route == "xhttp:request" {
                // No handler matched (or none replied).
                body.push(S::Stmt::Expr(call(
                    "xhttp_reply",
                    vec![S::RawArg::Int(404), S::RawArg::Str("Not Found".into()), S::RawArg::Str("text/plain".into()), S::RawArg::Str(String::new())],
                    0,
                )));
            }
            out.event_routes.push((route, body));
        }
        out.modules = std::mem::take(&mut self.modules);
        out.modparams = std::mem::take(&mut self.modparams);
        if !self.fns.values().any(|f| f.is_main)
            && let Some(src) = sources.first()
        {
            self.err(src, Span::default(), "no `route main(msg: Request)`: it is where requests start");
        }
        if self.diags.is_empty() { Ok(Output { ast: out, flags: self.flags, branch_flags: self.branch_flags, tests: self.tests }) } else { Err(self.diags) }
    }

    /// `test "name" { … }` → `route[test__N]`, run by `ferrosip test`.
    fn test(&mut self, src: &Source, name: &str, body: &ast::Block, span: Span, out: &mut S::Ast) {
        let route = format!("test__{}", self.tests.len().saturating_add(1));
        let mut fx = Fx {
            src,
            key: format!("test {name}"),
            ctx: ctx::EVENT,
            msg_name: String::new(),
            msg_ty: Ty::Void,
            locals: HashMap::new(),
            after_await: false,
            depth: 0,
            event: "test",
        };
        self.tests.push(TestDef { name: name.to_string(), route: route.clone(), at: format!("{}:{}", src.name, line_of(src, span)), mocks: Vec::new() });
        let code = self.block(&mut fx, &body.stmts);
        out.routes.push((route, code));
    }

    /// The test builtins: send, answer, wait, assert and the outcome.
    fn test_builtin(&mut self, fx: &mut Fx, name: &str, args: &[ast::CallArg], span: Span, line: usize, out: &mut Vec<S::Stmt>) -> Option<V> {
        let mut pos = Vec::new();
        let mut named: Vec<(&str, &Expr)> = Vec::new();
        for a in args {
            match &a.name {
                Some(n) => named.push((n.text.as_str(), &a.value)),
                None => pos.push(&a.value),
            }
        }
        let usage = |this: &mut Self, u: &str| {
            this.err(fx.src, span, u.to_string());
            Some(V::err())
        };
        let pv = |p: String| S::Expr::Pv(p, line);
        Some(match name {
            "send" => {
                let ([text], true) = (pos.as_slice(), named.iter().all(|(n, _)| *n == "from")) else {
                    return usage(self, "send(\"\"\"<SIP message>\"\"\"[, from: \"ip:port\"])");
                };
                let t = self.expr(fx, text, out);
                let t = self.raw(fx, t, line, out);
                let from = match named.first() {
                    Some((_, e)) => {
                        let v = self.expr(fx, e, out);
                        self.raw(fx, v, line, out)
                    }
                    None => S::RawArg::Str("127.0.0.1:5060".into()),
                };
                out.push(S::Stmt::Expr(call("fsr_test_send", vec![t, from], line)));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
            "answer" => {
                let (Some(code), true) = (pos.first(), pos.len() <= 2 && named.is_empty()) else {
                    return usage(self, "answer(code[, reason])");
                };
                let c = self.expr(fx, code, out);
                let reason = match (pos.get(1), &c.e) {
                    (Some(r), _) => {
                        let v = self.expr(fx, r, out);
                        self.raw(fx, v, line, out)
                    }
                    (None, S::Expr::Int(n)) => S::RawArg::Str(msg::reason(*n).into()),
                    (None, _) => S::RawArg::Str("Reply".into()),
                };
                let c = self.raw(fx, c, line, out);
                out.push(S::Stmt::Expr(call("fsr_test_answer", vec![c, reason], line)));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
            "wait" => {
                let [d] = pos.as_slice() else { return usage(self, "wait(duration)") };
                let v = self.expr(fx, d, out);
                if !matches!(v.ty, Ty::Duration | Ty::Error) {
                    self.err(fx.src, d.span, "wait(2s): a duration");
                }
                let v = self.raw(fx, v, line, out);
                out.push(S::Stmt::Expr(call("fsr_test_wait", vec![v], line)));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
            "assert" => {
                let [c] = pos.as_slice() else { return usage(self, "assert(condition)") };
                let v = self.cond(fx, c, out);
                let t = self.temp();
                self.store(&t, V { e: v, ty: Ty::Bool }, line, out);
                let what = format!("{}:{}: assert({})", fx.src.name, line, crate::fmt::expr(c)).replace('$', "$$");
                // For a comparison, also what the left side was.
                let actual = match &c.kind {
                    ExprKind::Binary(op, a, _) if !matches!(op, BinOp::And | BinOp::Or) => {
                        let v = self.expr(fx, a, out);
                        match self.raw(fx, v, line, out) {
                            S::RawArg::Pv(p) => format!(": {} is \"{p}\"", crate::fmt::expr(a).replace('$', "$$")),
                            _ => String::new(),
                        }
                    }
                    _ => String::new(),
                };
                out.push(S::Stmt::Expr(call("fsr_test_assert", vec![S::RawArg::Pv(t), S::RawArg::Str(what + &actual)], line)));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
            "reply_code" | "relays" if pos.is_empty() => V { e: pv(format!("$fsrtest({})", if name == "relays" { "relays" } else { "code" })), ty: Ty::Int },
            "reply_reason" if pos.is_empty() => V { e: pv("$fsrtest(reason)".into()), ty: Ty::Str },
            "relay_uri" | "relay_dest" => {
                let n = match pos.as_slice() {
                    [] => 0,
                    [e] => match e.kind {
                        ExprKind::Int(n) if n >= 1 => n,
                        _ => return usage(self, &format!("{name}(n): n is a number from 1 (or none: the last)")),
                    },
                    _ => return usage(self, &format!("{name}([n])")),
                };
                V { e: pv(format!("$fsrtest({}.{n})", if name == "relay_uri" { "uri" } else { "dest" })), ty: Ty::Str }
            }
            "calls" => {
                let [e] = pos.as_slice() else { return usage(self, "calls(module.function)") };
                match self.sig_of(e) {
                    Some(f) => V { e: pv(format!("$fsrtest(calls.{f})")), ty: Ty::Int },
                    None => return usage(self, "calls(module.function): a module function"),
                }
            }
            _ => return None,
        })
    }

    /// `ns.name` → the function it lowers to.
    fn sig_of(&self, e: &Expr) -> Option<String> {
        let ExprKind::Field(b, n) = &e.kind else { return None };
        let ExprKind::Ident(ns) = &b.kind else { return None };
        self.env.namespaces.get(ns)?.get(&n.text).map(|s| s.name.to_string())
    }

    fn need_module(&mut self, m: &str) {
        if !m.is_empty() && !self.modules.iter().any(|x| x == m) {
            self.modules.push(m.to_string());
        }
    }

    fn modparam(&mut self, module: &str, name: &str, value: String, line: usize) {
        self.modparams.push(S::ModParam { module: module.into(), name: name.into(), value: S::RawArg::Str(value), line });
    }

    fn ty_of(&mut self, src: &Source, t: &ast::TypeRef) -> Ty {
        match t.name.text.as_str() {
            "Request" => Ty::Request,
            "Reply" => Ty::Reply,
            "Int" => Ty::Int,
            "Str" | "String" => Ty::Str,
            "Bool" => Ty::Bool,
            "Duration" => Ty::Duration,
            "Action" => Ty::Action,
            "Method" => Ty::Method,
            other => {
                self.err(
                    src,
                    t.name.span,
                    format!("unknown type {other:?}{}", suggest(other, ["Request", "Reply", "Int", "Str", "Bool", "Duration", "Action", "Method"])),
                );
                Ty::Error
            }
        }
    }

    /// A message or branch flag of this name exists.
    fn flag_declared(&self, n: &str) -> bool {
        self.flags.contains_key(n) || self.branch_flags.contains_key(n)
    }

    fn fx<'s>(src: &'s Source, k: &str, uf: &UserFn, f: &ast::Func, ctx: u8) -> Fx<'s> {
        let mut locals = HashMap::new();
        for (name, ty) in uf.params.iter().skip(usize::from(uf.has_msg)) {
            locals.insert(name.clone(), Local { avp: format!("$avp(p__{}__{})", uf.route, name), ty: ty.clone() });
        }
        let (msg_name, msg_ty) = match f.params.first() {
            Some(p) if uf.has_msg => (p.name.text.clone(), Ty::Request),
            _ => (String::new(), Ty::Void),
        };
        Fx { src, key: k.into(), ctx: if ctx == 0 { ctx::REQUEST } else { ctx }, msg_name, msg_ty, locals, after_await: false, depth: 0, event: "" }
    }

    // ------------------------------------------------------------ blocks

    // ------------------------------------------------------------- match

    // ------------------------------------------------------- expressions

    // ------------------------------------------------------------- calls
}

/// Reason phrases for `req.reply(code)`.
fn http_reason(code: i64) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Reply",
    }
}

fn fx_ns(fx: &Fx) -> String {
    fx.key.rsplit_once("::").map_or(String::new(), |(ns, _)| ns.to_string())
}

fn field_ty(t: FieldTy) -> Ty {
    match t {
        FieldTy::Str => Ty::Str,
        FieldTy::Int => Ty::Int,
        FieldTy::Method => Ty::Method,
        FieldTy::Transport => Ty::Transport,
    }
}

fn comparable(a: &Ty, b: &Ty) -> bool {
    matches!(
        (a, b),
        (Ty::Error, _)
            | (_, Ty::Error)
            | (Ty::Any, Ty::Any | Ty::Int | Ty::Str | Ty::Bool | Ty::Method | Ty::Transport)
            | (Ty::Int | Ty::Str | Ty::Bool | Ty::Method | Ty::Transport, Ty::Any)
            | (Ty::Int, Ty::Int)
            | (Ty::Str | Ty::Method, Ty::Str | Ty::Method)
            | (Ty::Bool, Ty::Bool)
            | (Ty::Duration, Ty::Duration)
            | (Ty::Transport, Ty::Transport)
    )
}

/// `msg.a.b` → `"a.b"` when rooted at the message.
fn field_path(e: &Expr, msg: &str) -> Option<String> {
    match &e.kind {
        ExprKind::Field(base, n) => match &base.kind {
            ExprKind::Ident(b) if b == msg => Some(n.text.clone()),
            _ => field_path(base, msg).map(|p| format!("{p}.{}", n.text)),
        },
        _ => None,
    }
}

fn is_field(e: &Expr, msg: &str, path: &str) -> bool {
    field_path(e, msg).as_deref() == Some(path)
}

/// Does this statement leave the route (for `guard … else`)?
fn ends_route(s: &Stmt) -> bool {
    match &s.kind {
        StmtKind::Return(_) | StmtKind::Drop | StmtKind::Exit => true,
        // An Action call (reply(…), a typed Action function, a user fn):
        // checked properly when lowered; accept calls here.
        StmtKind::Expr(e) => matches!(e.kind, ExprKind::Call(..)),
        _ => false,
    }
}

/// Where a call is relative to `await`s in its function.
const BEFORE: u8 = 0;
/// After an `await` in an enclosing or earlier nested block (or in a loop
/// it may come back to): perhaps after the final.
const MAYBE: u8 = 1;
/// After an `await` in the same straight-line code: after the final.
const AFTER: u8 = 2;

/// Does this code contain an `await` (anywhere inside)?
fn has_await(stmts: &[Stmt]) -> bool {
    let mut st = BEFORE;
    calls_in(stmts, "", &mut st, &mut |_, _| {});
    st != BEFORE
}

/// Every user-function call in `stmts` (`ns`: the file's namespace), and
/// where it is relative to `await` (BEFORE, MAYBE, AFTER).
fn calls_in(stmts: &[Stmt], ns: &str, after: &mut u8, f: &mut dyn FnMut(String, u8)) {
    fn expr(e: &Expr, ns: &str, after: &mut u8, f: &mut dyn FnMut(String, u8)) {
        match &e.kind {
            ExprKind::Call(callee, args) => {
                match &callee.kind {
                    ExprKind::Ident(n) => f(key(ns, n), *after),
                    ExprKind::Field(b, n) => {
                        if let ExprKind::Ident(file_ns) = &b.kind {
                            f(key(file_ns, &n.text), *after);
                        }
                    }
                    _ => {}
                }
                for a in args {
                    expr(&a.value, ns, after, f);
                }
            }
            ExprKind::Await(x) => {
                expr(x, ns, after, f);
                *after = AFTER;
            }
            ExprKind::Field(x, _) | ExprKind::Unary(_, x) | ExprKind::Paren(x) => expr(x, ns, after, f),
            ExprKind::Index(a, b) | ExprKind::Binary(_, a, b) | ExprKind::Range(a, b) => {
                expr(a, ns, after, f);
                expr(b, ns, after, f);
            }
            ExprKind::List(items) => items.iter().for_each(|x| expr(x, ns, after, f)),
            ExprKind::Str(parts) => parts.iter().for_each(|p| {
                if let StrPart::Expr(x) = p {
                    expr(x, ns, after, f);
                }
            }),
            _ => {}
        }
    }
    // A nested block: an `await` in it makes what follows only "maybe".
    fn nested(stmts: &[Stmt], start: u8, ns: &str, after: &mut u8, f: &mut dyn FnMut(String, u8)) {
        let mut inner = start;
        calls_in(stmts, ns, &mut inner, f);
        if inner > *after {
            *after = MAYBE.max(*after);
        }
    }
    for s in stmts {
        match &s.kind {
            StmtKind::Let { value, otherwise, .. } => {
                expr(value, ns, after, f);
                if let Some(o) = otherwise {
                    nested(std::slice::from_ref(o.as_ref()), *after, ns, after, f);
                }
            }
            StmtKind::Assign(a, b) => {
                expr(a, ns, after, f);
                expr(b, ns, after, f);
            }
            StmtKind::If(c, t, e) => {
                expr(c, ns, after, f);
                let at = *after;
                nested(&t.stmts, at, ns, after, f);
                match e {
                    Some(ast::Else::Block(b)) => nested(&b.stmts, at, ns, after, f),
                    Some(ast::Else::If(s)) => nested(std::slice::from_ref(s.as_ref()), at, ns, after, f),
                    None => {}
                }
            }
            StmtKind::While(c, b) | StmtKind::For(_, c, b) => {
                // A loop with an `await` comes back to its start after one.
                let start = if has_await(&b.stmts) { MAYBE.max(*after) } else { *after };
                expr(c, ns, &mut start.clone(), f);
                nested(&b.stmts, start, ns, after, f);
            }
            StmtKind::Guard(c, s) => {
                expr(c, ns, after, f);
                nested(std::slice::from_ref(s.as_ref()), *after, ns, after, f);
            }
            StmtKind::Match(subject, arms) => {
                expr(subject, ns, after, f);
                let at = *after;
                for a in arms {
                    if let Some(g) = &a.guard {
                        expr(g, ns, &mut at.clone(), f);
                    }
                    match &a.body {
                        ast::ArmBody::Block(b) => nested(&b.stmts, at, ns, after, f),
                        ast::ArmBody::Stmt(s) => nested(std::slice::from_ref(s.as_ref()), at, ns, after, f),
                    }
                }
            }
            StmtKind::Return(Some(e)) | StmtKind::Expr(e) => expr(e, ns, after, f),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
