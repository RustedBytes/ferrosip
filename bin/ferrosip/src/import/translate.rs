//! The translator: Kamailio statements and expressions → FSR, typed where that stays exact.

use super::*;

impl Tr {
    pub(super) fn new(ast: &Ast, consts: &[(String, String)]) -> Self {
        // Typed signatures by Kamailio name, for the modules the config loads.
        let mut by_name: BTreeMap<&'static str, Vec<Typed>> = BTreeMap::new();
        for m in crate::all_modules() {
            let loaded = ast.modules.iter().any(|x| x == m);
            for s in crate::module_by_name(m).and_then(|x| x.functions()).unwrap_or_default() {
                // A core function (`force_rport`: no module provides it) is always there.
                if s.fsr.is_empty() || !(loaded || crate::providers("fn", s.name).is_empty()) {
                    continue;
                }
                let ns = s.ns.unwrap_or(crate::fsr_namespace(m)).to_string();
                by_name.entry(s.name).or_default().push(Typed { ns, fsr: s.fsr, sig: s });
            }
        }
        // Routes: names, who calls them, in which contexts.
        let strings = strings_of(ast);
        let mut used_names: BTreeSet<String> = RESERVED.iter().map(std::string::ToString::to_string).collect();
        used_names.extend(by_name.values().flatten().map(|t| t.ns.clone()));
        let mut routes = BTreeMap::new();
        for (name, _) in &ast.routes {
            let keep = strings.contains(name) && is_ident(name) && !used_names.contains(name);
            let mut fsr = if keep { name.clone() } else { snake(name) };
            while used_names.contains(&fsr) {
                fsr.push_str("_route");
            }
            used_names.insert(fsr.clone());
            // Called by name (a module, a timer): any context.
            let ctx = if strings.contains(name) { ctx::ANY } else { 0 };
            routes.insert(name.clone(), RouteInfo { fsr, has_msg: true, ctx, bool_ret: false });
        }
        // Propagate contexts and the message through the call graph.
        let bodies: Vec<(Option<String>, Kind, &Vec<Stmt>)> = std::iter::once((None, Kind::Main, &ast.request_route))
            .chain(ast.routes.iter().map(|(n, b)| (Some(n.clone()), Kind::Sub, b)))
            .chain(ast.failure_routes.iter().map(|(_, b)| (None, Kind::Failure, b)))
            .chain(ast.branch_routes.iter().map(|(_, b)| (None, Kind::Branch, b)))
            .chain(ast.onreply_routes.iter().map(|(_, b)| (None, Kind::OnReply, b)))
            .chain(ast.event_routes.iter().map(|(_, b)| (None, Kind::Event, b)))
            .chain(ast.reply_route.iter().map(|b| (None, Kind::Reply, b)))
            .collect();
        let mut edges = Vec::new();
        for (from, kind, body) in &bodies {
            let mut calls = Vec::new();
            route_calls(body, &mut calls);
            for (to, value) in calls {
                if let Some(r) = routes.get_mut(&to) {
                    r.bool_ret |= value;
                }
                edges.push((from.clone(), *kind, to));
            }
        }
        loop {
            let mut changed = false;
            for (from, kind, to) in &edges {
                let (c, m) = match from {
                    Some(f) => routes.get(f).map_or((0, true), |r| (r.ctx, r.has_msg)),
                    None => kind_ctx(*kind),
                };
                if let Some(r) = routes.get_mut(to) {
                    let (nc, nm) = (r.ctx | c, r.has_msg && m);
                    if nc != r.ctx || nm != r.has_msg {
                        r.ctx = nc;
                        r.has_msg = nm;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for r in routes.values_mut() {
            if r.ctx == 0 {
                r.ctx = ctx::REQUEST;
            }
        }
        let txn_at = TxnFlow::run(ast);
        used_names.extend(routes.values().map(|r| r.fsr.clone()));
        let await_relay = AwaitRelay::plan(ast, &routes, &used_names);
        Tr {
            routes,
            by_name,
            imports: BTreeSet::new(),
            notes: Vec::new(),
            switches: 0,
            txn_at,
            typed: 0,
            raw: 0,
            consts: consts.to_vec(),
            flags: BTreeMap::new(),
            bflags: BTreeMap::new(),
            await_relay,
        }
    }

    pub(super) fn pv(&mut self, p: &str) -> (String, u8) {
        self.raw = self.raw.saturating_add(1);
        (format!("pv(\"{}\")", esc(p)), P_ATOM)
    }

    /// A pseudo-variable read: typed where it means the same.
    pub(super) fn read_pv(&mut self, p: &str, sc: Scope) -> (String, u8) {
        if let Some((path, _)) = code_pv(p, sc) {
            self.typed = self.typed.saturating_add(1);
            return (path.into(), P_ATOM);
        }
        // On a reply (`msg: Reply`), the fields a reply has.
        if sc.has_msg
            && let Some((_, path, _)) = FIELDS.iter().find(|(k, ..)| *k == p)
            && (sc.request || fsr::msg::field(path).is_some_and(|f| f.reply))
        {
            self.typed = self.typed.saturating_add(1);
            return (format!("msg.{path}"), P_ATOM);
        }
        // `$hdr(Event)` → `msg.headers["Event"]`, which reads `$hdr(Event)`.
        if sc.has_msg
            && let Some(h) = p.strip_prefix("$hdr(").and_then(|x| x.strip_suffix(')'))
            && !h.is_empty()
            && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            self.typed = self.typed.saturating_add(1);
            return (format!("msg.headers[\"{h}\"]"), P_ATOM);
        }
        self.pv(p)
    }

    /// A variable inside a template string: an Int field reads the same
    /// there (`{msg.src.port}` is `$sp`), where it isn't in a comparison.
    pub(super) fn text_pv(&mut self, p: &str, sc: Scope) -> String {
        if sc.has_msg
            && let Some(f) = fsr::msg::FIELDS.iter().find(|f| f.pv == p)
            && f.ty == fsr::msg::FieldTy::Int
            && f.path != "code"
            && (if sc.request { f.request } else { f.reply })
        {
            self.typed = self.typed.saturating_add(1);
            return format!("msg.{}", f.path);
        }
        self.read_pv(p, sc).0
    }

    /// `t_check_status("486|408|3[0-9][0-9]")` as `txn.code` comparisons
    /// (`code_pattern`); `None` for any other pattern (it stays
    /// `txn.status_is`).
    pub(super) fn status_test(&mut self, args: &[RawArg], sc: Scope) -> Option<(String, u8)> {
        let [RawArg::Str(pat)] = args else { return None };
        let (var, _) = code_pv("$T_reply_code", sc)?;
        let t = code_pattern(pat, var)?;
        self.typed = self.typed.saturating_add(1);
        Some(t)
    }

    /// A Kamailio template string (`"sip:$rU@x"`) as an `.fsr` string.
    pub(super) fn string(&mut self, s: &str, sc: Scope) -> String {
        let (mut out, mut lit) = (String::from("\""), String::new());
        let mut rest = s;
        while let Some(ch) = rest.chars().next() {
            if let Some(after) = rest.strip_prefix("$$") {
                lit.push('$');
                rest = after;
                continue;
            }
            if ch == '$' {
                let n = sip_core::pv::pv_len(rest.as_bytes());
                // `pv_len` ends on an ASCII byte.
                if n > 0
                    && let Some((pv, after)) = rest.split_at_checked(n)
                {
                    out.push_str(&esc(&lit));
                    lit.clear();
                    let x = self.text_pv(pv, sc);
                    out.push('{');
                    out.push_str(&x);
                    out.push('}');
                    rest = after;
                    continue;
                }
            }
            lit.push(ch);
            rest = rest.get(ch.len_utf8()..).unwrap_or_default();
        }
        out.push_str(&esc(&lit));
        out.push('"');
        out
    }

    pub(super) fn arg(&mut self, a: &RawArg, sc: Scope) -> String {
        match a {
            RawArg::Str(s) => self.string(s, sc),
            RawArg::Int(i) => i.to_string(),
            RawArg::Pv(p) => self.pv(p).0,
        }
    }

    /// A typed call `ns.fn(args)` for `name(args)`, when it means the same.
    pub(super) fn typed_call(&mut self, name: &str, args: &[RawArg], sc: Scope, want: &[Ret]) -> Option<String> {
        let cands = self.by_name.get(name)?;
        let pick = cands.iter().find(|t| {
            let s = &t.sig;
            if !want.iter().any(|w| std::mem::discriminant(w) == std::mem::discriminant(&s.ret)) || s.allowed & sc.ctx != sc.ctx {
                return false;
            }
            // The constant arguments must be the ones written.
            if args.len() < s.fixed.len() || s.fixed.iter().zip(args).any(|(f, a)| !matches!(a, RawArg::Str(x) if x == f)) {
                return false;
            }
            let Some(rest) = args.get(s.fixed.len()..) else { return false };
            let required = s.params.iter().filter(|p| !p.optional).count();
            // A left-out parameter with a default would be passed: not the same call.
            let Some(left_out) = s.params.get(rest.len()..) else { return false };
            if rest.len() < required || left_out.iter().any(|p| p.default.is_some()) {
                return false;
            }
            rest.iter().zip(s.params).all(|(a, p)| match (p.ty, a) {
                (ArgTy::Str | ArgTy::Uri | ArgTy::Any, RawArg::Str(x)) => !(p.literal && x.contains('$')),
                (ArgTy::Str | ArgTy::Uri | ArgTy::Any, RawArg::Pv(_)) => !p.literal,
                (ArgTy::Int | ArgTy::Any, RawArg::Int(_)) => true,
                // `"10"` to an Int parameter: Kamailio and ferrosip read it as 10.
                (ArgTy::Int, RawArg::Str(x)) => int_text(x),
                (ArgTy::Enum(vals), RawArg::Str(x)) => vals.contains(&x.as_str()),
                _ => false,
            })
        })?;
        let (ns, fsr, nfixed, params) = (pick.ns.clone(), pick.fsr, pick.sig.fixed.len(), pick.sig.params);
        let rest: Vec<String> = args
            .get(nfixed..)
            .unwrap_or_default()
            .iter()
            .zip(params)
            .map(|(a, p)| match a {
                RawArg::Str(x) if p.ty == ArgTy::Int && int_text(x) => x.clone(),
                _ => self.arg(a, sc),
            })
            .collect();
        if ns != "log" && ns != "txn" {
            self.imports.insert(ns.clone());
        }
        self.typed = self.typed.saturating_add(1);
        Some(format!("{ns}.{fsr}({})", rest.join(", ")))
    }

    pub(super) fn raw_call(&mut self, name: &str, args: &[RawArg], sc: Scope) -> String {
        self.raw = self.raw.saturating_add(1);
        let mut parts = vec![format!("\"{name}\"")];
        parts.extend(args.iter().map(|a| self.arg(a, sc)));
        format!("kamailio.call({})", parts.join(", "))
    }

    /// `is_method("INVITE|BYE")` → `msg.method == INVITE || …`.
    pub(super) fn method_test(&mut self, args: &[RawArg], sc: Scope) -> Option<(String, u8)> {
        if !(sc.has_msg && sc.request) {
            return None;
        }
        let [RawArg::Str(m)] = args else { return None };
        let ms: Vec<&str> = m.split('|').collect();
        if ms.iter().any(|x| !fsr::msg::METHODS.contains(x)) {
            return None;
        }
        self.typed = self.typed.saturating_add(1);
        let parts: Vec<String> = ms.iter().map(|x| format!("msg.method == {x}")).collect();
        Some((parts.join(" || "), if parts.len() > 1 { P_OR } else { P_CMP }))
    }

    /// The `.fsr` name of message flag `bit` (`branch`: of branch flag
    /// `bit`): the script's `#!define` with that value (`FLT_ACC`; a `FLT_`
    /// one first, never a `FLB_` branch flag; for a branch flag the other
    /// way round), else `FLAG_<bit>` / `BFLAG_<bit>`. Declared as `flag
    /// NAME = bit` / `branch flag NAME = bit`.
    pub(super) fn flag_name(&mut self, bit: i64, branch: bool) -> String {
        if let Some(n) = if branch { &self.bflags } else { &self.flags }.get(&bit) {
            return n.clone();
        }
        let taken = |n: &str, tr: &Tr| {
            RESERVED.contains(&n)
                || fsr::msg::METHODS.contains(&n)
                || fsr::msg::TRANSPORTS.iter().any(|(t, _)| *t == n)
                || (100..700).any(|c| fsr::msg::status_name(c) == Some(n))
                || tr.flags.values().chain(tr.bflags.values()).any(|f| f == n)
                || tr.routes.values().any(|r| r.fsr == n)
                || tr.await_relay.as_ref().is_some_and(|a| a.fsr == n)
                || tr.by_name.values().flatten().any(|t| t.ns == n)
        };
        let cands: Vec<&String> =
            self.consts.iter().filter(|(n, v)| v.trim().parse::<i64>() == Ok(bit) && is_ident(n) && !taken(n, self)).map(|(n, _)| n).collect();
        let pick = |f: &dyn Fn(&str) -> bool| {
            let c: Vec<&&String> = cands.iter().filter(|n| f(n)).collect();
            match c.as_slice() {
                [one] => Some((**one).clone()),
                _ => None,
            }
        };
        let (mine, other, fallback) = if branch { ("FLB_", "FLT_", "BFLAG") } else { ("FLT_", "FLB_", "FLAG") };
        let mut name = pick(&|n| n.starts_with(mine)).or_else(|| pick(&|n| !n.starts_with(other))).unwrap_or_else(|| format!("{fallback}_{bit}"));
        while taken(&name, self) {
            name.push('_');
        }
        if branch { &mut self.bflags } else { &mut self.flags }.insert(bit, name.clone());
        name
    }

    /// `setflag(1)` / `resetflag(1)` / `isflagset(1)` → `msg.set(FLT_ACC)`
    /// / `msg.reset(…)` / `msg.is(…)`: the same `setflag(1)` … with the
    /// flag declared at that bit; `setbflag(6[, 0])` … → `msg.set(FLB_NATB[,
    /// branch: 0])` with `branch flag FLB_NATB = 6`. Literal flags 0..31
    /// only, where the code has the message.
    pub(super) fn flag_op(&mut self, name: &str, args: &[RawArg], sc: Scope, cond: bool) -> Option<(String, u8)> {
        let (m, branch) = match name {
            "setflag" if !cond => ("set", false),
            "resetflag" if !cond => ("reset", false),
            "isflagset" => ("is", false),
            "setbflag" if !cond => ("set", true),
            "resetbflag" if !cond => ("reset", true),
            "isbflagset" => ("is", true),
            _ => return None,
        };
        let (bit, idx) = match args {
            [RawArg::Int(bit)] => (bit, None),
            [RawArg::Int(bit), RawArg::Int(i)] if branch && *i >= 0 => (bit, Some(*i)),
            _ => return None,
        };
        if !sc.has_msg || !(0..=31).contains(bit) {
            return None;
        }
        let f = self.flag_name(*bit, branch);
        self.typed = self.typed.saturating_add(1);
        Some(match idx {
            Some(i) => (format!("msg.{m}({f}, branch: {i})"), P_ATOM),
            None => (format!("msg.{m}({f})"), P_ATOM),
        })
    }

    /// `xlog("text")` (level `L_ERR`) / `xlog("L_INFO", "text")` with a
    /// literal level → `log.error(…)` / `log.info(…)`: they lower to
    /// `xerr` / `xinfo`, xlog's own shortcuts for exactly that.
    pub(super) fn log_call(&mut self, args: &[RawArg], sc: Scope, want: &[Ret]) -> Option<String> {
        let (short, text) = match args {
            [_] => ("xerr", args),
            [RawArg::Str(l), text] => (LOG_LEVELS.iter().find(|(k, _)| k == l)?.1, std::slice::from_ref(text)),
            _ => return None,
        };
        self.typed_call(short, text, sc, want)
    }

    pub(super) fn call_expr(&mut self, name: &str, args: &[RawArg], sc: Scope, cond: bool) -> (String, u8) {
        if let Some(t) = self.flag_op(name, args, sc, cond) {
            return t;
        }
        if name == "is_method"
            && let Some(t) = self.method_test(args, sc)
        {
            return t;
        }
        if name == "t_check_status"
            && let Some(t) = self.status_test(args, sc)
        {
            return t;
        }
        if name == "has_totag" && args.is_empty() && sc.has_msg && sc.request {
            self.typed = self.typed.saturating_add(1);
            return ("msg.has_to_tag".into(), P_ATOM);
        }
        let want: &[Ret] = if cond { &[Ret::Bool] } else { &[Ret::Bool, Ret::Void] };
        if name == "xlog"
            && let Some(t) = self.log_call(args, sc, want)
        {
            return (t, P_ATOM);
        }
        match self.typed_call(name, args, sc, want) {
            Some(t) => (t, P_ATOM),
            None => (self.raw_call(name, args, sc), P_ATOM),
        }
    }

    pub(super) fn route_call(&mut self, n: &str, sc: Scope) -> (String, u8) {
        if let Some(r) = self.routes.get(n) {
            let a = if r.has_msg && sc.has_msg && sc.request { "msg" } else { "" };
            (format!("{}({a})", r.fsr), P_ATOM)
        } else {
            self.notes.push(format!("route({n}) has no route[{n}]"));
            (self.raw_call("route", &[RawArg::Str(n.into())], sc), P_ATOM)
        }
    }

    /// An expression; `cond`: its value is tested.
    pub(super) fn expr(&mut self, e: &Expr, sc: Scope, cond: bool) -> (String, u8) {
        match e {
            Expr::Str(s) => (self.string(s, sc), P_ATOM),
            Expr::Int(i) if *i < 0 => (format!("-{}", i.unsigned_abs()), P_UNARY),
            Expr::Int(i) => (i.to_string(), P_ATOM),
            // A bare variable tested for truth stays one (a typed Str isn't a condition).
            Expr::Pv(p, _) if cond => self.pv(p),
            Expr::Pv(p, _) => self.read_pv(p, sc),
            Expr::Call { name, args, .. } => self.call_expr(name, args, sc, cond),
            Expr::Route(n, _) => self.route_call(n, sc),
            Expr::Myself => {
                self.raw = self.raw.saturating_add(1);
                ("kamailio.myself".into(), P_ATOM)
            }
            Expr::Not(x) => {
                let t = self.expr(x, sc, true);
                (format!("!{}", wrap(t, P_UNARY)), P_UNARY)
            }
            Expr::Neg(x) => {
                let t = self.expr(x, sc, false);
                (format!("-{}", wrap(t, P_UNARY)), P_UNARY)
            }
            Expr::Defined(x) => {
                self.raw = self.raw.saturating_add(1);
                let (t, _) = self.expr(x, sc, false);
                (format!("kamailio.defined({t})"), P_ATOM)
            }
            Expr::Bin(op, a, b) => self.binary(*op, a, b, sc, cond),
        }
    }

    pub(super) fn binary(&mut self, op: BinOp, a: &Expr, b: &Expr, sc: Scope, _cond: bool) -> (String, u8) {
        // `(int)x` parses as `0 + x`. In .fsr, Int + Str concatenates, so a
        // numeric literal becomes the number, and a pseudo-variable stays
        // untyped (`pv()`, Any), which adds.
        if op == BinOp::Add && matches!(a, Expr::Int(0)) {
            match b {
                Expr::Str(s) if let Ok(n) = s.trim().parse::<i64>() => return (n.to_string(), if n < 0 { P_UNARY } else { P_ATOM }),
                Expr::Pv(p, _) => {
                    let (t, _) = self.pv(p);
                    return (format!("0 + {t}"), P_ADD);
                }
                _ => {}
            }
        }
        // `$rm == "INVITE"` → `msg.method == INVITE`.
        if matches!(op, BinOp::Eq | BinOp::Ne)
            && sc.has_msg
            && sc.request
            && let (Expr::Pv(p, _), Expr::Str(m)) | (Expr::Str(m), Expr::Pv(p, _)) = (a, b)
            && p == "$rm"
            && fsr::msg::METHODS.contains(&m.as_str())
        {
            self.typed = self.typed.saturating_add(1);
            return (format!("msg.method {} {m}", if op == BinOp::Eq { "==" } else { "!=" }), P_CMP);
        }
        // `$T_reply_code == 486` → `txn.code == BusyHere`; `$rs >= 300` →
        // `msg.code >= 300` (class comparisons keep the number).
        if let Some(sym) = cmp_sym(op) {
            let lit = |e: &Expr| match e {
                Expr::Int(i) => Some(*i),
                Expr::Str(s) if s.len() == 3 => s.parse().ok(),
                _ => None,
            };
            let typed = |e: &Expr| match e {
                Expr::Pv(p, _) => code_pv(p, sc).filter(|(_, int)| *int).map(|(path, _)| path),
                _ => None,
            };
            let named = |c: i64| if matches!(op, BinOp::Eq | BinOp::Ne) { code_name(c) } else { c.to_string() };
            let text = match (typed(a), lit(b), lit(a), typed(b)) {
                (Some(x), Some(c), ..) => Some(format!("{x} {sym} {}", named(c))),
                (_, _, Some(c), Some(y)) => Some(format!("{} {sym} {y}", named(c))),
                _ => None,
            };
            if let Some(t) = text {
                self.typed = self.typed.saturating_add(1);
                return (t, P_CMP);
            }
        }
        // `$rs =~ "[12][0-9][0-9]"` → `msg.code in 100..299` (`=~` in .fsr
        // matches text).
        if matches!(op, BinOp::Match | BinOp::NoMatch)
            && let (Expr::Pv(p, _), Expr::Str(pat)) = (a, b)
            && let Some((var, true)) = code_pv(p, sc)
            && let Some((t, prec)) = code_pattern(pat, var)
        {
            self.typed = self.typed.saturating_add(1);
            return match (op, t.split_once(" == ")) {
                (BinOp::Match, _) => (t, prec),
                (_, Some((x, y))) if prec == P_CMP => (format!("{x} != {y}"), P_CMP),
                _ => (format!("!({t})"), P_UNARY),
            };
        }
        let (sym, p) = match op {
            BinOp::Or => ("||", P_OR),
            BinOp::And => ("&&", P_AND),
            BinOp::Eq => ("==", P_CMP),
            BinOp::Ne => ("!=", P_CMP),
            BinOp::Lt => ("<", P_CMP),
            BinOp::Gt => (">", P_CMP),
            BinOp::Le => ("<=", P_CMP),
            BinOp::Ge => (">=", P_CMP),
            BinOp::Match | BinOp::NoMatch => ("=~", P_CMP),
            BinOp::Add => ("+", P_ADD),
            BinOp::Sub => ("-", P_ADD),
            BinOp::Mul => ("*", P_MUL),
            BinOp::Div => ("/", P_MUL),
            BinOp::Mod => ("%", P_MUL),
            BinOp::BitOr | BinOp::BitAnd => {
                // No .fsr operator: the escape hatch's bitor / bitand.
                self.raw = self.raw.saturating_add(1);
                let x = self.side_raw(a, sc);
                let y = self.side_raw(b, sc);
                return (format!("kamailio.{}({x}, {y})", if op == BinOp::BitOr { "bitor" } else { "bitand" }), P_ATOM);
            }
        };
        let logic = matches!(op, BinOp::Or | BinOp::And);
        // A typed Str field never meets an Int (Kamailio compares loosely).
        let int_side = matches!(a, Expr::Int(_)) || matches!(b, Expr::Int(_));
        let side = |tr: &mut Tr, e: &Expr| -> (String, u8) {
            match e {
                Expr::Pv(pv, _) if int_side && !logic => tr.pv(pv),
                // `=~` matches text: a typed code (Int) stays raw.
                Expr::Pv(pv, _) if matches!(op, BinOp::Match | BinOp::NoMatch) && code_pv(pv, sc).is_some_and(|(_, int)| int) => tr.pv(pv),
                _ => tr.expr(e, sc, logic),
            }
        };
        let (x, y) = (side(self, a), side(self, b));
        // `a == b` is not associative in .fsr: both sides tighter.
        let (lmin, rmin) = if p == P_CMP { (P_CMP.saturating_add(1), P_CMP.saturating_add(1)) } else { (p, p.saturating_add(1)) };
        let text = format!("{} {sym} {}", wrap(x, lmin), wrap(y, rmin));
        if op == BinOp::NoMatch { (format!("!({text})"), P_UNARY) } else { (text, p) }
    }

    /// An operand of a Kamailio-only operator: variables stay raw.
    pub(super) fn side_raw(&mut self, e: &Expr, sc: Scope) -> String {
        match e {
            Expr::Pv(p, _) => self.pv(p).0,
            _ => self.expr(e, sc, false).0,
        }
    }

    /// `sl_send_reply(code, reason)` / `send_reply(…)` followed by `exit`
    /// as `reply(Name[, reason])`, where that means the same: a literal
    /// code, request code only (no `.fsr` reply in onreply/branch/event
    /// handlers or routes they call), and for the stateless one no
    /// transaction that may exist at that point (`TxnFlow`). In a failure
    /// route (or a `route[…]` only failure routes call) `t_reply` + `exit`:
    /// `reply()` lowers to `t_reply` there.
    pub(super) fn native_reply(&mut self, name: &str, args: &[RawArg], line: usize, sc: Scope) -> Option<String> {
        let stateless_ok = name == "sl_send_reply" && self.txn_at.get(&line) == Some(&false);
        let request = sc.ctx == ctx::REQUEST && (name == "send_reply" || stateless_ok);
        let failure = sc.ctx == ctx::FAILURE && name == "t_reply";
        if !(sc.has_msg && sc.request) || !(request || failure) {
            return None;
        }
        let [code, reason] = args else { return None };
        let code = match code {
            RawArg::Int(i) => *i,
            RawArg::Str(s) => s.trim().parse().ok()?,
            RawArg::Pv(_) => return None,
        };
        // t_reply sends final replies only (a 1xx fails at load: kept raw).
        if !(if failure { 200..=699 } else { 100..=699 }).contains(&code) {
            return None;
        }
        let reason = match reason {
            // A reason that is exactly the standard phrase is left out (any
            // other spelling goes on the wire as written: kept).
            RawArg::Str(r) if !r.contains('$') && r == fsr::msg::reason(code) && fsr::msg::status_name(code).is_some() => None,
            RawArg::Str(r) => Some(self.string(r, sc)),
            // reply() takes text; a variable's type isn't known.
            RawArg::Int(_) | RawArg::Pv(_) => return None,
        };
        self.typed = self.typed.saturating_add(1);
        let name = fsr::msg::status_name(code).map_or(code.to_string(), str::to_string);
        Some(match reason {
            Some(r) => format!("reply({name}, {r})"),
            None => format!("reply({name})"),
        })
    }

    pub(super) fn line(&self, out: &mut String, ind: usize, s: &str) {
        let _ = writeln!(out, "{}{s}", "    ".repeat(ind));
    }

    /// The planned `RelaySite` (`AwaitRelay`) as `await txn.relay` + `match`:
    ///
    /// ```text
    /// [if C {]
    ///     let res = await txn.relay(msg)
    ///     match res {
    ///         Final(r) if !r.sent => { what followed a false t_relay() }
    ///         Final(r) if r.code < 300 => {}      // a 2xx went upstream
    ///         _ => manage_failure(msg)            // negative final, Timeout
    ///     }
    ///     exit
    /// [}
    /// the relay as written (no failure route armed), exit]
    /// ```
    pub(super) fn await_relay(&mut self, site: &RelaySite<'_>, sc: Scope, ind: usize, out: &mut String) {
        let f = self.await_relay.as_ref().map_or_default(|a| a.fsr.clone());
        let at = if site.cond.is_some() { ind.saturating_add(1) } else { ind };
        if let Some(c) = site.cond {
            let c = self.expr(c, sc, true).0;
            self.line(out, ind, &format!("if {c} {{"));
        }
        self.typed = self.typed.saturating_add(1);
        self.line(out, at, "let res = await txn.relay(msg)");
        self.line(out, at, "match res {");
        let mut err = String::new();
        self.stmts(site.on_error, sc, 0, &mut err);
        match err.lines().collect::<Vec<_>>().as_slice() {
            [] => self.line(out, at.saturating_add(1), "Final(r) if !r.sent => {}"),
            [one] => self.line(out, at.saturating_add(1), &format!("Final(r) if !r.sent => {one}")),
            _ => {
                self.line(out, at.saturating_add(1), "Final(r) if !r.sent => {");
                self.stmts(site.on_error, sc, at.saturating_add(2), out);
                self.line(out, at.saturating_add(1), "}");
            }
        }
        self.line(out, at.saturating_add(1), "Final(r) if r.code < 300 => {}");
        self.line(out, at.saturating_add(1), &format!("_ => {f}(msg)"));
        self.line(out, at, "}");
        self.line(out, at, "exit");
        if site.cond.is_some() {
            self.line(out, ind, "}");
            self.stmt(site.relay, sc, ind, out);
            self.line(out, ind, "exit");
        }
    }

    /// Statements; the ones after one that ends the route are dead (dropped).
    pub(super) fn stmts(&mut self, ss: &[Stmt], sc: Scope, ind: usize, out: &mut String) {
        for (i, s) in ss.iter().enumerate() {
            // Statements after `i + n` (none if past the end).
            let more_after = |n: usize| ss.len() > i.saturating_add(n);
            // t_on_failure("F") + t_relay() + exit → await txn.relay + match.
            if let Some(site) = RelaySite::at(ss, i)
                && self.await_relay.as_ref().is_some_and(|a| a.arm_line == site.arm_line)
            {
                self.await_relay(&site, sc, ind, out);
                if more_after(3) {
                    self.notes.push("statements after an exit were dropped (they never run)".into());
                }
                return;
            }
            // `if (!f(…)) { sl_reply_error(); } exit;` with an Action f → f(…).
            if let Stmt::If(Expr::Not(c), then, els) = s
                && let Expr::Call { name, args, .. } = c.as_ref()
                && els.is_empty()
                && matches!(then.as_slice(), [Stmt::Expr(Expr::Call { name: n, args: a, .. })] if n == "sl_reply_error" && a.is_empty())
                && matches!(ss.get(i.saturating_add(1)), Some(Stmt::Exit))
                && let Some(t) = self.typed_call(name, args, sc, &[Ret::Action])
            {
                self.line(out, ind, &t);
                if more_after(2) {
                    self.notes.push("statements after an exit were dropped (they never run)".into());
                }
                return;
            }
            // `sl_send_reply(code, reason); exit;` (`t_reply` in failure code) → reply(Name[, reason]).
            if let Stmt::Expr(Expr::Call { name, args, line }) = s
                && matches!(ss.get(i.saturating_add(1)), Some(Stmt::Exit))
                && let Some(t) = self.native_reply(name, args, *line, sc)
            {
                self.line(out, ind, &t);
                if more_after(2) {
                    self.notes.push("statements after an exit were dropped (they never run)".into());
                }
                return;
            }
            self.stmt(s, sc, ind, out);
            if matches!(s, Stmt::Exit | Stmt::Drop | Stmt::Return(_)) {
                if more_after(1) {
                    self.notes.push("statements after an exit/drop/return were dropped (they never run)".into());
                }
                return;
            }
        }
    }

    pub(super) fn block(&mut self, head: &str, ss: &[Stmt], sc: Scope, ind: usize, out: &mut String) {
        self.line(out, ind, &format!("{head} {{"));
        self.stmts(ss, sc, ind.saturating_add(1), out);
        self.line(out, ind, "}");
    }

    pub(super) fn stmt(&mut self, s: &Stmt, sc: Scope, ind: usize, out: &mut String) {
        match s {
            Stmt::If(c, a, b) => {
                let c = self.expr(c, sc, true).0;
                self.line(out, ind, &format!("if {c} {{"));
                self.stmts(a, sc, ind.saturating_add(1), out);
                let mut b = b;
                loop {
                    match b.as_slice() {
                        [] => {
                            self.line(out, ind, "}");
                            break;
                        }
                        [Stmt::If(c2, a2, b2)] => {
                            let c2 = self.expr(c2, sc, true).0;
                            self.line(out, ind, &format!("}} else if {c2} {{"));
                            self.stmts(a2, sc, ind.saturating_add(1), out);
                            b = b2;
                        }
                        _ => {
                            self.line(out, ind, "} else {");
                            self.stmts(b, sc, ind.saturating_add(1), out);
                            self.line(out, ind, "}");
                            break;
                        }
                    }
                }
            }
            Stmt::While(c, body) => {
                let c = self.expr(c, sc, true).0;
                self.block(&format!("while {c}"), body, sc, ind, out);
            }
            Stmt::Switch(e, cases) => self.switch(e, cases, sc, ind, out),
            Stmt::Assign(target, e, _) => {
                let field = FIELDS.iter().find(|(k, _, settable)| k == target && *settable).filter(|_| sc.has_msg && sc.request);
                let lhs = match field {
                    Some((_, path, _)) => {
                        self.typed = self.typed.saturating_add(1);
                        format!("msg.{path}")
                    }
                    None => self.pv(target).0,
                };
                // `$null` into a typed field: keep both raw.
                let rhs = match (field, e) {
                    (Some(_), Expr::Pv(p, _)) => self.pv(p).0,
                    (Some(_), Expr::Int(i)) => format!("\"{i}\""),
                    _ => self.expr(e, sc, false).0,
                };
                self.line(out, ind, &format!("{lhs} = {rhs}"));
            }
            Stmt::Expr(Expr::Route(n, _)) => {
                let c = self.route_call(n, sc).0;
                self.line(out, ind, &c);
            }
            Stmt::Expr(e) => {
                let t = self.expr(e, sc, false).0;
                // A bare comparison has no effect; a call's value is ignored.
                self.line(out, ind, &t);
            }
            Stmt::Exit => self.line(out, ind, "exit"),
            Stmt::Drop => self.line(out, ind, "drop"),
            Stmt::Break => self.line(out, ind, "break"),
            Stmt::Return(v) => {
                // return(0) stops the script; in a route called for its
                // value, positive is true and negative false.
                let n = match v {
                    None => Some(1),
                    Some(Expr::Int(n)) => Some(*n),
                    Some(Expr::Neg(x)) if matches!(**x, Expr::Int(_)) => {
                        if let Expr::Int(n) = **x {
                            // Script integers wrap, as in Kamailio.
                            Some(n.wrapping_neg())
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                match (n, v, sc.bool_ret) {
                    (Some(0), _, _) => self.line(out, ind, "exit"),
                    (Some(n), _, true) => self.line(out, ind, if n > 0 { "return true" } else { "return false" }),
                    (Some(_), _, false) => self.line(out, ind, "return"),
                    (None, Some(v), true) => {
                        let t = self.expr(v, sc, true).0;
                        self.line(out, ind, &format!("return {t}"));
                    }
                    (None, _, _) => {
                        self.notes.push("a computed return value outside a route used as a condition is dropped".into());
                        self.line(out, ind, "return");
                    }
                }
            }
        }
    }

    /// Kamailio's `switch`: cases fall through until a `break`.
    pub(super) fn switch(&mut self, e: &Expr, cases: &[(Option<Expr>, Vec<Stmt>)], sc: Scope, ind: usize, out: &mut String) {
        self.switches = self.switches.saturating_add(1);
        let var = format!("switch_{}", self.switches);
        let subject = self.expr(e, sc, false).0;
        self.line(out, ind, &format!("let {var} = {subject}"));
        // Each case's code: its own, then the next ones' until a break.
        let ends = |b: &[Stmt]| matches!(b.last(), Some(Stmt::Break | Stmt::Exit | Stmt::Drop | Stmt::Return(_)));
        let mut first = true;
        let mut default: Option<Vec<Stmt>> = None;
        let mut rest = cases;
        while !rest.is_empty() {
            // Labels that share code: `case 1: case 2: …` (empty bodies),
            // then the one with the code (or the last).
            let shared = rest.iter().take(rest.len().saturating_sub(1)).take_while(|c| c.1.is_empty()).count();
            let (empty, from) = rest.split_at_checked(shared).unwrap_or((&[], rest));
            let labels: Vec<&Option<Expr>> = empty.iter().chain(from.first()).map(|c| &c.0).collect();
            let mut code: Vec<Stmt> = Vec::new();
            for (_, body) in from {
                code.extend(body.iter().cloned());
                if ends(body) {
                    break;
                }
            }
            if matches!(code.last(), Some(Stmt::Break)) {
                code.pop();
            }
            if code.iter().any(|s| contains_break(std::slice::from_ref(s))) {
                self.notes.push("a `break` inside a nested statement of a switch case can't be expressed; it was left as a loop break".into());
            }
            if labels.iter().any(|l| l.is_none()) {
                default = Some(code);
            } else {
                let conds: Vec<String> = labels
                    .iter()
                    .filter_map(|l| l.as_ref())
                    .map(|v| {
                        let v = self.expr(v, sc, false);
                        format!("{var} == {}", wrap(v, P_CMP.saturating_add(1)))
                    })
                    .collect();
                let head = format!("{}if {}", if first { "" } else { "} else " }, conds.join(" || "));
                self.line(out, ind, &format!("{head} {{"));
                self.stmts(&code, sc, ind.saturating_add(1), out);
                first = false;
            }
            rest = from.get(1..).unwrap_or_default();
        }
        match (default, first) {
            (Some(code), true) => self.stmts(&code, sc, ind, out),
            (Some(code), false) => {
                self.line(out, ind, "} else {");
                self.stmts(&code, sc, ind.saturating_add(1), out);
                self.line(out, ind, "}");
            }
            (None, false) => self.line(out, ind, "}"),
            (None, true) => {}
        }
    }

    pub(super) fn body(&mut self, ss: &[Stmt], sc: Scope, out: &mut String) {
        self.stmts(ss, sc, 1, out);
        if sc.bool_ret && !matches!(ss.last(), Some(Stmt::Exit | Stmt::Drop | Stmt::Return(_))) {
            // A route ends with return(1).
            self.line(out, 1, "return true");
        }
    }
}
