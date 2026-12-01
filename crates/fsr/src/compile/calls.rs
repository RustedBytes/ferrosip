//! Lowering calls: builtins, module functions (by signature), user functions, message and event methods.

use super::*;

impl Compiler<'_> {
    pub(super) fn call(&mut self, fx: &mut Fx, callee: &Expr, args: &[ast::CallArg], span: Span, line: usize, out: &mut Vec<S::Stmt>) -> V {
        match &callee.kind {
            ExprKind::Ident(name) => self.call_plain(fx, name, callee.span, args, span, line, out),
            ExprKind::Field(base, method) => {
                // A shared table's methods.
                if let ExprKind::Ident(b) = &base.kind
                    && self.tables.contains_key(b)
                    && !fx.locals.contains_key(b)
                {
                    let b = b.clone();
                    return self.table_method(fx, &b, method, args, span, line, out);
                }
                // req.reply(…), d.end(): the event parameter's methods.
                if let ExprKind::Ident(b) = &base.kind
                    && *b == fx.msg_name
                    && matches!(fx.msg_ty, Ty::Dialog | Ty::Http | Ty::Dest | Ty::Source | Ty::DiamReq | Ty::DiamAns)
                {
                    return self.event_method(fx, &method.text, method.span, args, span, line, out);
                }
                // msg.set(F) / msg.is(F) / msg.reset(F), msg.is_sane(), msg.headers.remove/has("X").
                if let ExprKind::Ident(b) = &base.kind
                    && *b == fx.msg_name
                {
                    return self.msg_method(fx, &method.text, method.span, args, line, out);
                }
                if is_field(base, &fx.msg_name, "headers") {
                    if !matches!(method.text.as_str(), "remove" | "has") {
                        self.err(fx.src, method.span, format!("msg.headers has remove() and has(), not {}()", method.text));
                        return V::err();
                    }
                    let [a] = args else {
                        self.err(fx.src, span, format!("msg.headers.{}(\"Name\")", method.text));
                        return V::err();
                    };
                    let n = self.header_name(fx, &a.value);
                    return match method.text.as_str() {
                        "remove" => {
                            out.push(S::Stmt::Expr(call("remove_hf", vec![S::RawArg::Str(n)], line)));
                            V { e: S::Expr::Int(0), ty: Ty::Void }
                        }
                        _ => V { e: call("is_present_hf", vec![S::RawArg::Str(n)], line), ty: Ty::Bool },
                    };
                }
                let ExprKind::Ident(ns) = &base.kind else {
                    self.err(fx.src, callee.span, "call a function as name(…) or module.name(…)");
                    return V::err();
                };
                if ns == "kamailio" && !fx.locals.contains_key(ns) && !self.env.namespaces.contains_key(ns) {
                    return self.kamailio_call(fx, method, args, span, line, out);
                }
                // A function of an imported .fsr file?
                let user = key(ns, &method.text);
                if self.fns.contains_key(&user) {
                    return self.call_user(fx, &user, method.span, args, span, line, out);
                }
                self.call_sig(fx, ns, base.span, &method.text, method.span, args, span, line, out)
            }
            _ => {
                self.err(fx.src, callee.span, "call a function as name(…) or module.name(…)");
                V::err()
            }
        }
    }

    /// `pv("$avp(x)")`: the pseudo-variable named by a literal.
    pub(super) fn pv_name(&mut self, fx: &mut Fx, args: &[ast::CallArg], span: Span) -> Option<String> {
        let lit = match args {
            [a] if a.name.is_none() => match &a.value.kind {
                ExprKind::Str(p) => match p.as_slice() {
                    [StrPart::Lit(s)] => Some(s.clone()),
                    [] => Some(String::new()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        match lit {
            Some(p) if p.len() > 1 && sip_core::pv::pv_len(p.as_bytes()) == p.len() => Some(p),
            Some(p) => {
                self.err(fx.src, span, format!("pv({p:?}): not one pseudo-variable ($avp(x), $var(y), $hdr(Z)…)"));
                None
            }
            None => {
                self.err(fx.src, span, "pv(\"$name\") takes one literal string");
                None
            }
        }
    }

    /// `kamailio.call("fn", args…)`: any module function, by its Kamailio
    /// name, unchecked. Strings are templates (`"{pv("$rU")}@x"`), as in
    /// a .cfg; the result tests like a .cfg call's.
    pub(super) fn kamailio_call(&mut self, fx: &mut Fx, method: &ast::Name, args: &[ast::CallArg], span: Span, line: usize, out: &mut Vec<S::Stmt>) -> V {
        // Kamailio's bitwise | and & (no .fsr operator).
        if let Some(op) = match method.text.as_str() {
            "bitor" => Some(S::BinOp::BitOr),
            "bitand" => Some(S::BinOp::BitAnd),
            _ => None,
        } {
            let [a, b] = args else {
                self.err(fx.src, span, format!("kamailio.{}(a, b)", method.text));
                return V::err();
            };
            let (x, y) = (self.expr(fx, &a.value, out), self.expr(fx, &b.value, out));
            for (v, e) in [(&x, a), (&y, b)] {
                if !matches!(v.ty, Ty::Int | Ty::Any | Ty::Error) {
                    self.err(fx.src, e.value.span, format!("kamailio.{} works on numbers, found {}", method.text, v.ty.name()));
                }
            }
            return V { e: bin(op, x.e, y.e), ty: Ty::Any };
        }
        // Kamailio's `defined x`: set at all (`x != $null` is also false
        // for "" and 0).
        if method.text == "defined" {
            let [a] = args else {
                self.err(fx.src, span, "kamailio.defined(x)");
                return V::err();
            };
            let x = self.expr(fx, &a.value, out);
            return V { e: S::Expr::Defined(Box::new(x.e)), ty: Ty::Bool };
        }
        if method.text != "call" {
            self.err(
                fx.src,
                method.span,
                format!(
                    "kamailio has call(\"fn\", args…), bitor(a, b), bitand(a, b), defined(x), myself, and the kamailio.*_route handlers, not {}",
                    method.text
                ),
            );
            return V::err();
        }
        let name = match args.first().map(|a| &a.value.kind) {
            Some(ExprKind::Str(p)) => match p.as_slice() {
                [StrPart::Lit(s)] if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => s.clone(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        if name.is_empty() {
            self.err(fx.src, span, "kamailio.call(\"function_name\", args…): the name is a literal");
            return V::err();
        }
        let mut raw = Vec::new();
        for a in args.get(1..).unwrap_or_default() {
            if let Some(n) = &a.name {
                self.err(fx.src, n.span, "kamailio.call takes positional arguments");
            }
            let v = self.expr(fx, &a.value, out);
            if matches!(v.ty, Ty::Request | Ty::Reply | Ty::Action | Ty::Void | Ty::Result) {
                self.err(fx.src, a.value.span, format!("{} is not a function argument", v.ty.name()));
            }
            raw.push(self.raw(fx, v, line, out));
        }
        V { e: call(&name, raw, line), ty: Ty::Any }
    }

    pub(super) fn call_plain(&mut self, fx: &mut Fx, name: &str, name_span: Span, args: &[ast::CallArg], span: Span, line: usize, out: &mut Vec<S::Stmt>) -> V {
        match name {
            "pv" if !self.fns.contains_key(name) => match self.pv_name(fx, args, span) {
                Some(p) => V { e: S::Expr::Pv(p, line), ty: Ty::Any },
                None => V::err(),
            },
            "reply" => {
                let (mut code, mut reason) = (None, None);
                for (i, a) in args.iter().enumerate() {
                    match (a.name.as_ref().map(|n| n.text.as_str()), i) {
                        (Some("code") | None, 0) => code = Some(&a.value),
                        (Some("reason") | None, 1) => reason = Some(&a.value),
                        _ => self.err(fx.src, a.value.span, "reply(code[, reason])"),
                    }
                }
                let Some(code) = code else {
                    self.err(fx.src, span, "reply(code[, reason])");
                    return V::err();
                };
                if fx.ctx & ctx::REPLY != 0 {
                    self.err(fx.src, span, "reply() answers a request; not in `on reply`");
                } else if fx.ctx & ctx::EVENT != 0 {
                    let hint = if fx.msg_ty == Ty::Http { format!(" (answer the HTTP request with {}.reply(…))", fx.msg_name) } else { String::new() };
                    self.err(fx.src, span, format!("reply() answers a request; there is none in an event handler{hint}"));
                }
                let c = self.expr(fx, code, out);
                if !matches!(c.ty, Ty::Int | Ty::Error) {
                    self.err(fx.src, code.span, format!("a reply code is an Int, found {}", c.ty.name()));
                }
                let reason_raw = match reason {
                    Some(r) => {
                        let v = self.expr(fx, r, out);
                        if !matches!(v.ty, Ty::Str | Ty::Error) {
                            self.err(fx.src, r.span, "a reason phrase is text");
                        }
                        self.raw(fx, v, line, out)
                    }
                    None => match &c.e {
                        S::Expr::Int(n) => S::RawArg::Str(msg::reason(*n).into()),
                        _ => S::RawArg::Str("Reply".into()),
                    },
                };
                let code_raw = self.raw(fx, c, line, out);
                // After `await` the request belongs to a transaction:
                // answer it statefully (t_reply also works statelessly
                // where there is none, for functions called from both).
                let f = if fx.ctx & ctx::FAILURE != 0 { "t_reply" } else { "send_reply" };
                out.push(S::Stmt::Expr(call(f, vec![code_raw, reason_raw], line)));
                out.push(S::Stmt::Exit);
                V { e: S::Expr::Int(0), ty: Ty::Action }
            }
            "relay" => self.call_sig(fx, "txn", name_span, "relay", name_span, args, span, line, out),
            _ if fx.event == "test"
                && let Some(v) = self.test_builtin(fx, name, args, span, line, out) =>
            {
                v
            }
            "now" => {
                if !args.is_empty() {
                    self.err(fx.src, span, "now() takes no argument");
                }
                V { e: S::Expr::Pv("$Ts".into(), line), ty: Ty::Int }
            }
            "forward" => {
                let ok = matches!(args, [a] if matches!(&a.value.kind, ExprKind::Ident(n) if fx.locals.get(n).is_some_and(|l| l.ty == Ty::Final)));
                if !fx.after_await || !ok {
                    self.err(fx.src, span, "forward(r) sends on the final reply `r` of `Final(r)`, after `await`");
                }
                out.push(S::Stmt::Exit);
                V { e: S::Expr::Int(0), ty: Ty::Action }
            }
            _ => {
                let k = key(&fx_ns(fx), name);
                let k = if self.fns.contains_key(&k) { k } else { name.to_string() };
                if self.fns.contains_key(&k) {
                    return self.call_user(fx, &k, name_span, args, span, line, out);
                }
                let mut known: Vec<&str> = self.fns.keys().filter(|k| !k.contains("::")).map(String::as_str).collect();
                known.extend(["reply", "relay", "forward"]);
                self.err(fx.src, name_span, format!("unknown function {name}(){}", suggest(name, known)));
                V::err()
            }
        }
    }

    pub(super) fn call_user(&mut self, fx: &mut Fx, k: &str, name_span: Span, args: &[ast::CallArg], span: Span, line: usize, out: &mut Vec<S::Stmt>) -> V {
        // Callers looked `k` up.
        let Some(f) = self.fns.get(k) else { return V::err() };
        let (route, params, ret, is_main, has_msg) = (f.route.clone(), f.params.clone(), f.ret.clone(), f.is_main, f.has_msg);
        if is_main {
            self.err(fx.src, name_span, "main is where requests start; it can't be called");
            return V::err();
        }
        if args.len() != params.len() {
            self.err(fx.src, span, format!("{} takes {} argument(s), got {}", k, params.len(), args.len()));
            return V::err();
        }
        for (i, (a, (pname, pty))) in args.iter().zip(&params).enumerate() {
            if i == 0 && has_msg {
                let v = self.expr(fx, &a.value, out);
                if v.ty != Ty::Request && v.ty != Ty::Error {
                    self.err(fx.src, a.value.span, "pass the message first: name(msg, …)");
                }
                continue;
            }
            let v = self.expr(fx, &a.value, out);
            if v.ty != *pty && v.ty != Ty::Error {
                self.err(fx.src, a.value.span, format!("{pname} is {}, found {}", pty.name(), v.ty.name()));
            }
            let slot = format!("$avp(p__{route}__{pname})");
            self.store(&slot, v, line, out);
        }
        let r = S::Expr::Route(route, line);
        match ret {
            Ty::Action => {
                out.push(S::Stmt::Expr(r));
                out.push(S::Stmt::Exit);
                V { e: S::Expr::Int(0), ty: Ty::Action }
            }
            Ty::Bool => V { e: r, ty: Ty::Bool },
            Ty::Error => V::err(),
            _ => {
                out.push(S::Stmt::Expr(r));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
        }
    }

    pub(super) fn msg_method(&mut self, fx: &mut Fx, m: &str, mspan: Span, args: &[ast::CallArg], line: usize, out: &mut Vec<S::Stmt>) -> V {
        match m {
            "set" | "is" | "reset" => {
                // `msg.set(F)`; a branch flag may name the branch: `msg.set(FLB_NATB, branch: 0)`.
                let (a, branch) = match args {
                    [a] if a.name.is_none() => (a, None),
                    [a, b] if a.name.is_none() && b.name.as_ref().is_some_and(|n| n.text == "branch") => (a, Some(b)),
                    _ => {
                        self.err(fx.src, mspan, format!("msg.{m}(FLAG), or msg.{m}(BRANCH_FLAG[, branch: n])"));
                        return V::err();
                    }
                };
                let v = self.expr(fx, &a.value, out);
                if !matches!(v.ty, Ty::Flag | Ty::BranchFlag) {
                    if v.ty != Ty::Error {
                        self.err(fx.src, a.value.span, format!("expected a flag (declare it: `flag NAME` or `branch flag NAME`), found {}", v.ty.name()));
                    }
                    return V::err();
                }
                let S::Expr::Int(n) = v.e else { return V::err() };
                let mut raw = vec![S::RawArg::Int(n)];
                if let Some(b) = branch {
                    match (&b.value.kind, v.ty == Ty::BranchFlag) {
                        (ExprKind::Int(i), true) if *i >= 0 => raw.push(S::RawArg::Int(*i)),
                        (_, true) => {
                            self.err(fx.src, b.value.span, "the branch is a number (0: the R-URI branch)");
                            return V::err();
                        }
                        (_, false) => {
                            self.err(fx.src, b.value.span, "`branch:` is for a branch flag (`branch flag NAME`)");
                            return V::err();
                        }
                    }
                }
                let f = match (m, v.ty == Ty::BranchFlag) {
                    ("set", false) => "setflag",
                    ("reset", false) => "resetflag",
                    (_, false) => "isflagset",
                    ("set", true) => "setbflag",
                    ("reset", true) => "resetbflag",
                    (_, true) => "isbflagset",
                };
                let e = call(f, raw, line);
                if m == "is" { V { e, ty: Ty::Bool } } else { V { e, ty: Ty::Void } }
            }
            "is_sane" => V { e: call("sanity_check", vec![], line), ty: Ty::Bool },
            _ => {
                self.err(fx.src, mspan, format!("msg has no method {m}(){}", suggest(m, ["set", "is", "reset", "is_sane"])));
                V::err()
            }
        }
    }

    /// `req.reply(code[, body][, content_type])`, `d.end()`.
    pub(super) fn event_method(&mut self, fx: &mut Fx, m: &str, mspan: Span, args: &[ast::CallArg], span: Span, line: usize, out: &mut Vec<S::Stmt>) -> V {
        match (&fx.msg_ty, m) {
            (Ty::Http, "reply") => {
                let Some(code) = args.first().filter(|_| args.len() <= 3 && args.iter().all(|a| a.name.is_none())) else {
                    self.err(fx.src, span, format!("{}.reply(code[, body][, content_type])", fx.msg_name));
                    return V::err();
                };
                let c = self.expr(fx, &code.value, out);
                if !matches!(c.ty, Ty::Int | Ty::Error) {
                    self.err(fx.src, code.value.span, format!("an HTTP status is an Int, found {}", c.ty.name()));
                }
                let reason = match &c.e {
                    S::Expr::Int(n) => http_reason(*n),
                    _ => "Reply",
                };
                let mut text = |i: usize, default: &str, this: &mut Self, out: &mut Vec<S::Stmt>| match args.get(i) {
                    None => S::RawArg::Str(default.into()),
                    Some(a) => {
                        let v = this.expr(fx, &a.value, out);
                        if !matches!(v.ty, Ty::Str | Ty::Int | Ty::Error) {
                            this.err(fx.src, a.value.span, format!("expected text, found {}", v.ty.name()));
                        }
                        this.raw(fx, v, line, out)
                    }
                };
                let body = text(1, "", self, out);
                let ctype = text(2, "text/plain", self, out);
                let code = self.raw(fx, c, line, out);
                out.push(S::Stmt::Expr(call("xhttp_reply", vec![code, S::RawArg::Str(reason.into()), ctype, body], line)));
                out.push(S::Stmt::Exit);
                V { e: S::Expr::Int(0), ty: Ty::Action }
            }
            (Ty::Dialog, "end") => {
                if !args.is_empty() {
                    self.err(fx.src, span, format!("{}.end() takes no argument", fx.msg_name));
                }
                if matches!(fx.event, "dialog.ended" | "dialog.failed") {
                    self.err(fx.src, mspan, format!("the dialog already ended: no {}.end() in `on {}`", fx.msg_name, fx.event));
                }
                V { e: call("dlg_bye", vec![S::RawArg::Str("all".into())], line), ty: Ty::Bool }
            }
            // req.answer(avps): the answer's AVPs (Kamailio's JSON), sent
            // when the handlers have run ($diameter_response).
            (Ty::DiamReq, "answer") => {
                let [a] = args else {
                    self.err(fx.src, span, format!("{}.answer(avps): the answer's AVPs as JSON", fx.msg_name));
                    return V::err();
                };
                if a.name.is_some() {
                    self.err(fx.src, a.value.span, format!("{}.answer(avps)", fx.msg_name));
                }
                let v = self.expr(fx, &a.value, out);
                if !matches!(v.ty, Ty::Str | Ty::Any | Ty::Error) {
                    self.err(fx.src, a.value.span, format!("the answer's AVPs are JSON text (Str), found {}", v.ty.name()));
                }
                out.push(S::Stmt::Assign("$diameter_response".into(), v.e, line));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
            (t, _) => {
                let have = match t {
                    Ty::Http => "reply()",
                    Ty::Dialog => "end()",
                    Ty::DiamReq => "answer()",
                    _ => "no methods",
                };
                self.err(fx.src, mspan, format!("a {} has {have}, not {m}()", t.name()));
                V::err()
            }
        }
    }

    /// `ns.name(args…)` against a signature.
    #[allow(clippy::too_many_arguments, reason = "the call site, its signature and the lowering context")]
    /// `sql.quote(v)`: `v` as an SQL string literal (Kamailio's
    /// `{sql.val.str}`), to put a message value into a query safely.
    pub(super) fn sql_quote(&mut self, fx: &mut Fx, args: &[ast::CallArg], span: Span, out: &mut Vec<S::Stmt>) -> V {
        let [a] = args else {
            self.err(fx.src, span, "sql.quote(value)");
            return V::err();
        };
        let v = self.expr(fx, &a.value, out);
        let e = match v.e {
            S::Expr::Pv(p, l) => {
                // $rU → $(rU{sql.val.str}); $(x{t}) → $(x{t}{sql.val.str}).
                let inner = match p.strip_prefix("$(").and_then(|x| x.strip_suffix(')')) {
                    Some(x) => x.to_string(),
                    None => p.trim_start_matches('$').to_string(),
                };
                S::Expr::Pv(format!("$({inner}{{sql.val.str}})"), l)
            }
            S::Expr::Str(t) if !t.contains('$') => S::Expr::Str(sip_core::pv::sql_quote(&t)),
            S::Expr::Int(i) => S::Expr::Int(i),
            _ => {
                self.err(fx.src, a.value.span, "sql.quote takes one value: a field, a variable or a literal (quote each part of a longer text)");
                return V::err();
            }
        };
        V { e, ty: Ty::Str }
    }

    pub(super) fn call_sig(
        &mut self,
        fx: &mut Fx,
        ns: &str,
        ns_span: Span,
        name: &str,
        name_span: Span,
        args: &[ast::CallArg],
        span: Span,
        line: usize,
        out: &mut Vec<S::Stmt>,
    ) -> V {
        if ns == "sql" && name == "quote" {
            return self.sql_quote(fx, args, span, out);
        }
        let Some(fns) = self.env.namespaces.get(ns) else {
            let known: Vec<&str> = self.env.namespaces.keys().map(String::as_str).collect();
            self.err(fx.src, ns_span, format!("unknown module {ns:?}{}", suggest(ns, known)));
            return V::err();
        };
        if let Some(m) = self.env.modules.get(&(ns.to_string(), name.to_string())) {
            let m = m.clone();
            self.need_module(&m);
        }
        let Some(sig) = fns.get(name).copied() else {
            let known: Vec<&str> = fns.keys().map(String::as_str).collect();
            self.err(fx.src, name_span, format!("{ns} has no function {name}(){}", suggest(name, known)));
            return V::err();
        };
        if !self.imported.contains(ns) && ns != "log" && ns != "txn" {
            self.err(fx.src, ns_span, format!("add `import {ns}` at the top"));
        }
        let bad = fx.ctx & !sig.allowed;
        if bad != 0 {
            let where_ = if bad & ctx::REPLY != 0 {
                "in `on reply`"
            } else if bad & ctx::EVENT != 0 {
                "in an event handler (there is no request to act on)"
            } else if bad & ctx::FAILURE != 0 {
                "after an `await`"
            } else {
                "here"
            };
            self.err(fx.src, name_span, format!("{ns}.{name}() can't be used {where_}"));
        }
        // The message itself may come first; it isn't passed.
        let mut rest: &[ast::CallArg] = args;
        if let Some((first, after)) = args.split_first()
            && first.name.is_none()
            && let ExprKind::Ident(n) = &first.value.kind
            && *n == fx.msg_name
        {
            rest = after;
        }
        let mut raws: Vec<S::RawArg> = sig.fixed.iter().map(|f| S::RawArg::Str(f.to_string())).collect();
        let mut given: Vec<Option<&ast::CallArg>> = vec![None; sig.params.len()];
        let mut pos: usize = 0;
        for a in rest {
            let idx = if let Some(n) = &a.name {
                if let Some(i) = sig.params.iter().position(|p| p.name == n.text) {
                    i
                } else {
                    self.err(fx.src, n.span, format!("{ns}.{name}() has no argument {:?}{}", n.text, suggest(&n.text, sig.params.iter().map(|p| p.name))));
                    continue;
                }
            } else {
                let i = pos;
                pos = pos.saturating_add(1);
                i
            };
            let Some(slot) = given.get_mut(idx) else {
                self.err(fx.src, a.value.span, format!("{ns}.{name}() takes {} argument(s)", sig.params.len()));
                continue;
            };
            *slot = Some(a);
        }
        // Omitted arguments: defaults; an optional one with no default
        // ends the list (later ones can't be passed positionally).
        let mut stop = false;
        for (p, given) in sig.params.iter().zip(given) {
            match given {
                Some(a) if stop => {
                    self.err(fx.src, a.value.span, format!("{ns}.{name}(): give the arguments before {} too", p.name));
                }
                Some(a) => {
                    let r = self.sig_arg(fx, p.ty, &a.value, line, out);
                    let dynamic = match &r {
                        S::RawArg::Pv(_) => true,
                        S::RawArg::Str(s) => s.replace("$$", "").contains('$'),
                        S::RawArg::Int(_) => false,
                    };
                    if p.literal && dynamic && p.ty != ArgTy::Var {
                        self.err(fx.src, a.value.span, format!("{ns}.{name}(): {} must be written as a constant (it is read once, at startup)", p.name));
                    }
                    raws.push(r);
                }
                None if !stop && let Some(d) = p.default => raws.push(match d.parse::<i64>() {
                    Ok(n) => S::RawArg::Int(n),
                    Err(_) => S::RawArg::Str(d.to_string()),
                }),
                None if p.optional => stop = true,
                None => self.err(fx.src, span, format!("{ns}.{name}() needs {}", p.name)),
            }
        }
        let e = call(sig.name, raws, line);
        match sig.ret {
            Ret::Await(aw) => {
                if !self.awaiting {
                    self.err(fx.src, name_span, format!("{ns}.{name}() waits for its result: `let r = await {ns}.{name}(…)`"));
                }
                V { e, ty: Ty::Record(aw) }
            }
            Ret::Bool => V { e, ty: Ty::Bool },
            Ret::Void => V { e, ty: Ty::Void },
            // A failed action answers with its error, except after `await`
            // (then the transaction's best reply goes upstream).
            Ret::Action if fx.ctx & ctx::FAILURE != 0 => {
                out.push(S::Stmt::Expr(e));
                out.push(S::Stmt::Exit);
                V { e: S::Expr::Int(0), ty: Ty::Action }
            }
            Ret::Action => {
                out.push(S::Stmt::If(not(e), vec![S::Stmt::Expr(call("sl_reply_error", vec![], line))], vec![]));
                out.push(S::Stmt::Exit);
                V { e: S::Expr::Int(0), ty: Ty::Action }
            }
        }
    }

    pub(super) fn sig_arg(&mut self, fx: &mut Fx, ty: ArgTy, e: &Expr, line: usize, out: &mut Vec<S::Stmt>) -> S::RawArg {
        if ty == ArgTy::Var {
            let ExprKind::Ident(n) = &e.kind else {
                self.err(fx.src, e.span, "expected a variable name (it gets the result)");
                return S::RawArg::Int(0);
            };
            let avp = if let Some(l) = fx.locals.get(n) {
                l.avp.clone()
            } else {
                let avp = self.local_avp(fx, n);
                fx.locals.insert(n.clone(), Local { avp: avp.clone(), ty: Ty::Str });
                avp
            };
            return S::RawArg::Str(avp);
        }
        if ty == ArgTy::Flag {
            let v = self.expr(fx, e, out);
            if v.ty != Ty::Flag && v.ty != Ty::Error {
                self.err(fx.src, e.span, format!("expected a flag, found {}", v.ty.name()));
            }
            return match v.e {
                S::Expr::Int(n) => S::RawArg::Int(n),
                _ => S::RawArg::Int(0),
            };
        }
        let v = self.expr(fx, e, out);
        let ok = v.ty == Ty::Any
            || match ty {
                ArgTy::Str | ArgTy::Uri => matches!(v.ty, Ty::Str | Ty::Error | Ty::Method),
                ArgTy::Int => matches!(v.ty, Ty::Int | Ty::Error),
                ArgTy::Bool => matches!(v.ty, Ty::Bool | Ty::Error),
                ArgTy::Duration(_) => matches!(v.ty, Ty::Duration | Ty::Error),
                ArgTy::Any => matches!(v.ty, Ty::Str | Ty::Int | Ty::Error),
                ArgTy::Enum(vals) => match &e.kind {
                    ExprKind::Str(p) if matches!(p.as_slice(), [StrPart::Lit(s)] if vals.contains(&s.as_str())) => true,
                    _ => {
                        self.err(fx.src, e.span, format!("expected one of {}", vals.iter().map(|v| format!("\"{v}\"")).collect::<Vec<_>>().join(", ")));
                        return S::RawArg::Int(0);
                    }
                },
                ArgTy::Var | ArgTy::Flag => true,
            };
        if !ok {
            let want = match ty {
                ArgTy::Str => "Str",
                ArgTy::Uri => "a URI (Str)",
                ArgTy::Int => "Int",
                ArgTy::Bool => "Bool",
                ArgTy::Duration(_) => "a Duration (30s, 500ms)",
                ArgTy::Any => "Str or Int",
                _ => "?",
            };
            self.err(fx.src, e.span, format!("expected {want}, found {}", v.ty.name()));
            return S::RawArg::Int(0);
        }
        let v = match (ty, &v.e) {
            (ArgTy::Duration(Unit::Sec), S::Expr::Int(ms)) => V { e: S::Expr::Int(ms / 1000), ty: Ty::Int },
            (ArgTy::Duration(Unit::Sec), _) => V { e: bin(S::BinOp::Div, v.e, S::Expr::Int(1000)), ty: Ty::Int },
            (ArgTy::Bool, e) if const_bool(e).is_some() => V { e: S::Expr::Int(i64::from(const_bool(e) == Some(true))), ty: Ty::Int },
            (ArgTy::Bool, _) => {
                let t = self.temp();
                self.store(&t, v, line, out);
                V { e: S::Expr::Pv(t, line), ty: Ty::Int }
            }
            _ => v,
        };
        self.raw(fx, v, line, out)
    }

    /// A value as a function argument (a temporary when it's computed).
    pub(super) fn raw(&mut self, _fx: &mut Fx, v: V, line: usize, out: &mut Vec<S::Stmt>) -> S::RawArg {
        match v.e {
            S::Expr::Int(n) => S::RawArg::Int(n),
            S::Expr::Str(s) => S::RawArg::Str(s),
            S::Expr::Pv(p, _) => S::RawArg::Pv(p),
            e => {
                let t = self.temp();
                self.store(&t, V { e, ty: v.ty }, line, out);
                S::RawArg::Pv(t)
            }
        }
    }
}
