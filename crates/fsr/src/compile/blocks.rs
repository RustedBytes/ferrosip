//! Lowering blocks and statements: `await`, loops, assignments, guards.

use super::*;

impl Compiler<'_> {
    pub(super) fn block(&mut self, fx: &mut Fx, stmts: &[Stmt]) -> Vec<S::Stmt> {
        let mut out = Vec::new();
        fx.depth = fx.depth.saturating_add(1);
        // `let`s are visible to the end of their block.
        let outer: std::collections::HashSet<String> = fx.locals.keys().cloned().collect();
        let entry = fx.ctx;
        let mut dead = false;
        for (i, s) in stmts.iter().enumerate() {
            self.stmt(fx, s, &mut out);
            // A statement that ends the route: nothing after it can run.
            let ends = matches!(s.kind, StmtKind::Expr(_) | StmtKind::Return(_) | StmtKind::Drop | StmtKind::Exit)
                && matches!(out.last(), Some(S::Stmt::Exit | S::Stmt::Drop | S::Stmt::Return(_)));
            if ends
                && !dead
                && let Some(next) = stmts.get(i.saturating_add(1))
            {
                self.err(fx.src, next.span, "unreachable: the statement before ends the route (a reply, relay or other Action)");
                dead = true;
            }
        }
        // An `await` inside: after this block the code may or may not run
        // after the final.
        if fx.ctx != entry {
            fx.ctx |= entry;
        }
        if fx.depth > 1 {
            fx.locals.retain(|k, _| outer.contains(k));
        }
        fx.depth = fx.depth.saturating_sub(1);
        out
    }

    /// `[let name =] await txn.relay(msg, …)`: relay with `t_relay_await`;
    /// the script stops here and continues with the next statement when
    /// the transaction has its final (the failure context). The result
    /// goes in `<name>__code` / `__reason` / `__timeout`.
    pub(super) fn await_stmt(&mut self, fx: &mut Fx, name: Option<&ast::Name>, e: &Expr, line: usize, out: &mut Vec<S::Stmt>) {
        let ExprKind::Await(inner) = &e.kind else { return };
        // A Bool function's caller needs its value at once: it can't wait.
        if self.fns.get(&fx.key).is_some_and(|f| f.ret == Ty::Bool) {
            self.err(fx.src, e.span, "`await` can't be in a function returning Bool (its caller needs the value now); return Action or nothing");
        }
        if fx.msg_ty != Ty::Request {
            self.err(fx.src, e.span, "`await` needs a request");
        }
        // Any call whose signature waits (`http.get`…): the record of its
        // result, read when the script resumes.
        let relay = matches!(&inner.kind, ExprKind::Call(c, _) if matches!(&c.kind, ExprKind::Ident(n) if n == "relay")
            || matches!(&c.kind, ExprKind::Field(b, m) if matches!(&b.kind, ExprKind::Ident(ns) if ns == "txn") && m.text == "relay"));
        if !relay {
            // After `await txn.relay` (the failure context) the transaction
            // waits again: whether the call may run there is its signature's
            // business (`allowed`), checked with the call.
            let ExprKind::Call(callee, args) = &inner.kind else {
                self.err(fx.src, inner.span, "`await` takes a call: await txn.relay(msg), await http.get(url)…");
                return;
            };
            self.awaiting = true;
            let v = self.call(fx, callee, args, inner.span, line, out);
            self.awaiting = false;
            let aw = match v.ty {
                Ty::Record(aw) => aw,
                Ty::Error => return,
                t => {
                    self.err(fx.src, inner.span, format!("this call doesn't wait (it gives {}): drop the `await`", t.name()));
                    return;
                }
            };
            out.push(S::Stmt::Expr(v.e));
            if let Some(n) = name {
                let base = self.local_avp(fx, &n.text);
                for (field, pv, _) in aw.fields {
                    out.push(S::Stmt::Assign(Self::set_target(&Self::sub(&base, field)), S::Expr::Pv(pv.to_string(), line), line));
                }
                fx.locals.insert(n.text.clone(), Local { avp: base, ty: Ty::Record(aw) });
            }
            return;
        }
        let args = match &inner.kind {
            ExprKind::Call(callee, args) => match &callee.kind {
                ExprKind::Ident(n) if n == "relay" => Some(args),
                ExprKind::Field(b, m) if matches!(&b.kind, ExprKind::Ident(ns) if ns == "txn") && m.text == "relay" => Some(args),
                _ => None,
            },
            _ => None,
        };
        let Some(args) = args else {
            self.err(fx.src, inner.span, "only `await txn.relay(msg, …)` can be awaited");
            return;
        };
        let v = self.call_sig(fx, "txn", inner.span, "relay_await", inner.span, args, inner.span, line, out);
        if v.ty == Ty::Error {
            return;
        }
        out.push(S::Stmt::Expr(v.e));
        fx.after_await = true;
        // What follows runs after the final (the enclosing blocks: perhaps).
        fx.ctx = (fx.ctx & !ctx::REQUEST) | ctx::FAILURE;
        if let Some(n) = name {
            let base = self.local_avp(fx, &n.text);
            let stem = base.trim_end_matches(')').to_string();
            // `$rc` first: -1 when the relay failed at once (the script went
            // on without waiting), 1 when it resumed at the final.
            for (field, pv) in [("rc", "$rc"), ("code", "$T_reply_code"), ("reason", "$T_reply_reason"), ("timeout", "$T_timeout")] {
                out.push(S::Stmt::Assign(Self::set_target(&format!("{stem}__{field})")), S::Expr::Pv(pv.into(), line), line));
            }
            fx.locals.insert(n.text.clone(), Local { avp: base, ty: Ty::Result });
        }
    }

    /// `$avp(x)` → `$avp(x__field)`.
    pub(super) fn sub(avp: &str, field: &str) -> String {
        format!("{}__{field})", avp.trim_end_matches(')'))
    }

    /// `for x in [a, b, c] { … }` / `for i in lo..hi { … }` → a `while`
    /// over an index local, bumped before the body runs (so after an
    /// `await` in the body the loop goes on with the next item).
    pub(super) fn for_loop(&mut self, fx: &mut Fx, name: &ast::Name, over: &Expr, body: &ast::Block, line: usize, out: &mut Vec<S::Stmt>) {
        if has_await(&body.stmts) {
            fx.ctx |= ctx::FAILURE;
        }
        if fx.locals.contains_key(&name.text) || name.text == fx.msg_name {
            self.err(fx.src, name.span, format!("{} is already defined here", name.text));
        }
        self.temps = self.temps.saturating_add(1);
        let idx = self.local_avp(fx, &format!("for{}", self.temps));
        let var = self.local_avp(fx, &name.text);
        let iv = || S::Expr::Pv(idx.clone(), line);
        let bump = S::Stmt::Assign(Self::set_target(&idx), bin(S::BinOp::Add, iv(), S::Expr::Int(1)), line);
        let (cond, pick, ty) = match &over.kind {
            ExprKind::Range(lo, hi) => {
                let (l, h) = (self.expr(fx, lo, out), self.expr(fx, hi, out));
                if !matches!(l.ty, Ty::Int | Ty::Error) || !matches!(h.ty, Ty::Int | Ty::Error) {
                    self.err(fx.src, over.span, "a range loop counts integers (1..3)");
                }
                out.push(S::Stmt::Assign(Self::set_target(&idx), l.e, line));
                (bin(S::BinOp::Le, iv(), h.e), vec![S::Stmt::Assign(Self::set_target(&var), iv(), line)], Ty::Int)
            }
            ExprKind::List(items) if !items.is_empty() => {
                let mut vals = Vec::new();
                for it in items {
                    vals.push(self.expr(fx, it, out));
                }
                let ty = vals.iter().map(|v| v.ty.clone()).find(|t| *t != Ty::Error).unwrap_or(Ty::Error);
                for (v, it) in vals.iter().zip(items) {
                    if v.ty != ty && v.ty != Ty::Error {
                        self.err(fx.src, it.span, format!("the list mixes {} and {}", ty.name(), v.ty.name()));
                    }
                }
                if !matches!(ty, Ty::Str | Ty::Int | Ty::Method | Ty::Error) {
                    self.err(fx.src, over.span, format!("a loop goes over Str or Int values, not {}", ty.name()));
                }
                // if i == 0 { x = a } else if i == 1 { x = b } …
                let mut pick: Vec<S::Stmt> = Vec::new();
                for (k, v) in vals.into_iter().enumerate().rev() {
                    let set = vec![S::Stmt::Assign(Self::set_target(&var), v.e, line)];
                    pick = vec![S::Stmt::If(bin(S::BinOp::Eq, iv(), S::Expr::Int(i64::try_from(k).unwrap_or(i64::MAX))), set, pick)];
                }
                out.push(S::Stmt::Assign(Self::set_target(&idx), S::Expr::Int(0), line));
                (bin(S::BinOp::Lt, iv(), S::Expr::Int(i64::try_from(items.len()).unwrap_or(i64::MAX))), pick, ty)
            }
            _ => {
                self.err(fx.src, over.span, "`for` goes over a list ([a, b]) or a range (1..3)");
                return;
            }
        };
        let shadow = fx.locals.insert(name.text.clone(), Local { avp: var, ty });
        let mut b = pick;
        b.push(bump);
        b.extend(self.block(fx, &body.stmts));
        // The variable belongs to the loop.
        match shadow {
            Some(l) => fx.locals.insert(name.text.clone(), l),
            None => fx.locals.remove(&name.text),
        };
        out.push(S::Stmt::While(cond, b));
    }

    pub(super) fn local_avp(&self, fx: &Fx, name: &str) -> String {
        let route = self.fns.get(&fx.key).map_or("reply".into(), |f| f.route.clone());
        format!("$avp(l__{route}__{name})")
    }

    /// `$avp(x)` → `$(avp(x)[*])` (assignment replaces the value list).
    pub(super) fn set_target(avp: &str) -> String {
        avp.strip_prefix("$avp(").and_then(|r| r.strip_suffix(')')).map_or_else(|| avp.to_string(), |n| format!("$(avp({n})[*])"))
    }

    /// Store `v` in variable `target` (bools as 1/-1).
    pub(super) fn store(&mut self, target: &str, v: V, line: usize, out: &mut Vec<S::Stmt>) {
        let t = Self::set_target(target);
        if let Some(b) = const_bool(&v.e).filter(|_| v.ty == Ty::Bool) {
            out.push(S::Stmt::Assign(t, S::Expr::Int(if b { 1 } else { -1 }), line));
        } else if v.ty == Ty::Bool {
            out.push(S::Stmt::If(v.e, vec![S::Stmt::Assign(t.clone(), S::Expr::Int(1), line)], vec![S::Stmt::Assign(t, S::Expr::Int(-1), line)]));
        } else {
            out.push(S::Stmt::Assign(t, v.e, line));
        }
    }

    pub(super) fn stmt(&mut self, fx: &mut Fx, s: &Stmt, out: &mut Vec<S::Stmt>) {
        let line = line_of(fx.src, s.span);
        match &s.kind {
            StmtKind::Let { name, ty, value, otherwise } => {
                if fx.locals.contains_key(&name.text) || name.text == fx.msg_name {
                    self.err(fx.src, name.span, format!("{} is already defined here", name.text));
                }
                if matches!(value.kind, ExprKind::Await(_)) {
                    if ty.is_some() || otherwise.is_some() {
                        self.err(fx.src, value.span, "`let x = await …` takes no type and no else (match on the result)");
                    }
                    self.await_stmt(fx, Some(name), value, line, out);
                    return;
                }
                let v = self.expr(fx, value, out);
                if let Some(t) = ty {
                    let want = self.ty_of(fx.src, t);
                    if want != v.ty && v.ty != Ty::Error && want != Ty::Error {
                        self.err(fx.src, value.span, format!("expected {}, found {}", want.name(), v.ty.name()));
                    }
                }
                if matches!(v.ty, Ty::Void | Ty::Action) {
                    self.err(fx.src, value.span, format!("{} gives no value to keep", crate::fmt::expr(value)));
                }
                let avp = self.local_avp(fx, &name.text);
                let ty = v.ty.clone();
                self.store(&avp, v, line, out);
                if let Some(o) = otherwise {
                    if ty != Ty::Bool && ty != Ty::Error {
                        self.err(fx.src, value.span, format!("`let … else` needs a true/false value, found {}", ty.name()));
                    }
                    let mut alt = Vec::new();
                    self.stmt(fx, o, &mut alt);
                    out.push(S::Stmt::If(bin(S::BinOp::Le, S::Expr::Pv(avp.clone(), line), S::Expr::Int(0)), alt, vec![]));
                }
                fx.locals.insert(name.text.clone(), Local { avp, ty });
            }
            StmtKind::Assign(target, value) => self.assign(fx, target, value, line, out),
            StmtKind::If(c, then, els) => {
                let cond = self.cond(fx, c, out);
                // Each arm starts where the `if` does: an `await` in one
                // doesn't put the other after it. Afterwards: either.
                let before = (fx.ctx, fx.after_await);
                let t = self.block(fx, &then.stmts);
                let after_then = (fx.ctx, fx.after_await);
                (fx.ctx, fx.after_await) = before;
                let e = match els {
                    None => vec![],
                    Some(ast::Else::Block(b)) => self.block(fx, &b.stmts),
                    Some(ast::Else::If(s)) => {
                        let mut v = Vec::new();
                        self.stmt(fx, s, &mut v);
                        v
                    }
                };
                fx.ctx |= after_then.0;
                fx.after_await |= after_then.1;
                match const_bool(&cond) {
                    Some(true) => out.extend(t),
                    Some(false) => out.extend(e),
                    None => out.push(S::Stmt::If(cond, t, e)),
                }
            }
            StmtKind::While(c, body) => {
                if has_await(&body.stmts) {
                    fx.ctx |= ctx::FAILURE;
                }
                let mut pre = Vec::new();
                let cond = self.cond(fx, c, &mut pre);
                if !pre.is_empty() {
                    self.err(fx.src, c.span, "a loop condition must be simple (use a variable)");
                }
                let b = self.block(fx, &body.stmts);
                out.push(S::Stmt::While(cond, b));
            }
            StmtKind::For(name, over, body) => self.for_loop(fx, name, over, body, line, out),
            StmtKind::Guard(c, otherwise) => {
                const MUST_END: &str = "a guard's else must end the route (reply, drop, exit, return, or an Action call)";
                let syntax_ok = ends_route(otherwise);
                if !syntax_ok {
                    self.err(fx.src, otherwise.span, MUST_END);
                }
                let cond = self.guard_cond(fx, c, out);
                let mut alt = Vec::new();
                let errs = self.diags.len();
                self.stmt(fx, otherwise, &mut alt);
                // A call ends the route only if it is an Action (it lowers
                // to `…; exit;`); one that returns nothing falls through.
                if syntax_ok && self.diags.len() == errs && !matches!(alt.last(), Some(S::Stmt::Exit | S::Stmt::Drop | S::Stmt::Return(_))) {
                    self.err(fx.src, otherwise.span, MUST_END);
                }
                out.push(S::Stmt::If(not(cond), alt, vec![]));
            }
            StmtKind::Match(subject, arms) => self.match_stmt(fx, subject, arms, line, out),
            StmtKind::Return(None) => {
                let ret = self.fns.get(&fx.key).map_or(Ty::Void, |f| f.ret.clone());
                if ret == Ty::Bool {
                    self.err(fx.src, s.span, "this function returns Bool: return true or false");
                }
                out.push(if self.fns.get(&fx.key).is_none_or(|f| f.is_main) { S::Stmt::Exit } else { S::Stmt::Return(None) });
            }
            StmtKind::Return(Some(e)) => {
                let ret = self.fns.get(&fx.key).map_or(Ty::Void, |f| f.ret.clone());
                let v = self.expr(fx, e, out);
                match (&ret, &v.ty) {
                    (Ty::Error, _) | (_, Ty::Error) => {}
                    (Ty::Action | Ty::Void, Ty::Action) => {
                        if !matches!(out.last(), Some(S::Stmt::Exit)) {
                            out.push(S::Stmt::Exit);
                        }
                    }
                    (Ty::Bool, Ty::Bool | Ty::Any) => {
                        out.push(S::Stmt::If(v.e, vec![S::Stmt::Return(Some(S::Expr::Int(1)))], vec![S::Stmt::Return(Some(S::Expr::Int(-1)))]));
                    }
                    (r, t) => self.err(
                        fx.src,
                        e.span,
                        format!("this function returns {}, found {}", if *r == Ty::Void { "nothing".into() } else { r.name() }, t.name()),
                    ),
                }
            }
            StmtKind::Drop => out.push(S::Stmt::Drop),
            StmtKind::Exit => out.push(S::Stmt::Exit),
            StmtKind::Break => out.push(S::Stmt::Break),
            StmtKind::Expr(e) if matches!(e.kind, ExprKind::Await(_)) => self.await_stmt(fx, None, e, line, out),
            StmtKind::Expr(e) => {
                let v = self.expr(fx, e, out);
                match v.ty {
                    Ty::Action => {} // already lowered with its exit
                    Ty::Void | Ty::Bool | Ty::Error | Ty::Any => {
                        if !matches!(v.e, S::Expr::Int(_)) {
                            out.push(S::Stmt::Expr(v.e));
                        }
                    }
                    // `hits.incr(ip)` on its own: count, ignore the result.
                    Ty::Int if matches!(&v.e, S::Expr::Pv(p, _) if p.starts_with("$shtinc(") || p.starts_with("$shtdec(")) => {
                        let t = self.temp();
                        out.push(S::Stmt::Assign(Self::set_target(&t), v.e, line));
                    }
                    t => self.err(fx.src, e.span, format!("this value ({}) is not used", t.name())),
                }
            }
        }
    }

    /// `guard msg.max_forwards > 0` keeps Kamailio's meaning: check and
    /// decrement (maxfwd's `mf_process_maxfwd_header`).
    pub(super) fn guard_cond(&mut self, fx: &mut Fx, c: &Expr, out: &mut Vec<S::Stmt>) -> S::Expr {
        if let ExprKind::Binary(BinOp::Gt, a, b) = &c.kind
            && is_field(a, &fx.msg_name, "max_forwards")
            && matches!(b.kind, ExprKind::Int(0))
        {
            return call("mf_process_maxfwd_header", vec![S::RawArg::Int(70)], line_of(fx.src, c.span));
        }
        self.cond(fx, c, out)
    }

    pub(super) fn assign(&mut self, fx: &mut Fx, target: &Expr, value: &Expr, line: usize, out: &mut Vec<S::Stmt>) {
        // In a test: `location.lookup = false` mocks the function.
        if fx.event == "test"
            && let Some(f) = self.sig_of(target)
        {
            let rc = match &value.kind {
                ExprKind::Bool(b) => {
                    if *b {
                        1
                    } else {
                        -1
                    }
                }
                ExprKind::Int(n) if *n != 0 => *n,
                _ => {
                    self.err(fx.src, value.span, "a mock returns true, false or a non-zero number");
                    return;
                }
            };
            if let Some(t) = self.tests.last_mut() {
                t.mocks.push((f, rc));
            }
            return;
        }
        // A mock of a function the namespace doesn't have: say so.
        if fx.event == "test"
            && let ExprKind::Field(b, n) = &target.kind
            && let ExprKind::Ident(ns) = &b.kind
            && !fx.locals.contains_key(ns)
            && let Some(fns) = self.env.namespaces.get(ns)
        {
            let known: Vec<&str> = fns.keys().map(String::as_str).collect();
            let msg = format!("{ns} has no function {}(){} to mock", n.text, suggest(&n.text, known));
            self.err(fx.src, n.span, msg);
            return;
        }
        // d.caller = v (in dialog handlers) / dialog.caller = v (in routes).
        if let ExprKind::Field(base, name) = &target.kind
            && let ExprKind::Ident(b) = &base.kind
            && ((b == "dialog" && !fx.locals.contains_key(b)) || (*b == fx.msg_name && fx.msg_ty == Ty::Dialog))
            && (b == "dialog" || self.dlg_vars.contains_key(&name.text) || !EVENT_FIELDS.iter().any(|(t, f, ..)| *t == "Dialog" && *f == name.text))
        {
            let Some(want) = self.dlg_vars.get(&name.text).cloned() else {
                let known: Vec<&str> = self.dlg_vars.keys().map(String::as_str).collect();
                self.err(fx.src, name.span, format!("no `dialog var {}`{}", name.text, suggest(&name.text, known)));
                return;
            };
            let v = self.expr(fx, value, out);
            if v.ty != want && v.ty != Ty::Error && want != Ty::Error {
                self.err(fx.src, value.span, format!("dialog var {} is {}, found {}", name.text, want.name(), v.ty.name()));
            }
            let pv = format!("$dlg_var({})", name.text);
            if let Some(b) = const_bool(&v.e).filter(|_| v.ty == Ty::Bool) {
                out.push(S::Stmt::Assign(pv, S::Expr::Int(i64::from(b)), line));
            } else if v.ty == Ty::Bool {
                out.push(S::Stmt::If(v.e, vec![S::Stmt::Assign(pv.clone(), S::Expr::Int(1), line)], vec![S::Stmt::Assign(pv, S::Expr::Int(0), line)]));
            } else {
                out.push(S::Stmt::Assign(pv, v.e, line));
            }
            return;
        }
        // msg.headers["X"] = v → replace the header.
        if let ExprKind::Index(base, idx) = &target.kind
            && is_field(base, &fx.msg_name, "headers")
        {
            let name = self.header_name(fx, idx);
            let v = self.expr(fx, value, out);
            if !matches!(v.ty, Ty::Str | Ty::Int | Ty::Error | Ty::Any) {
                self.err(fx.src, value.span, format!("a header value is text, found {}", v.ty.name()));
            }
            let raw = self.raw(fx, v, line, out);
            let text = match raw {
                S::RawArg::Str(s) => s,
                S::RawArg::Int(i) => i.to_string(),
                S::RawArg::Pv(p) => p,
            };
            out.push(S::Stmt::Expr(call("remove_hf", vec![S::RawArg::Str(name.clone())], line)));
            out.push(S::Stmt::Expr(call("append_hf", vec![S::RawArg::Str(format!("{name}: {text}\r\n"))], line)));
            return;
        }
        if let ExprKind::Call(c, args) = &target.kind
            && matches!(&c.kind, ExprKind::Ident(n) if n == "pv")
        {
            let Some(p) = self.pv_name(fx, args, target.span) else { return };
            let v = self.expr(fx, value, out);
            if matches!(v.ty, Ty::Request | Ty::Reply | Ty::Action | Ty::Void | Ty::Result) {
                self.err(fx.src, value.span, format!("{} can't be stored", v.ty.name()));
            }
            // Exactly as written: `$avp(x) = v` adds a value, as in a .cfg.
            if v.ty == Ty::Bool {
                out.push(S::Stmt::If(v.e, vec![S::Stmt::Assign(p.clone(), S::Expr::Int(1), line)], vec![S::Stmt::Assign(p, S::Expr::Int(-1), line)]));
            } else {
                out.push(S::Stmt::Assign(p, v.e, line));
            }
            return;
        }
        if let ExprKind::Ident(n) = &target.kind {
            let Some(l) = fx.locals.get(n) else {
                self.err(fx.src, target.span, format!("{n} is not defined (use `let {n} = …`)"));
                return;
            };
            let (avp, ty) = (l.avp.clone(), l.ty.clone());
            let v = self.expr(fx, value, out);
            if v.ty != ty && v.ty != Ty::Error && ty != Ty::Error && v.ty != Ty::Any && ty != Ty::Any {
                self.err(fx.src, value.span, format!("{n} is {}, found {}", ty.name(), v.ty.name()));
            }
            self.store(&avp, v, line, out);
        } else {
            let Some(path) = field_path(target, &fx.msg_name) else {
                self.err(fx.src, target.span, "can't assign to this (a local, a msg field or msg.headers[\"X\"])");
                return;
            };
            let Some(f) = msg::field(&path) else {
                self.err(fx.src, target.span, format!("msg has no field {path:?}{}", suggest(&path, msg::FIELDS.iter().map(|f| f.path))));
                return;
            };
            if !f.settable || fx.msg_ty == Ty::Reply {
                self.err(fx.src, target.span, format!("msg.{path} can't be changed{}", if fx.msg_ty == Ty::Reply { " on a reply" } else { "" }));
                return;
            }
            let v = self.expr(fx, value, out);
            let want = field_ty(f.ty);
            if v.ty != want && v.ty != Ty::Error && v.ty != Ty::Any && !(want == Ty::Str && v.ty == Ty::Int) {
                self.err(fx.src, value.span, format!("msg.{path} is {}, found {}", want.name(), v.ty.name()));
            }
            out.push(S::Stmt::Assign(f.pv.to_string(), v.e, line));
        }
    }

    pub(super) fn header_name(&mut self, fx: &mut Fx, idx: &Expr) -> String {
        match &idx.kind {
            ExprKind::Str(parts) if parts.len() == 1 => match parts.as_slice() {
                [StrPart::Lit(s)] if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') => s.clone(),
                _ => {
                    self.err(fx.src, idx.span, "a header name is a plain word (\"X-Foo\")");
                    "X".into()
                }
            },
            _ => {
                self.err(fx.src, idx.span, "a header name is a literal string (\"X-Foo\")");
                "X".into()
            }
        }
    }
}
