//! Lowering expressions: operators, strings, names, fields and table methods.

use super::*;

impl Compiler<'_> {
    /// A condition: true/false.
    pub(super) fn cond(&mut self, fx: &mut Fx, e: &Expr, out: &mut Vec<S::Stmt>) -> S::Expr {
        let v = self.expr(fx, e, out);
        match v.ty {
            // A Kamailio value tests as in a .cfg (a function's result > 0).
            Ty::Bool | Ty::Error | Ty::Any => v.e,
            t => {
                self.err(fx.src, e.span, format!("expected a condition (Bool), found {}", t.name()));
                S::Expr::Int(0)
            }
        }
    }

    pub(super) fn expr(&mut self, fx: &mut Fx, e: &Expr, out: &mut Vec<S::Stmt>) -> V {
        let line = line_of(fx.src, e.span);
        match &e.kind {
            ExprKind::Int(n) => V { e: S::Expr::Int(*n), ty: Ty::Int },
            ExprKind::Bool(b) => V { e: truth(*b), ty: Ty::Bool },
            ExprKind::Duration(ms, _) => V { e: S::Expr::Int(clamp_i64(*ms)), ty: Ty::Duration },
            ExprKind::Str(parts) => self.string(fx, parts, line, out),
            ExprKind::Paren(x) => self.expr(fx, x, out),
            ExprKind::Ident(n) => self.ident(fx, n, e.span, line),
            ExprKind::Field(..) | ExprKind::Index(..) => self.field(fx, e, line, out),
            ExprKind::Call(callee, args) => self.call(fx, callee, args, e.span, line, out),
            ExprKind::Await(_) => {
                self.err(fx.src, e.span, "`await` arrives in the next step of phase 2; write `let res = await …`");
                V::err()
            }
            ExprKind::Unary(UnOp::Not, x) => {
                let c = self.expr(fx, x, out);
                // `!pv("$x")` is a Kamailio value too (1 or 0).
                if c.ty == Ty::Any {
                    return V { e: S::Expr::Not(Box::new(c.e)), ty: Ty::Any };
                }
                let c = match c.ty {
                    Ty::Bool | Ty::Error => c.e,
                    t => {
                        self.err(fx.src, x.span, format!("expected a condition (Bool), found {}", t.name()));
                        S::Expr::Int(0)
                    }
                };
                V { e: not(c), ty: Ty::Bool }
            }
            ExprKind::Unary(UnOp::Neg, x) => {
                let v = self.expr(fx, x, out);
                if !matches!(v.ty, Ty::Int | Ty::Error | Ty::Any) {
                    self.err(fx.src, x.span, format!("can't negate {}", v.ty.name()));
                }
                V { e: S::Expr::Neg(Box::new(v.e)), ty: Ty::Int }
            }
            ExprKind::Range(..) => {
                self.err(fx.src, e.span, "a range is only used with `in` (x in 200..299) or as a match pattern");
                V::err()
            }
            ExprKind::List(_) => {
                self.err(fx.src, e.span, "a list is only used with `in` (x in [a, b])");
                V::err()
            }
            ExprKind::Binary(op, a, b) => self.binary(fx, *op, a, b, e.span, line, out),
        }
    }

    pub(super) fn binary(&mut self, fx: &mut Fx, op: BinOp, a: &Expr, b: &Expr, span: Span, line: usize, out: &mut Vec<S::Stmt>) -> V {
        match op {
            BinOp::And | BinOp::Or => {
                let x = self.cond(fx, a, out);
                // The right side's pre-statements would run unconditionally.
                let mut pre = Vec::new();
                let y = self.cond(fx, b, &mut pre);
                if !pre.is_empty() {
                    self.err(fx.src, b.span, "this side of && / || must be simple (compute it into a variable first)");
                }
                V { e: logic(sop(op).unwrap_or(S::BinOp::And), x, y), ty: Ty::Bool }
            }
            BinOp::In => {
                let x = self.expr(fx, a, out);
                let xe = match &x.e {
                    S::Expr::Pv(..) | S::Expr::Int(_) | S::Expr::Str(_) => x.e.clone(),
                    _ => {
                        let t = self.temp();
                        out.push(S::Stmt::Assign(Self::set_target(&t), x.e.clone(), line));
                        S::Expr::Pv(t, line)
                    }
                };
                match &b.kind {
                    ExprKind::Range(lo, hi) => {
                        let (l, h) = (self.expr(fx, lo, out), self.expr(fx, hi, out));
                        if !matches!(x.ty, Ty::Int | Ty::Error) || !matches!(l.ty, Ty::Int | Ty::Error) || !matches!(h.ty, Ty::Int | Ty::Error) {
                            self.err(fx.src, span, "a range compares integers");
                        }
                        V { e: bin(S::BinOp::And, bin(S::BinOp::Ge, xe.clone(), l.e), bin(S::BinOp::Le, xe, h.e)), ty: Ty::Bool }
                    }
                    ExprKind::List(items) if !items.is_empty() => {
                        let mut acc = None;
                        for it in items {
                            let v = self.value_like(fx, it, &x.ty, out);
                            let c = bin(S::BinOp::Eq, xe.clone(), v.e);
                            acc = Some(match acc {
                                None => c,
                                Some(p) => bin(S::BinOp::Or, p, c),
                            });
                        }
                        V { e: acc.unwrap_or(S::Expr::Int(0)), ty: Ty::Bool }
                    }
                    _ => {
                        self.err(fx.src, b.span, "`in` takes a range (200..299) or a list ([a, b])");
                        V::err()
                    }
                }
            }
            BinOp::Eq | BinOp::Ne => {
                let x = self.expr(fx, a, out);
                let y = self.value_like(fx, b, &x.ty, out);
                if !comparable(&x.ty, &y.ty) {
                    self.err(fx.src, span, format!("can't compare {} with {}", x.ty.name(), y.ty.name()));
                }
                V { e: bin(sop(op).unwrap_or(S::BinOp::Eq), x.e, y.e), ty: Ty::Bool }
            }
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let (x, y) = (self.expr(fx, a, out), self.expr(fx, b, out));
                for (v, s) in [(&x, a.span), (&y, b.span)] {
                    if !matches!(v.ty, Ty::Int | Ty::Duration | Ty::Error | Ty::Any) {
                        self.err(fx.src, s, format!("< and > compare numbers, found {}", v.ty.name()));
                    }
                }
                V { e: bin(sop(op).unwrap_or(S::BinOp::Lt), x.e, y.e), ty: Ty::Bool }
            }
            BinOp::Match => {
                let x = self.expr(fx, a, out);
                let y = self.expr(fx, b, out);
                if !matches!(x.ty, Ty::Str | Ty::Error | Ty::Any) || !matches!(y.ty, Ty::Str | Ty::Error | Ty::Any) {
                    self.err(fx.src, span, "=~ matches text against a regular expression string");
                }
                V { e: bin(S::BinOp::Match, x.e, y.e), ty: Ty::Bool }
            }
            BinOp::Add => {
                let (x, y) = (self.expr(fx, a, out), self.expr(fx, b, out));
                let ty = match (&x.ty, &y.ty) {
                    (Ty::Int, Ty::Int) => Ty::Int,
                    (Ty::Duration, Ty::Duration) => Ty::Duration,
                    (Ty::Str, Ty::Str | Ty::Int) | (Ty::Int, Ty::Str) => Ty::Str,
                    (Ty::Error, t) | (t, Ty::Error) => t.clone(),
                    (Ty::Any, Ty::Any | Ty::Int | Ty::Str) | (Ty::Int | Ty::Str, Ty::Any) => Ty::Any,
                    (p, q) => {
                        self.err(fx.src, span, format!("can't add {} and {}", p.name(), q.name()));
                        Ty::Error
                    }
                };
                // The script's `+` takes its type from the left operand: an
                // Int on the left would add, so start from "" to concatenate.
                let left = if (&x.ty, &y.ty) == (&Ty::Int, &Ty::Str) { bin(S::BinOp::Add, S::Expr::Str(String::new()), x.e) } else { x.e };
                V { e: bin(S::BinOp::Add, left, y.e), ty }
            }
            BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                let (x, y) = (self.expr(fx, a, out), self.expr(fx, b, out));
                if !matches!(x.ty, Ty::Int | Ty::Duration | Ty::Error | Ty::Any) || !matches!(y.ty, Ty::Int | Ty::Error | Ty::Duration | Ty::Any) {
                    self.err(fx.src, span, format!("arithmetic needs numbers, found {} and {}", x.ty.name(), y.ty.name()));
                }
                let ty = if x.ty == Ty::Duration { Ty::Duration } else { Ty::Int };
                V { e: bin(sop(op).unwrap_or(S::BinOp::Sub), x.e, y.e), ty }
            }
        }
    }

    /// A value compared with something of type `like`: bare names become
    /// methods / transports where that's what the other side is.
    pub(super) fn value_like(&mut self, fx: &mut Fx, e: &Expr, like: &Ty, out: &mut Vec<S::Stmt>) -> V {
        if let ExprKind::Ident(n) = &e.kind {
            if *like == Ty::Method && msg::METHODS.contains(&n.as_str()) {
                return V { e: S::Expr::Str(n.clone()), ty: Ty::Method };
            }
            if *like == Ty::Transport
                && let Some((_, pr)) = msg::TRANSPORTS.iter().find(|(t, _)| t == n)
            {
                return V { e: S::Expr::Str(pr.to_string()), ty: Ty::Transport };
            }
        }
        self.expr(fx, e, out)
    }

    pub(super) fn string(&mut self, fx: &mut Fx, parts: &[StrPart], line: usize, out: &mut Vec<S::Stmt>) -> V {
        let mut s = String::new();
        // Where a bare `$si` was just added: text right after it that
        // continues the name needs the `$(si)` form.
        let mut bare: Option<usize> = None;
        for p in parts {
            match p {
                StrPart::Lit(l) => {
                    if let Some(at) = bare.take()
                        && l.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == '[')
                    {
                        // `at` is where the variable (`$name`) starts.
                        let name = s.get(at..).and_then(|v| v.strip_prefix('$')).unwrap_or_default().to_string();
                        s.truncate(at);
                        let _ = write!(s, "$({name})");
                    }
                    s.push_str(&l.replace('$', "$$"));
                }
                StrPart::Expr(x) => {
                    bare = None;
                    let v = self.expr(fx, x, out);
                    match (&v.e, &v.ty) {
                        (_, Ty::Request | Ty::Reply | Ty::Action | Ty::Void | Ty::Result) => {
                            self.err(fx.src, x.span, format!("{} can't go in a string", v.ty.name()));
                        }
                        (S::Expr::Pv(p, _), _) => {
                            if !p.contains('(') {
                                bare = Some(s.len());
                            }
                            s.push_str(p);
                        }
                        (S::Expr::Int(i), _) => s.push_str(&i.to_string()),
                        (S::Expr::Str(t), _) => s.push_str(t),
                        _ => {
                            let t = self.temp();
                            self.store(&t, v, line, out);
                            s.push_str(&t);
                        }
                    }
                }
            }
        }
        V { e: S::Expr::Str(s), ty: Ty::Str }
    }

    pub(super) fn ident(&mut self, fx: &mut Fx, n: &str, span: Span, line: usize) -> V {
        if let Some(l) = fx.locals.get(n) {
            let pv = S::Expr::Pv(l.avp.clone(), line);
            return match l.ty {
                Ty::Bool => V { e: bin(S::BinOp::Gt, pv, S::Expr::Int(0)), ty: Ty::Bool },
                ref t => V { e: pv, ty: t.clone() },
            };
        }
        if n == fx.msg_name {
            return V { e: S::Expr::Int(0), ty: fx.msg_ty.clone() };
        }
        if let Some(&f) = self.flags.get(n) {
            return V { e: S::Expr::Int(i64::from(f)), ty: Ty::Flag };
        }
        if let Some(&b) = self.branch_flags.get(n) {
            return V { e: S::Expr::Int(i64::from(b)), ty: Ty::BranchFlag };
        }
        if msg::METHODS.contains(&n) {
            return V { e: S::Expr::Str(n.to_string()), ty: Ty::Method };
        }
        if let Some((_, pr)) = msg::TRANSPORTS.iter().find(|(t, _)| *t == n) {
            return V { e: S::Expr::Str(pr.to_string()), ty: Ty::Transport };
        }
        if let Some(code) = msg::status_code(n) {
            return V { e: S::Expr::Int(code), ty: Ty::Int };
        }
        let mut known: Vec<String> = fx.locals.keys().cloned().collect();
        known.push(fx.msg_name.clone());
        known.extend(self.flags.keys().cloned());
        known.extend(self.branch_flags.keys().cloned());
        known.extend(msg::STATUS_CODES.iter().map(|(n, _)| n.to_string()));
        self.err(fx.src, span, format!("{n} is not defined{}", suggest(n, known.iter().map(String::as_str))));
        V::err()
    }

    /// `msg.<path>`, `msg.headers["X"]`, `features.x`.
    pub(super) fn field(&mut self, fx: &mut Fx, e: &Expr, line: usize, out: &mut Vec<S::Stmt>) -> V {
        if let ExprKind::Field(base, name) = &e.kind
            && matches!(&base.kind, ExprKind::Ident(b) if b == "kamailio" && !fx.locals.contains_key(b))
        {
            if name.text == "myself" {
                return V { e: S::Expr::Myself, ty: Ty::Any };
            }
            self.err(fx.src, name.span, format!("kamailio.{} is not a value (kamailio.myself is)", name.text));
            return V::err();
        }
        if let ExprKind::Field(base, name) = &e.kind
            && let ExprKind::Ident(b) = &base.kind
            && let Some(Local { avp, ty: Ty::Record(aw) }) = fx.locals.get(b)
        {
            let (avp, aw) = (avp.clone(), *aw);
            return if let Some((f, _, t)) = aw.fields.iter().find(|(f, ..)| *f == name.text) {
                let pv = S::Expr::Pv(Self::sub(&avp, f), line);
                match t {
                    sip_core::sig::FieldTy::Bool => V { e: bin(S::BinOp::Gt, pv, S::Expr::Int(0)), ty: Ty::Bool },
                    sip_core::sig::FieldTy::Int => V { e: pv, ty: Ty::Int },
                    sip_core::sig::FieldTy::Str => V { e: pv, ty: Ty::Str },
                }
            } else {
                let known: Vec<&str> = aw.fields.iter().map(|(f, ..)| *f).collect();
                self.err(fx.src, name.span, format!("a {} has no {:?}{}", aw.name, name.text, suggest(&name.text, known)));
                V::err()
            };
        }
        if let ExprKind::Field(base, name) = &e.kind
            && let ExprKind::Ident(b) = &base.kind
            && let Some(l) = fx.locals.get(b)
            && matches!(l.ty, Ty::Final | Ty::Result)
        {
            if l.ty == Ty::Result {
                self.err(fx.src, e.span, format!("{b} is an `await` result: match it (Final(r) => … r.{})", name.text));
                return V::err();
            }
            let avp = l.avp.clone();
            return match name.text.as_str() {
                "code" => V { e: S::Expr::Pv(Self::sub(&avp, "code"), line), ty: Ty::Int },
                "reason" => V { e: S::Expr::Pv(Self::sub(&avp, "reason"), line), ty: Ty::Str },
                // False when the relay failed at once: nothing was sent.
                "sent" => V { e: bin(S::BinOp::Gt, S::Expr::Pv(Self::sub(&avp, "rc"), line), S::Expr::Int(0)), ty: Ty::Bool },
                other => {
                    self.err(
                        fx.src,
                        name.span,
                        format!("the final reply has code, reason and sent, not {other}{}", suggest(other, ["code", "reason", "sent"])),
                    );
                    V::err()
                }
            };
        }
        // `txn.code` / `txn.reason`: the reply `txn.status_is()` tests (the
        // winning reply in a failure handler, the current one in a reply
        // handler).
        if let ExprKind::Field(base, name) = &e.kind
            && matches!(&base.kind, ExprKind::Ident(b) if b == "txn" && !fx.locals.contains_key(b))
        {
            let (pv, ty) = match name.text.as_str() {
                "code" => ("$T_reply_code", Ty::Int),
                "reason" => ("$T_reply_reason", Ty::Str),
                other => {
                    self.err(fx.src, name.span, format!("txn has code and reason, not {other}{}", suggest(other, ["code", "reason"])));
                    return V::err();
                }
            };
            if fx.ctx & !(ctx::FAILURE | ctx::REPLY | ctx::BRANCH) != 0 {
                self.err(fx.src, e.span, format!("txn.{} is only known in a failure, reply or branch handler", name.text));
            }
            return V { e: S::Expr::Pv(pv.into(), line), ty };
        }
        if let ExprKind::Field(base, name) = &e.kind
            && let ExprKind::Ident(b) = &base.kind
            && self.config_names.contains(b)
            && !fx.locals.contains_key(b)
        {
            return match self.env.features.get(&name.text) {
                Some(Feature::Bool(v)) => V { e: truth(*v), ty: Ty::Bool },
                Some(Feature::Int(i)) => V { e: S::Expr::Int(*i), ty: Ty::Int },
                Some(Feature::Str(s)) => V { e: s_str(s), ty: Ty::Str },
                None => {
                    let known: Vec<&str> = self.env.features.keys().map(String::as_str).collect();
                    self.err(fx.src, name.span, format!("no [feature] {:?} in ferrosip.toml{}", name.text, suggest(&name.text, known)));
                    V::err()
                }
            };
        }
        if let ExprKind::Index(base, idx) = &e.kind {
            if is_field(base, &fx.msg_name, "headers") {
                let n = self.header_name(fx, idx);
                return V { e: S::Expr::Pv(format!("$hdr({n})"), line), ty: Ty::Str };
            }
            self.err(fx.src, e.span, "only msg.headers[\"Name\"] can be indexed");
            return V::err();
        }
        // `dialog.<var>` in routes: the current dialog's variable.
        if let ExprKind::Field(base, name) = &e.kind
            && matches!(&base.kind, ExprKind::Ident(b) if b == "dialog" && !fx.locals.contains_key(b))
        {
            return self.dlg_var(fx, name, line);
        }
        if let ExprKind::Field(base, _) = &e.kind
            && let ExprKind::Ident(b) = &base.kind
            && self.tables.contains_key(b)
            && !fx.locals.contains_key(b)
        {
            self.err(fx.src, e.span, format!("{b} is a shared table: use {b}.get(key), .set(key, value), .contains(key)…"));
            return V::err();
        }
        let Some(path) = field_path(e, &fx.msg_name) else {
            self.err(fx.src, e.span, format!("{} is not a msg field", crate::fmt::expr(e)));
            return V::err();
        };
        if matches!(fx.msg_ty, Ty::Dialog | Ty::Http | Ty::Dest | Ty::Source | Ty::DiamReq | Ty::DiamAns) {
            return self.event_field(fx, &path, e.span, line);
        }
        match path.as_str() {
            "has_to_tag" => return V { e: call("has_totag", vec![], line), ty: Ty::Bool },
            "has_sdp" => return V { e: call("has_body", vec![S::RawArg::Str("application/sdp".into())], line), ty: Ty::Bool },
            "max_forwards" => return V { e: S::Expr::Pv("$hdr(Max-Forwards)".into(), line), ty: Ty::Int },
            _ => {}
        }
        let _ = out;
        if let Some(f) = msg::field(&path) {
            let ok = if fx.msg_ty == Ty::Reply { f.reply } else { f.request };
            if !ok {
                self.err(fx.src, e.span, format!("a {} has no {path}", fx.msg_ty.name()));
            }
            V { e: S::Expr::Pv(f.pv.into(), line), ty: field_ty(f.ty) }
        } else {
            let mut known: Vec<&str> = msg::FIELDS.iter().map(|f| f.path).collect();
            known.extend(["has_to_tag", "has_sdp", "max_forwards", "headers"]);
            self.err(fx.src, e.span, format!("msg has no field {path:?}{}", suggest(&path, known)));
            V::err()
        }
    }

    /// A declared dialog variable (`$dlg_var(x)`; stored as text).
    pub(super) fn dlg_var(&mut self, fx: &mut Fx, name: &ast::Name, line: usize) -> V {
        if let Some(t) = self.dlg_vars.get(&name.text).cloned() {
            let pv = S::Expr::Pv(format!("$dlg_var({})", name.text), line);
            match t {
                Ty::Bool => V { e: bin(S::BinOp::Gt, pv, S::Expr::Int(0)), ty: Ty::Bool },
                t => V { e: pv, ty: t },
            }
        } else {
            let known: Vec<&str> = self.dlg_vars.keys().map(String::as_str).collect();
            self.err(fx.src, name.span, format!("no `dialog var {}`{}", name.text, suggest(&name.text, known)));
            V::err()
        }
    }

    /// `d.call_id`, `req.path`, `e.uri`…, and declared dialog variables.
    pub(super) fn event_field(&mut self, fx: &mut Fx, path: &str, span: Span, line: usize) -> V {
        let tn = fx.msg_ty.name();
        if let Some((_, _, pv, t)) = EVENT_FIELDS.iter().find(|(ty, f, ..)| *ty == tn && *f == path) {
            if path == "code" && fx.event != "dialog.failed" {
                self.err(fx.src, span, "d.code is the failure's reply code: only in `on dialog.failed`");
            }
            return V { e: S::Expr::Pv(pv.to_string(), line), ty: field_ty(*t) };
        }
        if fx.msg_ty == Ty::Dialog && self.dlg_vars.contains_key(path) {
            return self.dlg_var(fx, &ast::Name { text: path.to_string(), span }, line);
        }
        let mut known: Vec<&str> = EVENT_FIELDS.iter().filter(|(ty, ..)| *ty == tn).map(|(_, f, ..)| *f).collect();
        known.extend(self.dlg_vars.keys().map(String::as_str).filter(|_| fx.msg_ty == Ty::Dialog));
        self.err(fx.src, span, format!("a {tn} has no {path:?}{}", suggest(path, known)));
        V::err()
    }

    /// The key of `t.get(key)`…, as text for `$sht(t=>key)`.
    pub(super) fn table_key(&mut self, fx: &mut Fx, e: &Expr, line: usize, out: &mut Vec<S::Stmt>) -> String {
        let v = self.expr(fx, e, out);
        if !matches!(v.ty, Ty::Str | Ty::Int | Ty::Error) {
            self.err(fx.src, e.span, format!("a table key is Str or Int, found {}", v.ty.name()));
        }
        match self.raw(fx, v, line, out) {
            S::RawArg::Int(n) => n.to_string(),
            S::RawArg::Str(s) => {
                if s.contains(')') || s.contains("=>") {
                    self.err(fx.src, e.span, "a literal table key can't contain `)` or `=>`");
                }
                s
            }
            S::RawArg::Pv(p) => p,
        }
    }

    /// `bans.get(k)`, `.contains(k)`, `.set(k, v[, ttl: d])`, `.remove(k)`,
    /// `.incr(k)`, `.decr(k)`, `.clear()`.
    pub(super) fn table_method(
        &mut self,
        fx: &mut Fx,
        table: &str,
        m: &ast::Name,
        args: &[ast::CallArg],
        span: Span,
        line: usize,
        out: &mut Vec<S::Stmt>,
    ) -> V {
        // Callers looked the table up.
        let Some(&val) = self.tables.get(table) else { return V::err() };
        let (pos, named): (Vec<&ast::CallArg>, Vec<&ast::CallArg>) = args.iter().partition(|a| a.name.is_none());
        let want = match m.text.as_str() {
            "clear" | "count" => 0,
            "get" | "contains" | "remove" | "incr" | "decr" => 1,
            "set" => 2,
            other => {
                self.err(
                    fx.src,
                    m.span,
                    format!(
                        "a shared table has get, contains, set, remove, incr, decr, clear, count; not {other}{}",
                        suggest(other, ["get", "contains", "set", "remove", "incr", "decr", "clear", "count"])
                    ),
                );
                return V::err();
            }
        };
        if pos.len() != want || named.iter().any(|a| m.text != "set" || a.name.as_ref().is_some_and(|n| n.text != "ttl")) {
            let usage = match m.text.as_str() {
                "clear" | "count" => format!("{table}.{}()", m.text),
                "set" => format!("{table}.set(key, value[, ttl: 30s])"),
                x => format!("{table}.{x}(key)"),
            };
            self.err(fx.src, span, usage);
            return V::err();
        }
        if m.text == "clear" {
            return V { e: call("sht_reset", vec![S::RawArg::Str(table.into())], line), ty: Ty::Void };
        }
        if m.text == "count" {
            // Unexpired keys (every key matches the regex `.`).
            return V { e: S::Expr::Pv(format!("$shtcn({table}=>~~.)"), line), ty: Ty::Int };
        }
        // `pos` holds `want` arguments (checked above): one key, then for
        // `set` the value.
        let (Some(k), value) = (pos.first(), pos.get(1)) else { return V::err() };
        let key = self.table_key(fx, &k.value, line, out);
        let slot = |kind: &str| format!("${kind}({table}=>{key})");
        match m.text.as_str() {
            "get" => {
                let pv = S::Expr::Pv(slot("sht"), line);
                match val {
                    TableVal::Bool => V { e: bin(S::BinOp::Gt, pv, S::Expr::Int(0)), ty: Ty::Bool },
                    // A missing key reads 0 (docs/fsr.md), not $null.
                    TableVal::Int | TableVal::Counter => V { e: S::Expr::Pv(format!("$(sht({table}=>{key}){{s.int}})"), line), ty: Ty::Int },
                    // A missing key reads "" (docs/fsr.md), not $null: the
                    // whole string ({s.substr,0,0}), "" for $null. Still one
                    // variable, so it can be a call's argument anywhere.
                    v @ TableVal::Str => V { e: S::Expr::Pv(format!("$(sht({table}=>{key}){{s.substr,0,0}})"), line), ty: v.ty() },
                }
            }
            // Not `!= $null`: that is also false for a key holding "" or 0.
            "contains" => V { e: S::Expr::Defined(Box::new(S::Expr::Pv(slot("sht"), line))), ty: Ty::Bool },
            "remove" => {
                out.push(S::Stmt::Assign(slot("sht"), S::Expr::Pv("$null".into(), line), line));
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
            "incr" | "decr" => {
                if !matches!(val, TableVal::Int | TableVal::Counter) {
                    self.err(fx.src, m.span, format!("{table} holds {val:?} values: only Int and Counter count"));
                }
                V { e: S::Expr::Pv(slot(if m.text == "incr" { "shtinc" } else { "shtdec" }), line), ty: Ty::Int }
            }
            _ => {
                let Some(value) = value else { return V::err() };
                let v = self.expr(fx, &value.value, out);
                if v.ty != val.ty() && v.ty != Ty::Error {
                    self.err(fx.src, value.value.span, format!("{table} holds {} values, found {}", val.ty().name(), v.ty.name()));
                }
                match named.first() {
                    None => {
                        let t = slot("sht");
                        self.store(&t, v, line, out);
                    }
                    Some(a) => {
                        let ExprKind::Duration(ms, _) = a.value.kind else {
                            self.err(fx.src, a.value.span, "ttl: a duration (30s)");
                            return V::err();
                        };
                        let f = if val == TableVal::Str { "sht_setxs" } else { "sht_setxi" };
                        let raw = self.raw(fx, v, line, out);
                        let k = if key.starts_with('$') { S::RawArg::Pv(key.clone()) } else { S::RawArg::Str(key.clone()) };
                        out.push(S::Stmt::Expr(call(f, vec![S::RawArg::Str(table.into()), k, raw, S::RawArg::Int(clamp_i64(ms / 1000).max(1))], line)));
                    }
                }
                V { e: S::Expr::Int(0), ty: Ty::Void }
            }
        }
    }
}
