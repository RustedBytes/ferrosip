//! Lowering `match`: arms over values and over `await` results, and pattern conditions.

use super::*;

impl Compiler<'_> {
    pub(super) fn match_stmt(&mut self, fx: &mut Fx, subject: &Expr, arms: &[ast::Arm], line: usize, out: &mut Vec<S::Stmt>) {
        let v = self.expr(fx, subject, out);
        if v.ty == Ty::Result {
            let S::Expr::Pv(base, _) = v.e else { return };
            return self.match_result(fx, &base, subject.span, arms, out);
        }
        // Evaluate once.
        let subj = match &v.e {
            S::Expr::Pv(..) | S::Expr::Int(_) | S::Expr::Str(_) => v.e.clone(),
            _ => {
                let t = self.temp();
                out.push(S::Stmt::Assign(Self::set_target(&t), v.e.clone(), line));
                S::Expr::Pv(t, line)
            }
        };
        let mut chain: Vec<(Option<S::Expr>, Vec<S::Stmt>)> = Vec::new();
        // Each arm starts where the `match` does (an `await` in one doesn't
        // put the next after it); afterwards the code may follow any arm.
        let before = (fx.ctx, fx.after_await);
        let mut after = before;
        for arm in arms {
            (fx.ctx, fx.after_await) = before;
            let mut conds = Vec::new();
            let mut wild = false;
            for p in &arm.pats {
                match self.pat_cond(fx, p, &subj, &v.ty) {
                    Some(c) => conds.push(c),
                    None => wild = true,
                }
            }
            let mut cond = if wild { None } else { conds.into_iter().reduce(|a, b| bin(S::BinOp::Or, a, b)) };
            if let Some(g) = &arm.guard {
                let mut pre = Vec::new();
                let gc = self.cond(fx, g, &mut pre);
                if !pre.is_empty() {
                    self.err(fx.src, g.span, "a match guard must be simple (compute it into a variable first)");
                }
                cond = Some(match cond {
                    Some(c) => bin(S::BinOp::And, c, gc),
                    None => gc,
                });
            }
            let body = match &arm.body {
                ast::ArmBody::Block(b) => self.block(fx, &b.stmts),
                ast::ArmBody::Stmt(s) => {
                    let mut v = Vec::new();
                    self.stmt(fx, s, &mut v);
                    v
                }
            };
            chain.push((cond, body));
            after = (after.0 | fx.ctx, after.1 || fx.after_await);
        }
        (fx.ctx, fx.after_await) = after;
        // if c1 { b1 } else if c2 { b2 } … else { b_wild }
        let mut acc: Vec<S::Stmt> = Vec::new();
        for (cond, body) in chain.into_iter().rev() {
            acc = match cond {
                None => body,
                Some(c) => vec![S::Stmt::If(c, body, acc)],
            };
        }
        out.extend(acc);
    }

    /// `match res { Final(r) [if …] => …, Timeout => …, _ => … }` on an
    /// `await` result: an if-chain on its `__timeout` / `__code` values.
    /// Every outcome must be handled.
    pub(super) fn match_result(&mut self, fx: &mut Fx, base: &str, span: Span, arms: &[ast::Arm], out: &mut Vec<S::Stmt>) {
        let line = line_of(fx.src, span);
        let timeout = || bin(S::BinOp::Gt, S::Expr::Pv(Self::sub(base, "timeout"), line), S::Expr::Int(0));
        let (mut final_done, mut timeout_done) = (false, false);
        let mut chain: Vec<(Option<S::Expr>, Vec<S::Stmt>)> = Vec::new();
        for arm in arms {
            let mut conds = Vec::new();
            let (mut wild, mut binds) = (false, Vec::new());
            for p in &arm.pats {
                match p {
                    Pat::Wild(_) => wild = true,
                    Pat::Variant(n, b) if n.text == "Timeout" && b.is_none() => {
                        conds.push(timeout());
                        timeout_done |= arm.guard.is_none();
                    }
                    Pat::Variant(n, b) if n.text == "Final" => {
                        conds.push(not(timeout()));
                        final_done |= arm.guard.is_none();
                        if let Some(b) = b.as_ref().filter(|b| b.text != "_") {
                            binds.push(b.text.clone());
                        }
                    }
                    Pat::Variant(n, _) => self.err(fx.src, n.span, format!("an `await` result is Final(r) or Timeout, not {}", n.text)),
                    Pat::Lit(e) => self.err(fx.src, e.span, "an `await` result is Final(r) or Timeout"),
                    Pat::Range(_, _, sp) => self.err(fx.src, *sp, "an `await` result is Final(r) or Timeout (test r.code in the guard)"),
                }
            }
            if wild && arm.guard.is_none() {
                (final_done, timeout_done) = (true, true);
            }
            if binds.len() > 1 || (!binds.is_empty() && arm.pats.len() > 1) {
                self.err(fx.src, arm.span, "bind the reply in a single Final(r) pattern");
            }
            // The bound reply is visible in the guard and the body.
            let shadowed: Vec<(String, Option<Local>)> =
                binds.iter().map(|b| (b.clone(), fx.locals.insert(b.clone(), Local { avp: base.to_string(), ty: Ty::Final }))).collect();
            let mut cond = if wild { None } else { conds.into_iter().reduce(|a, b| bin(S::BinOp::Or, a, b)) };
            if let Some(g) = &arm.guard {
                let mut pre = Vec::new();
                let gc = self.cond(fx, g, &mut pre);
                if !pre.is_empty() {
                    self.err(fx.src, g.span, "a match guard must be simple (compute it into a variable first)");
                }
                cond = Some(match cond {
                    Some(c) => bin(S::BinOp::And, c, gc),
                    None => gc,
                });
            }
            let body = match &arm.body {
                ast::ArmBody::Block(b) => self.block(fx, &b.stmts),
                ast::ArmBody::Stmt(st) => {
                    let mut v = Vec::new();
                    self.stmt(fx, st, &mut v);
                    v
                }
            };
            for (name, old) in shadowed {
                match old {
                    Some(l) => fx.locals.insert(name, l),
                    None => fx.locals.remove(&name),
                };
            }
            chain.push((cond, body));
        }
        if !final_done || !timeout_done {
            let missing = match (final_done, timeout_done) {
                (false, false) => "Final(_) and Timeout",
                (false, true) => "Final(_) (without a guard)",
                _ => "Timeout",
            };
            self.err(fx.src, span, format!("this match doesn't handle every result: add {missing} (or `_`)"));
        }
        let mut acc: Vec<S::Stmt> = Vec::new();
        for (cond, body) in chain.into_iter().rev() {
            acc = match cond {
                None => body,
                Some(c) => vec![S::Stmt::If(c, body, acc)],
            };
        }
        out.extend(acc);
    }

    /// The condition for one pattern (`None` = matches anything).
    pub(super) fn pat_cond(&mut self, fx: &mut Fx, p: &Pat, subj: &S::Expr, ty: &Ty) -> Option<S::Expr> {
        let eq = |b: S::Expr| bin(S::BinOp::Eq, subj.clone(), b);
        match p {
            Pat::Wild(_) => None,
            Pat::Range(a, b, _) => {
                let (a, b) = (self.pat_int(fx, a), self.pat_int(fx, b));
                Some(bin(S::BinOp::And, bin(S::BinOp::Ge, subj.clone(), S::Expr::Int(a)), bin(S::BinOp::Le, subj.clone(), S::Expr::Int(b))))
            }
            Pat::Lit(e) => {
                let mut pre = Vec::new();
                let v = self.expr(fx, e, &mut pre);
                Some(eq(v.e))
            }
            Pat::Variant(n, bind) => {
                if bind.is_some() || matches!(n.text.as_str(), "Final" | "Timeout") {
                    self.err(fx.src, n.span, format!("{} only matches an `await` result", n.text));
                    return Some(S::Expr::Int(0));
                }
                match ty {
                    Ty::Method => {
                        if !msg::METHODS.contains(&n.text.as_str()) {
                            self.err(fx.src, n.span, format!("unknown method {}{}", n.text, suggest(&n.text, msg::METHODS.iter().copied())));
                        }
                        Some(eq(S::Expr::Str(n.text.clone())))
                    }
                    Ty::Transport => {
                        if let Some((_, pr)) = msg::TRANSPORTS.iter().find(|(t, _)| *t == n.text) {
                            Some(eq(S::Expr::Str(pr.to_string())))
                        } else {
                            self.err(fx.src, n.span, format!("unknown transport {}", n.text));
                            Some(S::Expr::Int(0))
                        }
                    }
                    Ty::Int | Ty::Any => {
                        if let Some(code) = msg::status_code(&n.text) {
                            Some(eq(S::Expr::Int(code)))
                        } else {
                            let hint = suggest(&n.text, msg::STATUS_CODES.iter().map(|(s, _)| *s));
                            self.err(fx.src, n.span, format!("unknown status code {}{hint}", n.text));
                            Some(S::Expr::Int(0))
                        }
                    }
                    _ => {
                        self.err(fx.src, n.span, format!("{} is not a value of {}", n.text, ty.name()));
                        Some(S::Expr::Int(0))
                    }
                }
            }
        }
    }

    /// A range pattern's end: a number or a status code name (`Ringing`).
    pub(super) fn pat_int(&mut self, fx: &Fx, e: &Expr) -> i64 {
        match &e.kind {
            ExprKind::Int(i) => *i,
            ExprKind::Ident(n) => msg::status_code(n).unwrap_or_else(|| {
                let hint = suggest(n, msg::STATUS_CODES.iter().map(|(s, _)| *s));
                self.err(fx.src, e.span, format!("unknown status code {n}{hint}"));
                0
            }),
            _ => {
                self.err(fx.src, e.span, "a range pattern's ends are numbers or status code names");
                0
            }
        }
    }
}
