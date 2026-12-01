//! Walking the AST: every expression and statement, flattened, and small matchers on expressions.

use super::*;

pub(super) fn each_expr<'a>(e: &'a Expr, f: &mut dyn FnMut(&'a Expr)) {
    f(e);
    match &e.kind {
        ExprKind::Field(a, _) | ExprKind::Unary(_, a) | ExprKind::Await(a) | ExprKind::Paren(a) => each_expr(a, f),
        ExprKind::Index(a, b) | ExprKind::Binary(_, a, b) | ExprKind::Range(a, b) => {
            each_expr(a, f);
            each_expr(b, f);
        }
        ExprKind::Call(c, args) => {
            each_expr(c, f);
            for a in args {
                each_expr(&a.value, f);
            }
        }
        ExprKind::List(xs) => xs.iter().for_each(|x| each_expr(x, f)),
        ExprKind::Str(parts) => {
            for p in parts {
                if let StrPart::Expr(x) = p {
                    each_expr(x, f);
                }
            }
        }
        ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::Duration(..) | ExprKind::Ident(_) => {}
    }
}

impl<'a> Flat<'a> {
    pub(super) fn expr(&mut self, e: &'a Expr) {
        each_expr(e, &mut |x| self.exprs.push(x));
    }

    pub(super) fn block(&mut self, b: &'a Block) {
        self.blocks.push(b);
        for s in &b.stmts {
            self.stmt(s);
        }
    }

    pub(super) fn stmt(&mut self, s: &'a Stmt) {
        self.stmts.push(s);
        match &s.kind {
            StmtKind::Let { value, otherwise, .. } => {
                self.expr(value);
                if let Some(o) = otherwise {
                    self.stmt(o);
                }
            }
            StmtKind::Assign(a, b) => {
                self.expr(a);
                self.expr(b);
            }
            StmtKind::If(c, t, e) => {
                self.expr(c);
                self.block(t);
                match e {
                    Some(Else::Block(b)) => self.block(b),
                    Some(Else::If(s)) => self.stmt(s),
                    None => {}
                }
            }
            StmtKind::While(c, b) => {
                self.expr(c);
                self.block(b);
            }
            StmtKind::For(_, e, b) => {
                self.expr(e);
                self.block(b);
            }
            StmtKind::Guard(c, s) => {
                self.expr(c);
                self.stmt(s);
            }
            StmtKind::Match(e, arms) => {
                self.expr(e);
                self.arms.push(arms);
                for a in arms {
                    for p in &a.pats {
                        if let Pat::Lit(x) = p {
                            self.expr(x);
                        }
                    }
                    if let Some(g) = &a.guard {
                        self.expr(g);
                    }
                    match &a.body {
                        ArmBody::Block(b) => self.block(b),
                        ArmBody::Stmt(s) => self.stmt(s),
                    }
                }
            }
            StmtKind::Return(Some(e)) | StmtKind::Expr(e) => self.expr(e),
            StmtKind::Return(None) | StmtKind::Drop | StmtKind::Exit | StmtKind::Break => {}
        }
    }
}

/// The bodies of an item (and whether it is a test).
pub(super) fn bodies(item: &Item) -> (Vec<&Block>, Vec<&Expr>, bool) {
    match &item.kind {
        ItemKind::Route(f) | ItemKind::Fn(f) => (vec![&f.body], vec![], false),
        ItemKind::On(on) => (vec![&on.body], on.cond.iter().chain(on.args.iter().map(|a| &a.value)).collect(), false),
        ItemKind::Test(_, b) => (vec![b], vec![], true),
        ItemKind::Table { ttl, .. } => (vec![], ttl.iter().collect(), false),
        _ => (vec![], vec![], false),
    }
}

/// `pv("$x")` → `$x`.
pub(super) fn pv_arg(e: &Expr) -> Option<&str> {
    let ExprKind::Call(c, args) = &e.kind else { return None };
    if ident(c) != Some("pv") {
        return None;
    }
    lit_str(&args.first()?.value)
}

pub(super) fn lit_str(e: &Expr) -> Option<&str> {
    match &e.kind {
        ExprKind::Str(p) => match p.as_slice() {
            [StrPart::Lit(s)] => Some(s),
            _ => None,
        },
        _ => None,
    }
}

/// `kamailio.call("fn", …)` → `fn`.
pub(super) fn kamailio_fn(c: &Expr, args: &[CallArg]) -> Option<String> {
    match &c.kind {
        ExprKind::Field(b, n) if ident(b) == Some("kamailio") && n.text == "call" => lit_str(&args.first()?.value).map(str::to_string),
        ExprKind::Field(b, n) if ident(b) == Some("kamailio") && matches!(n.text.as_str(), "bitor" | "bitand" | "defined") => {
            Some(format!("kamailio.{}", n.text))
        }
        _ => None,
    }
}

pub(super) fn ident(e: &Expr) -> Option<&str> {
    match &e.kind {
        ExprKind::Ident(n) => Some(n),
        _ => None,
    }
}

pub(super) fn unparen(e: &Expr) -> &Expr {
    match &e.kind {
        ExprKind::Paren(x) => unparen(x),
        _ => e,
    }
}

/// `msg.src.ip`-like: a `.src.ip` access.
pub(super) fn is_src_ip(e: &Expr) -> bool {
    let mut found = false;
    each_expr(e, &mut |x| {
        if pv_arg(x).is_some_and(|p| p == "$si" || p == "$srcip") {
            found = true;
        }
        if let ExprKind::Field(a, n) = &x.kind
            && n.text == "ip"
            && matches!(&a.kind, ExprKind::Field(_, s) if s.text == "src")
        {
            found = true;
        }
    });
    found
}
