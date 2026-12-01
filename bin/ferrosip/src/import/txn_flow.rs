//! Where a transaction may exist: the flow analysis behind `sl_send_reply` → `reply()`.

use super::*;

pub(super) fn join(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) => Some(x || y),
    }
}

impl<'a> TxnFlow<'a> {
    /// The `sl_send_reply` lines in request code, with whether a
    /// transaction may exist there.
    pub(super) fn run(ast: &'a Ast) -> BTreeMap<usize, bool> {
        let modules: BTreeSet<&str> = ast.modules.iter().map(String::as_str).collect();
        let creating =
            move |n: &str| TXN_CREATING.contains(&n) || n.starts_with("async_") || TXN_CREATING_IN.iter().any(|(m, f)| *f == n && modules.contains(m));
        let mut bodies: BTreeMap<&str, &[Stmt]> = BTreeMap::new();
        for (n, b) in &ast.routes {
            bodies.entry(n.as_str()).or_insert(b.as_slice());
        }
        let mut f = TxnFlow { creating: Box::new(creating), bodies, returns: BTreeMap::new(), entry: BTreeMap::new(), sites: BTreeMap::new() };
        // What each route returns with, entered without a transaction
        // (with one, it returns with one): from "never", until stable.
        loop {
            let mut changed = false;
            for (&n, &b) in &f.bodies.clone() {
                let o = f.block(b, Some(false));
                let r = join(join(o.fall, o.ret), o.brk);
                changed |= f.returns.insert(n, r) != Some(r);
            }
            if !changed {
                break;
            }
        }
        // Entry states from the request route down, until stable.
        f.entry.clear();
        loop {
            let before = f.entry.clone();
            f.sites.clear();
            f.block(&ast.request_route, Some(false));
            for (&n, &b) in &f.bodies.clone() {
                if let Some(e) = f.entry.get(n).copied().flatten() {
                    f.block(b, Some(e));
                }
            }
            if f.entry == before {
                break;
            }
        }
        // A reply the request route can't reach (after a route that always
        // drops, say) never runs: no transaction there either. Not in a
        // route it never calls (a module may call that one).
        let reached =
            std::iter::once(ast.request_route.as_slice()).chain(f.bodies.iter().filter(|(n, _)| f.entry.get(*n).copied().flatten().is_some()).map(|(_, b)| *b));
        let mut lines = Vec::new();
        for b in reached.collect::<Vec<_>>() {
            reply_lines(b, &mut lines);
        }
        for l in lines {
            f.sites.entry(l).or_insert(false);
        }
        f.sites
    }

    /// The state after evaluating `e` from `tx`.
    pub(super) fn expr(&mut self, e: &'a Expr, tx: Option<bool>) -> Option<bool> {
        let tx = tx?;
        match e {
            Expr::Call { name, .. } => Some(tx || (self.creating)(name)),
            Expr::Route(n, _) => {
                let e = self.entry.entry(n.as_str()).or_insert(None);
                *e = join(*e, Some(tx));
                // An unknown route: assume the worst.
                let r = if self.bodies.contains_key(n.as_str()) { self.returns.get(n.as_str()).copied().flatten() } else { Some(true) };
                r.map(|r| r || tx)
            }
            Expr::Not(x) | Expr::Neg(x) | Expr::Defined(x) => self.expr(x, Some(tx)),
            // The right side may not run.
            Expr::Bin(BinOp::Or | BinOp::And, a, b) => {
                let l = self.expr(a, Some(tx));
                join(l, self.expr(b, l))
            }
            Expr::Bin(_, a, b) => {
                let l = self.expr(a, Some(tx));
                self.expr(b, l)
            }
            _ => Some(tx),
        }
    }

    pub(super) fn block(&mut self, ss: &'a [Stmt], tx: Option<bool>) -> Flow {
        let mut o = Flow { fall: tx, ..Flow::default() };
        for s in ss {
            let Some(tx) = o.fall else { break };
            let r = self.stmt(s, tx);
            o.fall = r.fall;
            o.ret = join(o.ret, r.ret);
            o.brk = join(o.brk, r.brk);
        }
        o
    }

    pub(super) fn stmt(&mut self, s: &'a Stmt, tx: bool) -> Flow {
        let tx = Some(tx);
        let fall = |fall| Flow { fall, ..Flow::default() };
        match s {
            Stmt::Expr(e) => {
                if let Expr::Call { name, line, .. } = e
                    && name == "sl_send_reply"
                {
                    *self.sites.entry(*line).or_insert(false) |= tx == Some(true);
                }
                fall(self.expr(e, tx))
            }
            Stmt::Assign(_, e, _) => fall(self.expr(e, tx)),
            Stmt::If(c, a, b) => {
                let c = self.expr(c, tx);
                let (x, y) = (self.block(a, c), self.block(b, c));
                Flow { fall: join(x.fall, y.fall), ret: join(x.ret, y.ret), brk: join(x.brk, y.brk) }
            }
            Stmt::While(c, body) => {
                // At the test: the entry, then after each pass, until stable.
                let mut at = self.expr(c, tx);
                let mut o = Flow::default();
                loop {
                    let r = self.block(body, at);
                    o.ret = join(o.ret, r.ret);
                    o.brk = join(o.brk, r.brk);
                    let next = join(at, self.expr(c, r.fall));
                    if next == at {
                        break;
                    }
                    at = next;
                }
                Flow { fall: join(at, o.brk), ret: o.ret, brk: None }
            }
            Stmt::Switch(e, cases) => {
                // Each case is entered from the switch or by falling through.
                let at = self.expr(e, tx);
                let (mut cur, mut o) = (None, Flow::default());
                for (_, b) in cases {
                    let r = self.block(b, join(at, cur));
                    cur = r.fall;
                    o.ret = join(o.ret, r.ret);
                    o.brk = join(o.brk, r.brk);
                }
                let nomatch = if cases.iter().any(|(v, _)| v.is_none()) { None } else { at };
                Flow { fall: join(join(cur, o.brk), nomatch), ret: o.ret, brk: None }
            }
            Stmt::Exit | Stmt::Drop | Stmt::Return(Some(Expr::Int(0))) => Flow::default(),
            Stmt::Return(v) => {
                let r = match v {
                    Some(e) => self.expr(e, tx),
                    None => tx,
                };
                Flow { ret: r, ..Flow::default() }
            }
            Stmt::Break => Flow { brk: tx, ..Flow::default() },
        }
    }
}

/// The lines of the `sl_send_reply` statements in `ss`.
pub(super) fn reply_lines(ss: &[Stmt], out: &mut Vec<usize>) {
    for s in ss {
        match s {
            Stmt::Expr(Expr::Call { name, line, .. }) if name == "sl_send_reply" => out.push(*line),
            Stmt::If(_, a, b) => {
                reply_lines(a, out);
                reply_lines(b, out);
            }
            Stmt::While(_, b) => reply_lines(b, out),
            Stmt::Switch(_, cases) => cases.iter().for_each(|(_, b)| reply_lines(b, out)),
            _ => {}
        }
    }
}

pub(super) fn all_bodies(ast: &Ast) -> Vec<(Kind, &Vec<Stmt>)> {
    let mut v = vec![(Kind::Main, &ast.request_route)];
    v.extend(ast.routes.iter().map(|(_, b)| (Kind::Sub, b)));
    v.extend(ast.failure_routes.iter().map(|(_, b)| (Kind::Failure, b)));
    v.extend(ast.branch_routes.iter().map(|(_, b)| (Kind::Branch, b)));
    v.extend(ast.onreply_routes.iter().map(|(_, b)| (Kind::OnReply, b)));
    v.extend(ast.event_routes.iter().map(|(_, b)| (Kind::Event, b)));
    if let Some(r) = &ast.reply_route {
        v.push((Kind::Reply, r));
    }
    v
}

/// Routes called in `stmts`: (name, for its value).
pub(super) fn route_calls(stmts: &[Stmt], out: &mut Vec<(String, bool)>) {
    fn expr(e: &Expr, value: bool, out: &mut Vec<(String, bool)>) {
        match e {
            Expr::Route(n, _) => out.push((n.clone(), value)),
            Expr::Not(x) | Expr::Neg(x) | Expr::Defined(x) => expr(x, true, out),
            Expr::Bin(_, a, b) => {
                expr(a, true, out);
                expr(b, true, out);
            }
            _ => {}
        }
    }
    for s in stmts {
        match s {
            Stmt::If(c, a, b) => {
                expr(c, true, out);
                route_calls(a, out);
                route_calls(b, out);
            }
            Stmt::While(c, b) => {
                expr(c, true, out);
                route_calls(b, out);
            }
            Stmt::Switch(e, cases) => {
                expr(e, true, out);
                for (v, b) in cases {
                    if let Some(v) = v {
                        expr(v, true, out);
                    }
                    route_calls(b, out);
                }
            }
            Stmt::Assign(_, e, _) | Stmt::Return(Some(e)) => expr(e, true, out),
            Stmt::Expr(e) => expr(e, false, out),
            _ => {}
        }
    }
}
