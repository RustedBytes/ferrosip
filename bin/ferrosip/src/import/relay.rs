//! `t_on_failure` + `t_relay` sites that become `await txn.relay` with a `match`.

use super::*;

/// Calls `f` for every function call in `ss` (conditions included).
pub(super) fn each_call<'a>(ss: &'a [Stmt], f: &mut dyn FnMut(&'a str, &'a [RawArg])) {
    fn expr<'a>(e: &'a Expr, f: &mut dyn FnMut(&'a str, &'a [RawArg])) {
        match e {
            Expr::Call { name, args, .. } => f(name, args),
            Expr::Not(x) | Expr::Neg(x) | Expr::Defined(x) => expr(x, f),
            Expr::Bin(_, a, b) => {
                expr(a, f);
                expr(b, f);
            }
            _ => {}
        }
    }
    for s in ss {
        match s {
            Stmt::If(c, a, b) => {
                expr(c, f);
                each_call(a, f);
                each_call(b, f);
            }
            Stmt::While(c, b) => {
                expr(c, f);
                each_call(b, f);
            }
            Stmt::Switch(e, cases) => {
                expr(e, f);
                for (v, b) in cases {
                    if let Some(v) = v {
                        expr(v, f);
                    }
                    each_call(b, f);
                }
            }
            Stmt::Assign(_, e, _) | Stmt::Expr(e) | Stmt::Return(Some(e)) => expr(e, f),
            _ => {}
        }
    }
}

impl<'a> RelaySite<'a> {
    /// `t_on_failure("F")`, or `if (!t_is_set("failure_route"))
    /// t_on_failure("F")`, possibly inside `if (C) { … }` with a C that has
    /// no effect (method and to-tag tests, variables); then `t_relay()` or
    /// `if (!t_relay()) { send_reply_error(); }` (or `sl_reply_error()`, or
    /// nothing); then `exit`.
    pub(super) fn at(ss: &'a [Stmt], i: usize) -> Option<Self> {
        fn arm(s: &Stmt) -> Option<(&str, usize, bool)> {
            match s {
                Stmt::Expr(Expr::Call { name, args, line }) if name == "t_on_failure" => match args.as_slice() {
                    [RawArg::Str(f)] => Some((f.as_str(), *line, false)),
                    _ => None,
                },
                Stmt::If(Expr::Not(c), a, b) if b.is_empty() && is_set_failure(c) => match a.as_slice() {
                    [x @ Stmt::Expr(_)] => arm(x).map(|(f, l, _)| (f, l, true)),
                    _ => None,
                },
                _ => None,
            }
        }
        fn pure(e: &Expr) -> bool {
            match e {
                Expr::Call { name, .. } => matches!(name.as_str(), "is_method" | "has_totag"),
                Expr::Not(x) | Expr::Neg(x) | Expr::Defined(x) => pure(x),
                Expr::Bin(_, a, b) => pure(a) && pure(b),
                Expr::Route(..) => false,
                Expr::Str(_) | Expr::Int(_) | Expr::Pv(..) | Expr::Myself => true,
            }
        }
        let (cond, (route, arm_line, guarded)) = match ss.get(i)? {
            Stmt::If(c, a, b) if b.is_empty() && pure(c) && !is_set_failure(c) => match a.as_slice() {
                [x] => (Some(c), arm(x)?),
                _ => return None,
            },
            s => (None, arm(s)?),
        };
        let relay = ss.get(i.saturating_add(1))?;
        let is_relay = |e: &Expr| matches!(e, Expr::Call { name, args, .. } if name == "t_relay" && args.is_empty());
        let on_error: &[Stmt] = match relay {
            Stmt::Expr(e) if is_relay(e) => &[],
            Stmt::If(Expr::Not(c), a, b) if b.is_empty() && is_relay(c) => match a.as_slice() {
                [] | [Stmt::Expr(Expr::Call { .. })] if a.iter().all(|s| matches!(s, Stmt::Expr(Expr::Call { name, args, .. }) if args.is_empty() && (name == "send_reply_error" || name == "sl_reply_error"))) => a,
                _ => return None,
            },
            _ => return None,
        };
        matches!(ss.get(i.saturating_add(2)), Some(Stmt::Exit)).then_some(RelaySite { cond, route, arm_line, guarded, relay, on_error })
    }

    /// Every such site in `ss` (inside blocks too).
    pub(super) fn all(ss: &'a [Stmt], out: &mut Vec<Self>) {
        for (i, s) in ss.iter().enumerate() {
            if let Some(site) = Self::at(ss, i) {
                out.push(site);
            }
            match s {
                Stmt::If(_, a, b) => {
                    Self::all(a, out);
                    Self::all(b, out);
                }
                Stmt::While(_, b) => Self::all(b, out),
                Stmt::Switch(_, cases) => cases.iter().for_each(|(_, b)| Self::all(b, out)),
                _ => {}
            }
        }
    }
}

/// `t_is_set("failure_route")`.
pub(super) fn is_set_failure(e: &Expr) -> bool {
    matches!(e, Expr::Call { name, args, .. } if name == "t_is_set" && matches!(args.as_slice(), [RawArg::Str(t)] if t == "failure_route"))
}

impl AwaitRelay {
    /// When the failure route can be the code after an `await` (the
    /// conditions that make it mean the same):
    /// - one `t_on_failure` in the whole script, at a `RelaySite` (so where
    ///   it arms the route the relay follows, then `exit`; and wherever
    ///   `t_relay` runs there, no other failure route is armed:
    ///   `t_is_set("failure_route")` is false, as in a failure route), and
    ///   `t_is_set("failure_route")` only as its guard (a `branch_route` would
    ///   see it set);
    /// - the route it is in (or `request_route`) has the request, runs in
    ///   request or failure code only, and neither it nor any route that
    ///   leads to it is used for its value (`await` can't be inside a
    ///   condition);
    /// - `failure_route[F]` exists, once, and no modparam names it.
    ///
    /// The `match` then runs F exactly where Kamailio does: on a negative
    /// final or a timeout (`Timeout`); a 2xx went upstream (nothing to
    /// run); a relay that fails at once (`!r.sent`) runs what followed a
    /// false `t_relay()`. F becomes a function called after `await`, in
    /// the same failure context.
    pub(super) fn plan(ast: &Ast, routes: &BTreeMap<String, RouteInfo>, used: &BTreeSet<String>) -> Option<AwaitRelay> {
        let bodies = all_bodies(ast);
        let (mut arms, mut is_set): (usize, usize) = (0, 0);
        for (_, b) in &bodies {
            each_call(b, &mut |n, args| {
                arms = arms.saturating_add(usize::from(n == "t_on_failure"));
                is_set = is_set.saturating_add(usize::from(n == "t_is_set" && matches!(args, [RawArg::Str(t)] if t == "failure_route")));
            });
        }
        if arms != 1 {
            return None;
        }
        // The site: in request_route or a route[…].
        let mut found = Vec::new();
        let mut sites = Vec::new();
        RelaySite::all(&ast.request_route, &mut sites);
        found.extend(sites.drain(..).map(|s| (None, s)));
        for (n, b) in &ast.routes {
            RelaySite::all(b, &mut sites);
            found.extend(sites.drain(..).map(|s| (Some(n.as_str()), s)));
        }
        let [(at, site)] = found.as_slice() else { return None };
        if is_set != usize::from(site.guarded) {
            return None;
        }
        if let Some(r) = at {
            let info = routes.get(*r)?;
            if !info.has_msg || info.ctx & !(ctx::REQUEST | ctx::FAILURE) != 0 {
                return None;
            }
            // Neither it nor a route on the way to it is used for its value.
            let mut callers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for (n, b) in &ast.routes {
                let mut calls = Vec::new();
                route_calls(b, &mut calls);
                for (to, _) in calls {
                    if let Some((k, _)) = ast.routes.iter().find(|(x, _)| *x == to) {
                        callers.entry(k.as_str()).or_default().push(n.as_str());
                    }
                }
            }
            let (mut seen, mut todo) = (BTreeSet::new(), vec![*r]);
            while let Some(x) = todo.pop() {
                if !seen.insert(x) {
                    continue;
                }
                if routes.get(x).is_none_or(|i| i.bool_ret) {
                    return None;
                }
                todo.extend(callers.get(x).into_iter().flatten().copied());
            }
        }
        let name = site.route;
        if ast.failure_routes.iter().filter(|(n, _)| n == name).count() != 1 {
            return None;
        }
        if ast.modparams.iter().any(|p| matches!(&p.value, RawArg::Str(v) if v.split([';', '=', ',', ' ', '|']).any(|x| x == name))) {
            return None;
        }
        let mut fsr = snake(name);
        while used.contains(&fsr) {
            fsr.push_str("_failure");
        }
        Some(AwaitRelay { route: name.to_string(), fsr, arm_line: site.arm_line })
    }
}
