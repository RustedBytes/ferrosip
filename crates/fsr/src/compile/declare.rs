//! Declarations: event handlers (FSR and Kamailio routes), shared tables, and handler contexts.

use super::*;

impl Compiler<'_> {
    /// One `on <event>(…) [where …] { … }`.
    pub(super) fn handler(&mut self, src: &Source, on: &ast::On, out: &mut S::Ast, events: &mut Vec<(String, Vec<S::Stmt>)>) {
        if let Some(k) = kamailio_route(&on.event.text) {
            return self.kamailio_handler(src, on, k, out);
        }
        let Some(ev) = EVENTS.iter().find(|e| e.name == on.event.text) else {
            let known: Vec<&str> = EVENTS.iter().map(|e| e.name).collect();
            self.err(src, on.event.span, format!("unknown event {:?}{}", on.event.text, suggest(&on.event.text, known)));
            return;
        };
        let line = line_of(src, on.event.span);
        let (msg_name, msg_ty) = match (ev.param, on.params.as_slice()) {
            ("", []) => (String::new(), Ty::Void),
            (want, [p]) if p.ty.name.text == want => {
                let ty = match want {
                    "Reply" => Ty::Reply,
                    "Dialog" => Ty::Dialog,
                    "HttpRequest" => Ty::Http,
                    "Destination" => Ty::Dest,
                    "DiameterRequest" => Ty::DiamReq,
                    "DiameterAnswer" => Ty::DiamAns,
                    _ => Ty::Source,
                };
                (p.name.text.clone(), ty)
            }
            ("", _) => {
                self.err(src, on.event.span, format!("`on {}` takes no parameter", ev.name));
                return;
            }
            (want, _) => {
                self.err(src, on.event.span, format!("`on {}` takes one parameter: (x: {want})", ev.name));
                return;
            }
        };
        // Settings: only `on timer(every: …)` has one.
        let mut every = None;
        for a in &on.args {
            let n = a.name.as_ref().map_or("", |n| n.text.as_str());
            match (ev.name, n, &a.value.kind) {
                ("timer", "every", ExprKind::Duration(ms, _)) if *ms > 0 => every = Some(*ms),
                ("timer", "every", _) => self.err(src, a.value.span, "every: a duration (30s, 500ms)"),
                ("timer", "cron", _) => self.err(src, a.value.span, "cron schedules are not supported yet; use every:"),
                _ => self.err(src, a.value.span, format!("`on {}` has no setting {n:?}", ev.name)),
            }
        }
        if ev.name == "timer" && every.is_none() && on.args.is_empty() {
            self.err(src, on.event.span, "on timer(every: 30s)");
        }
        let ctx = if ev.name == "reply" { ctx::REPLY } else { ctx::EVENT };
        let mut fx = Fx { src, key: format!("on {}", ev.name), ctx, msg_name, msg_ty, locals: HashMap::new(), after_await: false, depth: 0, event: ev.name };
        self.need_module(ev.module);
        let mut code = Vec::new();
        let cond = on.cond.as_ref().map(|c| self.cond(&mut fx, c, &mut code));
        let mut body = self.block(&mut fx, &on.body.stmts);
        if ev.name == "http" {
            // First match answers: the rest don't run.
            body.push(S::Stmt::Exit);
        }
        match cond {
            Some(c) => code.push(S::Stmt::If(c, body, vec![])),
            None => code.extend(body),
        }
        match ev.name {
            "reply" => out.reply_route.get_or_insert_with(Vec::new).extend(code),
            "timer" => {
                let Some(ms) = every else { return };
                self.timers = self.timers.saturating_add(1);
                let (name, route) = (format!("fsr_timer_{}", self.timers), format!("timer__{}", self.timers));
                self.modparam("rtimer", "timer", format!("name={name};interval={ms}ms"), line);
                self.modparam("rtimer", "exec", format!("timer={name};route={route}"), line);
                out.routes.push((route, code));
            }
            _ => match events.iter_mut().find(|(r, _)| r == ev.route) {
                Some((_, b)) => b.extend(code),
                None => events.push((ev.route.to_string(), code)),
            },
        }
    }

    /// `on kamailio.failure_route(msg: Request, name: "X") { … }` and the
    /// other Kamailio route kinds: the route itself, armed as in a .cfg
    /// (`kamailio.call("t_on_failure", "X")`).
    pub(super) fn kamailio_handler(&mut self, src: &Source, on: &ast::On, k: KRoute, out: &mut S::Ast) {
        let mut name = None;
        for a in &on.args {
            match (a.name.as_ref().map(|n| n.text.as_str()), &a.value.kind) {
                (Some("name"), ExprKind::Str(p)) if matches!(p.as_slice(), [StrPart::Lit(_)]) => {
                    if let [StrPart::Lit(n)] = p.as_slice() {
                        name = Some(n.clone());
                    }
                }
                _ => self.err(src, a.value.span, format!("`on {}` takes name: \"…\"", on.event.text)),
            }
        }
        let Some(name) = name.filter(|n| !n.is_empty()) else {
            self.err(src, on.event.span, format!("`on {}(…, name: \"X\")`: the route's name", on.event.text));
            return;
        };
        let (msg_name, msg_ty) = match (k.param, on.params.as_slice()) {
            (_, []) => (String::new(), Ty::Void),
            (want, [p]) if !want.is_empty() && p.ty.name.text == want => (p.name.text.clone(), if want == "Reply" { Ty::Reply } else { Ty::Request }),
            ("", _) => {
                self.err(src, on.event.span, format!("`on {}` takes no message parameter", on.event.text));
                return;
            }
            (want, _) => {
                self.err(src, on.event.span, format!("`on {}` takes one parameter: (msg: {want})", on.event.text));
                return;
            }
        };
        let mut fx = Fx {
            src,
            key: format!("on {}", on.event.text),
            ctx: k.ctx,
            msg_name,
            msg_ty,
            locals: HashMap::new(),
            after_await: false,
            depth: 0,
            event: k.event,
        };
        let mut code = Vec::new();
        let cond = on.cond.as_ref().map(|c| self.cond(&mut fx, c, &mut code));
        let body = self.block(&mut fx, &on.body.stmts);
        match cond {
            Some(c) => code.push(S::Stmt::If(c, body, vec![])),
            None => code.extend(body),
        }
        let list = match k.event {
            "kamailio.failure_route" => &mut out.failure_routes,
            "kamailio.branch_route" => &mut out.branch_routes,
            "kamailio.onreply_route" => &mut out.onreply_routes,
            _ => &mut out.event_routes,
        };
        match list.iter_mut().find(|(n, _)| *n == name) {
            Some((_, b)) => b.extend(code),
            None => list.push((name, code)),
        }
    }

    /// First pass: imports, flags, and every route/fn signature.
    pub(super) fn declare(&mut self, sources: &[Source]) {
        // Next free bit, counting down from 31 (`None`: all taken).
        let (mut next_msg_flag, mut next_branch_flag): (Option<u32>, Option<u32>) = (Some(31), Some(31));
        // Flags with a fixed bit (`flag FLT_ACC = 1`) first: the others skip
        // them. Message flags and branch flags are separate sets of bits.
        let (mut pinned_msg, mut pinned_branch): (BTreeMap<u32, String>, BTreeMap<u32, String>) = Default::default();
        for src in sources {
            for item in &src.file.items {
                let ast::ItemKind::Flag(n, Some((bit, span)), branch) = &item.kind else { continue };
                let kind = if *branch { "branch flag" } else { "flag" };
                let pinned = if *branch { &mut pinned_branch } else { &mut pinned_msg };
                match u32::try_from(*bit).ok().filter(|b| *b <= 31) {
                    None => self.err(src, *span, format!("{kind} bit {bit} is out of range (0..31)")),
                    Some(b) => match pinned.get(&b) {
                        Some(other) => self.err(src, *span, format!("{kind} bit {b} is already {other}")),
                        None if self.flag_declared(&n.text) => self.err(src, n.span, format!("flag {} declared twice", n.text)),
                        None => {
                            pinned.insert(b, n.text.clone());
                            if *branch { &mut self.branch_flags } else { &mut self.flags }.insert(n.text.clone(), b);
                        }
                    },
                }
            }
        }
        for src in sources {
            for item in &src.file.items {
                match &item.kind {
                    ast::ItemKind::Modules(names) => {
                        for n in names {
                            if self.env.namespaces.contains_key(&n.text) {
                                self.imported.insert(n.text.clone());
                            } else {
                                let known: Vec<&str> = self.env.namespaces.keys().map(String::as_str).collect();
                                self.err(src, n.span, format!("unknown module {:?}{}", n.text, suggest(&n.text, known)));
                            }
                        }
                    }
                    ast::ItemKind::FromConfig(names, from) => {
                        if from.text != "config" {
                            self.err(src, from.span, "only `from config` is supported");
                        }
                        for n in names {
                            if n.text != "features" {
                                self.err(src, n.span, format!("config has `features` ([feature] in ferrosip.toml), not {:?}", n.text));
                            }
                            self.config_names.insert(n.text.clone());
                        }
                    }
                    ast::ItemKind::File(..) => {}
                    ast::ItemKind::Flag(_, Some(_), _) => {}
                    ast::ItemKind::Flag(n, None, branch) => {
                        let (next_flag, pinned) = if *branch { (&mut next_branch_flag, &pinned_branch) } else { (&mut next_msg_flag, &pinned_msg) };
                        // The bits ferrosip.toml parameters use are message flags.
                        let used = |f: u32| (!*branch && self.env.used_flags.contains(&f)) || pinned.contains_key(&f);
                        while let Some(f) = *next_flag
                            && used(f)
                        {
                            *next_flag = f.checked_sub(1);
                        }
                        match *next_flag {
                            None => self.err(src, n.span, if *branch { "no branch flag left (0..31)" } else { "no message flag left (0..31)" }),
                            Some(_) if self.flag_declared(&n.text) => self.err(src, n.span, format!("flag {} declared twice", n.text)),
                            Some(f) => {
                                if *branch { &mut self.branch_flags } else { &mut self.flags }.insert(n.text.clone(), f);
                                *next_flag = f.checked_sub(1);
                            }
                        }
                    }
                    ast::ItemKind::Route(f) | ast::ItemKind::Fn(f) => {
                        let is_route = matches!(item.kind, ast::ItemKind::Route(_));
                        let is_main = is_route && src.ns.is_empty() && f.name.text == "main";
                        let k = key(&src.ns, &f.name.text);
                        if self.fns.contains_key(&k) {
                            self.err(src, f.name.span, format!("{} is defined twice", f.name.text));
                            continue;
                        }
                        let mut params = Vec::new();
                        for (i, p) in f.params.iter().enumerate() {
                            let t = self.ty_of(src, &p.ty);
                            if t == Ty::Request && i > 0 {
                                self.err(src, p.ty.span, "the message is the first parameter: (msg: Request, …)");
                            }
                            if t != Ty::Request && !matches!(t, Ty::Int | Ty::Str | Ty::Bool | Ty::Duration | Ty::Method | Ty::Error) {
                                self.err(src, p.ty.span, format!("a parameter can't be a {}", t.name()));
                            }
                            params.push((p.name.text.clone(), t));
                        }
                        let has_msg = params.first().is_some_and(|(_, t)| *t == Ty::Request);
                        if is_route && !has_msg {
                            self.err(src, f.name.span, format!("route {} needs the message parameter: (msg: Request)", f.name.text));
                        }
                        if !has_msg && f.ret.as_ref().is_some_and(|t| t.name.text == "Action") {
                            self.err(src, f.name.span, format!("{} returns Action, so it needs the message: (msg: Request, …)", f.name.text));
                        }
                        if is_route && params.len() > 1 {
                            self.err(src, f.name.span, "a route takes only the message; use `fn` for more parameters");
                        }
                        let ret = match &f.ret {
                            None => Ty::Void,
                            Some(t) => {
                                let t2 = self.ty_of(src, t);
                                if matches!(t2, Ty::Action | Ty::Bool | Ty::Error) {
                                    t2
                                } else {
                                    self.err(src, t.span, format!("functions return Action or Bool (or nothing), not {}", t2.name()));
                                    // Reported once: calls and returns don't complain again.
                                    Ty::Error
                                }
                            }
                        };
                        let route = if is_main {
                            "main".into()
                        } else if src.ns.is_empty() {
                            f.name.text.clone()
                        } else {
                            format!("{}__{}", src.ns, f.name.text)
                        };
                        self.fns.insert(k, UserFn { route, params, ret, ctx: 0, is_main, has_msg });
                    }
                    ast::ItemKind::On(_) | ast::ItemKind::Test(..) => {}
                    ast::ItemKind::Table { name, ty, ttl } => self.declare_table(src, name, ty, ttl.as_ref()),
                    ast::ItemKind::DialogVar { name, ty } => {
                        let t = self.ty_of(src, ty);
                        if !matches!(t, Ty::Str | Ty::Int | Ty::Bool | Ty::Error) {
                            self.err(src, ty.span, "a dialog var is Str, Int or Bool");
                        }
                        if self.dlg_vars.insert(name.text.clone(), t).is_some() {
                            self.err(src, name.span, format!("dialog var {} declared twice", name.text));
                        }
                        self.need_module("dialog");
                    }
                }
            }
        }
    }

    /// `shared table name: Map<K, V> [ttl d]` → an htable table.
    pub(super) fn declare_table(&mut self, src: &Source, name: &ast::Name, ty: &ast::TypeRef, ttl: Option<&Expr>) {
        let n = &name.text;
        if !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            self.err(src, name.span, "a table name is letters, digits and _");
        }
        let val = if let ("Map", [k, v]) = (ty.name.text.as_str(), ty.args.as_slice()) {
            if !matches!(k.name.text.as_str(), "Str" | "Int" | "IpAddr") {
                self.err(src, k.span, "a table key is Str or Int");
            }
            match v.name.text.as_str() {
                "Bool" => TableVal::Bool,
                "Int" => TableVal::Int,
                "Str" | "String" => TableVal::Str,
                "Counter" => TableVal::Counter,
                other => {
                    self.err(src, v.span, format!("a table value is Bool, Int, Str or Counter, not {other}"));
                    TableVal::Str
                }
            }
        } else {
            self.err(src, ty.span, "a shared table is a Map<Key, Value>");
            TableVal::Str
        };
        let secs = match ttl.map(|t| &t.kind) {
            None => 0,
            Some(ExprKind::Duration(ms, _)) if *ms >= 1000 => ms / 1000,
            Some(_) => {
                self.err(src, ttl.map_or(name.span, |t| t.span), "ttl: a duration of at least 1s");
                0
            }
        };
        if self.tables.insert(n.clone(), val).is_some() {
            self.err(src, name.span, format!("table {n} declared twice"));
        }
        self.need_module("htable");
        if self.env.toml_tables.contains(n) {
            // Its options (ttl, dbtable…) come from ferrosip.toml.
            if let Some(t) = ttl {
                self.err(src, t.span, format!("table {n} is declared in ferrosip.toml: set its expiry (autoexpire) there"));
            }
            return;
        }
        let mut spec = format!("{n}=>size=8;");
        if secs > 0 {
            let _ = write!(spec, "autoexpire={secs};");
        }
        self.modparam("htable", "htable", spec, line_of(src, name.span));
    }

    /// Which contexts each function runs in: routes start in request
    /// processing; code after an `await` runs in the failure context.
    pub(super) fn contexts(&mut self, sources: &[Source]) {
        let mut edges: Vec<(String, String, u8)> = Vec::new();
        let mut roots: Vec<(String, u8)> = Vec::new();
        for src in sources {
            for item in &src.file.items {
                if let ast::ItemKind::Route(f) | ast::ItemKind::Fn(f) = &item.kind {
                    let k = key(&src.ns, &f.name.text);
                    if matches!(item.kind, ast::ItemKind::Route(_)) {
                        roots.push((k.clone(), ctx::REQUEST));
                    }
                    let mut after = BEFORE;
                    calls_in(&f.body.stmts, &src.ns, &mut after, &mut |callee, at| edges.push((k.clone(), callee, at)));
                }
            }
        }
        for src in sources {
            for item in &src.file.items {
                if let ast::ItemKind::On(on) = &item.kind {
                    let c = match kamailio_route(&on.event.text) {
                        Some(k) => k.ctx,
                        None if on.event.text == "reply" => ctx::REPLY,
                        None => ctx::EVENT,
                    };
                    let mut after = BEFORE;
                    calls_in(&on.body.stmts, &src.ns, &mut after, &mut |callee, _| roots.push((callee, c)));
                }
            }
        }
        for (k, c) in roots {
            if let Some(f) = self.fns.get_mut(&k) {
                f.ctx |= c;
            }
        }
        loop {
            let mut changed = false;
            for (from, to, at) in &edges {
                let caller = self.fns.get(from).map_or(0, |f| f.ctx);
                // After an `await` the call runs after the final (only).
                let c = match *at {
                    _ if caller == 0 => 0,
                    AFTER => (caller & !ctx::REQUEST) | ctx::FAILURE,
                    MAYBE => caller | ctx::FAILURE,
                    _ => caller,
                };
                if let Some(t) = self.fns.get_mut(to)
                    && t.ctx | c != t.ctx
                {
                    t.ctx |= c;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }
}
