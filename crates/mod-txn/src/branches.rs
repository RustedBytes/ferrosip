//! Branches: building and adding them (forking, `append_branch`).

use super::*;

impl Tm {
    /// Add a branch to a running transaction (tsilo: a client registered
    /// while its INVITE was ringing elsewhere). Uses the original request
    /// with `uri` as R-URI, `dst` as next hop and `path` as Route set.
    pub fn append_branch(&self, id: &TxnId, uri: Vec<u8>, dst: Option<Dest>, path: Option<Vec<u8>>) -> bool {
        let Some(net) = self.net().cloned() else { return false };
        let Some((req, upstream, vars, group, used, pending)) =
            self.txns.with(&id.0, |t| (t.orig_req.clone(), t.upstream, t.vars.clone(), t.group, t.used_slots(), !t.final_sent && !t.canceled))
        else {
            return false;
        };
        if !pending {
            return false;
        }
        let Some((dst, alts)) = dst.map(|d| (d, Vec::new())).or_else(|| self.ruri_dests(&uri)) else { return false };
        let arena = Bump::new();
        let Ok(mut msg) = Msg::parse(&req, &arena) else { return false };
        let (mut lumps, mut out) = (Lumps::default(), Vec::new());
        let mut ctx = Ctx::new(&mut msg, &mut lumps, &mut out, &*net, None, upstream, 0);
        ctx.ext.push(Box::new(vars));
        ctx.new_ruri = Some(uri);
        if let Some(p) = path {
            ctx.ext.push(Box::new(sip_core::module::RuriPath(p)));
        }
        let new = self.build_branches(&mut ctx, dst, alts, group, sip_core::module::max_branches().saturating_sub(used));
        if new.is_empty() {
            return false;
        }
        for b in &new {
            self.by_branch.insert(b.id.clone(), id.0.clone());
        }
        let mut io = Vec::new();
        let ok = self.txns.with(&id.0, |t| {
            if t.final_sent {
                return false;
            }
            let (first, group) = (t.branches.len(), t.group);
            t.branches.extend(new.into_iter().map(|b| Branch { group, ..b }));
            for i in first..t.branches.len() {
                t.start_branch(i, &mut io);
            }
            true
        });
        if ok != Some(true) {
            return false;
        }
        self.exec(io, &*net, 0, &mut |d, m| drop(net.send(d, m)), &mut |c| self.schedule_cmd(0, c));
        true
    }

    /// One branch per target (R-URI/`dst` first, then the destination set),
    /// rendered with the script's edits, its own R-URI and Via branch. At
    /// most `room`: what `max_branches` leaves of the transaction (Kamailio
    /// `t_fwd.c` `add_uac()`: the targets beyond it are dropped).
    pub(crate) fn build_branches(&self, ctx: &mut Ctx<'_, '_>, dst: Dest, alts: Vec<Dest>, group_base: usize, room: usize) -> Vec<Branch> {
        let first_line_end = ctx.msg.first_line_end;
        let main_q = ctx.ruri_q.unwrap_or(1000);
        let main_path = ctx.ext::<sip_core::module::RuriPath>().map(|p| p.0.clone()).filter(|p| !p.is_empty());
        let mut targets: Vec<Target> = vec![(ctx.ruri().to_vec(), dst, main_q, main_path, alts)];
        for b in std::mem::take(&mut ctx.branches) {
            if targets.len() >= room {
                break;
            }
            match b.dst.map(|d| (d, Vec::new())).or_else(|| self.ruri_dests(&b.uri)) {
                Some((d, alts)) => targets.push((b.uri, d, b.q.unwrap_or(1000), b.path, alts)),
                None => sip_core::elog!("tm: dropping unresolvable branch {}", String::from_utf8_lossy(&b.uri)),
            }
        }
        targets.truncate(room);
        // set_forward_no_connect(): branches use open connections only.
        if ctx.ext::<sip_core::module::ForwardNoConnect>().is_some() {
            for t in &mut targets {
                t.1.no_connect = true;
                t.4.iter_mut().for_each(|d| d.no_connect = true);
            }
        }
        // Blocklisted next hops: use another DNS target, or drop the branch.
        let blst = sip_core::blst::blocklist();
        targets.retain_mut(|t| {
            if !blst.is_blocked(&t.1) {
                return true;
            }
            t.4.retain(|d| !blst.is_blocked(d));
            if t.4.is_empty() {
                return false;
            }
            t.1 = t.4.remove(0);
            true
        });
        let by_q = self.fork_by_q.load(Ordering::Relaxed);
        if by_q {
            targets.sort_by_key(|t| std::cmp::Reverse(t.2)); // stable: equal q keep order
        }
        let mut branches = Vec::with_capacity(targets.len());
        let (mut group, mut last_q) = (group_base, None);
        let broute = ctx.ext::<Arm>().and_then(|a| a.branch);
        let runner = broute.and_then(|_| self.hub.get().and_then(|h| h.runner()).cloned());
        for (bi, (uri, d, q, path, mut alts)) in targets.into_iter().enumerate() {
            if by_q && last_q.is_some_and(|lq| lq != q) {
                group = group.saturating_add(1);
            }
            last_q = Some(q);
            let mark = ctx.lumps.len();
            let (mut uri, mut d) = (uri, d);
            // branch_route: per-branch edits ($ru/$du, headers) or `drop`.
            if let (Some(idx), Some(r)) = (broute, &runner) {
                let saved = (ctx.new_ruri.take(), ctx.dst.take());
                ctx.new_ruri = Some(uri.clone());
                ctx.dst = Some(d);
                ctx.ext_mut::<BranchIdx>().0 = bi;
                ctx.ext.push(Box::new(InBranchRoute));
                let keep = r.run_branch(idx, ctx);
                ctx.ext.retain(|e| !e.is::<InBranchRoute>());
                let (new_uri, new_dst) = (ctx.ruri().to_vec(), ctx.dst);
                (ctx.new_ruri, ctx.dst) = saved;
                if !keep {
                    ctx.lumps.truncate(mark);
                    continue;
                }
                (d, alts) = match new_dst {
                    Some(nd) if nd != d => (nd, Vec::new()),
                    _ if new_uri != uri => self.ruri_dests(&new_uri).unwrap_or((d, Vec::new())),
                    _ => (d, alts),
                };
                uri = new_uri;
            }
            let id = self.new_branch_id(ctx.worker);
            ctx.lumps.insert(first_line_end, via_line(d.proto, ctx.advertise(d.proto), &id));
            // Record-Route/Path (rendered for this branch's transport) and
            // the contact's Path as Route set.
            let rr = sip_core::rr::branch_lines(ctx, &d);
            if !rr.is_empty() {
                ctx.lumps.insert(first_line_end, rr);
            }
            if let Some(p) = &path {
                let mut l = b"Route: ".to_vec();
                l.extend_from_slice(p);
                l.extend_from_slice(b"\r\n");
                ctx.lumps.insert(first_line_end, l);
            }
            let req_out: Arc<[u8]> = ctx.render_uri(Some(&uri)).into();
            ctx.lumps.truncate(mark);
            branches.push(Branch {
                id,
                dst: d,
                ruri: uri,
                req_out,
                group,
                state: BState::Pending,
                rt_ms: self.t1.load(Ordering::Relaxed),
                fr_inv_armed: false,
                cancel_sent: false,
                code: 0,
                reply: None,
                local: false,
                alts,
                cancel_req: None,
                cancel_rt: 0,
                ack: None,
            });
        }
        branches
    }

    /// `t_relay()` inside a `failure_route`: new branches on the same
    /// transaction (e.g. voicemail after busy/no answer).
    pub(crate) fn add_branches(&self, ctx: &mut Ctx<'_, '_>, dst: Dest, alts: Vec<Dest>) -> i32 {
        let resumed = ctx.ext::<InResume>().map(|r| r.skey.clone()).or_else(|| ctx.ext::<NewTran>().map(|n| n.skey.clone()));
        let Some(skey) = ctx.ext::<InFailure>().map(|f| f.skey.clone()).or(resumed.clone()) else { return -1 };
        let Some((base, used)) = self.txns.with(&skey, |t| (t.branches.iter().map(|b| b.group.saturating_add(1)).max().unwrap_or(0), t.used_slots())) else {
            return -1;
        };
        // Kamailio caps the whole transaction (t_fwd.c add_uac(): branch ==
        // sr_dst_max_branches → E_TOO_MANY_BRANCHES), not each relay.
        let room = sip_core::module::max_branches().saturating_sub(used);
        if room == 0 {
            ctx.branches.clear();
            return relay_error(ctx, E_TOO_MANY_BRANCHES);
        }
        let new = self.build_branches(ctx, dst, alts, base, room);
        if new.is_empty() {
            // All blocklisted: E_SEND, as in `relay`.
            return relay_error(ctx, E_SEND);
        }
        let ids: Vec<Box<[u8]>> = new.iter().map(|b| b.id.clone()).collect();
        // The first relay after t_newtran() (request route): failure_route
        // branches start from the request as it is now, unless
        // t_save_lumps() took it already (tm t_fwd.c t_forward_nonack()).
        let in_req = ctx.ext::<InFailure>().is_none() && ctx.ext::<InResume>().is_none();
        let save = match ctx.ext_get_mut::<NewTran>() {
            Some(n) if !n.saved && in_req => {
                n.saved = true;
                true
            }
            _ => false,
        };
        let saved = save.then(|| (ctx.render_uri(ctx.msg.ruri().map(<[u8]>::to_vec).as_deref()).to_vec(), ctx.ext::<sip_core::rr::RecordRoute>().cloned()));
        let arm = ctx.ext::<Arm>().map(|a| (a.failure, a.reply));
        let awaits = ctx.ext::<Arm>().is_some_and(|a| a.awaits);
        let vars = ctx.ext::<TxnVars>().cloned().unwrap_or_default();
        for id in &ids {
            self.by_branch.insert(id.clone(), skey.clone());
        }
        let mut io = Vec::new();
        let ok = self.txns.with(&skey, |t| {
            if t.final_sent || t.upstream_canceled {
                return false;
            }
            let first = t.branches.len();
            if let Some((req, rr)) = saved {
                t.fail_req = Some(req);
                if rr.is_some() {
                    t.rr = rr;
                }
            }
            t.branches.extend(new);
            t.step = first;
            // `in_failure` stays: their finals wait for the route to end (as
            // under Kamailio's reply lock), see `run_failure`.
            t.vars = vars;
            t.canceled = false; // a 6xx stopped the old branches, not the new ones
            t.on_failure = arm.and_then(|a| a.0); // re-arm explicitly for another round
            t.awaiting = awaits.then_some(None);
            t.await_ready = false;
            t.susp = None;
            if let Some(r) = arm.and_then(|a| a.1) {
                t.on_reply = Some(r);
            }
            if let Some(g) = t.branches.get(first).map(|b| b.group) {
                t.group = g;
                for i in first..t.branches.len() {
                    if t.branches.get(i).is_some_and(|b| b.group == g) {
                        t.start_branch(i, &mut io);
                    }
                }
            }
            true
        });
        if ok != Some(true) {
            for id in &ids {
                self.by_branch.remove(id);
            }
            return -1;
        }
        if let Some(f) = ctx.ext_get_mut::<InFailure>() {
            f.added = true;
        }
        if let Some(r) = ctx.ext_get_mut::<InResume>() {
            r.added = true;
        }
        let (net, worker) = (ctx.net, ctx.worker);
        self.exec(io, net, worker, &mut |d, m| drop(ctx.send(d, m)), &mut |c| self.schedule_cmd(worker, c));
        1
    }
}
