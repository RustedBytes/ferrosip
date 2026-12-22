//! `ims_registrar_scscf`: save (SAR), lookup, reg-event subscriptions and NOTIFY bodies.

use super::*;

pub(super) fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub(super) fn reginfo_head(version: u64, state: &str) -> String {
    format!("<?xml version=\"1.0\"?>\n<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"{version}\" state=\"{state}\">\n")
}

/// The record's `AoRs`: its implicit set.
pub(super) fn aors(rec: &ImpuRecord) -> Vec<&String> {
    if rec.sub.public_ids.is_empty() { vec![&rec.impu] } else { rec.sub.public_ids.iter().collect() }
}

/// Element ids that stay the same across documents (partial ones refer
/// to them).
pub(super) fn reg_id(aor: &str) -> String {
    format!("a{}", short_hash(aor))
}

/// The first 8 hex digits of the MD5 of `s`.
pub(super) fn short_hash(s: &str) -> String {
    let mut h = md5_hex(&[s.as_bytes()]);
    h.truncate(8); // ASCII hex: always a char boundary
    h
}

pub(super) fn contact_xml(c: &ScContact, state: &str, event: &str, expires: u64) -> String {
    format!("    <contact id=\"c{}\" state=\"{state}\" event=\"{event}\" expires=\"{expires}\"><uri>{}</uri></contact>\n", short_hash(&c.uri), xml_esc(&c.uri))
}

impl Default for RegistrarScscf {
    fn default() -> Self {
        Self {
            regsubs: Mutex::default(),
            tm: OnceLock::new(),
            cx: CxCfg::default(),
            default_expires: AtomicU64::new(3600),
            min_expires: AtomicU64::new(10),
            max_expires: AtomicU64::new(3600),
            peers: OnceLock::new(),
            ul: OnceLock::new(),
            net: OnceLock::new(),
            hub: OnceLock::new(),
        }
    }
}

impl SavePlan {
    /// Make the REGISTER's changes to `rec`. A contact a later REGISTER of
    /// the same phone changed already stays as it is (RFC 3261 §10.3).
    fn apply(&self, rec: &mut ImpuRecord) {
        let newer = |c: &ScContact| c.callid == self.callid && c.cseq > self.cseq;
        rec.contacts.retain(|c| newer(c) || !(self.gone.contains(&c.uri) || self.add.iter().any(|a| a.uri == c.uri)));
        for a in &self.add {
            if !rec.contacts.iter().any(|c| c.uri == a.uri) {
                rec.contacts.push(a.clone());
            }
        }
    }
}

impl RegistrarScscf {
    pub(super) fn sar_msg(&self, peers: &Peers, impi: &str, impu: &str, kind: u32) -> Msg {
        let mut sar = self.cx.base(peers, CMD_SAR);
        sar.add(Avp::str(USER_NAME, None, impi))
            .add(Avp::str(PUBLIC_IDENTITY, V, impu))
            .add(Avp::str(SERVER_NAME, V, &lock(&self.cx.server_name)))
            .add(Avp::u32(SERVER_ASSIGNMENT_TYPE, V, kind))
            .add(Avp::u32(USER_DATA_ALREADY_AVAILABLE, V, u32::from(kind == SAT_RE_REGISTRATION)));
        sar
    }

    pub(super) fn sar(&self, impi: &str, impu: &str, kind: u32) -> Result<Msg, DiameterError> {
        let peers = self.peers.get().ok_or(DiameterError::NoCdp)?;
        self.cx.send(peers, self.sar_msg(peers, impi, impu, kind))
    }

    /// REGISTER: the new bindings, SAR, then usrloc, reg-event NOTIFYs and
    /// the 200 (or 500). The transaction is suspended while the HSS
    /// answers when it can be (`cx_async`); `$avp(saa_return_code)` says
    /// how it went, and a Kamailio-style call goes on in its reply route.
    pub(super) fn save(self: &Arc<Self>, ctx: &mut Ctx<'_, '_>, route: &str) -> i32 {
        let Some(ul) = self.ul.get() else { return -1 };
        if ctx.msg.method() != Some(Method::Register) || ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return -1;
        }
        let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let Some(impu) = ctx.msg.get(HdrKind::To).and_then(|h| impu_of(name_addr(h.body).0)) else { return -1 };
        let impi = ctx.ext::<AuthedImpi>().map(|a| a.0.clone()).or_else(|| identities(ctx, b"Authorization").map(|x| x.0)).unwrap_or_default();
        let m = &*ctx.msg;
        let callid = m.get(HdrKind::CallId).map_or_default(|h| s(h.body));
        let cseq = m.get(HdrKind::CSeq).and_then(|h| std::str::from_utf8(h.body).ok()?.split_whitespace().next()?.parse().ok()).unwrap_or(0);
        let hexp =
            m.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"expires")).and_then(|h| std::str::from_utf8(h.body).ok()?.trim().parse::<u64>().ok());
        let path: Vec<String> = m.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"path")).map(|h| s(h.body)).collect();
        let path = (!path.is_empty()).then(|| path.join(","));
        let (min, max, def) =
            (self.min_expires.load(Ordering::Relaxed), self.max_expires.load(Ordering::Relaxed), self.default_expires.load(Ordering::Relaxed));
        let mut updates: Vec<(String, u64)> = Vec::new();
        let mut star = false;
        for h in m.headers.iter().filter(|h| h.kind == HdrKind::Contact) {
            for it in split_list(h.body) {
                let c = parse_contact(it);
                if c.star {
                    star = true;
                    continue;
                }
                let e = c.expires.map(u64::from).or(hexp).unwrap_or(def);
                // max wins over a larger min (clamp would panic on that config).
                updates.push((s(c.uri), if e == 0 { 0 } else { e.max(min).min(max) }));
            }
        }
        let mut rec = ul.get(&impu).unwrap_or_default();
        let t = unix_secs();
        let mut gone: Vec<String> = if star { rec.contacts.iter().map(|c| c.uri.clone()).collect() } else { vec![] };
        let mut add: Vec<ScContact> = Vec::new();
        for (uri, e) in updates {
            add.retain(|c| c.uri != uri);
            if e > 0 {
                add.push(ScContact { uri, expires_at: t.saturating_add(e), received: ctx.src, path: path.clone(), callid: callid.clone(), cseq });
            } else {
                gone.push(uri);
            }
        }
        let mut plan = SavePlan { gone, add, callid, cseq, kind: SAT_REGISTRATION, impi, impu, path, t };
        plan.apply(&mut rec);
        let kind = if rec.contacts.is_empty() {
            SAT_USER_DEREGISTRATION
        } else if rec.registered {
            SAT_RE_REGISTRATION
        } else {
            SAT_REGISTRATION
        };
        if kind == SAT_USER_DEREGISTRATION && !rec.registered {
            // Query / nothing to remove.
            let _ = ctx.reply(200, "OK");
            return 1;
        }
        plan.kind = kind;
        if let (Some(tm), Some(hub), Some(peers)) = (self.tm.get(), self.hub.get(), self.peers.get()) {
            let (me, me2, p, plan2) = (self.clone(), self.clone(), peers.clone(), plan.clone());
            let sar = self.sar_msg(peers, &plan.impi, &plan.impu, kind);
            let sent = crate::cx_async::run(
                tm,
                hub,
                ctx,
                route,
                peers.cfg.timeout,
                move |done| me.cx.send_async(&p, sar, done),
                Box::new(move |res, c| {
                    let rc = me2.save_answer(res, c, plan2);
                    c.ext_mut::<sip_core::TxnVars>().avps.insert("saa_return_code".into(), vec![sip_core::pv::Val::Int(rc.into())]);
                }),
            );
            if let Some(rc) = sent {
                return rc;
            }
        }
        let res = self.sar(&plan.impi, &plan.impu, kind);
        self.save_answer(res, ctx, plan)
    }

    /// The SAA → usrloc, NOTIFYs and the reply.
    pub(super) fn save_answer(&self, res: Result<Msg, DiameterError>, ctx: &mut Ctx<'_, '_>, plan: SavePlan) -> i32 {
        let Some(ul) = self.ul.get() else { return -1 };
        let saa = match res {
            Ok(a) => a,
            // Kamailio's ims_registrar_scscf answers a SAR it couldn't send
            // or that timed out with 500 "SAR failed" (R_SAR_FAILED) and
            // $avp(saa_return_code) = -2 (CSCF_RETURN_ERROR).
            Err(e) => {
                if e.is_timeout() {
                    sip_core::stats::inc(sip_core::stats::counter("ims_registrar_scscf", "sar_timeouts"));
                }
                sip_core::log::log(sip_core::log::L_ERR, &format!("ims_registrar_scscf: SAR: {e}"));
                let _ = ctx.reply(500, "SAR failed");
                return CSCF_RETURN_ERROR;
            }
        };
        // Any other SAA (a Diameter error, UNABLE_TO_COMPLY, an unknown
        // result) takes Kamailio's same error path (cxdx_sar.c): 500 "SAR
        // failed" and $avp(saa_return_code) = -2.
        if saa.result() != Some(DIAMETER_SUCCESS) {
            sip_core::log::log(sip_core::log::L_ERR, &format!("ims_registrar_scscf: SAA result {:?}", saa.result()));
            let _ = ctx.reply(500, "SAR failed");
            return CSCF_RETURN_ERROR;
        }
        let profile = saa.get(USER_DATA, V).and_then(|ud| {
            let xml = ud.as_str();
            subscription::parse(&xml)
                .map(|sub| (sub, xml))
                .map_err(|e| sip_core::log::log(sip_core::log::L_ERR, &format!("ims_registrar_scscf: User-Data: {e}")))
                .ok()
        });
        // Applied to the record as it is now, not as it was before the SAR.
        let (before, rec, removed) = ul.update(&plan.impu, |cur| {
            let before = cur.unwrap_or_else(|| ImpuRecord { impu: plan.impu.clone(), ..Default::default() });
            let mut rec = before.clone();
            plan.apply(&mut rec);
            if let Some((sub, xml)) = profile {
                rec.sub = sub;
                rec.user_data = xml;
            }
            if rec.sub.public_ids.is_empty() {
                rec.sub.public_ids.push(plan.impu.clone());
            }
            rec.impi.clone_from(&plan.impi);
            // A phone that registered meanwhile keeps the user registered.
            let removed = plan.kind == SAT_USER_DEREGISTRATION && rec.contacts.is_empty();
            rec.registered = !removed;
            ((!removed).then(|| rec.clone()), (before, rec, removed))
        });
        let SavePlan { path, t, .. } = plan;
        let mut h = String::new();
        if removed {
            self.notify_reg(&ImpuRecord { sub: rec.sub.clone(), ..before }, &rec, RegChange::Unregistered);
        } else {
            for c in &rec.contacts {
                let _ = write!(h, "Contact: <{}>;expires={}\r\n", c.uri, c.expires_at.saturating_sub(t));
            }
            let me = self.net.get().and_then(|n| n.advertise(ctx.src.proto)).map_or_else(|| "127.0.0.1".into(), |a| a.to_string());
            let _ = write!(h, "Service-Route: <sip:orig@{me};lr>\r\n");
            let _ = write!(h, "P-Associated-URI: {}\r\n", rec.sub.public_ids.iter().map(|p| format!("<{p}>")).collect::<Vec<_>>().join(", "));
            if let Some(p) = &path {
                let _ = write!(h, "Path: {p}\r\nSupported: path\r\n");
            }
            self.notify_reg(&before, &rec, RegChange::Registered);
        }
        let _ = ctx.reply_with(200, "OK", h.as_bytes());
        1
    }

    /// Full reginfo document for a record (RFC 3680): the first NOTIFY of
    /// a subscription (and the one answering a refresh).
    pub(super) fn reginfo(rec: &ImpuRecord, version: u64, terminated: bool) -> String {
        let t = unix_secs();
        let mut x = reginfo_head(version, "full");
        for id in aors(rec) {
            let state = if terminated || rec.contacts.is_empty() { "terminated" } else { "active" };
            let _ = writeln!(x, "  <registration aor=\"{}\" id=\"{}\" state=\"{state}\">", xml_esc(id), reg_id(id));
            for c in &rec.contacts {
                let (cs, ev, exp) = if terminated { ("terminated", "unregistered", 0) } else { ("active", "registered", c.expires_at.saturating_sub(t)) };
                x.push_str(&contact_xml(c, cs, ev, exp));
            }
            x.push_str("  </registration>\n");
        }
        x.push_str("</reginfo>\n");
        x
    }

    /// Partial reginfo document (RFC 3680 §5): only the contacts that
    /// changed between `before` and `after`, with the event that changed
    /// them (registered, refreshed / shortened, unregistered, expired).
    pub(super) fn reginfo_partial(before: &ImpuRecord, after: &ImpuRecord, version: u64, change: RegChange) -> String {
        let t = unix_secs();
        let mut x = reginfo_head(version, "partial");
        let mut changed = String::new();
        for c in &after.contacts {
            match before.contacts.iter().find(|b| b.uri == c.uri) {
                None => changed.push_str(&contact_xml(c, "active", "registered", c.expires_at.saturating_sub(t))),
                // Re-registered (a new CSeq) or its expiry changed.
                Some(b) if b.expires_at != c.expires_at || b.cseq != c.cseq || b.callid != c.callid => {
                    let ev = if c.expires_at < b.expires_at { "shortened" } else { "refreshed" };
                    changed.push_str(&contact_xml(c, "active", ev, c.expires_at.saturating_sub(t)));
                }
                Some(_) => {}
            }
        }
        let gone = if change == RegChange::Expired { "expired" } else { "unregistered" };
        for b in before.contacts.iter().filter(|b| !after.contacts.iter().any(|c| c.uri == b.uri)) {
            changed.push_str(&contact_xml(b, "terminated", gone, 0));
        }
        let rec = if after.sub.public_ids.is_empty() { before } else { after };
        let state = if after.contacts.is_empty() { "terminated" } else { "active" };
        for id in aors(rec) {
            let _ = writeln!(x, "  <registration aor=\"{}\" id=\"{}\" state=\"{state}\">", xml_esc(id), reg_id(id));
            x.push_str(&changed);
            x.push_str("  </registration>\n");
        }
        x.push_str("</reginfo>\n");
        x
    }

    /// NOTIFY every subscriber of this record's implicit set: a partial
    /// document with what changed, its version one more than the last.
    pub(super) fn notify_reg(&self, before: &ImpuRecord, after: &ImpuRecord, change: RegChange) {
        let ids: Vec<&String> = after.sub.public_ids.iter().chain(&before.sub.public_ids).chain(std::iter::once(&after.impu)).collect();
        let subs: Vec<RegSub> = {
            let mut g = lock(&self.regsubs);
            self.drop_expired_subs(&mut g);
            g.iter_mut()
                .filter(|s| ids.contains(&&s.impu))
                .map(|s| {
                    s.cseq = s.cseq.saturating_add(1);
                    s.version = s.version.saturating_add(1);
                    s.clone()
                })
                .collect()
        };
        for s in subs {
            // The new CSeq and version are stored first, so the NOTIFYs
            // after a restart continue from them.
            if let Some(ul) = self.ul.get() {
                ul.db_put_sub(&s);
            }
            self.send_notify(&s, Self::reginfo_partial(before, after, s.version, change), false);
        }
    }

    /// Forget the subscriptions that expired (and their rows).
    pub(super) fn drop_expired_subs(&self, g: &mut Vec<RegSub>) {
        let t = unix_secs();
        let ul = self.ul.get();
        g.retain(|s| {
            let keep = s.expires_at > t;
            if !keep && let Some(ul) = ul {
                ul.db_del_sub(s);
            }
            keep
        });
    }

    pub(super) fn send_notify(&self, s: &RegSub, body: String, ended: bool) {
        let Some(tm) = self.tm.get() else { return };
        let state = if ended { "terminated;reason=timeout".to_string() } else { format!("active;expires={}", s.expires_at.saturating_sub(unix_secs())) };
        let mut headers = format!(
            "From: <{}>;tag={}\r\nTo: <{}>;tag={}\r\nEvent: reg\r\nSubscription-State: {state}\r\nContent-Type: application/reginfo+xml\r\n",
            s.impu, s.our_tag, s.their_uri, s.their_tag
        );
        for r in &s.route {
            let _ = write!(headers, "Route: {r}\r\n");
        }
        let req = mod_txn::UacRequest {
            method: "NOTIFY".into(),
            ruri: s.target.clone(),
            dst: Some(s.dst),
            call_id: Some(s.callid.clone()),
            cseq: s.cseq,
            headers,
            body: body.into_bytes(),
            ..Default::default()
        };
        if let Err(e) = tm.t_uac(req, None) {
            sip_core::log::log(sip_core::log::L_WARN, &format!("ims_registrar_scscf: reg NOTIFY: {e}"));
        }
    }

    /// `subscribe_to_reg("location")`: accept a reg-event SUBSCRIBE.
    pub(super) fn subscribe(&self, ctx: &mut Ctx<'_, '_>) -> i32 {
        let is_sub = matches!(ctx.msg.first, sip_parser::FirstLine::Request { method_raw, .. } if method_raw.eq_ignore_ascii_case(b"SUBSCRIBE"));
        if !is_sub || ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return -1;
        }
        let m = &*ctx.msg;
        let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let event = m.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"event") || h.name.eq_ignore_ascii_case(b"o")).map_or_default(|h| s(h.body));
        if !event.trim().to_ascii_lowercase().starts_with("reg") {
            let _ = ctx.reply(489, "Bad Event");
            return -1;
        }
        let Some(impu) = impu_of(ctx.ruri()) else { return -1 };
        let m = &*ctx.msg;
        let (their_uri, their_tag) = match m.get(HdrKind::From) {
            Some(h) => {
                let (u, p) = name_addr(h.body);
                (s(u), sip_parser::uri::param(p, b"tag").map_or_default(s))
            }
            None => return -1,
        };
        let callid = m.get(HdrKind::CallId).map_or_default(|h| s(h.body));
        let target = m.get(HdrKind::Contact).map_or_else(|| their_uri.clone(), |h| s(name_addr(h.body).0));
        let route: Vec<String> = m
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(b"record-route"))
            .flat_map(|h| split_list(h.body).into_iter().map(s).collect::<Vec<_>>())
            .collect();
        let expires = m
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(b"expires"))
            .and_then(|h| std::str::from_utf8(h.body).ok()?.trim().parse::<u64>().ok())
            .unwrap_or(600_000)
            .min(600_000);
        let to_tag = m.get(HdrKind::To).and_then(|h| sip_parser::uri::param(name_addr(h.body).1, b"tag")).map(s);
        // The 200 carries our To-tag: capture it (it is our From-tag in NOTIFYs).
        ctx.ext.push(Box::new(sip_core::module::ReplyCapture(None)));
        let _ = ctx.reply_with(
            200,
            "OK",
            format!("Expires: {expires}\r\nContact: <sip:{}>\r\n", self.net.get().and_then(|n| n.advertise(ctx.src.proto)).map_or_default(|a| a.to_string()))
                .as_bytes(),
        );
        let reply = ctx.ext_get_mut::<sip_core::module::ReplyCapture>().and_then(|c| c.0.take()).unwrap_or_default();
        let our_tag = to_tag.unwrap_or_else(|| {
            let r = String::from_utf8_lossy(&reply).into_owned();
            r.lines().find(|l| l.to_ascii_lowercase().starts_with("to:")).and_then(|l| l.split(";tag=").nth(1)).map_or_default(|t| t.trim().to_string())
        });
        let t = unix_secs();
        let sub = {
            let mut g = lock(&self.regsubs);
            // A refresh continues the subscription's CSeq and version.
            let (cseq, version) =
                g.iter().find(|x| x.callid == callid && x.their_tag == their_tag).map_or((1, 0), |x| (x.cseq.saturating_add(1), x.version.saturating_add(1)));
            g.retain(|x| !(x.callid == callid && x.their_tag == their_tag));
            let sub = RegSub {
                impu: impu.clone(),
                callid,
                our_tag,
                their_tag,
                their_uri,
                target,
                route,
                dst: ctx.src,
                expires_at: t.saturating_add(expires),
                cseq,
                version,
            };
            if let Some(ul) = self.ul.get() {
                if expires > 0 { ul.db_put_sub(&sub) } else { ul.db_del_sub(&sub) }
            }
            if expires > 0 {
                g.push(sub.clone());
            }
            sub
        };
        let rec = self.ul.get().and_then(|u| u.get(&impu)).unwrap_or_else(|| ImpuRecord { impu: impu.clone(), ..Default::default() });
        self.send_notify(&sub, Self::reginfo(&rec, sub.version, false), expires == 0);
        1
    }

    /// `can_subscribe_to_reg("location")`: the subscriber (P-Asserted-
    /// Identity, else From) is in the target's implicit set.
    pub(super) fn can_subscribe(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        let _ = ctx.msg.parse_headers(HdrFlags::EOH);
        let Some(target) = impu_of(ctx.ruri()) else { return false };
        let who = ctx
            .msg
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(b"p-asserted-identity"))
            .or_else(|| ctx.msg.get(HdrKind::From))
            .and_then(|h| impu_of(name_addr(h.body).0));
        let Some(who) = who else { return false };
        match self.ul.get().and_then(|u| u.get(&target)) {
            Some(r) => who == r.impu || r.sub.public_ids.contains(&who),
            None => who == target,
        }
    }

    pub(super) fn lookup(&self, ctx: &mut Ctx<'_, '_>) -> i32 {
        let Some(ul) = self.ul.get() else { return -1 };
        let Some(impu) = impu_of(ctx.ruri()) else { return -1 };
        let Some(r) = ul.get(&impu).filter(|r| r.registered) else { return -1 };
        let mut cs = r.contacts;
        if cs.is_empty() {
            return -1;
        }
        cs.sort_by_key(|c| std::cmp::Reverse(c.expires_at));
        let route = |c: &ScContact| -> Dest {
            c.path.as_deref().and_then(|p| split_list(p.as_bytes()).first().and_then(|f| sip_core::pvcore::dest_from_uri(name_addr(f).0))).unwrap_or(c.received)
        };
        let best = cs.remove(0);
        ctx.dst = Some(route(&best));
        if let Some(p) = &best.path {
            *ctx.ext_mut::<sip_core::module::RuriPath>() = sip_core::module::RuriPath(p.clone().into_bytes());
        }
        ctx.new_ruri = Some(best.uri.clone().into_bytes());
        for c in cs {
            ctx.branches.push(Branch {
                dst: Some(route(&c)),
                q: None,
                uri: c.uri.clone().into_bytes(),
                path: c.path.map(String::into_bytes),
                ..Default::default()
            });
        }
        1
    }

    /// Originating user (P-Asserted-Identity, else From) registered?
    pub(super) fn orig_registered(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        let Some(ul) = self.ul.get() else { return false };
        if ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return false;
        }
        let pai = ctx
            .msg
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(b"p-asserted-identity"))
            .and_then(|h| impu_of(name_addr(split_list(h.body).first().copied().unwrap_or(b"")).0));
        let impu = pai.or_else(|| ctx.msg.get(HdrKind::From).and_then(|h| impu_of(name_addr(h.body).0)));
        impu.and_then(|i| ul.get(&i)).is_some_and(|r| r.registered)
    }
}

impl Module for RegistrarScscf {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("cxdx_dest_realm", Ty::Str, "", "Destination realm of Cx requests (default: the cdp realm)"),
            p("cxdx_forced_peer", Ty::Str, "", "Send Cx requests to this Diameter peer"),
            p("cxdx_dest_host", Ty::Str, "", "Alias of cxdx_forced_peer"),
            p("name", Ty::Str, "", "Our S-CSCF name (the Server-Name AVP)"),
            p("scscf_name", Ty::Str, "", "Alias of name"),
            p("default_expires", Ty::Duration(Unit::Sec), "3600s", "Registration expiry when the REGISTER gives none"),
            p("min_expires", Ty::Duration(Unit::Sec), "10s", "Shortest registration expiry accepted"),
            p("max_expires", Ty::Duration(Unit::Sec), "3600s", "Longest registration expiry granted"),
        ])
    }

    fn name(&self) -> &'static str {
        "ims_registrar_scscf"
    }

    fn functions(&self) -> Option<Vec<sip_core::sig::FnSig>> {
        use sip_core::sig::{Ret, ctx, sig};
        const LOC: &[&str] = &["location"];
        Some(vec![
            sig(
                "save",
                "save",
                &[],
                Ret::Action,
                "SAR, then the REGISTER's reply (200 with the bindings; 500 \"SAR failed\" when the HSS refuses or doesn't answer)",
            )
            .fixed(&["", "location"])
            .allowed(ctx::REQUEST),
            sig("lookup", "lookup", &[], Ret::Bool, "Send to the R-URI's registered contacts (best first, the rest as branches)").fixed(LOC),
            sig("subscribe_to_reg", "subscribe", &[], Ret::Action, "Handle a reg-event SUBSCRIBE and answer it").fixed(LOC).allowed(ctx::REQUEST),
            sig("can_subscribe_to_reg", "can_subscribe", &[], Ret::Bool, "The subscriber may watch this IMPU's registration state").fixed(LOC),
            sig("impu_registered", "orig_registered", &[], Ret::Bool, "The originating IMPU (P-Asserted-Identity / From) is registered").fixed(LOC),
            sig("term_impu_registered", "term_registered", &[], Ret::Bool, "The terminating IMPU (R-URI) is registered").fixed(LOC),
        ])
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        if self.cx.set(name, v)? {
            return Ok(());
        }
        let n = || v.int().map(|x| x.max(0).unsigned_abs());
        match name {
            "default_expires" => self.default_expires.store(n()?, Ordering::Relaxed),
            "min_expires" => self.min_expires.store(n()?, Ordering::Relaxed),
            "max_expires" => self.max_expires.store(n()?, Ordering::Relaxed),
            "user_data_dtd"
            | "user_data_xsd"
            | "support_wildcardPSI"
            | "store_profile_dereg"
            | "subscription_default_expires"
            | "notification_list_size_threshold"
            | "append_branches"
            | "method_filtering"
            | "ue_unsubscribe_on_dereg"
            | "contact_expires_buffer" => {}
            _ => return Err(format!("ims_registrar_scscf: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let _ = self.peers.set(cdp(reg, "ims_registrar_scscf")?);
        let ul = reg.api::<UsrlocScscf>().ok_or("ims_registrar_scscf needs ims_usrloc_scscf loaded first")?;
        // Reg-event subscriptions stored by ims_usrloc_scscf (db_mode):
        // their NOTIFYs continue with the stored CSeq and version.
        let subs = ul.db_load_subs();
        if !subs.is_empty() {
            sip_core::log::log(sip_core::log::L_INFO, &format!("ims_registrar_scscf: loaded {} reg-event subscriptions from the database", subs.len()));
        }
        lock(&self.regsubs).extend(subs);
        let _ = self.ul.set(ul);
        let m = "ims_registrar_scscf";
        let table = |a: &[Arg]| -> Result<(), String> {
            if a.is_empty() || a.len() > 3 {
                return Err("expected [route,] \"location\"".into());
            }
            Ok(())
        };
        let me = self.clone();
        let _ = self.hub.set(reg.hub.clone());
        // save([route,] "location"): the Kamailio reply route, if given.
        let save_args = |a: &[Arg]| -> Result<String, String> {
            match a {
                [_] => Ok(String::new()),
                [route, _] | [route, _, _] => Ok(route.str().unwrap_or("").to_string()),
                _ => Err("expected [route,] \"location\"".into()),
            }
        };
        reg.export(m, "save", save_args, move |ctx: &mut Ctx, route: &String| me.save(ctx, route));
        let me = self.clone();
        reg.export(m, "lookup", table, move |ctx: &mut Ctx, (): &()| me.lookup(ctx));
        if let Some(tm) = reg.api::<mod_txn::Tm>() {
            let _ = self.tm.set(tm);
        }
        let me = self.clone();
        reg.export(m, "subscribe_to_reg", table, move |ctx: &mut Ctx, (): &()| me.subscribe(ctx));
        let me = self.clone();
        reg.export(m, "can_subscribe_to_reg", table, move |ctx: &mut Ctx, (): &()| rc(me.can_subscribe(ctx)));
        let me = self.clone();
        reg.export(m, "impu_registered", table, move |ctx: &mut Ctx, (): &()| rc(me.orig_registered(ctx)));
        let me = self.clone();
        reg.export(m, "term_impu_registered", table, move |ctx: &mut Ctx, (): &()| {
            let ok = impu_of(ctx.ruri()).and_then(|i| me.ul.get()?.get(&i)).is_some_and(|r| r.registered);
            rc(ok)
        });
        Ok(())
    }

    fn spawn(self: Arc<Self>, net: Arc<dyn Outbound>) -> Result<(), String> {
        let _ = self.net.set(net);
        std::thread::Builder::new()
            .name("ims-registrar".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    if let Some(ul) = self.ul.get() {
                        for r in ul.take_expired() {
                            // SAR TIMEOUT_DEREGISTRATION (4).
                            if let Err(e) = self.sar(&r.impi, &r.impu, 4) {
                                sip_core::log::log(sip_core::log::L_ERR, &format!("ims_registrar_scscf: SAR timeout de-registration of {}: {e}", r.impu));
                            }
                            self.notify_reg(&r, &ImpuRecord { contacts: vec![], ..r.clone() }, RegChange::Expired);
                        }
                    }
                }
            })
            .map_err(|e| format!("cannot start the ims registrar timer thread: {e}"))?;
        Ok(())
    }
}
