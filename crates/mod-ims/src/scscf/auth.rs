//! `ims_auth`: challenges from MAR vectors (AKA, MD5) and checking the answers.

use super::*;

impl Default for ImsAuth {
    fn default() -> Self {
        Self {
            cx: CxCfg::default(),
            algorithm: Mutex::new("AKAv1-MD5".into()),
            qop: Mutex::new(String::new()),
            vector_timeout: AtomicU64::new(60),
            vectors: ShardedMap::new(64),
            peers: OnceLock::new(),
            tm: OnceLock::new(),
            hub: OnceLock::new(),
        }
    }
}

impl ImsAuth {
    /// MAR, then 401/407 with the vector (or 480/403/500). The transaction is
    /// suspended while the HSS answers when it can be (`cx_async`); the
    /// reply is sent on the resumed request, `$avp(maa_return_code)` says
    /// how it went (1 challenged, -1 not), and a Kamailio-style call goes on
    /// in its reply route.
    pub(super) fn challenge(self: &Arc<Self>, ctx: &mut Ctx<'_, '_>, route: &str, realm: &str, alg: Option<String>, proxy: bool) -> i32 {
        let Some(peers) = self.peers.get() else { return -1 };
        let hdr: &[u8] = if proxy { b"Proxy-Authorization" } else { b"Authorization" };
        let Some((impi, impu)) = identities(ctx, hdr) else {
            let _ = ctx.reply(400, "Bad Request");
            return -1;
        };
        let alg = alg.unwrap_or_else(|| lock(&self.algorithm).clone());
        let scheme = if alg.eq_ignore_ascii_case("AKAv1-MD5") { "Digest-AKAv1-MD5" } else { "SIP Digest" };
        let mut mar = self.cx.base(peers, CMD_MAR);
        mar.add(Avp::str(USER_NAME, None, &impi))
            .add(Avp::str(PUBLIC_IDENTITY, V, &impu))
            .add(Avp::u32(SIP_NUMBER_AUTH_ITEMS, V, 1))
            .add(Avp::group(SIP_AUTH_DATA_ITEM, V, vec![Avp::str(SIP_AUTHENTICATION_SCHEME, V, scheme)]))
            .add(Avp::str(SERVER_NAME, V, &lock(&self.cx.server_name)));
        if let (Some(tm), Some(hub)) = (self.tm.get(), self.hub.get()) {
            let (me, me2, p, m2) = (self.clone(), self.clone(), peers.clone(), mar.clone());
            let (realm, impi, impu) = (realm.to_string(), impi.clone(), impu.clone());
            let sent = crate::cx_async::run(
                tm,
                hub,
                ctx,
                route,
                peers.cfg.timeout,
                move |done| me.cx.send_async(&p, m2, done),
                Box::new(move |res, c| {
                    let rc = me2.challenge_answer(res, c, &impi, &impu, &realm, proxy);
                    c.ext_mut::<sip_core::TxnVars>().avps.insert("maa_return_code".into(), vec![sip_core::pv::Val::Int(rc.into())]);
                }),
            );
            if let Some(rc) = sent {
                return rc;
            }
        }
        let res = self.cx.send(peers, mar);
        self.challenge_answer(res, ctx, &impi, &impu, realm, proxy)
    }

    /// The MAA → the vector stored and the challenge sent (or 480/403;
    /// 500 when the HSS doesn't answer in time).
    pub(super) fn challenge_answer(&self, res: Result<Msg, DiameterError>, ctx: &mut Ctx<'_, '_>, impi: &str, impu: &str, realm: &str, proxy: bool) -> i32 {
        let maa = match res {
            Ok(a) => a,
            // Kamailio's ims_auth sends nothing on an MAA timeout and
            // resumes with $avp(maa_return_code) = -2 (CSCF_RETURN_ERROR);
            // its sample S-CSCF config then answers 500 "MAR failed". Sent
            // here, so `.fsr` callers (where the call is an action) get it.
            Err(e) if e.is_timeout() => {
                sip_core::stats::inc(sip_core::stats::counter("ims_auth", "mar_timeouts"));
                sip_core::log::log(sip_core::log::L_ERR, &format!("ims_auth: MAR: {e}"));
                let _ = ctx.reply(500, "MAR failed");
                return CSCF_RETURN_ERROR;
            }
            // Not sent (no peer, a write error): 480, as Kamailio does when
            // the MAR can't be sent.
            Err(e) => {
                sip_core::log::log(sip_core::log::L_ERR, &format!("ims_auth: MAR: {e}"));
                let _ = ctx.reply(480, "Temporarily Unavailable");
                return RC_ERR;
            }
        };
        if maa.result() != Some(DIAMETER_SUCCESS) {
            let _ = ctx.reply(403, "Forbidden - HSS refused");
            return -1;
        }
        let Some(item) = maa.get(SIP_AUTH_DATA_ITEM, V).map(Avp::group_avps) else {
            let _ = ctx.reply(403, "Forbidden - no auth vector");
            return -1;
        };
        let sch = find(&item, SIP_AUTHENTICATION_SCHEME, V).map_or_default(Avp::as_str);
        let exp = unix_secs().saturating_add(self.vector_timeout.load(Ordering::Relaxed));
        let (vector, extra) = if sch.eq_ignore_ascii_case("Digest-AKAv1-MD5") {
            let (Some(auth), Some(xres)) = (find(&item, SIP_AUTHENTICATE, V), find(&item, SIP_AUTHORIZATION, V)) else {
                let _ = ctx.reply(403, "Forbidden - bad AKA vector");
                return -1;
            };
            let ck = find(&item, CONFIDENTIALITY_KEY, V).map_or_default(|a| hex(&a.data));
            let ik = find(&item, INTEGRITY_KEY, V).map_or_default(|a| hex(&a.data));
            (Vector { nonce: b64(&auth.data), aka: true, secret: xres.data.clone(), expires: exp }, format!(", algorithm=AKAv1-MD5, ck=\"{ck}\", ik=\"{ik}\""))
        } else {
            let Some(dig) = find(&item, SIP_DIGEST_AUTHENTICATE, V).map(Avp::group_avps) else {
                let _ = ctx.reply(403, "Forbidden - bad digest vector");
                return -1;
            };
            let ha1 = find(&dig, DIGEST_HA1, None).map_or_default(Avp::as_str);
            (Vector { nonce: b64(&rand_bytes(24)), aka: false, secret: ha1.into_bytes(), expires: exp }, ", algorithm=MD5".to_string())
        };
        let qop = lock(&self.qop).clone();
        let qop = if qop.is_empty() { String::new() } else { format!(", qop=\"{qop}\"") };
        let h =
            format!("{}: Digest realm=\"{realm}\", nonce=\"{}\"{extra}{qop}\r\n", if proxy { "Proxy-Authenticate" } else { "WWW-Authenticate" }, vector.nonce);
        self.vectors.alter(format!("{impi}\n{impu}"), |cur| {
            let mut v = cur.unwrap_or_default();
            v.retain(|x| x.expires > unix_secs());
            v.push(vector);
            (Some(v), ())
        });
        let _ = ctx.reply_with(
            if proxy { 407 } else { 401 },
            if proxy { "Proxy Authentication Required" } else { "Unauthorized - Challenging the UE" },
            h.as_bytes(),
        );
        1
    }

    pub(super) fn authenticate(&self, ctx: &mut Ctx<'_, '_>, realm: &str, proxy: bool) -> i32 {
        let hdr: &[u8] = if proxy { b"Proxy-Authorization" } else { b"Authorization" };
        if ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
            return -1;
        }
        let method = match ctx.msg.first {
            sip_parser::FirstLine::Request { method_raw, .. } => String::from_utf8_lossy(method_raw).into_owned(),
            sip_parser::FirstLine::Response { .. } => return -1,
        };
        let creds = ctx
            .msg
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(hdr))
            .map(|h| String::from_utf8_lossy(h.body).into_owned())
            .find(|c| creds_field(c, "realm").as_deref() == Some(realm));
        let Some(creds) = creds else { return -4 };
        let Some((impi, impu)) = identities(ctx, hdr) else { return -1 };
        let (Some(nonce), Some(uri), Some(resp)) = (creds_field(&creds, "nonce"), creds_field(&creds, "uri"), creds_field(&creds, "response")) else {
            return -5;
        };
        let key = format!("{impi}\n{impu}");
        let Some(v) = self.vectors.get_cloned(&key).and_then(|l| l.into_iter().find(|v| v.nonce == nonce && v.expires > unix_secs())) else { return -3 };
        let ha1 = if v.aka { md5_hex(&[impi.as_bytes(), realm.as_bytes(), &v.secret]) } else { String::from_utf8_lossy(&v.secret).to_ascii_lowercase() };
        let ha2 = md5_hex(&[method.as_bytes(), uri.as_bytes()]);
        let expected = match (creds_field(&creds, "qop"), creds_field(&creds, "nc"), creds_field(&creds, "cnonce")) {
            (Some(q), Some(nc), Some(cn)) => md5_hex(&[ha1.as_bytes(), nonce.as_bytes(), nc.as_bytes(), cn.as_bytes(), q.as_bytes(), ha2.as_bytes()]),
            _ => md5_hex(&[ha1.as_bytes(), nonce.as_bytes(), ha2.as_bytes()]),
        };
        if !expected.eq_ignore_ascii_case(&resp) {
            return -2;
        }
        // One use per vector (a new REGISTER gets a new challenge).
        self.vectors.with(&key, |l| l.retain(|x| x.nonce != nonce));
        ctx.ext.push(Box::new(AuthedImpi(impi)));
        1
    }
}

impl Module for ImsAuth {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("cxdx_dest_realm", Ty::Str, "", "Destination realm of Cx requests (default: the cdp realm)"),
            p("cxdx_forced_peer", Ty::Str, "", "Send Cx requests to this Diameter peer"),
            p("cxdx_dest_host", Ty::Str, "", "Alias of cxdx_forced_peer"),
            p("name", Ty::Str, "", "Our S-CSCF name (the Server-Name AVP)"),
            p("scscf_name", Ty::Str, "", "Alias of name"),
            p("registration_default_algorithm", Ty::Str, "AKAv1-MD5", "Authentication algorithm asked from the HSS when the call names none"),
            p("registration_qop", Ty::Str, "", "qop offered in challenges (empty: none)"),
            p("auth_vector_timeout", Ty::Duration(Unit::Sec), "60s", "How long an unused authentication vector stays valid"),
        ])
    }

    fn name(&self) -> &'static str {
        "ims_auth"
    }

    fn functions(&self) -> Option<Vec<sip_core::sig::FnSig>> {
        use sip_core::sig::{ArgTy::Str, Param, Ret, arg, opt, sig};
        const REALM: &[Param] = &[arg("realm", Str)];
        const CHAL: &[Param] = &[arg("realm", Str), opt("algorithm", Str).lit()];
        Some(vec![
            sig(
                "ims_www_challenge",
                "www_challenge",
                CHAL,
                Ret::Action,
                "MAR, then a 401 with the vector (or its 400/403/480; 500 when the HSS does not answer)",
            )
            .fixed(&[""]),
            sig(
                "ims_proxy_challenge",
                "proxy_challenge",
                CHAL,
                Ret::Action,
                "MAR, then a 407 with the vector (or its 400/403/480; 500 when the HSS does not answer)",
            )
            .fixed(&[""]),
            sig(
                "ims_www_authenticate",
                "www_authenticate",
                REALM,
                Ret::Bool,
                "Check the Authorization credentials for this realm against the challenge's vector",
            ),
            sig(
                "ims_proxy_authenticate",
                "proxy_authenticate",
                REALM,
                Ret::Bool,
                "Check the Proxy-Authorization credentials for this realm against the challenge's vector",
            ),
        ])
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        if self.cx.set(name, v)? {
            return Ok(());
        }
        match name {
            "registration_default_algorithm" => *lock(&self.algorithm) = v.str()?.into(),
            "registration_qop" => *lock(&self.qop) = v.str()?.into(),
            "auth_vector_timeout" => self.vector_timeout.store(v.int()?.max(1).unsigned_abs(), Ordering::Relaxed),
            "auth_data_hash_size"
            | "auth_used_vector_timeout"
            | "auth_data_timeout"
            | "max_nonce_reuse"
            | "add_authinfo_hdr"
            | "av_request_at_once"
            | "av_request_at_sync"
            | "av_mode"
            | "invite_qop"
            | "ignore_failed_auth"
            | "av_check_only_impu" => {}
            _ => return Err(format!("ims_auth: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        // (reply route, realm, algorithm)
        type Chal = (String, DynStr, Option<String>);
        let _ = self.peers.set(cdp(reg, "ims_auth")?);
        let m = "ims_auth";
        if let Some(tm) = reg.api::<mod_txn::Tm>() {
            let _ = self.tm.set(tm);
        }
        let _ = self.hub.set(reg.hub.clone());
        let chal = |a: &[Arg]| -> Result<Chal, String> {
            let route = a.first().and_then(|r| r.str().ok()).unwrap_or("").to_string();
            match a {
                [_, realm] => Ok((route, realm.dyn_str()?, None)),
                [_, realm, alg] => Ok((route, realm.dyn_str()?, Some(alg.str()?.to_string()))),
                _ => Err("expected route, realm[, algorithm]".into()),
            }
        };
        for (name, proxy) in [("ims_www_challenge", false), ("ims_proxy_challenge", true)] {
            let me = self.clone();
            reg.export(m, name, chal, move |ctx: &mut Ctx, (route, r, alg): &Chal| {
                let r = r.eval(ctx).into_owned();
                me.challenge(ctx, route, &r, alg.clone(), proxy)
            });
        }
        for (name, proxy) in [("ims_www_authenticate", false), ("ims_proxy_authenticate", true)] {
            let me = self.clone();
            reg.export(
                m,
                name,
                |a: &[Arg]| match a {
                    [realm] | [realm, _] => realm.dyn_str(),
                    _ => Err("expected realm".into()),
                },
                move |ctx: &mut Ctx, r: &DynStr| {
                    let r = r.eval(ctx).into_owned();
                    me.authenticate(ctx, &r, proxy)
                },
            );
        }
        Ok(())
    }
}
