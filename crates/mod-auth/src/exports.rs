//! The `auth` script interface: parameters, functions and pseudo-variables.

use super::*;

impl Module for Auth {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("users_file", Ty::Str, "", "File of `user password` (or `user md5:HA1` / `user sha256:HA1`) lines, instead of a database"),
            p("nonce_expire", Ty::Duration(Unit::Sec), "5m", "Nonce lifetime"),
            p("secret", Ty::Str, "random", "Nonce secret (set it to share nonces between servers)"),
            p("algorithm", Ty::Str, "MD5", "Digest algorithms offered, comma-separated (MD5, SHA-256, SHA-512, SHA-512-256, each also -sess)"),
            p("qop", Ty::Str, "", "Accepted for Kamailio configs (auth, auth-int); challenges take their qop from the flags"),
            p("nonce_count", Ty::Bool, "true", "Track each nonce's nonce-count: a repeated or lower nc makes the nonce stale (-4)"),
            p("one_time_nonce", Ty::Bool, "false", "Accept each nonce once (every request needs a new challenge)"),
            p("realm_prefix", Ty::Str, "", "Prefix stripped from every realm checked or challenged for"),
            p("add_authinfo_hdr", Ty::Bool, "false", "Add Authentication-Info (rspauth) to the reply of a request authenticated with qop"),
            p("username_spec", Ty::Str, "", "Variable with the user name for pv_www_authorize / pv_proxy_authorize (e.g. $avp(user))"),
            p("password_spec", Ty::Str, "", "Variable with the password, or the HA1 without calculate_ha1, for pv_*_authorize"),
        ])
    }

    fn name(&self) -> &'static str {
        "auth"
    }

    fn functions(&self) -> Option<Vec<FnSig>> {
        use sip_core::sig::{
            ArgTy::{Int, Str, Var},
            Ret, arg, ctx, opt, opt_or, sig,
        };
        const AUTHORIZE: &[Param] = &[arg("realm", Str).eg("\"example.com\""), opt_or("table", Str, "subscriber").lit()];
        const CHECK: &[Param] = &[arg("realm", Str).eg("\"example.com\""), opt_or("table", Str, "subscriber").lit(), opt_or("flags", Int, "1").lit()];
        const CHALLENGE: &[Param] = &[arg("realm", Str).eg("\"example.com\""), opt_or("qop", Int, "0").lit()];
        const REALM: &[Param] = &[arg("realm", Str).eg("\"example.com\"")];
        const PV_AUTH: &[Param] = &[arg("realm", Str).eg("\"example.com\""), opt("passwd", Str), opt("flags", Int)];
        const PV_AUTHENTICATE: &[Param] = &[arg("realm", Str).eg("\"example.com\""), arg("passwd", Str), arg("flags", Int), opt("method", Str)];
        const PV_AUTHENTICATE3: &[Param] = &[arg("realm", Str).eg("\"example.com\""), arg("passwd", Str), arg("flags", Int)];
        const PV_CHECK: &[Param] = &[arg("realm", Str).eg("\"example.com\""), arg("passwd", Str), arg("flags", Int), arg("checks", Int)];
        const ALG: &[Param] = &[arg("alg", Str).eg("\"SHA-256\"")];
        const GET_WWW: &[Param] = &[arg("realm", Str).eg("\"example.com\""), arg("flags", Int), arg("out", Var)];
        Some(vec![
            sig("www_authorize", "www_authorize", AUTHORIZE, Ret::Bool, "The Authorization credentials are valid for the realm (\"\": the To host)")
                .allowed(ctx::REQUEST),
            sig(
                "proxy_authorize",
                "proxy_authorize",
                AUTHORIZE,
                Ret::Bool,
                "The Proxy-Authorization credentials are valid for the realm (\"\": the From host)",
            )
            .allowed(ctx::REQUEST),
            sig("auth_check", "check", CHECK, Ret::Bool, "Valid credentials (WWW for REGISTER, else Proxy); flags 1: the user must be the To/From user")
                .allowed(ctx::REQUEST),
            sig(
                "pv_www_authorize",
                "pv_www_authorize",
                PV_AUTH,
                Ret::Bool,
                "The Authorization credentials match `passwd` (an HA1 with flags 1); with the realm alone, the user and password in the username_spec / password_spec variables",
            )
            .allowed(ctx::REQUEST),
            sig(
                "pv_proxy_authorize",
                "pv_proxy_authorize",
                PV_AUTH,
                Ret::Bool,
                "The Proxy-Authorization credentials match `passwd` (an HA1 with flags 1); with the realm alone, the user and password in the username_spec / password_spec variables",
            )
            .allowed(ctx::REQUEST),
            sig(
                "pv_www_authenticate",
                "pv_www_authenticate",
                PV_AUTHENTICATE,
                Ret::Bool,
                "The Authorization credentials match `passwd` (an HA1 with flags 1; `method` for HA2 instead of the request's); flags 2/4/8 put a challenge in $avp(digest_challenge) on failure",
            )
            .allowed(ctx::REQUEST),
            sig(
                "pv_proxy_authenticate",
                "pv_proxy_authenticate",
                PV_AUTHENTICATE3,
                Ret::Bool,
                "The Proxy-Authorization credentials match `passwd` (an HA1 with flags 1); flags 2/4/8 put a challenge in $avp(digest_challenge) on failure",
            )
            .allowed(ctx::REQUEST),
            sig(
                "pv_auth_check",
                "pv_check",
                PV_CHECK,
                Ret::Bool,
                "Credentials (WWW for REGISTER, else Proxy) match `passwd` (flags as pv_www_authenticate); checks 1: the user must be the From user (To for REGISTER / PUBLISH)",
            )
            .allowed(ctx::REQUEST),
            sig(
                "auth_algorithm",
                "set_algorithm",
                ALG,
                Ret::Bool,
                "The digest algorithm of challenges and of credentials without one from now on: MD5, SHA-256, SHA-512 or SHA-512-256",
            )
            .allowed(ctx::REQUEST),
            sig("has_credentials", "has_credentials", REALM, Ret::Bool, "The request has Authorization or Proxy-Authorization credentials for the realm")
                .allowed(ctx::REQUEST),
            sig(
                "auth_get_www_authenticate",
                "get_www_authenticate",
                GET_WWW,
                Ret::Bool,
                "A WWW-Authenticate challenge (header lines with CRLF) into `out`; flags as for www_challenge",
            )
            .allowed(ctx::ANY),
            sig("www_challenge", "www_challenge", CHALLENGE, Ret::Action, "Answer 401 with a digest challenge (qop: 1 auth, 2 auth-int, 3 both)")
                .allowed(ctx::REQUEST),
            sig("proxy_challenge", "proxy_challenge", CHALLENGE, Ret::Action, "Answer 407 with a digest challenge (qop: 1 auth, 2 auth-int, 3 both)")
                .allowed(ctx::REQUEST),
            sig(
                "auth_challenge",
                "challenge",
                CHALLENGE,
                Ret::Action,
                "Answer 401 (REGISTER) or 407 with a digest challenge (qop: 1 auth, 2 auth-int, 3 both)",
            )
            .allowed(ctx::REQUEST),
            sig("consume_credentials", "consume_credentials", &[], Ret::Bool, "Remove the checked credentials header before relaying").allowed(ctx::REQUEST),
        ])
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        match name {
            "users_file" => *lock(&self.users_file) = Some(v.str()?.to_string()),
            "nonce_expire" => self.nonce_expire.store(u64::try_from(v.int()?).unwrap_or(0).max(1), Ordering::Relaxed),
            "secret" => *lock(&self.secret) = Some(v.str()?.as_bytes().to_vec()),
            "algorithm" => {
                let algs = v
                    .str()?
                    .split(',')
                    .map(|a| {
                        DigestAlg::parse(a.trim().as_bytes())
                            .ok_or_else(|| format!("auth: unknown algorithm {a:?} (MD5, SHA-256, SHA-512, SHA-512-256, each also -sess)"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if algs.is_empty() {
                    return Err("auth: algorithm list is empty".into());
                }
                *lock(&self.algorithms) = algs;
            }
            "qop" => self.qop.store(parse_qop(v.str()?)?, Ordering::Relaxed),
            "nonce_count" => self.nonce_count.store(v.int()? != 0, Ordering::Relaxed),
            "one_time_nonce" => self.one_time_nonce.store(v.int()? != 0, Ordering::Relaxed),
            "realm_prefix" => *lock(&self.realm_prefix) = v.str()?.to_string(),
            "add_authinfo_hdr" => self.add_authinfo_hdr.store(v.int()? != 0, Ordering::Relaxed),
            // Not in the schema: in ferrosip.toml `use_domain` is auth_db's.
            "use_domain" => self.use_domain.store(v.int()? != 0, Ordering::Relaxed),
            "username_spec" => lock(&self.pv_names).0 = Some(v.str()?.to_string()).filter(|s| !s.is_empty()),
            "password_spec" => lock(&self.pv_names).1 = Some(v.str()?.to_string()).filter(|s| !s.is_empty()),
            // Not in the schema: in ferrosip.toml `calculate_ha1` is auth_db's.
            "calculate_ha1" => self.calculate_ha1.store(v.int()? != 0, Ordering::Relaxed),
            _ => return Err(format!("auth: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        // pv_*_authorize: Kamailio's (realm, passwd, flags), the names it
        // keeps for pv_*_authenticate; one argument is the older API with
        // username_spec / password_spec.
        enum PvAuth {
            Old(Realm),
            New(PvAuthArgs),
        }
        // Credentials: users_file, or the auth_db module (loaded after auth).
        if let Some(path) = lock(&self.users_file).clone() {
            *write(&self.users) = Some(Arc::new(Self::load_users(&path)?));
            let me = self.clone();
            reg.rpc.add("auth.reload", "Re-read users_file", move |_| {
                let users = Self::load_users(&path)?;
                let n = users.len();
                *write(&me.users) = Some(Arc::new(users));
                Ok(sip_core::serde_json::json!(n))
            });
        }
        reg.provide(self.clone());
        let names = lock(&self.pv_names).clone();
        match names {
            (Some(u), Some(pw)) => {
                let up = parse_pv(&u, reg.pvs()).map_err(|e| format!("auth: username_spec {u:?}: {e}"))?;
                let pp = parse_pv(&pw, reg.pvs()).map_err(|e| format!("auth: password_spec {pw:?}: {e}"))?;
                let _ = self.pv_specs.set((up, pp));
            }
            (None, None) => {}
            _ => return Err("auth: set both username_spec and password_spec".into()),
        }
        let secret = if let Some(s) = lock(&self.secret).clone() {
            s
        } else {
            let mut s = vec![0u8; 32];
            SystemRandom::new().fill(&mut s).map_err(|_| "auth: no randomness")?;
            s
        };
        let _ = self.key.set(hmac::Key::new(hmac::HMAC_SHA256, &secret));
        // Nonce indices start at a random point so restarts don't reuse them.
        let mut r = [0u8; 4];
        let _ = SystemRandom::new().fill(&mut r);
        self.next_index.store(u32::from_be_bytes(r) | 1, Ordering::Relaxed);

        let two = |a: &[Arg]| -> Result<(Realm, String), String> {
            let [realm, table] = fixed_args(a)?;
            Ok((realm_spec(realm)?, table.str()?.to_string()))
        };
        let realm_flags = |a: &[Arg]| -> Result<(Realm, i64), String> {
            let [realm, flags] = fixed_args(a)?;
            Ok((realm_spec(realm)?, flags.int()?))
        };
        let me = self.clone();
        reg.export("auth", "www_authorize", two, move |ctx: &mut Ctx, (r, t): &(Realm, String)| me.authorize(ctx, r, t, Kind::Www));
        let me = self.clone();
        reg.export("auth", "proxy_authorize", two, move |ctx: &mut Ctx, (r, t): &(Realm, String)| me.authorize(ctx, r, t, Kind::Proxy));
        let me = self.clone();
        reg.export(
            "auth",
            "auth_check",
            |a: &[Arg]| {
                let [realm, table, flags] = fixed_args(a)?;
                Ok((realm_spec(realm)?, table.str()?.to_string(), flags.int()?))
            },
            move |ctx: &mut Ctx, (r, t, flags): &(Realm, String, i64)| {
                let kind = if ctx.msg.method() == Some(Method::Register) { Kind::Www } else { Kind::Proxy };
                me.check_identity(ctx, r, t, kind, flags & 1 != 0)
            },
        );
        let one = |a: &[Arg]| {
            let [realm] = fixed_args(a)?;
            realm_spec(realm)
        };
        let pv_args = |max: usize| {
            move |a: &[Arg]| -> Result<PvAuth, String> {
                match a {
                    [realm] => Ok(PvAuth::Old(realm_spec(realm)?)),
                    [realm, passwd, flags, method @ ..] if a.len() <= max => Ok(PvAuth::New(PvAuthArgs {
                        realm: realm_spec(realm)?,
                        passwd: passwd.dyn_str()?,
                        flags: flags.dyn_int()?,
                        method: method.first().map(Arg::dyn_str).transpose()?,
                    })),
                    _ => Err(format!("expected realm, passwd, flags (got {} arguments)", a.len())),
                }
            }
        };
        for (name, kind, old, max) in [
            ("pv_www_authorize", Kind::Www, true, 3),
            ("pv_proxy_authorize", Kind::Proxy, true, 3),
            ("pv_www_authenticate", Kind::Www, false, 4),
            ("pv_proxy_authenticate", Kind::Proxy, false, 3),
        ] {
            let me = self.clone();
            let parse = pv_args(max);
            reg.export(
                "auth",
                name,
                move |a: &[Arg]| match parse(a)? {
                    PvAuth::Old(_) if !old => Err(format!("{name}: expected realm, passwd, flags")),
                    x => Ok(x),
                },
                move |ctx: &mut Ctx, a: &PvAuth| match a {
                    PvAuth::Old(r) => me.pv_authorize(ctx, r, kind),
                    PvAuth::New(a) => me.pv_authenticate(ctx, a, kind),
                },
            );
        }
        let me = self.clone();
        reg.export(
            "auth",
            "pv_auth_check",
            |a: &[Arg]| {
                let [realm, passwd, flags, checks] = fixed_args(a)?;
                Ok(PvCheckArgs { realm: realm_spec(realm)?, passwd: passwd.dyn_str()?, flags: flags.dyn_int()?, checks: checks.dyn_int()? })
            },
            move |ctx: &mut Ctx, a: &PvCheckArgs| me.pv_auth_check(ctx, a),
        );
        let me = self.clone();
        reg.export(
            "auth",
            "auth_algorithm",
            |a: &[Arg]| {
                let [alg] = fixed_args(a)?;
                alg.dyn_str()
            },
            move |ctx: &mut Ctx, alg: &DynStr| {
                let alg = alg.eval(ctx).into_owned();
                me.set_algorithm(&alg)
            },
        );
        let me = self.clone();
        reg.export("auth", "has_credentials", one, move |ctx: &mut Ctx, r: &Realm| me.has_credentials(ctx, r));
        let me = self.clone();
        reg.export(
            "auth",
            "auth_get_www_authenticate",
            |a: &[Arg]| {
                let [realm, flags, out] = fixed_args(a)?;
                let out = match out {
                    Arg::Fmt(f) => f.single_pv().cloned().filter(PvRef::settable).ok_or("expected a writable variable")?,
                    _ => return Err("expected a writable variable".into()),
                };
                Ok((realm_spec(realm)?, flags.dyn_int()?, out))
            },
            move |ctx: &mut Ctx, (r, f, out): &(Realm, DynInt, PvRef)| {
                let realm = me.realm(r, ctx, Kind::Www);
                let flags = f.eval(ctx).unwrap_or(0);
                let h = me.challenge_hdrs(&realm, "WWW-Authenticate", flags, false);
                if out.set(ctx, Val::Str(h)).is_ok() { 1 } else { -1 }
            },
        );
        let me = self.clone();
        reg.export("auth", "www_challenge", realm_flags, move |ctx: &mut Ctx, (r, f): &(Realm, i64)| me.challenge(ctx, r, Kind::Www, *f));
        let me = self.clone();
        reg.export("auth", "proxy_challenge", realm_flags, move |ctx: &mut Ctx, (r, f): &(Realm, i64)| me.challenge(ctx, r, Kind::Proxy, *f));
        let me = self.clone();
        reg.export("auth", "auth_challenge", realm_flags, move |ctx: &mut Ctx, (r, f): &(Realm, i64)| {
            let kind = if ctx.msg.method() == Some(Method::Register) { Kind::Www } else { Kind::Proxy };
            me.challenge(ctx, r, kind, *f)
        });
        reg.export(
            "auth",
            "consume_credentials",
            |a: &[Arg]| want_args(a, 0),
            |ctx: &mut Ctx, (): &()| match ctx.ext::<AuthState>().and_then(|s| s.used) {
                Some((off, len)) => {
                    ctx.lumps.delete(off, len);
                    1
                }
                None => -1,
            },
        );
        Ok(())
    }
}
