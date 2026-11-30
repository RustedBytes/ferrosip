//! `auth_ephemeral`: time-limited credentials derived from a shared secret (TURN REST style).

use super::*;

impl Default for AuthEphemeral {
    fn default() -> Self {
        Self { secrets: Mutex::new(Vec::new()), ts_first: std::sync::atomic::AtomicBool::new(true), alg: AtomicU32::new(0), auth: OnceLock::new() }
    }
}

pub(super) fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in data.chunks(3) {
        let [b0, b1, b2] = [0, 1, 2].map(|i| c.get(i).map_or(0, |&x| u32::from(x)));
        let n = b0 << 16 | b1 << 8 | b2;
        // The first c.len() + 1 sextets carry data, the rest is padding.
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            match T.get((n >> shift & 63) as usize) {
                Some(&x) if i <= c.len() => o.push(char::from(x)),
                _ => o.push('='),
            }
        }
    }
    o
}

impl AuthEphemeral {
    pub(super) fn password(&self, secret: &str, username: &str) -> String {
        let alg = match self.alg.load(Ordering::Relaxed) {
            1 => hmac::HMAC_SHA256,
            2 => hmac::HMAC_SHA384,
            3 => hmac::HMAC_SHA512,
            _ => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        };
        base64(hmac::sign(&hmac::Key::new(alg, secret.as_bytes()), username.as_bytes()).as_ref())
    }

    /// The username hasn't expired yet.
    pub(super) fn valid(&self, username: &str) -> bool {
        let ts = if self.ts_first.load(Ordering::Relaxed) { username.split(':').next() } else { username.rsplit(':').next() };
        ts.and_then(|t| t.parse::<u64>().ok()).is_some_and(|t| t >= unix_ms() / 1000)
    }

    pub(super) fn check(&self, ctx: &mut Ctx<'_, '_>, realm: &Realm, kind: Kind) -> i32 {
        let Some(auth) = self.auth.get() else { return ERROR };
        let secrets = lock(&self.secrets).clone();
        let mut last = INVALID_PASSWORD;
        for secret in &secrets {
            let r = auth.authorize_with(ctx, realm, kind, &|_, user, _| {
                if !self.valid(user) {
                    return Err(()); // Kamailio: AUTH_ERROR for an expired username
                }
                Ok(Some((Secret::Password(self.password(secret, user)), vec![])))
            });
            if r != INVALID_PASSWORD {
                return r;
            }
            last = r;
        }
        last
    }
}

impl Module for AuthEphemeral {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("secret", Ty::List(&Ty::Str), "", "Shared secrets for the ephemeral passwords; any one may match (one per entry)"),
            p(
                "username_format",
                Ty::Enum(&[("username-timestamp", "0"), ("timestamp-username", "1")]),
                "timestamp-username",
                "Where the expiry timestamp is in the username",
            ),
            p("sha_algorithm", Ty::Enum(&[("sha1", "0"), ("sha256", "1"), ("sha384", "2"), ("sha512", "3")]), "sha1", "HMAC algorithm for the passwords"),
        ])
    }

    fn name(&self) -> &'static str {
        "auth_ephemeral"
    }

    fn functions(&self) -> Option<Vec<FnSig>> {
        use sip_core::sig::{ArgTy::Str, Ret, arg, ctx, sig};
        const REALM: &[Param] = &[arg("realm", Str).eg("\"example.com\"")];
        const USER_PASS: &[Param] = &[arg("user", Str).eg("\"1700000000:alice\""), arg("password", Str)];
        Some(vec![
            sig("autheph_check", "check", REALM, Ret::Bool, "Valid ephemeral (time-limited) credentials, WWW for REGISTER, else Proxy").allowed(ctx::REQUEST),
            sig("autheph_www", "check_www", REALM, Ret::Bool, "Valid ephemeral credentials in Authorization").allowed(ctx::REQUEST),
            sig("autheph_proxy", "check_proxy", REALM, Ret::Bool, "Valid ephemeral credentials in Proxy-Authorization").allowed(ctx::REQUEST),
            sig("autheph_authenticate", "authenticate", USER_PASS, Ret::Bool, "This ephemeral user name and password are valid and not expired")
                .allowed(ctx::ANY),
        ])
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        match name {
            "secret" => lock(&self.secrets).push(v.str()?.to_string()),
            "username_format" => self.ts_first.store(v.int()? != 0, Ordering::Relaxed),
            "sha_algorithm" => self.alg.store(u32::try_from(v.int()?.clamp(0, 3)).unwrap_or(0), Ordering::Relaxed),
            "username_delimiter" if v.str()? == ":" => {}
            _ => return Err(format!("auth_ephemeral: unknown parameter {name:?}")),
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let auth = reg.api::<Auth>().ok_or("auth_ephemeral needs auth: put loadmodule \"auth\" before \"auth_ephemeral\"")?;
        let _ = self.auth.set(auth);
        if lock(&self.secrets).is_empty() {
            return Err("auth_ephemeral: modparam(\"auth_ephemeral\", \"secret\", …) is required".into());
        }
        let one = |a: &[Arg]| {
            let [realm] = fixed_args(a)?;
            realm_spec(realm)
        };
        let me = self.clone();
        reg.export("auth_ephemeral", "autheph_check", one, move |ctx: &mut Ctx, r: &Realm| {
            let kind = if ctx.msg.method() == Some(Method::Register) { Kind::Www } else { Kind::Proxy };
            me.check(ctx, r, kind)
        });
        let me = self.clone();
        reg.export("auth_ephemeral", "autheph_www", one, move |ctx: &mut Ctx, r: &Realm| me.check(ctx, r, Kind::Www));
        let me = self.clone();
        reg.export("auth_ephemeral", "autheph_proxy", one, move |ctx: &mut Ctx, r: &Realm| me.check(ctx, r, Kind::Proxy));
        let me = self.clone();
        reg.export(
            "auth_ephemeral",
            "autheph_authenticate",
            |a: &[Arg]| {
                let [user, passwd] = fixed_args(a)?;
                Ok((user.dyn_str()?, passwd.dyn_str()?))
            },
            move |ctx: &mut Ctx, (u, p): &(DynStr, DynStr)| {
                let (u, p) = (u.eval(ctx).into_owned(), p.eval(ctx).into_owned());
                if !me.valid(&u) {
                    return ERROR;
                }
                let ok = lock(&me.secrets).iter().any(|s| ct_eq(me.password(s, &u).as_bytes(), p.as_bytes()));
                if ok { OK } else { INVALID_PASSWORD }
            },
        );
        Ok(())
    }
}
