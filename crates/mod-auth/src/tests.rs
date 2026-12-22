use super::*;

fn auth() -> Auth {
    let a = Auth::default();
    let _ = a.key.set(hmac::Key::new(hmac::HMAC_SHA256, b"k"));
    a
}

#[test]
fn rfc2617_vector() {
    // RFC 2617 §3.5 example (HTTP, qop=auth).
    let ha1 = Alg::Md5.h(&[b"Mufasa", b"testrealm@host.com", b"Circle Of Life"]);
    let ha2 = Alg::Md5.h(&[b"GET", b"/dir/index.html"]);
    let r = Alg::Md5.h(&[ha1.as_bytes(), b"dcd98b7102dd2f0e8b11d0f600bfb0c093", b"00000001", b"0a4f113b", b"auth", ha2.as_bytes()]);
    assert_eq!(r, "6629fae49393a05397450978507c4ef1");
}

#[test]
fn rfc7616_vectors() {
    // RFC 7616 §3.9.1 (MD5 and SHA-256, qop=auth).
    let nonce = b"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
    let cnonce = b"f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    let resp = |alg: DigestAlg| {
        let base = alg.hash.h(&[b"Mufasa", b"http-auth@example.org", b"Circle of Life"]);
        let ha1 = alg.ha1(base, nonce, cnonce);
        let ha2 = alg.hash.h(&[b"GET", b"/dir/index.html"]);
        alg.hash.h(&[ha1.as_bytes(), nonce, b"00000001", cnonce, b"auth", ha2.as_bytes()])
    };
    let alg = |s: &str| DigestAlg::parse(s.as_bytes()).unwrap();
    assert_eq!(resp(alg("MD5")), "8ca523f5e9506fed4657c9700eebdbec");
    assert_eq!(resp(alg("SHA-256")), "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1");
    // -sess: HA1 = H(H(user:realm:password):nonce:cnonce), same inputs
    // (values from Python's hashlib).
    let md5s = alg("md5-SESS");
    assert_eq!(md5s, DigestAlg { hash: Alg::Md5, sess: true });
    assert_eq!(md5s.ha1(Alg::Md5.h(&[b"Mufasa", b"http-auth@example.org", b"Circle of Life"]), nonce, cnonce), "2b3d906f52651c3136e1502b3d6f38ee");
    assert_eq!(resp(md5s), "e783283f46242139c486a698fec7211d");
    assert_eq!(resp(alg("SHA-256-sess")), "2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7");
    assert_eq!(alg("SHA-256-sess").name(), "SHA-256-sess");
    assert!(DigestAlg::parse(b"SHA-512-256").is_some() && DigestAlg::parse(b"SHA-1").is_none() && DigestAlg::parse(b"-sess").is_none());
}

#[test]
fn auth_algorithm() {
    let a = auth();
    assert_eq!(a.set_algorithm("SHA-512-256"), OK);
    let h = a.challenge_hdrs(b"ex.com", "WWW-Authenticate", 0, false);
    assert!(h.ends_with(", algorithm=SHA-512-256\r\n") && h.matches("WWW-Authenticate").count() == 1, "{h}");
    assert_eq!(a.set_algorithm("sha-256"), ERROR, "names are case-sensitive, as in Kamailio");
    assert_eq!(a.set_algorithm(""), OK);
    assert!(a.challenge_hdrs(b"ex.com", "X", 0, false).ends_with(", algorithm=MD5\r\n"));
    // SHA-512 / SHA-512-256 digests (values from Python's hashlib).
    assert_eq!(Alg::Sha512.h(&[b"a", b"b"]).len(), 128);
    assert_eq!(Alg::Sha512_256.h(&[b"abc"]), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    assert_eq!(Alg::of_ha1(&"0".repeat(128)), Alg::Sha512);
}

#[test]
fn qop_param() {
    assert_eq!(parse_qop(""), Ok(0));
    assert_eq!(parse_qop("auth"), Ok(1));
    assert_eq!(parse_qop("auth-int, auth"), Ok(3));
    assert!(parse_qop("bogus").is_err());
}

#[test]
fn challenge_flags() {
    let a = auth();
    let h = a.challenge_hdrs(b"ex.com", "WWW-Authenticate", 0, false);
    assert!(h.starts_with("WWW-Authenticate: Digest realm=\"ex.com\", nonce=\"") && h.ends_with(", algorithm=MD5\r\n") && !h.contains("qop"), "{h}");
    // The qop parameter doesn't change challenges (Kamailio: flags only).
    a.qop.store(1, Ordering::Relaxed);
    assert!(!a.challenge_hdrs(b"ex.com", "WWW-Authenticate", 0, false).contains("qop"));
    let h = a.challenge_hdrs(b"ex.com", "WWW-Authenticate", 1 | 16 | 32, false);
    assert!(h.contains("qop=\"auth\"") && h.contains("stale=true") && !h.contains("algorithm"), "{h}");
    assert!(a.challenge_hdrs(b"ex.com", "X", 2, false).contains("qop=\"auth-int\""));
    assert!(a.challenge_hdrs(b"ex.com", "X", 3, false).contains("qop=\"auth-int\","));
}

#[test]
fn nonce_lifecycle() {
    let a = auth();
    let n = a.new_nonce(b"r");
    let NonceCheck::Valid(i) = a.check_nonce(n.as_bytes(), b"r") else { panic!() };
    assert!(matches!(a.check_nonce(n.as_bytes(), b"other"), NonceCheck::Invalid), "bound to realm");
    let mut forged = n.clone().into_bytes();
    forged[50] = if forged[50] == b'0' { b'1' } else { b'0' }; // inside the MAC
    assert!(matches!(a.check_nonce(&forged, b"r"), NonceCheck::Invalid));
    assert!(a.accept_nc(i, 1) && a.accept_nc(i, 2));
    assert!(!a.accept_nc(i, 2) && !a.accept_nc(i, 1), "replay rejected");
    a.nonce_expire.store(0, Ordering::Relaxed);
    let n = a.new_nonce(b"r");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(matches!(a.check_nonce(n.as_bytes(), b"r"), NonceCheck::Expired));
}

#[test]
fn huge_nonce_expire_does_not_wrap() {
    let a = auth();
    a.set_param("nonce_expire", &Arg::Int(i64::MAX)).unwrap();
    let n = a.new_nonce(b"r");
    assert!(matches!(a.check_nonce(n.as_bytes(), b"r"), NonceCheck::Valid(_)));
}

#[test]
fn credentials_parsing() {
    let c = parse_creds(
        br#"Digest username="bob", realm="ex.com",nonce="abc", uri="sip:ex.com", response="f00", algorithm=SHA-256, qop=auth, nc=00000001, cnonce="x,y""#,
    )
    .unwrap();
    assert_eq!((c.username, c.realm, c.uri), (&b"bob"[..], &b"ex.com"[..], &b"sip:ex.com"[..]));
    assert_eq!((c.algorithm, c.nc, c.cnonce), (Some(&b"SHA-256"[..]), Some(&b"00000001"[..]), Some(&b"x,y"[..])));
    assert!(parse_creds(b"Basic Zm9v").is_none());
    assert!(parse_creds(b"Dig").is_none());
    assert!(parse_creds(br#"Digest username="bob", nonce="abc", response="f00", stray"#).is_none());
    assert_eq!(DigestAlg::parse(b"md5-SESS"), Some(DigestAlg { hash: Alg::Md5, sess: true }));
    assert_eq!(DigestAlg::parse(b"MD5"), Some(DigestAlg::MD5));
    assert_eq!(header_value(b"X: y\r\nAuthorization: Digest a=b\r\n", 6, 25), b" Digest a=b");
    assert_eq!(header_value(b"short", 3, usize::MAX), b"");
}

#[test]
fn ephemeral_base64() {
    assert_eq!(base64(b"hello world!?"), "aGVsbG8gd29ybGQhPw==");
    assert_eq!(base64(b"ab"), "YWI=");
    assert_eq!(base64(b"abc"), "YWJj");
}
struct NoNet;

impl sip_core::Outbound for NoNet {
    fn send(&self, _: &sip_core::Dest, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn advertise(&self, _: sip_core::Proto) -> Option<std::net::SocketAddr> {
        None
    }
}

/// Runs `f` on a context for the request (`\n` → CRLF, Content-Length added).
fn with_req<R>(method: &str, ruri: &str, hdrs: &str, body: &str, f: impl FnOnce(&mut Ctx<'_, '_>) -> R) -> R {
    let raw = format!(
        "{method} {ruri} SIP/2.0\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\nFrom: <sip:alice@ex.com>;tag=1\nTo: <sip:alice@ex.com>\n\
             Call-ID: c1\nCSeq: 1 {method}\n{hdrs}Content-Length: {}\n\n",
        body.len()
    )
    .replace('\n', "\r\n")
        + body;
    let arena = bumpalo::Bump::new();
    let mut m = sip_parser::Msg::parse(raw.as_bytes(), &arena).unwrap();
    let (mut lumps, mut out) = (sip_core::Lumps::default(), Vec::new());
    let dest = sip_core::Dest::new(sip_core::Proto::Udp, std::net::SocketAddr::from(([127, 0, 0, 1], 5060)));
    let mut ctx = Ctx::new(&mut m, &mut lumps, &mut out, &NoNet, None, dest, 0);
    f(&mut ctx)
}

fn lit(s: &str) -> Realm {
    DynStr::Static(s.into())
}

/// An Auth with users alice (password "secret") and bob (MD5 HA1 of "pw").
fn auth_with_users() -> Auth {
    let a = auth();
    let mut users = HashMap::new();
    users.insert("alice".to_string(), Secret::Password("secret".into()));
    users.insert("bob".to_string(), Secret::Ha1(Alg::Md5, Alg::Md5.h(&[b"bob", b"ex.com", b"pw"])));
    *write(&a.users) = Some(Arc::new(users));
    a
}

/// The digest credentials a client would send.
struct Client<'a> {
    user: &'a str,
    realm: &'a str,
    password: &'a str,
    method: &'a str,
    uri: &'a str,
    alg: DigestAlg,
    /// (qop, nc, cnonce)
    qop: Option<(&'a str, &'a str, &'a str)>,
    body: &'a str,
    alg_param: bool,
}

impl Client<'_> {
    fn header(&self, name: &str, nonce: &str) -> String {
        let h = self.alg.hash;
        let base = h.h(&[self.user.as_bytes(), self.realm.as_bytes(), self.password.as_bytes()]);
        let cnonce = self.qop.map_or("", |q| q.2);
        let ha1 = self.alg.ha1(base, nonce.as_bytes(), cnonce.as_bytes());
        let ha2 = match self.qop {
            Some(("auth-int", ..)) => h.h(&[self.method.as_bytes(), self.uri.as_bytes(), h.h(&[self.body.as_bytes()]).as_bytes()]),
            _ => h.h(&[self.method.as_bytes(), self.uri.as_bytes()]),
        };
        let (resp, extra) = match self.qop {
            Some((q, nc, cn)) => (
                h.h(&[ha1.as_bytes(), nonce.as_bytes(), nc.as_bytes(), cn.as_bytes(), q.as_bytes(), ha2.as_bytes()]),
                format!(", qop={q}, nc={nc}, cnonce=\"{cn}\""),
            ),
            None => (h.h(&[ha1.as_bytes(), nonce.as_bytes(), ha2.as_bytes()]), String::new()),
        };
        let alg = if self.alg_param { format!(", algorithm={}", self.alg.name()) } else { String::new() };
        format!(
            "{name}: Digest username=\"{}\", realm=\"{}\", nonce=\"{nonce}\", uri=\"{}\", response=\"{resp}\"{alg}{extra}\n",
            self.user, self.realm, self.uri
        )
    }
}

fn alice() -> Client<'static> {
    Client {
        user: "alice",
        realm: "ex.com",
        password: "secret",
        method: "REGISTER",
        uri: "sip:ex.com",
        alg: DigestAlg::MD5,
        qop: None,
        body: "",
        alg_param: false,
    }
}

/// `www_authorize("ex.com`") on a REGISTER carrying `hdr`.
fn www(a: &Auth, hdr: &str, body: &str) -> i32 {
    with_req("REGISTER", "sip:ex.com", hdr, body, |ctx| a.authorize(ctx, &lit("ex.com"), "", Kind::Www))
}

#[test]
fn authorize_return_codes() {
    let a = auth_with_users();
    let n = a.new_nonce(b"ex.com");
    let ok = alice().header("Authorization", &n);
    assert_eq!(www(&a, &ok, ""), OK);
    // One hex digit of the MAC changed.
    let mut forged = n.clone().into_bytes();
    forged[40] = if forged[40] == b'0' { b'1' } else { b'0' };
    let forged = String::from_utf8(forged).unwrap();
    // (what, header, expected)
    let cases = [
        ("wrong password", Client { password: "nope", ..alice() }.header("Authorization", &n), INVALID_PASSWORD),
        ("unknown user", Client { user: "carol", ..alice() }.header("Authorization", &n), USER_UNKNOWN),
        ("no credentials", String::new(), NO_CREDENTIALS),
        ("credentials for another realm", Client { realm: "other.com", ..alice() }.header("Authorization", &n), NO_CREDENTIALS),
        ("Proxy-Authorization for www_authorize", alice().header("Proxy-Authorization", &n), NO_CREDENTIALS),
        ("uri is not the R-URI", Client { uri: "sip:other.com", ..alice() }.header("Authorization", &n), ERROR),
        ("forged nonce", alice().header("Authorization", &forged), ERROR),
        ("nonce for another realm", alice().header("Authorization", &a.new_nonce(b"other.com")), ERROR),
        ("algorithm not offered", Client { alg: DigestAlg { hash: Alg::Sha256, sess: false }, alg_param: true, ..alice() }.header("Authorization", &n), ERROR),
        ("unknown qop", Client { qop: Some(("bogus", "00000001", "c")), ..alice() }.header("Authorization", &n), ERROR),
        ("qop without nc", alice().header("Authorization", &n).replace("\"\n", "\", qop=auth, cnonce=\"c\"\n"), ERROR),
        ("-sess without cnonce", Client { alg: DigestAlg { hash: Alg::Md5, sess: true }, alg_param: true, ..alice() }.header("Authorization", &n), ERROR),
    ];
    for (what, hdr, want) in cases {
        assert_eq!(www(&a, &hdr, ""), want, "{what}: {hdr}");
    }
    // The stored HA1 (bob) works; a response in upper case hex too.
    assert_eq!(www(&a, &Client { user: "bob", password: "pw", ..alice() }.header("Authorization", &n), ""), OK);
    let upper = {
        let h = alice().header("Authorization", &n);
        let (pre, rest) = h.split_once("response=\"").unwrap();
        let (resp, post) = rest.split_once('"').unwrap();
        format!("{pre}response=\"{}\"{post}", resp.to_ascii_uppercase())
    };
    assert_eq!(www(&a, &upper, ""), OK);
}

#[test]
fn several_credentials_pick_the_realm() {
    let a = auth_with_users();
    let n = a.new_nonce(b"ex.com");
    let hdrs = Client { realm: "other.com", password: "x", ..alice() }.header("Authorization", &n) + &alice().header("Authorization", &n);
    assert_eq!(www(&a, &hdrs, ""), OK);
}

#[test]
fn expired_nonce_is_stale_and_challenged_stale() {
    let a = auth_with_users();
    // An expired nonce with a valid MAC (expiry 1 ms after the epoch).
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u64.to_be_bytes());
    raw.extend_from_slice(&7u32.to_be_bytes());
    raw.extend_from_slice(&a.nonce_mac(1, 7, b"ex.com"));
    let n = hex(&raw);
    let hdr = alice().header("Authorization", &n);
    with_req("REGISTER", "sip:ex.com", &hdr, "", |ctx| {
        assert_eq!(a.authorize(ctx, &lit("ex.com"), "", Kind::Www), STALE_NONCE);
        assert!(ctx.ext::<AuthState>().is_some_and(|s| s.stale));
    });
}

#[test]
fn nonce_count_must_grow_with_qop() {
    let a = auth_with_users();
    let n = a.new_nonce(b"ex.com");
    let with_nc = |nc| Client { qop: Some(("auth", nc, "0a4f113b")), ..alice() }.header("Authorization", &n);
    assert_eq!(www(&a, &with_nc("00000001"), ""), OK);
    assert_eq!(www(&a, &with_nc("00000001"), ""), STALE_NONCE, "replayed nc");
    assert_eq!(www(&a, &with_nc("00000003"), ""), OK, "nc may skip");
    assert_eq!(www(&a, &with_nc("00000002"), ""), STALE_NONCE, "lower nc");
    assert_eq!(www(&a, &with_nc("0000000a"), ""), OK, "nc is hex");
    // Checking the same credentials twice in one request is no replay.
    let hdr = with_nc("0000000b");
    with_req("REGISTER", "sip:ex.com", &hdr, "", |ctx| {
        assert_eq!(a.authorize(ctx, &lit("ex.com"), "", Kind::Www), OK);
        assert_eq!(a.authorize(ctx, &lit("ex.com"), "", Kind::Www), OK);
    });
    // Without nonce_count, the same nc is accepted again.
    a.nonce_count.store(false, Ordering::Relaxed);
    assert_eq!(www(&a, &with_nc("00000001"), ""), OK);
    // Without qop the nonce-count isn't tracked.
    a.nonce_count.store(true, Ordering::Relaxed);
    let plain = alice().header("Authorization", &n);
    assert_eq!((www(&a, &plain, ""), www(&a, &plain, "")), (OK, OK));
}

#[test]
fn one_time_nonce_is_taken_once() {
    let a = auth_with_users();
    a.one_time_nonce.store(true, Ordering::Relaxed);
    let n = a.new_nonce(b"ex.com");
    let hdr = alice().header("Authorization", &n);
    assert_eq!(www(&a, &hdr, ""), OK);
    assert_eq!(www(&a, &hdr, ""), NONCE_REUSED);
}

#[test]
fn nonce_count_slot_reused_by_a_newer_nonce_rejects_the_old_one() {
    let a = auth();
    let n = a.new_nonce(b"r");
    let NonceCheck::Valid(i) = a.check_nonce(n.as_bytes(), b"r") else { panic!("{n}") };
    // The index NC_POOL later lands in the same slot.
    a.next_index.store(i.wrapping_add(u32::try_from(NC_POOL).unwrap()), Ordering::Relaxed);
    let _newer = a.new_nonce(b"r");
    assert!(!a.accept_nc(i, 1), "evicted");
    assert!(a.accept_nc(i.wrapping_add(u32::try_from(NC_POOL).unwrap()), 1));
    assert!(!a.accept_nc(i.wrapping_add(1), 1), "a slot never handed out");
}

#[test]
fn auth_int_sess_and_sha256() {
    let a = auth_with_users();
    *lock(&a.algorithms) = vec![DigestAlg { hash: Alg::Sha256, sess: false }, DigestAlg::MD5];
    let n = a.new_nonce(b"ex.com");
    let body = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\n";
    let int = Client { qop: Some(("auth-int", "00000001", "cn")), body, ..alice() };
    assert_eq!(www(&a, &int.header("Authorization", &n), body), OK);
    // The body is part of HA2.
    let other = Client { qop: Some(("auth-int", "00000002", "cn")), body, ..alice() };
    assert_eq!(www(&a, &other.header("Authorization", &n), "v=1\r\n"), INVALID_PASSWORD);
    let sha = Client { alg: DigestAlg { hash: Alg::Sha256, sess: false }, alg_param: true, ..alice() };
    assert_eq!(www(&a, &sha.header("Authorization", &n), ""), OK);
    let sha_sess = Client { alg: DigestAlg { hash: Alg::Sha256, sess: true }, alg_param: true, qop: Some(("auth", "00000003", "cn")), ..alice() };
    assert_eq!(www(&a, &sha_sess.header("Authorization", &n), ""), OK);
    let md5_sess = Client { alg: DigestAlg { hash: Alg::Md5, sess: true }, alg_param: true, qop: Some(("auth", "00000004", "cn")), ..alice() };
    assert_eq!(www(&a, &md5_sess.header("Authorization", &n), ""), OK);
    // Without algorithm=: MD5 when offered.
    assert_eq!(www(&a, &alice().header("Authorization", &n), ""), OK);
    // bob's HA1 is MD5: not usable for a SHA-256 response.
    let bob = Client { user: "bob", password: "pw", alg: DigestAlg { hash: Alg::Sha256, sess: false }, alg_param: true, ..alice() };
    assert_eq!(www(&a, &bob.header("Authorization", &n), ""), INVALID_PASSWORD);
    // SHA-256 only: credentials without algorithm= are SHA-256.
    *lock(&a.algorithms) = vec![DigestAlg { hash: Alg::Sha256, sess: false }];
    assert_eq!(www(&a, &Client { alg: DigestAlg { hash: Alg::Sha256, sess: false }, ..alice() }.header("Authorization", &n), ""), OK);
    assert_eq!(www(&a, &alice().header("Authorization", &n), ""), INVALID_PASSWORD);
}

#[test]
fn authentication_info_carries_rspauth() {
    let a = auth_with_users();
    a.add_authinfo_hdr.store(true, Ordering::Relaxed);
    let n = a.new_nonce(b"ex.com");
    let c = Client { qop: Some(("auth", "00000001", "0a4f113b")), ..alice() };
    let hdr = c.header("Authorization", &n);
    let extra = with_req("REGISTER", "sip:ex.com", &hdr, "", |ctx| {
        assert_eq!(a.authorize(ctx, &lit("ex.com"), "", Kind::Www), OK);
        String::from_utf8(ctx.ext::<ReplyExtra>().unwrap().headers.clone()).unwrap()
    });
    let ha1 = Alg::Md5.h(&[b"alice", b"ex.com", b"secret"]);
    let ha2 = Alg::Md5.h(&[b"", b"sip:ex.com"]);
    let rspauth = Alg::Md5.h(&[ha1.as_bytes(), n.as_bytes(), b"00000001", b"0a4f113b", b"auth", ha2.as_bytes()]);
    assert_eq!(extra, format!("Authentication-Info: qop=auth, rspauth=\"{rspauth}\", cnonce=\"0a4f113b\", nc=00000001\r\n"));
}

#[test]
fn realm_from_to_or_from_and_realm_prefix() {
    let a = auth();
    let realm = |method: &str, kind: Kind| {
        with_req(method, "sip:ex.com", "", "", |ctx| {
            let _ = ctx.msg.parse_headers(HdrFlags::EOH);
            a.realm(&lit(""), ctx, kind)
        })
    };
    assert_eq!(realm("REGISTER", Kind::Www), b"ex.com");
    assert_eq!(realm("INVITE", Kind::Proxy), b"ex.com");
    *lock(&a.realm_prefix) = "e".into();
    assert_eq!(realm("REGISTER", Kind::Www), b"x.com");
    assert_eq!(with_req("INVITE", "sip:x", "", "", |ctx| a.realm(&lit("ex.org"), ctx, Kind::Proxy)), b"x.org");
    assert_eq!(with_req("INVITE", "sip:x", "", "", |ctx| a.realm(&lit("Ab.org"), ctx, Kind::Proxy)), b"Ab.org", "a literal keeps its case");
}

#[test]
fn has_credentials_looks_at_both_headers() {
    let a = auth();
    let hdr = |name: &str, realm: &str| format!("{name}: Digest username=\"u\", realm=\"{realm}\", nonce=\"n\", uri=\"sip:x\", response=\"r\"\n");
    let cases = [
        (hdr("Authorization", "ex.com"), 1),
        (hdr("Proxy-Authorization", "ex.com"), 1),
        (hdr("Authorization", "other.com"), -1),
        (hdr("Authorization", "other.com") + &hdr("Proxy-Authorization", "ex.com"), 1),
        ("Authorization: Basic Zm9v\n".to_string(), -1),
        (String::new(), -1),
    ];
    for (h, want) in cases {
        assert_eq!(with_req("INVITE", "sip:x", &h, "", |ctx| a.has_credentials(ctx, &lit("ex.com"))), want, "{h}");
    }
}

#[test]
fn the_checked_credentials_header_is_the_whole_line() {
    let a = auth_with_users();
    let n = a.new_nonce(b"ex.com");
    let hdr = format!("X-Before: 1\n{}X-After: 2\n", alice().header("Proxy-Authorization", &n));
    let out = with_req("INVITE", "sip:ex.com", &hdr, "", |ctx| {
        assert_eq!(a.authorize(ctx, &lit("ex.com"), "", Kind::Proxy), INVALID_PASSWORD, "HA2 uses INVITE");
        let (off, len) = ctx.ext::<AuthState>().unwrap().used.unwrap();
        // What consume_credentials() removes.
        ctx.lumps.delete(off, len);
        let mut out = Vec::new();
        ctx.lumps.apply(ctx.msg.buf, &mut out);
        String::from_utf8(out).unwrap()
    });
    assert!(out.contains("X-Before: 1\r\nX-After: 2\r\n") && !out.contains("Proxy-Authorization"), "{out}");
}

#[test]
fn check_identity_compares_the_to_or_from_user() {
    let a = auth_with_users();
    let n = a.new_nonce(b"ex.com");
    assert_eq!(
        with_req("REGISTER", "sip:ex.com", &alice().header("Authorization", &n), "", |ctx| a.check_identity(ctx, &lit("ex.com"), "", Kind::Www, true)),
        OK
    );
    let bob = Client { user: "bob", password: "pw", ..alice() };
    assert_eq!(
        with_req("REGISTER", "sip:ex.com", &bob.header("Authorization", &n), "", |ctx| a.check_identity(ctx, &lit("ex.com"), "", Kind::Www, true)),
        USER_MISMATCH
    );
    assert_eq!(with_req("REGISTER", "sip:ex.com", &bob.header("Authorization", &n), "", |ctx| a.check_identity(ctx, &lit("ex.com"), "", Kind::Www, false)), OK);
}

#[test]
fn credentials_with_spacing_and_unquoted_values() {
    let c = parse_creds(b"  digest   username=bob ,realm = \"r\" , nonce=n,uri=\"sip:x\",response=abc  ").unwrap();
    assert_eq!((c.username, c.realm, c.nonce, c.response), (&b"bob"[..], &b"r"[..], &b"n"[..], &b"abc"[..]));
    // Escaped quotes stay as sent (Kamailio hashes the raw value).
    let c = parse_creds(br#"Digest username="a\"b", nonce="n", response="r""#).unwrap();
    assert_eq!(c.username, br#"a\"b"#);
    // username, nonce and response are required.
    for missing in ["username", "nonce", "response"] {
        let all = [("username", "u"), ("nonce", "n"), ("response", "r")];
        let s = all.iter().filter(|(k, _)| *k != missing).map(|(k, v)| format!("{k}=\"{v}\"")).collect::<Vec<_>>().join(", ");
        assert!(parse_creds(format!("Digest {s}").as_bytes()).is_none(), "without {missing}");
    }
}

#[test]
fn users_file_lines() {
    let path = std::env::temp_dir().join(format!("mod-auth-users-{}.txt", std::process::id()));
    let ha1 = "0123456789ABCDEF0123456789abcdef";
    std::fs::write(&path, format!("# comment\n\nalice secret\nbob md5:{ha1}\ncarol sha256:{}\n", "a".repeat(64))).unwrap();
    let u = Auth::load_users(path.to_str().unwrap()).unwrap();
    assert!(matches!(u.get("alice"), Some(Secret::Password(p)) if p == "secret"));
    assert!(matches!(u.get("bob"), Some(Secret::Ha1(Alg::Md5, h)) if *h == ha1.to_ascii_lowercase()));
    assert!(matches!(u.get("carol"), Some(Secret::Ha1(Alg::Sha256, _))));
    for bad in ["alice", "alice a b", "bob md5:abc", "bob sha256:zz", &format!("bob md5:{}", "g".repeat(32))] {
        std::fs::write(&path, bad).unwrap();
        assert!(Auth::load_users(path.to_str().unwrap()).is_err(), "{bad:?}");
    }
    // Other prefixes are passwords.
    std::fs::write(&path, "dave sha1:xyz").unwrap();
    assert!(matches!(Auth::load_users(path.to_str().unwrap()).unwrap().get("dave"), Some(Secret::Password(p)) if p == "sha1:xyz"));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn set_param_values() {
    let a = auth();
    assert!(a.set_param("algorithm", &Arg::Str("SHA-256, md5-sess".into())).is_ok());
    assert_eq!(*lock(&a.algorithms), [DigestAlg { hash: Alg::Sha256, sess: false }, DigestAlg { hash: Alg::Md5, sess: true }]);
    assert!(a.set_param("algorithm", &Arg::Str("SHA-1".into())).is_err());
    assert!(a.set_param("qop", &Arg::Str("auth,bogus".into())).is_err());
    a.set_param("nonce_expire", &Arg::Int(-5)).unwrap();
    assert_eq!(a.nonce_expire.load(Ordering::Relaxed), 1, "at least 1 s");
    assert!(a.set_param("nope", &Arg::Int(1)).is_err());
    // Challenges list the algorithms in order.
    let h = a.challenge_hdrs(b"r", "WWW-Authenticate", 0, true);
    let lines: Vec<&str> = h.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].ends_with("algorithm=SHA-256, stale=true") && lines[1].ends_with("algorithm=MD5-sess, stale=true"), "{h}");
}

#[test]
fn hex_helpers() {
    assert_eq!(unhex(b"00ff7A"), Some(vec![0, 255, 0x7a]));
    assert_eq!(unhex(b"abc"), None);
    assert_eq!(unhex(b"zz"), None);
    assert_eq!(unhex(b"+1"), None, "a sign is not a hex digit");
    assert!(ct_eq(b"ab", b"ab") && !ct_eq(b"ab", b"ac") && !ct_eq(b"ab", b"abc"));
    assert_eq!(Alg::of_ha1(&"0".repeat(32)), Alg::Md5);
    assert_eq!(Alg::of_ha1(&"0".repeat(64)), Alg::Sha256);
}

#[test]
fn ephemeral_usernames_and_passwords() {
    let e = AuthEphemeral::default();
    // (username, valid with the timestamp first)
    for (u, want) in [("1:alice", false), ("99999999999:alice", true), ("alice", false), (":alice", false), ("99999999999", true)] {
        assert_eq!(e.valid(u), want, "{u}");
    }
    e.ts_first.store(false, Ordering::Relaxed);
    for (u, want) in [("alice:99999999999", true), ("alice:1", false), ("99999999999:alice", false)] {
        assert_eq!(e.valid(u), want, "{u}");
    }
    // base64(HMAC-SHA1("secret", "1600000000:alice")), as Python's hmac computes it.
    assert_eq!(e.password("secret", "1600000000:alice"), "UQpbzqLy8wUgAxlVOh3KKXno2lk=");
    e.alg.store(1, Ordering::Relaxed);
    assert_eq!(e.password("secret", "1600000000:alice"), "BqL6QJxyGm5j9spoWvF0N8jdWyaGUqkDxlNUk8NKYBs=");
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
}

/// Like `with_req`, with the From and To users given.
fn with_parties<R>(method: &str, ruri: &str, from: &str, to: &str, hdrs: &str, f: impl FnOnce(&mut Ctx<'_, '_>) -> R) -> R {
    let raw = format!(
        "{method} {ruri} SIP/2.0\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\nFrom: <{from}>;tag=1\nTo: <{to}>\n\
             Call-ID: c1\nCSeq: 1 {method}\n{hdrs}Content-Length: 0\n\n"
    )
    .replace('\n', "\r\n");
    let arena = bumpalo::Bump::new();
    let mut m = sip_parser::Msg::parse(raw.as_bytes(), &arena).unwrap();
    let (mut lumps, mut out) = (sip_core::Lumps::default(), Vec::new());
    let dest = sip_core::Dest::new(sip_core::Proto::Udp, std::net::SocketAddr::from(([127, 0, 0, 1], 5060)));
    let mut ctx = Ctx::new(&mut m, &mut lumps, &mut out, &NoNet, None, dest, 0);
    f(&mut ctx)
}

fn check_args(passwd: &str, flags: i64, checks: i64) -> PvCheckArgs {
    PvCheckArgs { realm: lit("ex.com"), passwd: lit(passwd), flags: DynInt::Static(flags), checks: DynInt::Static(checks) }
}

#[test]
fn pv_authenticate_with_a_password_or_an_ha1() {
    let a = auth();
    let n = a.new_nonce(b"ex.com");
    let hdr = alice().header("Authorization", &n);
    let run = |passwd: &str, flags: i64| {
        with_req("REGISTER", "sip:ex.com", &hdr, "", |ctx| a.pv_authenticate_with(ctx, &lit("ex.com"), passwd, flags, None, Kind::Www))
    };
    assert_eq!(run("secret", 0), OK);
    assert_eq!(run("wrong", 0), INVALID_PASSWORD);
    let ha1 = Alg::Md5.h(&[b"alice", b"ex.com", b"secret"]);
    assert_eq!(run(&ha1, 1), OK, "flags 1: passwd is the HA1");
    assert_eq!(run(&ha1.to_ascii_uppercase(), 1), OK, "in either case");
    assert_eq!(run("secret", 1), ERROR, "flags 1 needs a hash-length HA1");
    assert_eq!(run(&ha1, 0), INVALID_PASSWORD, "an HA1 is no password");
    // Proxy-Authorization is not looked at for the WWW kind.
    let proxy = alice().header("Proxy-Authorization", &n);
    let rc = with_req("REGISTER", "sip:ex.com", &proxy, "", |ctx| a.pv_authenticate_with(ctx, &lit("ex.com"), "secret", 0, None, Kind::Www));
    assert_eq!(rc, NO_CREDENTIALS);
}

#[test]
fn pv_authenticate_failure_flags_leave_a_challenge() {
    let a = auth();
    // (flags, the challenge header named, qop in it)
    let cases: &[(i64, Kind, Option<&str>, Option<&str>)] = &[
        (0, Kind::Www, None, None),
        (2, Kind::Www, Some("WWW-Authenticate: Digest"), None),
        (4, Kind::Www, Some("WWW-Authenticate: Digest"), Some("qop=\"auth\"")),
        (8, Kind::Proxy, Some("Proxy-Authenticate: Digest"), Some("qop=\"auth-int\"")),
    ];
    for &(flags, kind, header, qop) in cases {
        let challenge = with_req("INVITE", "sip:bob@ex.com", "", "", |ctx| {
            assert_eq!(a.pv_authenticate_with(ctx, &lit("ex.com"), "secret", flags, None, kind), NO_CREDENTIALS);
            ctx.ext::<sip_core::TxnVars>().and_then(|t| t.avps.get("digest_challenge")).and_then(|v| v.first()).map(|v| v.as_str().into_owned())
        });
        match header {
            None => assert_eq!(challenge, None, "flags {flags}: no challenge"),
            Some(h) => {
                let c = challenge.unwrap_or_default();
                assert!(c.starts_with(h) && c.contains("realm=\"ex.com\""), "flags {flags}: {c}");
                assert_eq!(qop.is_some_and(|q| c.contains(q)), qop.is_some(), "flags {flags}: {c}");
                assert!(!c.contains("qop") || qop.is_some(), "flags {flags}: {c}");
            }
        }
    }
}

#[test]
fn pv_auth_check_picks_the_header_and_checks_identities() {
    let a = auth();
    let n = a.new_nonce(b"ex.com");
    let creds = |user: &str, method: &'static str, uri: &'static str, name: &str| {
        Client { user: Box::leak(user.to_string().into_boxed_str()), method, uri, ..alice() }.header(name, &n)
    };
    // ACK and CANCEL always pass; an empty realm or password is an error.
    assert_eq!(with_req("ACK", "sip:bob@ex.com", "", "", |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1))), OK);
    assert_eq!(with_req("CANCEL", "sip:bob@ex.com", "", "", |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1))), OK);
    assert_eq!(with_req("INVITE", "sip:bob@ex.com", "", "", |ctx| a.pv_auth_check(ctx, &check_args("", 0, 1))), ERROR);

    // REGISTER: Authorization; anything else: Proxy-Authorization.
    let reg = creds("alice", "REGISTER", "sip:ex.com", "Authorization");
    assert_eq!(
        with_parties("REGISTER", "sip:ex.com", "sip:alice@ex.com", "sip:alice@ex.com", &reg, |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1))),
        OK
    );
    let wrong_header = creds("alice", "REGISTER", "sip:ex.com", "Proxy-Authorization");
    assert_eq!(
        with_parties("REGISTER", "sip:ex.com", "sip:alice@ex.com", "sip:alice@ex.com", &wrong_header, |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1))),
        NO_CREDENTIALS
    );
    let inv = creds("alice", "INVITE", "sip:bob@ex.com", "Proxy-Authorization");
    assert_eq!(
        with_parties("INVITE", "sip:bob@ex.com", "sip:alice@ex.com", "sip:bob@ex.com", &inv, |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1))),
        OK
    );

    // checks & 1: the authenticated user must be the From user (and To for REGISTER).
    // (method, ruri, from, to, credentials user, want)
    let cases: &[(&'static str, &'static str, &str, &str, &str, i32)] = &[
        ("INVITE", "sip:bob@ex.com", "sip:mallory@ex.com", "sip:bob@ex.com", "alice", USER_MISMATCH),
        ("REGISTER", "sip:ex.com", "sip:alice@ex.com", "sip:bob@ex.com", "alice", USER_MISMATCH),
        ("REGISTER", "sip:ex.com", "sip:bob@ex.com", "sip:alice@ex.com", "alice", USER_MISMATCH),
        ("REGISTER", "sip:ex.com", "sip:alice@ex.com", "sip:alice@other.com", "alice", OK),
        ("PUBLISH", "sip:alice@ex.com", "sip:alice@ex.com", "sip:alice@ex.com", "alice", OK),
        ("PUBLISH", "sip:bob@ex.com", "sip:alice@ex.com", "sip:alice@ex.com", "alice", USER_MISMATCH),
    ];
    for &(method, ruri, from, to, user, want) in cases {
        let header = if method == "REGISTER" { "Authorization" } else { "Proxy-Authorization" };
        let h = creds(user, method, ruri, header);
        let got = with_parties(method, ruri, from, to, &h, |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1)));
        assert_eq!(got, want, "{method} {ruri} from {from} to {to} as {user}");
        // Without the identity check the same credentials are fine.
        let got = with_parties(method, ruri, from, to, &h, |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 0)));
        assert_eq!(got, OK, "{method} {ruri} from {from} to {to} as {user}, checks 0");
    }
    // use_domain: the hosts must match too.
    a.use_domain.store(true, Ordering::Relaxed);
    let h = creds("alice", "REGISTER", "sip:ex.com", "Authorization");
    let got = with_parties("REGISTER", "sip:ex.com", "sip:alice@ex.com", "sip:alice@other.com", &h, |ctx| a.pv_auth_check(ctx, &check_args("secret", 0, 1)));
    assert_eq!(got, USER_MISMATCH);
}

/// A NULL or malformed column is no secret: the digest of an empty one is
/// computable by anyone.
#[test]
fn empty_and_malformed_secrets_are_refused() {
    let md5 = Alg::Md5.h(&[b"bob", b"ex.com", b"pw"]);
    assert!(stored_secret(String::new(), true).is_none());
    assert!(matches!(stored_secret("pw".into(), true), Some(Secret::Password(p)) if p == "pw"));
    for bad in ["", " ", "abc", md5.get(1..).unwrap(), &"z".repeat(32)] {
        assert!(stored_secret(bad.into(), false).is_none(), "{bad:?}");
    }
    assert!(matches!(stored_secret(md5.to_ascii_uppercase(), false), Some(Secret::Ha1(Alg::Md5, h)) if h == md5));
    assert!(matches!(stored_secret("a".repeat(64), false), Some(Secret::Ha1(Alg::Sha256, _))));
}
