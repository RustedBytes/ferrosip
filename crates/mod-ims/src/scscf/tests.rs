use crate::testutil::{hdr, reply, request, with_msg};

const AUTH_RAND_AUTN: &[u8] = b"0123456789abcdefFEDCBA9876543210";
const XRES: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];

fn maa(code: u32, item: Option<Vec<super::Avp>>) -> super::Msg {
    use super::*;
    let mut a = Msg::request(CMD_MAR, APP_CX).answer();
    a.add(Avp::u32(RESULT_CODE, None, code));
    if let Some(i) = item {
        a.add(Avp::group(SIP_AUTH_DATA_ITEM, V, i));
    }
    a
}

fn aka_item() -> Vec<super::Avp> {
    use super::*;
    vec![
        Avp::str(SIP_AUTHENTICATION_SCHEME, V, "Digest-AKAv1-MD5"),
        Avp::new(SIP_AUTHENTICATE, V, AUTH_RAND_AUTN.to_vec()),
        Avp::new(SIP_AUTHORIZATION, V, XRES.to_vec()),
        Avp::new(CONFIDENTIALITY_KEY, V, vec![0xcc; 16]),
        Avp::new(INTEGRITY_KEY, V, vec![0x11; 16]),
    ]
}

fn digest_item(ha1: &str) -> Vec<super::Avp> {
    use super::*;
    vec![Avp::str(SIP_AUTHENTICATION_SCHEME, V, "SIP Digest"), Avp::group(SIP_DIGEST_AUTHENTICATE, V, vec![Avp::str(DIGEST_HA1, None, ha1)])]
}

const REG_AUTH: &str = "Authorization: Digest username=\"alice@ims.test\", realm=\"ims.test\", nonce=\"\", uri=\"sip:ims.test\", response=\"\"\n";

/// `challenge_answer` on a REGISTER: (return, code, reply).
fn challenge(a: &super::ImsAuth, res: Result<super::Msg, super::DiameterError>, proxy: bool) -> (i32, u16, String) {
    with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", REG_AUTH, ""), |ctx| {
        let rc = a.challenge_answer(res, ctx, "alice@ims.test", "sip:alice@ims.test", "ims.test", proxy);
        let (code, out) = reply(ctx);
        (rc, code, out)
    })
}

/// The `name="value"` of a challenge header.
fn field(h: &str, name: &str) -> Option<String> {
    super::creds_field(h.split_once("Digest ")?.1, name)
}

#[test]
fn maa_answers_to_sip_replies() {
    use super::*;
    let a = ImsAuth::default();
    // (answer, return, reply code)
    let cases: Vec<(&str, Result<Msg, DiameterError>, i32, u16)> = vec![
        ("timeout", Err(DiameterError::Timeout { peer: Some("hss".into()) }), CSCF_RETURN_ERROR, 500),
        ("not sent", Err(DiameterError::NoRoute { realm: "ims.test".into() }), RC_ERR, 480),
        ("user unknown", Ok(maa(5001, Some(aka_item()))), -1, 403),
        ("unable to comply", Ok(maa(5012, None)), -1, 403),
        ("no vector", Ok(maa(2001, None)), -1, 403),
        ("AKA without XRES", Ok(maa(2001, Some(aka_item()[..2].to_vec()))), -1, 403),
        ("digest without its group", Ok(maa(2001, Some(vec![Avp::str(SIP_AUTHENTICATION_SCHEME, V, "SIP Digest")]))), -1, 403),
        ("AKA", Ok(maa(2001, Some(aka_item()))), 1, 401),
        ("digest", Ok(maa(2001, Some(digest_item("abc")))), 1, 401),
    ];
    for (what, res, rc, code) in cases {
        let (r, c, out) = challenge(&a, res, false);
        assert_eq!((r, c), (rc, code), "{what}: {out}");
    }
}

#[test]
fn aka_challenge_carries_the_vector_and_keys() {
    use super::*;
    let a = ImsAuth::default();
    let (_, code, out) = challenge(&a, Ok(maa(2001, Some(aka_item()))), false);
    assert!(out.starts_with("SIP/2.0 401 Unauthorized - Challenging the UE\r\n"), "{out}");
    let h = hdr(&out, "WWW-Authenticate").unwrap();
    assert_eq!(code, 401);
    assert_eq!(field(&h, "nonce").as_deref(), Some(b64(AUTH_RAND_AUTN).as_str()));
    assert_eq!(field(&h, "realm").as_deref(), Some("ims.test"));
    assert_eq!(field(&h, "algorithm").as_deref(), Some("AKAv1-MD5"));
    assert_eq!(field(&h, "ck").as_deref(), Some("cc".repeat(16).as_str()));
    assert_eq!(field(&h, "ik").as_deref(), Some("11".repeat(16).as_str()));
    assert_eq!(field(&h, "qop"), None);
    // Proxy form, with the qop parameter.
    a.set_param("registration_qop", &Arg::Str("auth".into())).unwrap();
    let (_, code, out) = challenge(&a, Ok(maa(2001, Some(digest_item("x")))), true);
    assert_eq!(code, 407);
    let h = hdr(&out, "Proxy-Authenticate").unwrap();
    assert_eq!((field(&h, "algorithm").as_deref(), field(&h, "qop").as_deref()), (Some("MD5"), Some("auth")), "{h}");
    assert_eq!(a.vectors.get_cloned("alice@ims.test\nsip:alice@ims.test").map(|v| v.len()), Some(2));
}

/// An Authorization answering `nonce` with `ha1`, for `method` / `uri`.
fn response(ha1: &str, nonce: &str, method: &str, uri: &str, qop: Option<(&str, &str)>) -> String {
    let ha2 = super::md5_hex(&[method.as_bytes(), uri.as_bytes()]);
    match qop {
        Some((nc, cn)) => format!(
            "response=\"{}\", qop=auth, nc={nc}, cnonce=\"{cn}\"",
            super::md5_hex(&[ha1.as_bytes(), nonce.as_bytes(), nc.as_bytes(), cn.as_bytes(), b"auth", ha2.as_bytes()])
        ),
        None => format!("response=\"{}\"", super::md5_hex(&[ha1.as_bytes(), nonce.as_bytes(), ha2.as_bytes()])),
    }
}

fn authenticate(a: &super::ImsAuth, auth_line: &str) -> (i32, Option<String>) {
    with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", auth_line, ""), |ctx| {
        let rc = a.authenticate(ctx, "ims.test", false);
        (rc, ctx.ext::<super::AuthedImpi>().map(|x| x.0.clone()))
    })
}

#[test]
fn aka_and_digest_responses() {
    use super::*;
    let a = ImsAuth::default();
    challenge(&a, Ok(maa(2001, Some(aka_item()))), false);
    let nonce = b64(AUTH_RAND_AUTN);
    // AKAv1-MD5: the password is XRES (RFC 3310).
    let ha1 = md5_hex(&[b"alice@ims.test", b"ims.test", XRES]);
    let line = |resp: &str, nonce: &str| {
        format!("Authorization: Digest username=\"alice@ims.test\", realm=\"ims.test\", nonce=\"{nonce}\", uri=\"sip:ims.test\", {resp}, algorithm=AKAv1-MD5\n")
    };
    let wrong = md5_hex(&[b"alice@ims.test", b"ims.test", b"not xres"]);
    assert_eq!(authenticate(&a, &line(&response(&wrong, &nonce, "REGISTER", "sip:ims.test", None), &nonce)).0, -2);
    assert_eq!(authenticate(&a, &line(&response(&ha1, &nonce, "INVITE", "sip:ims.test", None), &nonce)).0, -2, "HA2 has the method");
    let ok = line(&response(&ha1, &nonce, "REGISTER", "sip:ims.test", Some(("00000001", "c1"))), &nonce);
    assert_eq!(authenticate(&a, &ok), (1, Some("alice@ims.test".into())));
    assert_eq!(authenticate(&a, &ok).0, -3, "a vector is used once");
    // SIP Digest: the HSS's HA1 (any case).
    let ha1 = md5_hex(&[b"alice@ims.test", b"ims.test", b"secret"]);
    challenge(&a, Ok(maa(2001, Some(digest_item(&ha1.to_ascii_uppercase())))), false);
    let nonce = a.vectors.get_cloned("alice@ims.test\nsip:alice@ims.test").unwrap().last().unwrap().nonce.clone();
    let ok = line(&response(&ha1, &nonce, "REGISTER", "sip:ims.test", None).to_ascii_uppercase().replace("RESPONSE", "response"), &nonce);
    assert_eq!(authenticate(&a, &ok).0, 1);
    // The other answers.
    assert_eq!(authenticate(&a, "").0, -4, "no credentials");
    assert_eq!(authenticate(&a, &line("response=\"x\"", "n").replace("realm=\"ims.test\"", "realm=\"other\"")).0, -4, "another realm");
    assert_eq!(authenticate(&a, &line("x=1", "n")).0, -5, "no response");
    assert_eq!(authenticate(&a, &line("response=\"x\"", "unknown")).0, -3, "no such nonce");
}

#[test]
fn expired_vectors_are_not_used() {
    use super::*;
    let a = ImsAuth::default();
    challenge(&a, Ok(maa(2001, Some(aka_item()))), false);
    a.vectors.with("alice@ims.test\nsip:alice@ims.test", |v| v.iter_mut().for_each(|x| x.expires = 0));
    let nonce = b64(AUTH_RAND_AUTN);
    let ha1 = md5_hex(&[b"alice@ims.test", b"ims.test", XRES]);
    let line = format!(
        "Authorization: Digest username=\"alice@ims.test\", realm=\"ims.test\", nonce=\"{nonce}\", uri=\"sip:ims.test\", {}\n",
        response(&ha1, &nonce, "REGISTER", "sip:ims.test", None)
    );
    assert_eq!(authenticate(&a, &line).0, -3);
}

/// A registrar with its usrloc (memory only).
fn registrar() -> (std::sync::Arc<super::RegistrarScscf>, std::sync::Arc<super::UsrlocScscf>) {
    let r = std::sync::Arc::new(super::RegistrarScscf::default());
    let ul = std::sync::Arc::new(super::UsrlocScscf::default());
    let _ = r.ul.set(ul.clone());
    (r, ul)
}

#[test]
fn save_with_min_expires_above_max_expires_does_not_panic() {
    use super::*;
    let (r, _) = registrar();
    r.set_param("min_expires", &Arg::Int(7200)).unwrap();
    r.set_param("max_expires", &Arg::Int(3600)).unwrap();
    // No HSS: the SAR fails, after the expiry was worked out.
    let (rc, code) = with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "Expires: 600\n", ""), |ctx| (r.save(ctx, ""), reply(ctx).0));
    assert_eq!((rc, code), (CSCF_RETURN_ERROR, 500));
}

fn plan(rec: super::ImpuRecord, kind: u32, path: Option<&str>) -> super::SavePlan {
    super::SavePlan {
        gone: if rec.contacts.is_empty() { vec!["sip:alice@192.0.2.9".into()] } else { vec![] },
        add: rec.contacts,
        callid: "c".into(),
        cseq: 1,
        kind,
        impi: "alice@ims.test".into(),
        impu: "sip:alice@ims.test".into(),
        path: path.map(str::to_string),
        t: super::unix_secs(),
    }
}

fn contact(uri: &str, secs: u64) -> super::ScContact {
    super::ScContact {
        uri: uri.into(),
        expires_at: super::unix_secs().saturating_add(secs),
        received: super::Dest::new(sip_core::Proto::Udp, "192.0.2.9:5060".parse().unwrap()),
        path: None,
        callid: "c".into(),
        cseq: 1,
    }
}

#[test]
fn saa_answers() {
    use super::*;
    let (r, ul) = registrar();
    let rec = ImpuRecord { impu: "sip:alice@ims.test".into(), contacts: vec![contact("sip:alice@192.0.2.9", 600)], ..Default::default() };
    let saa = |code: u32, user_data: Option<&str>| {
        let mut a = Msg::request(CMD_SAR, APP_CX).answer();
        a.add(Avp::u32(RESULT_CODE, None, code));
        if let Some(x) = user_data {
            a.add(Avp::str(USER_DATA, V, x));
        }
        a
    };
    let run = |res: Result<Msg, DiameterError>, p: SavePlan| {
        with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "", ""), |ctx| {
            let rc = r.save_answer(res, ctx, p);
            let (code, out) = reply(ctx);
            (rc, code, out)
        })
    };
    // Failures: 500 "SAR failed", -2.
    for res in [Err(DiameterError::Timeout { peer: None }), Err(DiameterError::NoCdp), Ok(saa(5012, None)), Ok(saa(2002, None))] {
        let (rc, code, out) = run(res, plan(rec.clone(), SAT_REGISTRATION, None));
        assert_eq!((rc, code), (CSCF_RETURN_ERROR, 500));
        assert!(out.starts_with("SIP/2.0 500 SAR failed\r\n"));
    }
    assert!(ul.get("sip:alice@ims.test").is_none());
    // Success: the bindings, Service-Route, P-Associated-URI (the implicit set from User-Data) and Path.
    let ud = "<IMSSubscription><PrivateID>alice@ims.test</PrivateID><ServiceProfile><PublicIdentity><Identity>sip:alice@ims.test</Identity></PublicIdentity><PublicIdentity><Identity>tel:+4930111</Identity></PublicIdentity></ServiceProfile></IMSSubscription>";
    let (rc, code, out) = run(Ok(saa(2001, Some(ud))), plan(rec.clone(), SAT_REGISTRATION, Some("<sip:pcscf.ims.test;lr>")));
    assert_eq!((rc, code), (1, 200), "{out}");
    let exp: u64 = hdr(&out, "Contact").unwrap().strip_prefix("<sip:alice@192.0.2.9>;expires=").unwrap().parse().unwrap();
    assert!((599..=600).contains(&exp), "{out}");
    assert_eq!(hdr(&out, "Service-Route").as_deref(), Some("<sip:orig@127.0.0.1;lr>"));
    assert_eq!(hdr(&out, "P-Associated-URI").as_deref(), Some("<sip:alice@ims.test>, <tel:+4930111>"));
    assert_eq!(hdr(&out, "Path").as_deref(), Some("<sip:pcscf.ims.test;lr>"));
    assert_eq!(hdr(&out, "Supported").as_deref(), Some("path"));
    let stored = ul.get("tel:+4930111").unwrap();
    assert!(stored.registered && stored.impi == "alice@ims.test" && stored.user_data == ud);
    // Without User-Data the IMPU is the implicit set; a bad document is ignored.
    let (_, _, out) = run(Ok(saa(2001, Some("<ServiceProfile><InitialFilterCriteria/></ServiceProfile>"))), plan(rec.clone(), SAT_RE_REGISTRATION, None));
    assert_eq!(hdr(&out, "P-Associated-URI").as_deref(), Some("<sip:alice@ims.test>"));
    assert_eq!(hdr(&out, "Path"), None);
    // De-registration: removed, 200 without bindings.
    let gone = ImpuRecord { contacts: vec![], ..rec };
    let (rc, code, out) = run(Ok(saa(2001, None)), plan(gone, SAT_USER_DEREGISTRATION, None));
    assert_eq!((rc, code), (1, 200));
    assert_eq!(hdr(&out, "Contact"), None);
    assert!(ul.get("sip:alice@ims.test").is_none() && ul.get("tel:+4930111").is_none());
}

#[test]
fn registrations_answered_out_of_order_keep_each_others_contacts() {
    use super::*;
    let (r, ul) = registrar();
    let one = |uri: &str| ImpuRecord { impu: "sip:alice@ims.test".into(), contacts: vec![contact(uri, 600)], ..Default::default() };
    let saved = |p: SavePlan| {
        let mut saa = Msg::request(CMD_SAR, APP_CX).answer();
        saa.add(Avp::u32(RESULT_CODE, None, 2001));
        with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "", ""), |ctx| r.save_answer(Ok(saa), ctx, p))
    };
    let uris = || ul.get("sip:alice@ims.test").map(|r| r.contacts.into_iter().map(|c| c.uri).collect::<Vec<_>>());
    // Two phones: both SARs were sent before either answer came.
    let (a, b) = (plan(one("sip:alice@192.0.2.9"), SAT_REGISTRATION, None), plan(one("sip:alice@192.0.2.10"), SAT_REGISTRATION, None));
    assert_eq!((saved(a), saved(b)), (1, 1));
    assert_eq!(uris().unwrap(), ["sip:alice@192.0.2.9", "sip:alice@192.0.2.10"]);
    // The first phone leaves; the plan was made when it was the only one.
    let leave = plan(ImpuRecord::default(), SAT_USER_DEREGISTRATION, None);
    assert_eq!(saved(leave.clone()), 1);
    assert_eq!(uris().unwrap(), ["sip:alice@192.0.2.10"], "the other phone stays registered");
    // A removal overtaken by a newer REGISTER of the same phone.
    let mut again = plan(one("sip:alice@192.0.2.9"), SAT_RE_REGISTRATION, None);
    again.cseq = 2;
    again.add[0].cseq = 2;
    assert_eq!((saved(again), saved(leave)), (1, 1));
    assert_eq!(uris().unwrap().len(), 2);
}

#[test]
fn deregistering_an_unknown_user_answers_200_without_a_sar() {
    let (r, _) = registrar();
    let (rc, code) = with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "Expires: 0\n", ""), |ctx| (r.save(ctx, ""), reply(ctx).0));
    assert_eq!((rc, code), (1, 200));
}

#[test]
fn full_reginfo_and_escaping() {
    use super::*;
    let rec = ImpuRecord {
        impu: "sip:a@t".into(),
        contacts: vec![contact("sip:a@1;x=\"<y>\"&z", 100)],
        sub: Subscription { public_ids: vec!["sip:a@t".into(), "tel:+1".into()], ..Default::default() },
        ..Default::default()
    };
    let x = RegistrarScscf::reginfo(&rec, 7, false);
    assert!(x.starts_with("<?xml version=\"1.0\"?>\n<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"7\" state=\"full\">\n"), "{x}");
    assert_eq!(x.matches(r#"state="active" event="registered""#).count(), 2);
    assert!(x.contains("<uri>sip:a@1;x=&quot;&lt;y&gt;&quot;&amp;z</uri>"), "{x}");
    assert!(x.contains(&format!("<registration aor=\"tel:+1\" id=\"{}\" state=\"active\">", reg_id("tel:+1"))));
    let t = RegistrarScscf::reginfo(&rec, 8, true);
    assert_eq!(t.matches(r#"state="terminated" event="unregistered" expires="0""#).count(), 2, "{t}");
    assert!(t.contains(r#"<registration aor="sip:a@t" id="#) && !t.contains(r#"state="active""#));
    // Without contacts the registrations are terminated; without an implicit set the IMPU stands alone.
    let empty = ImpuRecord { impu: "sip:b@t".into(), ..Default::default() };
    let e = RegistrarScscf::reginfo(&empty, 0, false);
    assert_eq!(e.matches("<registration ").count(), 1);
    assert!(e.contains(r#"aor="sip:b@t""#) && e.contains(r#"state="terminated">"#), "{e}");
    assert_eq!(short_hash("x").len(), 8);
    assert_eq!(reg_id("sip:a@t"), reg_id("sip:a@t"));
    assert_ne!(reg_id("sip:a@t"), reg_id("sip:b@t"));
}

#[test]
fn partial_reginfo_shortened_contacts() {
    use super::*;
    let before = ImpuRecord { impu: "sip:a@t".into(), contacts: vec![contact("sip:a@1", 600)], ..Default::default() };
    let after = ImpuRecord { contacts: vec![contact("sip:a@1", 60)], ..before.clone() };
    let x = RegistrarScscf::reginfo_partial(&before, &after, 1, RegChange::Registered);
    assert!(x.contains(r#"state="active" event="shortened""#), "{x}");
    // A new CSeq alone is a refresh.
    let mut again = before.clone();
    again.contacts[0].cseq = 2;
    let x = RegistrarScscf::reginfo_partial(&before, &again, 2, RegChange::Registered);
    assert!(x.contains(r#"event="refreshed""#), "{x}");
    // Nothing changed: the registration without contacts.
    let x = RegistrarScscf::reginfo_partial(&before, &before, 3, RegChange::Registered);
    assert!(!x.contains("<contact"), "{x}");
}

#[test]
fn lookup_orders_contacts_and_follows_path() {
    use super::*;
    let (r, ul) = registrar();
    let mut via_path = contact("sip:alice@10.0.0.2", 300);
    via_path.path = Some("<sip:192.0.2.50:5070;lr>,<sip:192.0.2.51;lr>".into());
    ul.put(ImpuRecord {
        impu: "sip:alice@ims.test".into(),
        registered: true,
        contacts: vec![contact("sip:alice@10.0.0.1", 100), via_path, contact("sip:alice@10.0.0.3", 0)],
        sub: Subscription { public_ids: vec!["sip:alice@ims.test".into(), "tel:+1".into()], ..Default::default() },
        ..Default::default()
    });
    with_msg(&request("INVITE", "tel:+1", "tel:+1", "", ""), |ctx| {
        assert_eq!(r.lookup(ctx), 1);
        assert_eq!(ctx.new_ruri.as_deref(), Some(&b"sip:alice@10.0.0.2"[..]), "longest-lived first");
        assert_eq!(ctx.dst.map(|d| d.addr), Some("192.0.2.50:5070".parse().unwrap()), "via the first Path hop");
        assert_eq!(ctx.branches.len(), 1, "the expired contact is left out");
        assert_eq!(ctx.branches[0].uri, b"sip:alice@10.0.0.1");
    });
    assert_eq!(with_msg(&request("INVITE", "sip:carol@ims.test", "sip:carol@ims.test", "", ""), |ctx| r.lookup(ctx)), -1);
}

#[test]
fn reg_subscribers_must_be_in_the_implicit_set() {
    use super::*;
    let (r, ul) = registrar();
    ul.put(ImpuRecord {
        impu: "sip:alice@ims.test".into(),
        registered: true,
        sub: Subscription { public_ids: vec!["sip:alice@ims.test".into(), "tel:+1".into()], ..Default::default() },
        ..Default::default()
    });
    let can = |ruri: &str, extra: &str| with_msg(&request("SUBSCRIBE", ruri, ruri, extra, ""), |ctx| r.can_subscribe(ctx));
    assert!(can("sip:alice@ims.test", ""));
    assert!(can("tel:+1", ""), "From alice, target in her set");
    assert!(!can("sip:alice@ims.test", "P-Asserted-Identity: <sip:eve@ims.test>\n"));
    assert!(can("sip:alice@ims.test", "P-Asserted-Identity: <tel:+1>\n"));
    assert!(!can("sip:bob@ims.test", ""), "unknown target: only itself");
}

#[test]
fn creds() {
    let c = r#"Digest username="alice@ims.test", realm="ims.test", nonce="abc=", uri="sip:ims.test", response="00", qop=auth, nc=00000001"#;
    assert_eq!(super::creds_field(c, "username").as_deref(), Some("alice@ims.test"));
    assert_eq!(super::creds_field(c, "nonce").as_deref(), Some("abc="));
    assert_eq!(super::creds_field(c, "qop").as_deref(), Some("auth"));
    assert_eq!(super::creds_field(c, "nc").as_deref(), Some("00000001"));
}

#[test]
fn creds_key_boundaries() {
    let f = super::creds_field;
    // Only a whole key counts, in any case; a missing value is empty.
    assert_eq!(f(r#"Digest xusername="x", USERNAME=u"#, "username").as_deref(), Some("u"));
    assert_eq!(f("username=", "username").as_deref(), Some(""));
    assert_eq!(f("Ünï,username=\"é\"", "username").as_deref(), Some("é"));
    assert_eq!(f("realm=r", "username"), None);
}

#[test]
fn base64() {
    for (raw, b64) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
        assert_eq!(super::b64(raw.as_bytes()), b64);
    }
    assert_eq!(super::b64(&[0xFF, 0xFE]), "//4=");
}

#[test]
fn partial_reginfo() {
    use super::*;
    let dst = Dest::new(sip_core::Proto::Udp, std::net::SocketAddr::from(([127, 0, 0, 1], 5060)));
    let c = |uri: &str, exp: u64| ScContact { uri: uri.into(), expires_at: unix_secs() + exp, received: dst, path: None, callid: "x".into(), cseq: 1 };
    let sub = Subscription { public_ids: vec!["sip:a@t".into(), "tel:+1".into()], ..Default::default() };
    let before = ImpuRecord {
        impu: "sip:a@t".into(),
        registered: true,
        contacts: vec![c("sip:a@1", 100), c("sip:a@2", 100), c("sip:a@3", 100)],
        sub: sub.clone(),
        ..Default::default()
    };
    let after = ImpuRecord { contacts: vec![c("sip:a@1", 100), c("sip:a@2", 600), c("sip:a@4", 600)], ..before.clone() };
    let x = RegistrarScscf::reginfo_partial(&before, &after, 3, RegChange::Registered);
    assert!(x.contains(r#"version="3" state="partial""#), "{x}");
    assert_eq!(x.matches("<registration ").count(), 2);
    // a@1 unchanged: left out; a@2 refreshed; a@4 new; a@3 gone.
    assert!(!x.contains("sip:a@1"), "{x}");
    assert!(x.contains(r#"state="active" event="refreshed""#) && x.contains("<uri>sip:a@2</uri>"), "{x}");
    assert!(x.contains(r#"state="active" event="registered""#) && x.contains("<uri>sip:a@4</uri>"), "{x}");
    assert!(x.contains(r#"state="terminated" event="unregistered" expires="0"><uri>sip:a@3</uri>"#), "{x}");
    // The contact ids match the full document's.
    let full = RegistrarScscf::reginfo(&after, 0, false);
    let id = |doc: &str, uri: &str| doc.lines().find(|l| l.contains(&format!("<uri>{uri}</uri>"))).and_then(|l| l.split('"').nth(1)).map(str::to_string);
    assert_eq!(id(&full, "sip:a@2"), id(&x, "sip:a@2"));
    assert!(full.contains(r#"state="full""#));
    // Expiry: every contact terminated with event "expired", registration terminated.
    let gone = ImpuRecord { contacts: vec![], ..before.clone() };
    let x = RegistrarScscf::reginfo_partial(&before, &gone, 4, RegChange::Expired);
    assert_eq!(x.matches(r#"state="terminated" event="expired""#).count(), 6, "{x}");
    assert!(x.contains(r#"id="a"#) && x.contains(r#"state="terminated">"#), "{x}");
}

/// A usrloc writing through to an in-memory database.
fn ul_with_db() -> (std::sync::Arc<super::UsrlocScscf>, std::sync::Arc<crate::testutil::MemDb>) {
    let db = std::sync::Arc::new(crate::testutil::MemDb::default());
    let ul = std::sync::Arc::new(super::UsrlocScscf::default());
    let _ = ul.db.set(db.clone());
    (ul, db)
}

const UD: &str = "<IMSSubscription><PrivateID>alice@ims.test</PrivateID><ServiceProfile><PublicIdentity><Identity>sip:alice@ims.test</Identity></PublicIdentity><PublicIdentity><Identity>tel:+1</Identity></PublicIdentity></ServiceProfile></IMSSubscription>";
/// User-Data that does not parse (an iFC without its server).
const BAD_UD: &str = "<ServiceProfile><InitialFilterCriteria><Priority>1</Priority></InitialFilterCriteria></ServiceProfile>";

#[test]
fn usrloc_writes_through_and_loads_back() {
    use super::*;
    let (ul, db) = ul_with_db();
    let mut c = contact("sip:alice@192.0.2.9", 600);
    c.path = Some("<sip:pcscf.ims.test;lr>".into());
    ul.put(ImpuRecord {
        impu: "sip:alice@ims.test".into(),
        impi: "alice@ims.test".into(),
        registered: true,
        contacts: vec![c],
        sub: subscription::parse(UD).unwrap(),
        user_data: UD.into(),
    });
    let impu = db.rows("impu");
    assert_eq!(impu.len(), 1);
    assert_eq!(impu[0]["reg_state"], DbVal::Int(1));
    assert_eq!(db.rows("contact")[0]["received"], DbVal::Str("sip:192.0.2.9:5060".into()));
    // Rows the loader skips or repairs, next to the good ones.
    let now = i64::try_from(unix_secs()).unwrap();
    let contact_row = |impu: &str, received: &str, exp: i64| {
        db.put(
            "contact",
            &[
                ("impu", impu.into()),
                ("contact", "sip:x@192.0.2.1".into()),
                ("received", received.into()),
                ("path", "".into()),
                ("expires", DbVal::Int(exp)),
                ("callid", DbVal::Null),
                ("cseq", DbVal::Int(-1)),
            ],
        );
    };
    contact_row("sip:bob@ims.test", "garbage", now + 600);
    contact_row("sip:carol@ims.test", "sip:192.0.2.3:5060", now + 600);
    contact_row("sip:carol@ims.test", "sip:192.0.2.4:5060", now - 1);
    let impu_row = |impu: &str, state: i64, ud: &str| {
        db.put("impu", &[("impu", impu.into()), ("impi", "i".into()), ("reg_state", DbVal::Int(state)), ("ims_subscription_data", ud.into())]);
    };
    impu_row("", 1, "");
    impu_row("sip:bob@ims.test", 1, ""); // its only contact had no usable address: gone
    impu_row("sip:carol@ims.test", 1, BAD_UD);
    impu_row("sip:dave@ims.test", 0, "");
    let fresh = UsrlocScscf::default();
    let _ = fresh.db.set(db.clone());
    assert_eq!(fresh.db_load(), Ok(3));
    let a = fresh.get("tel:+1").unwrap();
    assert_eq!((a.impu.as_str(), a.contacts.len(), a.contacts[0].path.as_deref()), ("sip:alice@ims.test", 1, Some("<sip:pcscf.ims.test;lr>")));
    let carol = fresh.get("sip:carol@ims.test").unwrap();
    assert_eq!(carol.sub.public_ids, ["sip:carol@ims.test"], "bad User-Data: the IMPU alone");
    assert_eq!((carol.contacts.len(), carol.contacts[0].callid.as_str(), carol.contacts[0].cseq), (1, "", 0));
    let dave = fresh.get("sip:dave@ims.test").unwrap();
    assert!(!dave.registered && dave.sub.public_ids == ["sip:dave@ims.test"]);
    assert!(fresh.get("sip:bob@ims.test").is_none());
    assert!(!db.rows("impu").iter().any(|r| r["impu"] == DbVal::Str("sip:bob@ims.test".into())), "deleted while loading");
    // No database: nothing to load.
    assert_eq!(UsrlocScscf::default().db_load(), Ok(0));
    // A database that is down: the memory state still changes.
    db.fail.store(true, Ordering::Relaxed);
    assert!(fresh.db_load().is_err());
    fresh.remove("sip:dave@ims.test");
    assert!(fresh.get("sip:dave@ims.test").is_none());
    fresh.put(ImpuRecord { impu: "sip:erin@ims.test".into(), ..Default::default() });
    assert!(fresh.get("sip:erin@ims.test").is_some());
    db.fail.store(false, Ordering::Relaxed);
    // Removing an unknown IMPU only clears its rows.
    ul.remove("sip:nobody@ims.test");
    assert!(ul.get("sip:alice@ims.test").is_some());
}

#[test]
fn expired_registrations_are_taken_with_their_contacts() {
    use super::*;
    let (ul, db) = ul_with_db();
    let mut old = contact("sip:alice@192.0.2.9", 0);
    old.expires_at = unix_secs().saturating_sub(5);
    ul.put(ImpuRecord {
        impu: "sip:alice@ims.test".into(),
        registered: true,
        contacts: vec![old],
        sub: subscription::parse(UD).unwrap(),
        ..Default::default()
    });
    ul.put(ImpuRecord { impu: "sip:bob@ims.test".into(), registered: true, contacts: vec![contact("sip:bob@192.0.2.8", 600)], ..Default::default() });
    // Not registered (only profile data): kept.
    ul.put(ImpuRecord { impu: "sip:carol@ims.test".into(), ..Default::default() });
    let gone = ul.take_expired();
    assert_eq!(gone.len(), 1);
    assert_eq!((gone[0].impu.as_str(), gone[0].contacts.len()), ("sip:alice@ims.test", 1), "with the contacts that expired");
    assert!(ul.get("tel:+1").is_none() && ul.get("sip:alice@ims.test").is_none(), "every alias goes");
    assert!(ul.get("sip:bob@ims.test").is_some() && ul.get("sip:carol@ims.test").is_some());
    assert_eq!(db.rows("impu").len(), 2);
    assert!(ul.take_expired().is_empty());
}

/// A reg-event subscription of alice's registration.
fn regsub(callid: &str, expires_in: u64) -> super::RegSub {
    super::RegSub {
        impu: "sip:alice@ims.test".into(),
        callid: callid.into(),
        our_tag: "ot".into(),
        their_tag: "tt".into(),
        their_uri: "sip:watcher@ims.test".into(),
        target: "sip:watcher@192.0.2.20:5070".into(),
        route: vec!["<sip:pcscf.ims.test;lr>".into(), "<sip:p2.ims.test;lr>".into()],
        dst: super::Dest::new(sip_core::Proto::Udp, "192.0.2.20:5070".parse().unwrap()),
        expires_at: super::unix_secs().saturating_add(expires_in),
        cseq: 3,
        version: 2,
    }
}

#[test]
fn reg_subscriptions_round_trip_through_the_db() {
    use super::*;
    let (ul, db) = ul_with_db();
    ul.db_put_sub(&regsub("c1", 600));
    // Written again (a refresh): still one row.
    ul.db_put_sub(&regsub("c1", 600));
    assert_eq!(db.rows("subscriber_scscf").len(), 1);
    assert_eq!(db.rows("subscriber_scscf")[0]["event"], DbVal::Int(1));
    let loaded = ul.db_load_subs();
    assert_eq!(loaded.len(), 1);
    let (a, b) = (&loaded[0], regsub("c1", 600));
    assert_eq!(
        (&a.impu, &a.callid, &a.our_tag, &a.their_tag, &a.their_uri, &a.target),
        (&b.impu, &b.callid, &b.our_tag, &b.their_tag, &b.their_uri, &b.target)
    );
    assert_eq!((&a.route, a.dst, a.cseq, a.version), (&b.route, b.dst, 3, 2));
    // Rows that are skipped: no usable address, another event, no
    // Call-ID; an expired one is also deleted.
    let row = |callid: &str, event: i64, sock: &str, contact: &str, exp: i64| {
        let now = i64::try_from(unix_secs()).unwrap();
        db.put(
            "subscriber_scscf",
            &[
                ("watcher_uri", "sip:w@ims.test".into()),
                ("watcher_contact", contact.into()),
                ("presentity_uri", "sip:alice@ims.test".into()),
                ("event", DbVal::Int(event)),
                ("expires", DbVal::Int(now + exp)),
                ("version", DbVal::Int(-4)),
                ("local_cseq", DbVal::Int(-1)),
                ("call_id", callid.into()),
                ("from_tag", "ft".into()),
                ("to_tag", "tt".into()),
                ("record_route", "".into()),
                ("sockinfo_str", sock.into()),
            ],
        );
    };
    row("c2", 1, "garbage", "garbage", 600);
    row("c3", 2, "sip:192.0.2.1:5060", "", 600);
    row("", 1, "sip:192.0.2.1:5060", "", 600);
    row("c4", 1, "garbage", "sip:192.0.2.4:5080", -10);
    row("c5", 1, "", "sip:192.0.2.5:5090", 600);
    let loaded = ul.db_load_subs();
    assert_eq!(loaded.iter().map(|s| s.callid.as_str()).collect::<Vec<_>>(), ["c1", "c5"]);
    let c5 = &loaded[1];
    assert_eq!((c5.dst.addr, c5.version, c5.cseq, c5.route.len()), ("192.0.2.5:5090".parse().unwrap(), 0, 0, 0), "the contact when the socket is unknown");
    assert!(!db.rows("subscriber_scscf").iter().any(|r| r["call_id"] == DbVal::Str("c4".into())), "expired row deleted");
    // A subscription's row goes by its dialog.
    ul.db_del_sub(&regsub("c1", 0));
    assert!(!db.rows("subscriber_scscf").iter().any(|r| r["call_id"] == DbVal::Str("c1".into())));
    // Without a database, and with one that is down: nothing (logged).
    assert!(UsrlocScscf::default().db_load_subs().is_empty());
    UsrlocScscf::default().db_del_sub(&regsub("c1", 0));
    db.fail.store(true, Ordering::Relaxed);
    assert!(ul.db_load_subs().is_empty());
    ul.db_put_sub(&regsub("c9", 600));
    ul.db_del_sub(&regsub("c9", 600));
    db.fail.store(false, Ordering::Relaxed);
    assert!(!db.rows("subscriber_scscf").iter().any(|r| r["call_id"] == DbVal::Str("c9".into())));
}

#[test]
fn usrloc_parameters() {
    use super::*;
    let ul = UsrlocScscf::default();
    for bad in [-1, 4] {
        assert!(ul.set_param("db_mode", &Arg::Int(bad)).unwrap_err().contains("(0..3)"), "{bad}");
    }
    ul.set_param("db_mode", &Arg::Int(2)).unwrap();
    assert_eq!(ul.db_mode.load(Ordering::Relaxed), 2);
    ul.set_param("db_url", &Arg::Str("text:///tmp/x".into())).unwrap();
    ul.set_param("hash_size", &Arg::Int(9)).unwrap();
    assert_eq!(lock(&ul.db_url).as_deref(), Some("text:///tmp/x"));
}

#[test]
fn challenge_errors_before_and_without_the_hss() {
    use super::*;
    let a = std::sync::Arc::new(ImsAuth::default());
    // No cdp: nothing is sent, no reply.
    let r = with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "", ""), |ctx| (a.challenge(ctx, "", "ims.test", None, false), reply(ctx).0));
    assert_eq!(r, (-1, 0));
    let _ = a.peers.set(crate::testutil::peers());
    // No IMPU in To: 400.
    let r = with_msg(&request("REGISTER", "sip:ims.test", "sip:ims.test", "", ""), |ctx| (a.challenge(ctx, "", "ims.test", None, false), reply(ctx).0));
    assert_eq!(r, (-1, 400));
    // No tm: the MAR is sent at once; with no peer for the realm, 480.
    let r = with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", REG_AUTH, ""), |ctx| {
        (a.challenge(ctx, "", "ims.test", Some("MD5".into()), true), reply(ctx).0)
    });
    assert_eq!(r, (RC_ERR, 480));
    // A reply carries no credentials to check.
    let r = with_msg(
        "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bK1\nFrom: <sip:a@ims.test>;tag=1\nTo: <sip:a@ims.test>\nCall-ID: x\nCSeq: 1 REGISTER\nContent-Length: 0\n\n",
        |ctx| a.authenticate(ctx, "ims.test", false),
    );
    assert_eq!(r, -1);
}

#[test]
fn ims_auth_parameters_and_exports() {
    use super::*;
    use crate::testutil::{call, fixup_err, registry, s};
    let a = std::sync::Arc::new(ImsAuth::default());
    for (n, v) in [
        ("registration_default_algorithm", s("MD5")),
        ("auth_vector_timeout", Arg::Int(0)),
        ("cxdx_dest_realm", s("hss.realm")),
        ("scscf_name", s("sip:scscf.ims.test")),
    ] {
        a.set_param(n, &v).unwrap();
    }
    for ignored in ["av_mode", "max_nonce_reuse", "ignore_failed_auth", "av_check_only_impu"] {
        a.set_param(ignored, &Arg::Int(1)).unwrap();
    }
    assert!(a.set_param("nope", &Arg::Int(1)).unwrap_err().contains("unknown parameter"));
    assert_eq!((lock(&a.algorithm).as_str(), a.vector_timeout.load(Ordering::Relaxed)), ("MD5", 1));
    assert_eq!(lock(&a.cx.dest_realm).as_str(), "hss.realm");
    // Without cdp the module does not load.
    assert!(sip_core::Registry::default().load(std::sync::Arc::new(ImsAuth::default())).unwrap_err().contains("needs cdp"));
    let mut reg = registry(false);
    reg.load(a.clone()).unwrap();
    assert!(fixup_err(&reg, "ims_www_challenge", &[s("")]).unwrap().contains("expected route, realm"));
    assert!(fixup_err(&reg, "ims_www_authenticate", &[]).unwrap().contains("expected realm"));
    let msg = request("REGISTER", "sip:ims.test", "sip:alice@ims.test", REG_AUTH, "");
    // The algorithm argument picks the scheme; no peer for hss.realm: 480.
    let r = with_msg(&msg, |ctx| (call(&reg, ctx, "ims_www_challenge", &[s(""), s("ims.test"), s("MD5")]), reply(ctx).0));
    assert_eq!(r, (RC_ERR, 480));
    let r = with_msg(&msg, |ctx| (call(&reg, ctx, "ims_proxy_challenge", &[s(""), s("ims.test")]), reply(ctx).0));
    assert_eq!(r, (RC_ERR, 480));
    assert_eq!(with_msg(&msg, |ctx| call(&reg, ctx, "ims_www_authenticate", &[s("ims.test")])), -3, "no vector for that nonce");
    assert_eq!(with_msg(&msg, |ctx| call(&reg, ctx, "ims_proxy_authenticate", &[s("ims.test"), s("x")])), -4, "no Proxy-Authorization");
}

#[test]
fn save_refuses_other_requests_and_star_removes_every_contact() {
    use super::*;
    let (r, ul) = registrar();
    let invite = request("INVITE", "sip:bob@ims.test", "sip:bob@ims.test", "", "");
    assert_eq!(with_msg(&invite, |ctx| r.save(ctx, "")), -1);
    assert_eq!(with_msg(&request("REGISTER", "sip:ims.test", "sip:ims.test", "", ""), |ctx| r.save(ctx, "")), -1, "no IMPU");
    assert_eq!(with_msg(&invite, |ctx| std::sync::Arc::new(RegistrarScscf::default()).save(ctx, "")), -1, "no usrloc");
    ul.put(ImpuRecord {
        impu: "sip:alice@ims.test".into(),
        registered: true,
        contacts: vec![contact("sip:alice@192.0.2.9", 600), contact("sip:alice@192.0.2.10", 600)],
        ..Default::default()
    });
    // "Contact: *" with Expires 0: a de-registration (whose SAR fails here).
    let star = "Contact: *\nExpires: 0\n".to_string();
    let msg = request("REGISTER", "sip:ims.test", "sip:alice@ims.test", &star, "").replace("Contact: <sip:alice@192.0.2.9:5060>\n", "");
    let (rc, code) = with_msg(&msg, |ctx| (r.save(ctx, ""), reply(ctx).0));
    assert_eq!((rc, code), (CSCF_RETURN_ERROR, 500));
    assert_eq!(ul.get("sip:alice@ims.test").map(|x| x.contacts.len()), Some(2), "kept: the HSS was not told");
    // With cdp but no peer: the SAR is sent at once and fails.
    let _ = r.peers.set(crate::testutil::peers());
    let (rc, code) = with_msg(&msg, |ctx| (r.save(ctx, ""), reply(ctx).0));
    assert_eq!((rc, code), (CSCF_RETURN_ERROR, 500));
}

#[test]
fn saa_with_bad_user_data_keeps_the_impu_alone() {
    use super::*;
    let (r, ul) = registrar();
    let rec = ImpuRecord { impu: "sip:alice@ims.test".into(), contacts: vec![contact("sip:alice@192.0.2.9", 600)], ..Default::default() };
    let mut saa = Msg::request(CMD_SAR, APP_CX).answer();
    saa.add(Avp::u32(RESULT_CODE, None, 2001)).add(Avp::str(USER_DATA, V, BAD_UD));
    let (rc, out) = with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "", ""), |ctx| {
        (r.save_answer(Ok(saa), ctx, plan(rec, SAT_REGISTRATION, None)), reply(ctx).1)
    });
    assert_eq!(rc, 1);
    assert_eq!(hdr(&out, "P-Associated-URI").as_deref(), Some("<sip:alice@ims.test>"));
    assert_eq!(ul.get("sip:alice@ims.test").map(|x| x.user_data), Some(String::new()), "the bad document is not stored");
    // save_answer without usrloc does nothing.
    let none = RegistrarScscf::default();
    let rec = ImpuRecord { impu: "sip:alice@ims.test".into(), ..Default::default() };
    assert_eq!(
        with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "", ""), |ctx| none.save_answer(
            Err(DiameterError::NoCdp),
            ctx,
            plan(rec, SAT_REGISTRATION, None)
        )),
        -1
    );
}

#[test]
fn lookup_without_live_contacts_fails() {
    use super::*;
    let (r, ul) = registrar();
    ul.put(ImpuRecord { impu: "sip:alice@ims.test".into(), registered: true, contacts: vec![contact("sip:alice@192.0.2.9", 0)], ..Default::default() });
    ul.put(ImpuRecord { impu: "sip:bob@ims.test".into(), contacts: vec![contact("sip:bob@192.0.2.9", 60)], ..Default::default() });
    let look = |r: &RegistrarScscf, ruri: &str| with_msg(&request("INVITE", ruri, ruri, "", ""), |ctx| r.lookup(ctx));
    assert_eq!(look(&r, "sip:alice@ims.test"), -1, "only an expired contact");
    assert_eq!(look(&r, "sip:bob@ims.test"), -1, "not registered");
    assert_eq!(look(&r, "sip:ims.test"), -1, "no user");
    assert_eq!(look(&RegistrarScscf::default(), "sip:bob@ims.test"), -1, "no usrloc");
}

#[test]
fn expired_subscriptions_are_dropped_before_notifying() {
    use super::*;
    let (ul, db) = ul_with_db();
    let r = RegistrarScscf::default();
    let _ = r.ul.set(ul.clone());
    ul.db_put_sub(&regsub("old", 0));
    lock(&r.regsubs).extend([regsub("old", 0), regsub("live", 600)]);
    let rec = ImpuRecord { impu: "sip:alice@ims.test".into(), registered: true, contacts: vec![contact("sip:alice@192.0.2.9", 60)], ..Default::default() };
    r.notify_reg(&ImpuRecord { contacts: vec![], ..rec.clone() }, &rec, RegChange::Registered);
    let subs = lock(&r.regsubs).clone();
    assert_eq!(subs.iter().map(|s| (s.callid.as_str(), s.cseq, s.version)).collect::<Vec<_>>(), [("live", 4, 3)], "CSeq and version move on");
    let rows = db.rows("subscriber_scscf");
    assert_eq!(rows.len(), 1, "the expired row deleted, the live one stored");
    assert_eq!((rows[0]["call_id"].clone(), rows[0]["local_cseq"].clone()), (DbVal::Str("live".into()), DbVal::Int(4)));
    // Without usrloc the NOTIFY state still moves on.
    let bare = RegistrarScscf::default();
    lock(&bare.regsubs).push(regsub("x", 600));
    bare.notify_reg(&rec, &rec, RegChange::Registered);
    assert_eq!(lock(&bare.regsubs)[0].cseq, 4);
}

const SUB: &str = "Event: reg\nExpires: 600\nRecord-Route: <sip:pcscf.ims.test;lr>, <sip:p2.ims.test;lr>\n";

#[test]
fn subscribe_to_reg_answers_and_notifies() {
    use super::*;
    use crate::testutil::{Here, registry, with_msg_on};
    let reg = registry(true);
    let tm = reg.api::<mod_txn::Tm>().unwrap();
    let net = std::sync::Arc::new(Here::default());
    tm.clone().spawn(net.clone()).unwrap();
    let (r, ul) = registrar();
    let _ = r.tm.set(tm);
    let _ = r.net.set(net.clone());
    ul.put(ImpuRecord {
        impu: "sip:alice@ims.test".into(),
        registered: true,
        contacts: vec![contact("sip:alice@192.0.2.9", 600)],
        sub: subscription::parse(UD).unwrap(),
        ..Default::default()
    });
    let sub = |extra: &str| request("SUBSCRIBE", "sip:alice@ims.test", "sip:alice@ims.test", extra, "");
    let (rc, out) = with_msg_on(&sub(SUB), &*net, |ctx| (r.subscribe(ctx), reply(ctx).1));
    assert_eq!(rc, 1);
    assert!(out.starts_with("SIP/2.0 200 OK\r\n"), "{out}");
    assert_eq!(hdr(&out, "Expires").as_deref(), Some("600"));
    assert_eq!(hdr(&out, "Contact").as_deref(), Some("<sip:127.0.0.1:5060>"));
    let to_tag = hdr(&out, "To").unwrap().split(";tag=").nth(1).unwrap().to_string();
    let notify = net.sent().into_iter().find(|m| m.starts_with("NOTIFY ")).expect("a NOTIFY");
    assert!(notify.starts_with("NOTIFY sip:alice@192.0.2.9:5060 SIP/2.0\r\n"), "to the Contact: {notify}");
    assert_eq!(hdr(&notify, "From"), Some(format!("<sip:alice@ims.test>;tag={to_tag}")), "our tag is the 200's To-tag");
    assert_eq!(hdr(&notify, "Subscription-State").as_deref().map(|s| s.starts_with("active;expires=")), Some(true));
    assert_eq!(hdr(&notify, "Route").as_deref(), Some("<sip:pcscf.ims.test;lr>"), "the Record-Route set");
    assert!(notify.contains(r#"version="0" state="full""#) && notify.contains("<uri>sip:alice@192.0.2.9</uri>"), "{notify}");
    // A refresh in the same dialog continues CSeq and version.
    with_msg_on(&sub(SUB).replace("To: <sip:alice@ims.test>", &format!("To: <sip:alice@ims.test>;tag={to_tag}")), &*net, |ctx| r.subscribe(ctx));
    let subs = lock(&r.regsubs).clone();
    assert_eq!(subs.iter().map(|s| (s.cseq, s.version, s.our_tag.clone())).collect::<Vec<_>>(), [(2, 1, to_tag.clone())]);
    // Expires 0 ends it with a final NOTIFY.
    let before = net.sent().len();
    with_msg_on(&sub("Event: reg\nExpires: 0\n"), &*net, |ctx| assert_eq!(r.subscribe(ctx), 1));
    assert!(lock(&r.regsubs).is_empty());
    let last = net.sent().into_iter().skip(before).find(|m| m.starts_with("NOTIFY ")).expect("a final NOTIFY");
    assert_eq!(hdr(&last, "Subscription-State").as_deref(), Some("terminated;reason=timeout"));
    // Other events and other methods.
    let (rc, code) = with_msg(&sub("Event: presence\n"), |ctx| (r.subscribe(ctx), reply(ctx).0));
    assert_eq!((rc, code), (-1, 489));
    assert_eq!(with_msg(&request("INVITE", "sip:alice@ims.test", "sip:alice@ims.test", SUB, ""), |ctx| r.subscribe(ctx)), -1);
    assert_eq!(with_msg(&request("SUBSCRIBE", "sip:ims.test", "sip:ims.test", SUB, ""), |ctx| r.subscribe(ctx)), -1, "no IMPU");
}

#[test]
fn reg_notify_without_a_running_tm_is_only_logged() {
    use super::*;
    let reg = crate::testutil::registry(true);
    let (r, _) = registrar();
    let _ = r.tm.set(reg.api::<mod_txn::Tm>().unwrap());
    // No usrloc record: a full document with the IMPU alone.
    let rc = with_msg(&request("SUBSCRIBE", "sip:bob@ims.test", "sip:bob@ims.test", "o: reg\n", ""), |ctx| r.subscribe(ctx));
    assert_eq!(rc, 1);
    let left = lock(&r.regsubs)[0].expires_at.saturating_sub(unix_secs());
    assert!((599_990..=600_000).contains(&left), "Expires defaults to (and is capped at) 600000: {left}");
}

#[test]
fn registrar_parameters_and_exports() {
    use super::*;
    use crate::testutil::{call, fixup_err, registry, s};
    let r = std::sync::Arc::new(RegistrarScscf::default());
    for ignored in ["append_branches", "contact_expires_buffer", "user_data_xsd"] {
        r.set_param(ignored, &Arg::Int(1)).unwrap();
    }
    r.set_param("default_expires", &Arg::Int(-5)).unwrap();
    assert_eq!(r.default_expires.load(Ordering::Relaxed), 0, "negative is 0");
    r.set_param("name", &s("sip:scscf.ims.test")).unwrap();
    assert!(r.set_param("nope", &Arg::Int(1)).unwrap_err().contains("unknown parameter"));
    let mut reg = registry(false);
    assert!(reg.load(r.clone()).unwrap_err().contains("ims_usrloc_scscf loaded first"));
    let mut reg2 = registry(false);
    reg2.load(std::sync::Arc::new(UsrlocScscf::default())).unwrap();
    let r = std::sync::Arc::new(RegistrarScscf::default());
    reg2.load(r.clone()).unwrap();
    assert!(fixup_err(&reg2, "lookup", &[]).unwrap().contains("location"));
    assert!(fixup_err(&reg2, "lookup", &[s("a"), s("b"), s("c"), s("d")]).is_some());
    assert!(fixup_err(&reg2, "save", &[]).is_some());
    assert!(fixup_err(&reg2, "save", &[s("R"), s("location"), s("0x01"), s("x")]).is_some());
    // save("location") without tm: the SAR is sent at once (no peer: 500).
    let (rc, code) =
        with_msg(&request("REGISTER", "sip:ims.test", "sip:alice@ims.test", "", ""), |ctx| (call(&reg2, ctx, "save", &[s("location")]), reply(ctx).0));
    assert_eq!((rc, code), (CSCF_RETURN_ERROR, 500));
    let ul = reg2.api::<UsrlocScscf>().unwrap();
    ul.put(ImpuRecord { impu: "sip:alice@ims.test".into(), registered: true, contacts: vec![contact("sip:alice@192.0.2.9", 60)], ..Default::default() });
    let invite = request("INVITE", "sip:alice@ims.test", "sip:alice@ims.test", "", "");
    assert_eq!(with_msg(&invite, |ctx| call(&reg2, ctx, "lookup", &[s("location")])), 1);
    assert_eq!(with_msg(&invite, |ctx| call(&reg2, ctx, "term_impu_registered", &[s("location")])), 1);
    assert_eq!(with_msg(&invite, |ctx| call(&reg2, ctx, "impu_registered", &[s("location")])), 1, "From alice");
    let sub = request("SUBSCRIBE", "sip:alice@ims.test", "sip:alice@ims.test", "", "");
    assert_eq!(with_msg(&sub, |ctx| call(&reg2, ctx, "can_subscribe_to_reg", &[s("location")])), 1);
    let bob = request("INVITE", "sip:bob@ims.test", "sip:bob@ims.test", "P-Asserted-Identity: <sip:bob@ims.test>\n", "");
    assert_eq!(with_msg(&bob, |ctx| call(&reg2, ctx, "term_impu_registered", &[s("location")])), -1);
    assert_eq!(with_msg(&bob, |ctx| call(&reg2, ctx, "impu_registered", &[s("location")])), -1, "P-Asserted-Identity first");
}

#[test]
fn save_and_challenge_suspend_while_the_hss_answers() {
    use super::*;
    use crate::testutil::{call, registry, s, script};
    let mut reg = registry(true);
    script(&reg.hub, &[], &["REG_REPLY", "MAR_REPLY"], Box::new(|_, _| true));
    reg.load(std::sync::Arc::new(UsrlocScscf::default())).unwrap();
    reg.load(std::sync::Arc::new(RegistrarScscf::default())).unwrap();
    reg.load(std::sync::Arc::new(ImsAuth::default())).unwrap();
    let msg = |branch: &str| request("REGISTER", "sip:ims.test", "sip:alice@ims.test", REG_AUTH, "").replace("z9hG4bK1", branch);
    // Sent at once (a Kamailio reply route), nothing answered yet.
    let r = with_msg(&msg("z9hG4bKs1"), |ctx| (call(&reg, ctx, "save", &[s("REG_REPLY"), s("location")]), reply(ctx).0));
    assert_eq!(r, (0, 0));
    let r = with_msg(&msg("z9hG4bKs2"), |ctx| (call(&reg, ctx, "ims_www_challenge", &[s("MAR_REPLY"), s("ims.test")]), reply(ctx).0));
    assert_eq!(r, (0, 0));
    // `.fsr` (no route): sent once the script unwinds.
    let r = with_msg(&msg("z9hG4bKs3"), |ctx| (call(&reg, ctx, "save", &[s(""), s("location")]), ctx.ext::<sip_core::AsyncPending>().is_some()));
    assert_eq!(r, (0, true));
}
