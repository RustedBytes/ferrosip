use super::*;

#[test]
fn parse_info_and_tags() {
    let raw = b"INVITE sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nFrom: \"A\" <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\n\
Call-ID: c\r\nCSeq: 7 INVITE\r\nContact: <sip:a@1.2.3.4>\r\nRecord-Route: <sip:p1;lr>, <sip:p2;lr>\r\nContent-Length: 0\r\n\r\n";
    let arena = Bump::new();
    let mut m = Msg::parse(raw, &arena).unwrap();
    let i = info(&mut m).unwrap();
    assert_eq!((i.callid.as_str(), i.ftag.as_str(), i.ttag, i.cseq), ("c", "1", None, 7));
    assert_eq!(i.contact.as_deref(), Some("sip:a@1.2.3.4"));
    assert_eq!(i.rr, vec!["<sip:p1;lr>", "<sip:p2;lr>"]);
    assert_eq!(strip_tag("<sip:b@x>;tag=9;x=1"), "<sip:b@x>;x=1");
}

#[test]
fn did_cookie_is_reverse_hex() {
    // Kamailio's int2reverse_hex: least significant digit first.
    assert_eq!(rev_hex(0), "0");
    assert_eq!(rev_hex(0x1a3), "3a1");
    assert_eq!(did_value(0x1a3, 0x10), "3a1.01");
    assert_eq!(parse_did(b"3a1.01"), Some((0x1a3, 0x10)));
    for (e, i) in [(0, 1), (4095, 123_456), (7, u32::MAX)] {
        assert_eq!(parse_did(did_value(e, i).as_bytes()), Some((e, i)));
    }
    assert_eq!(parse_did(b"zz.1"), None);
    assert_eq!(parse_did(b"12"), None);
}

#[test]
fn match_by_did_cookie_and_by_ids() {
    let raw = b"INVITE sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\n\
Call-ID: c\r\nCSeq: 1 INVITE\r\nContact: <sip:a@1.2.3.4>\r\nContent-Length: 0\r\n\r\n";
    let arena = Bump::new();
    let mut m = Msg::parse(raw, &arena).unwrap();
    let i = info(&mut m).unwrap();
    let dlg = Dialog::default();
    let d = Arc::new(Mutex::new(Dlg {
        h_entry: 5,
        h_id: 9,
        callid: "c".into(),
        from_hdr: String::new(),
        to_hdr: String::new(),
        from_uri: String::new(),
        to_uri: String::new(),
        state: State::ConfirmedAck,
        init_ts: 0,
        start_ts: 0,
        lifetime: 10,
        timeout_at: 0,
        caller: Leg { tag: "1".into(), ..Default::default() },
        callee: Leg { tag: "2".into(), ..Default::default() },
        reply_src: HashMap::new(),
        sent_cseq: 0,
        vars: HashMap::new(),
        end_reason: "",
        end_ts: 0,
        profiles: vec![],
        timeout_bye: false,
        ka_src: false,
        ka_dst: false,
        next_ka: 0,
        req_uri: String::new(),
        flags: 0,
        sflags: 0,
        timeout_noreset: false,
        timeout_route: None,
    }));
    dlg.dlgs.insert(("c".into(), "1".into()), d.clone());
    dlg.by_hid.insert(9, ("c".into(), "1".into()));
    let req = |route: &str, ftag: &str, ttag: &str| {
        format!(
            "BYE sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK2\r\n{route}From: <sip:a@x>;tag={ftag}\r\nTo: <sip:b@x>;tag={ttag}\r\n\
Call-ID: c\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
        )
    };
    let found = |mode: u32, raw: &str| {
        dlg.match_mode.store(mode, Ordering::Relaxed);
        let arena = Bump::new();
        let mut m = Msg::parse(raw.as_bytes(), &arena).unwrap();
        let i = info(&mut m).unwrap();
        let t = i.ttag.clone().unwrap();
        dlg.match_request(&m, &i, &t).is_some()
    };
    let cookie = req("Route: <sip:10.0.0.1;lr;did=5.9>\r\n", "1", "2");
    let wrong = req("Route: <sip:10.0.0.1;lr;did=5.8>\r\n", "1", "2");
    let none = req("", "2", "1");
    assert!(found(0, &cookie) && found(1, &cookie) && found(2, &cookie));
    // The other phone of a fork that answered too: not this dialog.
    let fork = req("Route: <sip:10.0.0.1;lr;did=5.9>\r\n", "1", "3");
    assert!(!found(0, &fork) && !found(1, &fork) && !found(2, &fork));
    assert!(!found(0, &wrong) && found(1, &wrong), "mode 1 falls back to the SIP ids");
    assert!(!found(0, &none) && found(1, &none) && found(2, &none));
    assert_eq!(i.ftag, "1");
}

/// A `dialog` table that returns fixed rows.
struct Rows(Vec<Vec<sip_db::DbVal>>);
impl sip_db::DbConn for Rows {
    fn query(&self, _: &str, cols: &[&str], _: sip_db::Filter<'_>) -> Result<sip_db::Rows, sip_db::DbError> {
        Ok(sip_db::Rows { cols: cols.iter().map(|c| (*c).to_string()).collect(), rows: self.0.clone() })
    }
    fn insert(&self, _: &str, _: &[&str], _: &[sip_db::DbVal]) -> Result<(), sip_db::DbError> {
        Ok(())
    }
    fn update(&self, _: &str, _: sip_db::Filter<'_>, _: &[(&str, sip_db::DbVal)]) -> Result<usize, sip_db::DbError> {
        Ok(0)
    }
    fn delete(&self, _: &str, _: sip_db::Filter<'_>) -> Result<usize, sip_db::DbError> {
        Ok(0)
    }
}

#[test]
fn db_load_skips_rows_out_of_range() {
    use sip_db::DbVal::{Int, Str};
    let now = i64::try_from(unix_secs()).unwrap();
    let row = |h_entry: i64, h_id: i64, cseq: i64, start: i64, timeout: i64| {
        let mut r = vec![Int(h_entry), Int(h_id)];
        r.extend(["c", "sip:a@x", "1", "sip:b@x", "2"].map(|s| Str(s.into())));
        r.extend([Int(cseq), Int(cseq)]);
        r.extend(["", "", "sip:a@1.2.3.4", "sip:b@1.2.3.5", "udp:1.2.3.4:5060", "udp:1.2.3.5:5060"].map(|s| Str(s.into())));
        r.extend([Int(4), Int(start), Int(timeout), Str("{}".into())]);
        r
    };
    let dlg = Dialog::default();
    let _ = dlg.db.set(Arc::new(Rows(vec![
        row(1, 1, 1, now - 10, now + 100),
        // A negative timeout must not become a huge u64 (loaded forever).
        row(1, 2, 1, now - 10, -1),
        // Ids and CSeqs past 32 bits must not wrap onto other values.
        row(1, (1 << 32) + 1, 1, now - 10, now + 100),
        row(1, 3, 1 << 32, now - 10, now + 100),
    ])));
    assert_eq!(dlg.db_load(), Ok(1));
    let d = dlg.by_id(1).unwrap();
    let g = lock(&d);
    assert_eq!((g.lifetime, g.caller.cseq), (110, 1));
}

#[test]
fn cseq_and_id_at_32_bit_limit() {
    use sip_db::DbVal::{Int, Str};
    let now = i64::try_from(unix_secs()).unwrap();
    let row = |h_id: i64, cseq: i64, callid: &'static str| {
        let mut r = vec![Int(1), Int(h_id)];
        r.extend([callid, "sip:a@x", "1", "sip:b@x", "2"].map(|s| Str(s.into())));
        r.extend([Int(cseq), Int(cseq)]);
        r.extend(["", "", "sip:a@1.2.3.4", "sip:b@1.2.3.5", "udp:1.2.3.4:5060", "udp:1.2.3.5:5060"].map(|s| Str(s.into())));
        r.extend([Int(4), Int(now - 10), Int(now + 100), Str("{}".into())]);
        r
    };
    let dlg = Dialog::default();
    // h_id and CSeqs of 2^32 - 1 (CSeq straight from the caller's
    // INVITE): `id + 1` and `cseq + 1` must not overflow.
    let max = i64::from(u32::MAX);
    let _ = dlg.db.set(Arc::new(Rows(vec![row(max, max, "c1"), row(7, 7, "c2")])));
    assert_eq!(dlg.db_load(), Ok(2));
    let d = dlg.by_id(u32::MAX).unwrap();
    let g = lock(&d);
    assert!(dlg.uac_for(&g, true, "BYE").is_none() && dlg.uac_for(&g, false, "BYE").is_none());
    let d = dlg.by_id(7).unwrap();
    let g = lock(&d);
    assert_eq!(dlg.uac_for(&g, true, "BYE").map(|r| r.cseq), Some(8));
    assert_eq!(dlg.uac_for(&g, false, "BYE").map(|r| r.cseq), Some(8));
}

// ------------------------------------------------- state machine tests --

use sip_core::{Lumps, Proto};
use std::net::SocketAddr;

/// Advertises 192.0.2.10:5060 (our address); sends nothing.
struct Us;
impl Outbound for Us {
    fn send(&self, _: &Dest, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn advertise(&self, _: Proto) -> Option<SocketAddr> {
        Some(SocketAddr::from(([192, 0, 2, 10], 5060)))
    }
}

fn crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

fn src(a: &str) -> Dest {
    Dest::new(Proto::Udp, a.parse().unwrap())
}

/// Runs `f` on a context for `raw`, received from `from`.
fn with_ctx<R>(raw: &str, from: Dest, f: impl FnOnce(&mut Ctx<'_, '_>) -> R) -> R {
    let raw = crlf(raw);
    let arena = Bump::new();
    let mut m = Msg::parse(raw.as_bytes(), &arena).unwrap();
    let (mut lumps, mut out) = (Lumps::default(), Vec::new());
    let mut ctx = Ctx::new(&mut m, &mut lumps, &mut out, &Us, None, from, 0);
    f(&mut ctx)
}

const CALLER: &str = "198.51.100.1:5060";
const CALLEE: &str = "203.0.113.2:5060";

/// The caller's INVITE (Call-ID c1, From tag ft), with extra headers.
fn invite(extra: &str) -> String {
    format!(
        "INVITE sip:bob@b.example SIP/2.0\nVia: SIP/2.0/UDP 198.51.100.1;branch=z9hG4bK1\nFrom: \"Alice\" <sip:alice@a.example>;tag=ft\n\
To: <sip:bob@b.example>\nCall-ID: c1\nCSeq: 10 INVITE\nContact: <sip:alice@198.51.100.1>\n{extra}Content-Length: 0\n\n"
    )
}

/// A reply upstream to the INVITE (To tag `ttag` unless empty).
fn reply(status: &str, ttag: &str, extra: &str) -> Vec<u8> {
    let tag = if ttag.is_empty() { String::new() } else { format!(";tag={ttag}") };
    crlf(&format!(
        "SIP/2.0 {status}\nVia: SIP/2.0/UDP 198.51.100.1;branch=z9hG4bK1\nFrom: \"Alice\" <sip:alice@a.example>;tag=ft\n\
To: <sip:bob@b.example>{tag}\nCall-ID: c1\nCSeq: 10 INVITE\n{extra}Content-Length: 0\n\n"
    ))
    .into_bytes()
}

/// An in-dialog request: from the caller (`from_caller`) or the callee.
fn in_dialog(method: &str, cseq: u32, from_caller: bool, extra: &str) -> String {
    let (from, to) = if from_caller {
        ("\"Alice\" <sip:alice@a.example>;tag=ft", "<sip:bob@b.example>;tag=tt")
    } else {
        ("<sip:bob@b.example>;tag=tt", "\"Alice\" <sip:alice@a.example>;tag=ft")
    };
    format!(
        "{method} sip:x@h SIP/2.0\nVia: SIP/2.0/UDP 10.0.0.9;branch=z9hG4bK{cseq}\nFrom: {from}\nTo: {to}\nCall-ID: c1\nCSeq: {cseq} {method}\n{extra}Content-Length: 0\n\n"
    )
}

/// `dlg_manage()` on `msg`: the return code and the dialog.
fn manage(dlg: &Dialog, msg: &str) -> (i32, Option<DlgRef>) {
    with_ctx(msg, src(CALLER), |ctx| {
        let rc = dlg.create(ctx);
        (rc, ctx.ext::<Current>().map(|c| c.0.clone()))
    })
}

fn state(d: &DlgRef) -> State {
    lock(d).state
}

type Seen<T> = Arc<Mutex<Vec<T>>>;

/// Records state changes and ends.
fn watch(dlg: &Dialog) -> (Seen<&'static str>, Seen<DlgEnd>) {
    let states = Arc::new(Mutex::new(Vec::new()));
    let ends = Arc::new(Mutex::new(Vec::new()));
    let s = states.clone();
    dlg.on_state(Arc::new(move |c: &DlgChange| lock(&s).push(c.state)));
    let e = ends.clone();
    dlg.on_end(Arc::new(move |x: &DlgEnd| lock(&e).push(x.clone())));
    (states, ends)
}

#[test]
fn dialog_is_created_by_an_initial_invite_only() {
    let dlg = Dialog::default();
    let (rc, d) = manage(&dlg, &invite("Record-Route: <sip:10.0.0.1;lr>, <sip:10.0.0.2;lr>\n"));
    let d = d.unwrap();
    assert_eq!(rc, 1);
    {
        let g = lock(&d);
        assert_eq!((g.state, g.callid.as_str(), g.caller.tag.as_str(), g.caller.cseq), (State::Unconfirmed, "c1", "ft", 10));
        assert_eq!((g.from_uri.as_str(), g.to_uri.as_str(), g.req_uri.as_str()), ("sip:alice@a.example", "sip:bob@b.example", "sip:bob@b.example"));
        assert_eq!(g.caller.contact, "sip:alice@198.51.100.1");
        assert_eq!(g.caller.route, ["<sip:10.0.0.1;lr>", "<sip:10.0.0.2;lr>"]);
        assert_eq!(g.caller.src, Some(src(CALLER)));
        assert_eq!(g.h_entry, (fx_hash(b"c1".as_slice()) & 0xfff) as u32, "h_entry: 12 bits of the Call-ID hash");
        assert_eq!((g.lifetime, g.timeout_at), (43200, 0));
    }
    assert_eq!(dlg.count.load(Ordering::Relaxed), 1);
    // A retransmission finds the same dialog.
    let (rc, again) = manage(&dlg, &invite(""));
    assert!(rc == 1 && Arc::ptr_eq(&again.unwrap(), &d));
    assert_eq!(dlg.count.load(Ordering::Relaxed), 1);
    // Not an initial INVITE: no dialog.
    assert_eq!(manage(&dlg, &in_dialog("BYE", 11, true, "")).0, -1);
    assert_eq!(manage(&dlg, &in_dialog("INVITE", 11, true, "")).0, -1, "re-INVITE");
    assert_eq!(dlg.count.load(Ordering::Relaxed), 1);
}

#[test]
fn dialog_record_route_cookie_names_the_dialog() {
    let dlg = Dialog::default();
    let (pending, d) = with_ctx(&invite(""), src(CALLER), |ctx| {
        dlg.create(ctx);
        (ctx.ext::<sip_core::rr::PendingParams>().map(|p| p.0.clone()), ctx.ext::<Current>().map(|c| c.0.clone()).unwrap())
    });
    let (e, id) = {
        let g = lock(&d);
        (g.h_entry, g.h_id)
    };
    assert_eq!(pending, Some(vec![format!("did={}", did_value(e, id))]));
    // Another cookie name; none with match mode 2.
    let dlg = Dialog::default();
    dlg.set_param("rr_param", &Arg::Str("dlgid".into())).unwrap();
    let p = with_ctx(&invite(""), src(CALLER), |ctx| {
        dlg.create(ctx);
        ctx.ext::<sip_core::rr::PendingParams>().map(|p| p.0.clone()).unwrap()
    });
    assert!(p[0].starts_with("dlgid="), "{p:?}");
    let dlg = Dialog::default();
    dlg.set_param("dlg_match_mode", &Arg::Int(2)).unwrap();
    let p = with_ctx(&invite(""), src(CALLER), |ctx| {
        dlg.create(ctx);
        ctx.ext::<sip_core::rr::PendingParams>().map(|p| p.0.clone())
    });
    assert_eq!(p, None);
}

#[test]
fn dialog_context_settings_apply_at_creation() {
    let dlg = Dialog::default();
    let d = with_ctx(&invite(""), src(CALLER), |ctx| {
        *ctx.ext_mut::<DlgCtx>() = DlgCtx {
            on: true,
            flags: 0b101,
            timeout: Some(90),
            timeout_route: Some("tr".into()),
            timeout_bye: Some(true),
            ka_src: Some(true),
            ka_dst: None,
            noreset: Some(true),
        };
        ctx.ext_mut::<sip_core::TxnVars>().flags = 1 << 7;
        dlg.on_relay(ctx);
        ctx.ext::<Current>().map(|c| c.0.clone()).unwrap()
    });
    let g = lock(&d);
    assert_eq!((g.sflags, g.lifetime, g.timeout_route.as_deref(), g.flags), (0b101, 90, Some("tr"), 1 << 7));
    assert!(g.timeout_bye && g.ka_src && !g.ka_dst && g.timeout_noreset);
}

#[test]
fn dialog_flag_on_relay_creates_the_dialog() {
    let dlg = Dialog::default();
    dlg.set_param("dlg_flag", &Arg::Int(4)).unwrap();
    let relay = |flags: u64| {
        with_ctx(&invite(""), src(CALLER), |ctx| {
            ctx.ext_mut::<sip_core::TxnVars>().flags = flags;
            dlg.on_relay(ctx);
            ctx.ext::<Current>().is_some()
        })
    };
    assert!(!relay(1 << 3));
    assert!(relay(1 << 4));
    assert!(relay(u64::MAX));
    let off = Dialog::default();
    let created = with_ctx(&invite(""), src(CALLER), |ctx| {
        ctx.ext_mut::<sip_core::TxnVars>().flags = u64::MAX;
        off.on_relay(ctx);
        ctx.ext::<Current>().is_some()
    });
    assert!(!created, "dlg_flag -1: never");
}

#[test]
fn dialog_states_follow_the_replies_sent_upstream() {
    let dlg = Dialog::default();
    let (states, ends) = watch(&dlg);
    let d = manage(&dlg, &invite("")).1.unwrap();
    dlg.on_reply_out(&reply("180 Ringing", "", ""));
    assert_eq!(state(&d), State::Unconfirmed, "1xx without To tag");
    dlg.on_reply_out(&reply("180 Ringing", "tt", ""));
    assert_eq!((state(&d), lock(&d).callee.tag.clone()), (State::Early, "tt".to_string()));
    dlg.on_reply_out(&reply("183 Session Progress", "other", ""));
    assert_eq!(lock(&d).callee.tag, "tt", "a second early leg doesn't take over");
    let before = unix_secs();
    dlg.on_reply_out(&reply("200 OK", "tt", "Contact: <sip:bob@203.0.113.2>\n"));
    {
        let g = lock(&d);
        assert_eq!((g.state, g.callee.contact.as_str()), (State::Confirmed, "sip:bob@203.0.113.2"));
        assert!(g.start_ts >= before && g.timeout_at == g.start_ts + 43200, "timeout = start + lifetime");
    }
    // A retransmitted or forked 2xx changes nothing.
    dlg.on_reply_out(&reply("200 OK", "fork2", "Contact: <sip:other@203.0.113.3>\n"));
    {
        let g = lock(&d);
        assert_eq!((g.callee.tag.as_str(), g.callee.contact.as_str()), ("tt", "sip:bob@203.0.113.2"));
    }
    // A late error does not fail a confirmed dialog.
    dlg.on_reply_out(&reply("487 Request Terminated", "tt", ""));
    assert_eq!(state(&d), State::Confirmed);
    with_ctx(&in_dialog("ACK", 10, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
    assert_eq!(state(&d), State::ConfirmedAck);
    with_ctx(&in_dialog("BYE", 1, false, ""), src(CALLEE), |ctx| dlg.on_request(ctx));
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "callee_bye"));
    assert_eq!(dlg.count.load(Ordering::Relaxed), 0);
    assert!(dlg.lookup("c1", "ft", None).is_none(), "removed");
    assert_eq!(*lock(&states), ["trying", "early", "confirmed", "terminated"]);
    let ends = lock(&ends);
    assert_eq!(ends.len(), 1);
    assert_eq!((ends[0].callid.as_str(), ends[0].from_tag.as_str(), ends[0].to_tag.as_str()), ("c1", "ft", "tt"));
}

#[test]
fn dialog_100_trying_is_provisional() {
    let dlg = Dialog::default();
    let d = manage(&dlg, &invite("")).1.unwrap();
    dlg.on_reply_out(&reply("100 Trying", "", ""));
    assert_eq!(state(&d), State::Unconfirmed, "a 100 must not fail the dialog");
    assert_eq!(dlg.count.load(Ordering::Relaxed), 1);
    dlg.on_reply_out(&reply("200 OK", "tt", "Contact: <sip:bob@203.0.113.2>\n"));
    assert_eq!(state(&d), State::Confirmed);
}

#[test]
fn dialog_fails_on_an_error_before_confirmation() {
    let dlg = Dialog::default();
    let (states, ends) = watch(&dlg);
    let d = manage(&dlg, &invite("")).1.unwrap();
    // Not about the INVITE, or another dialog: ignored.
    let mut bye_reply = reply("481 Gone", "tt", "");
    bye_reply = String::from_utf8(bye_reply).unwrap().replace("10 INVITE", "11 BYE").into_bytes();
    dlg.on_reply_out(&bye_reply);
    dlg.on_reply_out(&String::from_utf8(reply("486 Busy Here", "tt", "")).unwrap().replace("c1", "c2").into_bytes());
    assert_eq!(state(&d), State::Unconfirmed);
    dlg.on_reply_out(&reply("180 Ringing", "tt", ""));
    dlg.on_reply_out(&reply("486 Busy Here", "tt", ""));
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "failed"));
    assert_eq!(dlg.count.load(Ordering::Relaxed), 0);
    assert_eq!(*lock(&states), ["trying", "early", "terminated"]);
    assert!(lock(&ends).is_empty(), "no CDR for a call that never connected");
}

#[test]
fn dialog_fails_when_the_invite_is_answered_statelessly() {
    let dlg = Dialog::default();
    with_ctx(&invite(""), src(CALLER), |ctx| {
        dlg.create(ctx);
        ctx.out.extend_from_slice(b"SIP/2.0 180 Ringing\r\n");
        dlg.on_ctx_send(ctx);
        assert_eq!(dlg.count.load(Ordering::Relaxed), 1, "a provisional keeps it");
        ctx.out.clear();
        ctx.out.extend_from_slice(b"SIP/2.0 404 Not Found\r\n");
        dlg.on_ctx_send(ctx);
    });
    assert_eq!(dlg.count.load(Ordering::Relaxed), 0);
}

/// A confirmed dialog (caller Contact/route from `inv_extra`, the 2xx's
/// headers `ok_extra`).
fn confirmed(dlg: &Dialog, inv_extra: &str, ok_extra: &str) -> DlgRef {
    let d = manage(dlg, &invite(inv_extra)).1.unwrap();
    dlg.on_reply_out(&reply("200 OK", "tt", &format!("Contact: <sip:bob@203.0.113.2>\n{ok_extra}")));
    assert_eq!(state(&d), State::Confirmed);
    d
}

#[test]
fn dialog_route_sets_towards_both_sides() {
    let dlg = Dialog::default();
    let _ = dlg.net.set(Arc::new(Us));
    let d = confirmed(
        &dlg,
        "Record-Route: <sip:10.0.0.1;lr>\nRecord-Route: <sip:10.0.0.0;lr>\n",
        "Record-Route: <sip:10.0.0.3;lr>, <sip:10.0.0.2;lr>, <sip:192.0.2.10;lr;did=x>, <sip:10.0.0.1;lr>, <sip:10.0.0.0;lr>\n",
    );
    let g = lock(&d);
    assert_eq!(g.callee.route, ["<sip:10.0.0.2;lr>", "<sip:10.0.0.3;lr>"], "entries above ours, nearest first");
    let to_callee = dlg.uac_for(&g, true, "BYE").unwrap();
    assert_eq!((to_callee.ruri.as_str(), to_callee.cseq, to_callee.call_id.as_deref()), ("sip:bob@203.0.113.2", 11, Some("c1")));
    assert_eq!(to_callee.dst.map(|x| x.addr.to_string()).as_deref(), Some("10.0.0.2:5060"));
    assert_eq!(
        to_callee.headers,
        "From: \"Alice\" <sip:alice@a.example>;tag=ft\r\nTo: <sip:bob@b.example>;tag=tt\r\nRoute: <sip:10.0.0.2;lr>,<sip:10.0.0.3;lr>\r\n"
    );
    let to_caller = dlg.uac_for(&g, false, "BYE").unwrap();
    assert_eq!((to_caller.ruri.as_str(), to_caller.cseq), ("sip:alice@198.51.100.1", 2), "callee CSeq space starts at 1");
    assert_eq!(
        to_caller.headers,
        "From: <sip:bob@b.example>;tag=tt\r\nTo: \"Alice\" <sip:alice@a.example>;tag=ft\r\nRoute: <sip:10.0.0.1;lr>,<sip:10.0.0.0;lr>\r\n"
    );
    assert_eq!(to_caller.dst, Some(src("10.0.0.1:5060")));
}

#[test]
fn dialog_without_route_set_sends_to_the_last_source() {
    let dlg = Dialog::default();
    let d = manage(&dlg, &invite("")).1.unwrap();
    // The 2xx came from the callee's address.
    let ok = String::from_utf8(reply("200 OK", "tt", "Contact: <sip:bob@203.0.113.2:5080>\n")).unwrap();
    with_ctx(&ok, src("203.0.113.99:5099"), |ctx| dlg.observe_reply(ctx));
    dlg.on_reply_out(ok.as_bytes());
    let g = lock(&d);
    assert!(g.callee.route.is_empty() && g.reply_src.is_empty());
    assert_eq!(dlg.uac_for(&g, true, "BYE").unwrap().dst, Some(src("203.0.113.99:5099")), "the 2xx's source");
    assert_eq!(dlg.uac_for(&g, false, "BYE").unwrap().dst, Some(src(CALLER)), "the INVITE's source");
    drop(g);
    lock(&d).callee.src = None;
    assert_eq!(dlg.uac_for(&lock(&d), true, "BYE").unwrap().dst, Some(src("203.0.113.2:5080")), "else the Contact");
    lock(&d).callee.contact.clear();
    assert!(dlg.uac_for(&lock(&d), true, "BYE").is_none(), "no Contact: nowhere to send");
}

#[test]
fn dialog_remembers_at_most_16_reply_sources() {
    let dlg = Dialog::default();
    let d = manage(&dlg, &invite("")).1.unwrap();
    for i in 0..20 {
        let r = String::from_utf8(reply("183 Session Progress", &format!("t{i}"), "")).unwrap();
        with_ctx(&r, src(&format!("203.0.113.{i}:5060")), |ctx| dlg.observe_reply(ctx));
    }
    let r = String::from_utf8(reply("100 Trying", "x", "")).unwrap();
    with_ctx(&r, src("203.0.113.200:5060"), |ctx| dlg.observe_reply(ctx));
    assert_eq!(lock(&d).reply_src.len(), 16);
    assert!(!lock(&d).reply_src.contains_key("x"), "100 is not a dialog reply");
}

#[test]
fn dialog_in_dialog_requests_track_cseq_contact_and_timeout() {
    let dlg = Dialog::default();
    let d = confirmed(&dlg, "", "");
    lock(&d).timeout_at = 0;
    let before = unix_secs();
    with_ctx(&in_dialog("INVITE", 20, true, "Contact: <sip:alice@198.51.100.7>\n"), src(CALLER), |ctx| dlg.on_request(ctx));
    {
        let g = lock(&d);
        assert_eq!((g.caller.cseq, g.caller.contact.as_str()), (20, "sip:alice@198.51.100.7"), "re-INVITE: new target");
        assert!(g.timeout_at >= before + 43200, "restarted");
    }
    // ACK and CANCEL don't move the CSeq; a lower CSeq neither.
    with_ctx(&in_dialog("ACK", 99, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
    with_ctx(&in_dialog("INFO", 15, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
    assert_eq!(lock(&d).caller.cseq, 20);
    // The callee's requests count in its own space; its Contact stays.
    with_ctx(&in_dialog("INVITE", 5, false, "Contact: <sip:bob@203.0.113.9>\n"), src(CALLEE), |ctx| dlg.on_request(ctx));
    {
        let g = lock(&d);
        assert_eq!((g.callee.cseq, g.callee.contact.as_str()), (5, "sip:bob@203.0.113.2"));
    }
    // A From tag that is neither leg's: no match.
    let stranger = in_dialog("INFO", 6, false, "").replace("tag=tt", "tag=zz");
    assert!(!with_ctx(&stranger, src(CALLEE), |ctx| {
        dlg.on_request(ctx);
        ctx.ext::<Current>().is_some()
    }));
}

#[test]
fn dialog_timeout_noreset_keeps_the_timeout_except_for_the_confirming_ack() {
    for (property, modparam) in [(true, false), (false, true)] {
        let dlg = Dialog::default();
        dlg.timeout_noreset.store(modparam, Ordering::Relaxed);
        let d = confirmed(&dlg, "", "");
        lock(&d).timeout_noreset = property;
        lock(&d).timeout_at = 7;
        with_ctx(&in_dialog("INFO", 11, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
        assert_eq!(lock(&d).timeout_at, 7, "property {property}, modparam {modparam}");
        with_ctx(&in_dialog("ACK", 10, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
        assert!(lock(&d).timeout_at > 7, "the confirming ACK restarts it");
        lock(&d).timeout_at = 7;
        with_ctx(&in_dialog("ACK", 10, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
        assert_eq!(lock(&d).timeout_at, 7, "a later ACK doesn't");
    }
}

#[test]
fn dialog_timer_ends_expired_and_stale_dialogs() {
    let dlg = Arc::new(Dialog::default());
    let (states, ends) = watch(&dlg);
    let expired = confirmed(&dlg, "", "");
    lock(&expired).timeout_at = unix_secs().saturating_sub(1);
    let live = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    lock(&live).init_ts = unix_secs();
    let stale = manage(&dlg, &invite("").replace("c1", "c3")).1.unwrap();
    lock(&stale).init_ts = unix_secs().saturating_sub(301);
    dlg.tick();
    assert_eq!((state(&expired), lock(&expired).end_reason), (State::Deleted, "timeout"));
    assert_eq!((state(&stale), lock(&stale).end_reason), (State::Deleted, "failed"), "unconfirmed past early_timeout");
    assert_eq!(state(&live), State::Unconfirmed);
    assert_eq!(dlg.count.load(Ordering::Relaxed), 1);
    assert_eq!(lock(&ends).len(), 1);
    assert_eq!(lock(&states).iter().filter(|s| **s == "terminated").count(), 2);
    // Exactly at the boundary: due.
    let edge = confirmed(&dlg, "", "");
    lock(&edge).timeout_at = unix_secs();
    dlg.tick();
    assert_eq!(state(&edge), State::Deleted);
}

#[test]
fn dialog_lifetime_changes() {
    let dlg = Dialog::default();
    let early = manage(&dlg, &invite("")).1.unwrap();
    Dialog::set_lifetime(&early, 0);
    {
        let g = lock(&early);
        assert_eq!((g.lifetime, g.timeout_at), (1, 0), "at least 1s; not running before confirmation");
    }
    let d = confirmed(&dlg, "", "");
    let before = unix_secs();
    Dialog::set_lifetime(&d, 30);
    let at = lock(&d).timeout_at;
    assert!(at >= before + 30 && at <= unix_secs() + 30);
    Dialog::set_lifetime(&d, u64::MAX);
    assert_eq!(lock(&d).timeout_at, u64::MAX, "saturates");
}

#[test]
fn dialog_profiles_sizes_and_timeouts() {
    let dlg = Dialog::default();
    dlg.set_param("profiles_with_value", &Arg::Str("caller; ;dest".into())).unwrap();
    dlg.set_param("profiles_no_value", &Arg::Str("calls".into())).unwrap();
    assert!(dlg.check_profile("caller", true).is_ok() && dlg.check_profile("calls", false).is_ok());
    assert!(dlg.check_profile("caller", false).unwrap_err().contains("needs a value"));
    assert!(dlg.check_profile("calls", true).unwrap_err().contains("takes no value"));
    assert!(dlg.check_profile("nope", false).unwrap_err().contains("no profile"));
    assert!(dlg.check_profile("", false).is_err(), "empty names are dropped");
    let mk = |cid: &str, profiles: Vec<(&str, Option<&str>)>| {
        let d = manage(&dlg, &invite("").replace("c1", cid)).1.unwrap();
        for (p, v) in profiles {
            dlg.join_profile(&mut lock(&d), p, v.map(String::from));
        }
        d
    };
    let a = mk("a", vec![("calls", None), ("caller", Some("alice"))]);
    let b = mk("b", vec![("calls", None), ("caller", Some("bob"))]);
    let c = mk("c", vec![("caller", Some("alice"))]);
    assert_eq!(dlg.profile_size("calls", None), 2);
    assert_eq!(dlg.profile_size("caller", None), 3);
    assert_eq!(dlg.profile_size("caller", Some("alice")), 2);
    assert_eq!(dlg.profile_size("caller", Some("carol")), 0);
    dlg.fail(&c, None);
    assert_eq!(dlg.profile_size("caller", Some("alice")), 1, "deleted dialogs don't count");
    dlg.join_profile(&mut lock(&a), "caller", Some("al".into()));
    assert_eq!((dlg.profile_size("caller", None), dlg.profile_size("caller", Some("al"))), (2, 1), "a dialog counts once");
    assert!(dlg.quit_profile(&mut lock(&a), "caller", Some("al")) && !dlg.quit_profile(&mut lock(&a), "caller", Some("al")));
    assert_eq!((dlg.profile_size("caller", None), dlg.profile_size("caller", Some("al"))), (2, 0));
    // Timeouts by profile: early or later only.
    lock(&a).state = State::Early;
    lock(&b).state = State::Unconfirmed;
    assert_eq!(dlg.set_timeout_by_profile("calls", None, 77), 1);
    assert_eq!((lock(&a).lifetime, lock(&b).lifetime), (77, 43200));
    lock(&b).state = State::Confirmed;
    assert_eq!(dlg.set_timeout_by_profile("caller", Some("bob"), 0), 1);
    assert_eq!(lock(&b).lifetime, 1);
    assert!(lock(&b).timeout_at > 0, "confirmed: restarted");
}

#[test]
fn dialog_lookups_by_ids() {
    let dlg = Dialog::default();
    let d = confirmed(&dlg, "", "");
    let same = |x: Option<DlgRef>| x.is_some_and(|x| Arc::ptr_eq(&x, &d));
    assert!(same(dlg.get("c1", "ft", "tt")) && same(dlg.get("c1", "tt", "ft")), "either direction");
    assert!(dlg.get("c1", "ft", "xx").is_none() && dlg.get("c9", "ft", "tt").is_none());
    assert!(same(dlg.lookup("c1", "tt", Some("ft"))), "from the callee");
    assert!(dlg.lookup("c1", "zz", Some("ft")).is_none(), "a From tag that isn't the callee's");
    assert_eq!(dlg.by_callid("c1", None).len(), 1);
    assert_eq!(dlg.by_callid("c1", Some("tt")).len(), 0, "by the caller's tag");
    assert!(same(dlg.by_id(lock(&d).h_id)));
    // Early dialogs aren't ended by Call-ID.
    let early = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    assert!(!dlg.end_by_callid("c2"));
    assert_eq!(state(&early), State::Unconfirmed);
    assert!(dlg.end_by_callid("c1"));
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "admin"));
    assert!(dlg.get("c1", "ft", "tt").is_none());
    assert!(!dlg.end_by_callid("c1"), "once");
}

#[test]
fn dialog_forced_states() {
    let dlg = Dialog::default();
    let d = manage(&dlg, &invite("")).1.unwrap();
    assert_eq!(dlg.force_state(&d, State::Confirmed), State::Unconfirmed);
    {
        let g = lock(&d);
        assert!(g.start_ts > 0 && g.timeout_at == g.start_ts + g.lifetime, "its lifetime starts now");
    }
    lock(&d).timeout_at = 5;
    assert_eq!(dlg.force_state(&d, State::ConfirmedAck), State::Confirmed);
    assert_eq!(lock(&d).timeout_at, 5, "already running: kept");
    assert_eq!(dlg.force_state(&d, State::Deleted), State::ConfirmedAck);
    assert_eq!((lock(&d).end_reason, dlg.count.load(Ordering::Relaxed)), ("admin", 0));
}

#[test]
fn dialog_json_and_briefing() {
    let dlg = Dialog::default();
    let d = confirmed(&dlg, "", "");
    lock(&d).vars.insert("k".into(), "v".into());
    lock(&d).profiles = vec![("calls".into(), None), ("caller".into(), Some("alice".into()))];
    let j = Dialog::json(&d);
    assert_eq!((j["call-id"].as_str(), j["from_tag"].as_str(), j["to_tag"].as_str(), j["state"].as_u64()), (Some("c1"), Some("ft"), Some("tt"), Some(3)));
    assert_eq!(j["variables"]["k"], "v");
    assert_eq!(j["profiles"], json!([{"calls": null}, {"caller": "alice"}]));
    assert!(j.get("context").is_none());
    assert_eq!(Dialog::json_with(&d, true)["context"]["lifetime"], 43200);
    let b = dlg.briefing("cFTsx");
    let h_id = lock(&d).h_id;
    assert_eq!(b, json!([{"h_entry": lock(&d).h_entry, "h_id": h_id, "call-id": "c1", "from_tag": "ft", "to_tag": "tt", "state": 3}]));
    assert_eq!(dlg.briefing("")[0].as_object().unwrap().len(), 2, "h_entry and h_id only");
}

/// A `dialog` table kept in memory (delete by `hash_id` or all).
#[derive(Default)]
struct Table(Mutex<Vec<(Vec<String>, Vec<sip_db::DbVal>)>>, AtomicUsize);
impl sip_db::DbConn for Table {
    fn query(&self, _: &str, cols: &[&str], _: sip_db::Filter<'_>) -> Result<sip_db::Rows, sip_db::DbError> {
        let rows = lock(&self.0)
            .iter()
            .map(|(names, vals)| cols.iter().map(|c| names.iter().position(|n| n == c).map_or(sip_db::DbVal::Null, |i| vals[i].clone())).collect())
            .collect();
        Ok(sip_db::Rows { cols: cols.iter().map(|c| (*c).to_string()).collect(), rows })
    }
    fn insert(&self, _: &str, cols: &[&str], vals: &[sip_db::DbVal]) -> Result<(), sip_db::DbError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        lock(&self.0).push((cols.iter().map(|c| (*c).to_string()).collect(), vals.to_vec()));
        Ok(())
    }
    fn update(&self, _: &str, _: sip_db::Filter<'_>, _: &[(&str, sip_db::DbVal)]) -> Result<usize, sip_db::DbError> {
        Ok(0)
    }
    fn delete(&self, _: &str, f: sip_db::Filter<'_>) -> Result<usize, sip_db::DbError> {
        let mut t = lock(&self.0);
        let n = t.len();
        t.retain(|(names, vals)| !f.iter().all(|(k, v)| names.iter().position(|n| n == k).is_some_and(|i| vals[i] == *v)));
        Ok(n.saturating_sub(t.len()))
    }
}

fn rows(t: &Table) -> usize {
    lock(&t.0).len()
}

#[test]
fn dialog_db_modes_write_when_they_should() {
    // Realtime: on confirmation, gone when it ends.
    let dlg = Dialog::default();
    dlg.set_param("db_mode", &Arg::Int(1)).unwrap();
    let t = Arc::new(Table::default());
    let _ = dlg.db.set(t.clone());
    let d = manage(&dlg, &invite("")).1.unwrap();
    dlg.db_write(&d);
    assert_eq!(rows(&t), 0, "unconfirmed dialogs aren't stored");
    dlg.on_reply_out(&reply("200 OK", "tt", "Contact: <sip:bob@203.0.113.2>\n"));
    assert_eq!(rows(&t), 1);
    dlg.db_write(&d);
    assert_eq!((rows(&t), t.1.load(Ordering::Relaxed)), (1, 2), "rewritten, not duplicated");
    dlg.end(&d, None, false, "admin");
    assert_eq!(rows(&t), 0);
    // Delayed: only at the flush.
    let dlg = Dialog::default();
    dlg.set_param("db_mode", &Arg::Int(2)).unwrap();
    let t = Arc::new(Table::default());
    let _ = dlg.db.set(t.clone());
    let d = confirmed(&dlg, "", "");
    assert_eq!(rows(&t), 0);
    dlg.db_flush();
    assert_eq!(rows(&t), 1);
    dlg.end(&d, None, false, "admin");
    assert_eq!(rows(&t), 1, "deleted at the next flush");
    dlg.db_flush();
    assert_eq!(rows(&t), 0);
    // Shutdown mode: the whole table at shutdown.
    let dlg = Dialog::default();
    dlg.set_param("db_mode", &Arg::Int(3)).unwrap();
    let t = Arc::new(Table::default());
    let _ = dlg.db.set(t.clone());
    confirmed(&dlg, "", "");
    manage(&dlg, &invite("").replace("c1", "c2"));
    assert_eq!(rows(&t), 0);
    dlg.shutdown();
    assert_eq!(rows(&t), 1, "the confirmed one");
}

#[test]
fn dialog_db_row_round_trip() {
    let dlg = Dialog::default();
    dlg.set_param("db_mode", &Arg::Int(1)).unwrap();
    let t = Arc::new(Table::default());
    let _ = dlg.db.set(t.clone());
    let d = manage(&dlg, &invite("Record-Route: <sip:10.0.0.1;lr>, <sip:10.0.0.2;lr>\n")).1.unwrap();
    {
        let mut g = lock(&d);
        g.vars.insert("k".into(), "v".into());
        g.profiles = vec![("calls".into(), None), ("caller".into(), Some("alice".into()))];
        (g.timeout_bye, g.sflags, g.timeout_noreset, g.timeout_route) = (true, 6, true, Some("tr".into()));
    }
    dlg.on_reply_out(&reply("200 OK", "tt", "Contact: <sip:bob@203.0.113.2>\nRecord-Route: <sip:10.0.0.3;lr>\n"));
    with_ctx(&in_dialog("ACK", 10, true, ""), src(CALLER), |ctx| dlg.on_request(ctx));
    dlg.db_write(&d);
    let back = Dialog::default();
    let _ = back.db.set(t.clone());
    assert_eq!(back.db_load(), Ok(1));
    let id = lock(&d).h_id;
    let loaded = back.by_id(id).unwrap();
    let (a, b) = (lock(&d), lock(&loaded));
    assert_eq!((b.h_entry, b.callid.as_str(), b.state), (a.h_entry, "c1", State::ConfirmedAck));
    assert_eq!(
        (b.from_hdr.as_str(), b.to_hdr.as_str(), b.from_uri.as_str(), b.to_uri.as_str()),
        (a.from_hdr.as_str(), a.to_hdr.as_str(), "sip:alice@a.example", "sip:bob@b.example")
    );
    for (x, y) in [(&a.caller, &b.caller), (&a.callee, &b.callee)] {
        assert_eq!((&x.tag, &x.contact, x.cseq, &x.route, x.src), (&y.tag, &y.contact, y.cseq, &y.route, y.src));
    }
    assert_eq!((b.start_ts, b.timeout_at, b.lifetime), (a.start_ts, a.timeout_at, a.timeout_at - a.start_ts));
    assert_eq!((&b.vars, &b.profiles), (&a.vars, &a.profiles));
    assert_eq!((b.timeout_bye, b.sflags, b.timeout_noreset, b.timeout_route.as_deref()), (true, 6, true, Some("tr")));
    assert!(back.next_id.load(Ordering::Relaxed) > a.h_id, "new ids don't collide");
}

#[test]
fn uac_dialog_from_a_2xx() {
    let ok = crlf(
        "SIP/2.0 200 OK\nVia: SIP/2.0/UDP 192.0.2.10;branch=z9hG4bK1\nFrom: <sip:controller@x>;tag=a\nTo: <sip:alice@a.example>;tag=b\n\
Call-ID: br1\nCSeq: 1 INVITE\nContact: <sip:alice@198.51.100.1>\nRecord-Route: <sip:10.0.0.2;lr>, <sip:10.0.0.1;lr>\nContent-Length: 0\n\n",
    );
    let u = UacDlg::from_2xx(ok.as_bytes(), None).unwrap();
    assert_eq!(u.route, ["<sip:10.0.0.1;lr>", "<sip:10.0.0.2;lr>"], "reversed: our next hop first");
    let r = u.req("BYE", 3, "X: y\r\n");
    assert_eq!((r.method.as_str(), r.ruri.as_str(), r.cseq, r.call_id.as_deref()), ("BYE", "sip:alice@198.51.100.1", 3, Some("br1")));
    assert_eq!(r.headers, "From: <sip:controller@x>;tag=a\r\nTo: <sip:alice@a.example>;tag=b\r\nRoute: <sip:10.0.0.1;lr>,<sip:10.0.0.2;lr>\r\nX: y\r\n");
    assert_eq!(r.dst, Some(src("10.0.0.1:5060")));
    let op = Some(src("192.0.2.99:5060"));
    let plain = ok.replace("Record-Route: <sip:10.0.0.2;lr>, <sip:10.0.0.1;lr>\r\n", "");
    let u = UacDlg::from_2xx(plain.as_bytes(), op).unwrap();
    assert_eq!(u.req("ACK", 1, "").dst, op, "no route set: the outbound proxy");
    assert!(UacDlg::from_2xx(ok.replace(";tag=b", "").as_bytes(), None).is_none(), "no To tag");
    assert!(UacDlg::from_2xx(ok.replace("Contact: <sip:alice@198.51.100.1>\r\n", "").as_bytes(), None).is_none(), "no Contact");
}

#[test]
fn small_helpers() {
    assert_eq!(angle(" sip:a@b "), "<sip:a@b>");
    assert_eq!(angle("<sip:a@b>"), "<sip:a@b>");
    for (h, want) in
        [("<sip:b@x>;tag=9", "<sip:b@x>"), ("<sip:b@x>", "<sip:b@x>"), ("<sip:b@x>;x=1;tag=9", "<sip:b@x>;x=1"), ("<sip:b@x>;tag=9;y=2", "<sip:b@x>;y=2")]
    {
        assert_eq!(strip_tag(h), want, "{h}");
    }
    assert_eq!((int_of(5), int_of(u64::MAX)), (5, i64::MAX));
    for (s, want) in [(&b""[..], None), (b"123456789", None), (b"ffffffff", Some(u32::MAX)), (b"A", Some(10)), (b"01", Some(16)), (b"g", None)] {
        assert_eq!(parse_rev_hex(s), want, "{:?}", String::from_utf8_lossy(s));
    }
    assert_eq!(parse_did(b"1.2.3"), None, "h_id must be hex");
    assert_eq!(parse_did(b".1"), None);
}

#[test]
fn dialog_parameters() {
    let dlg = Dialog::default();
    let ok = |name: &str, v: Arg| dlg.set_param(name, &v).is_ok();
    assert!(ok("dlg_flag", Arg::Int(-1)) && ok("dlg_flag", Arg::Int(63)));
    assert!(!ok("dlg_flag", Arg::Int(64)) && !ok("dlg_flag", Arg::Int(-2)) && !ok("dlg_flag", Arg::Int(1 << 40)));
    assert!(ok("dlg_match_mode", Arg::Int(0)) && !ok("dlg_match_mode", Arg::Int(3)) && !ok("dlg_match_mode", Arg::Int(-1)));
    for bad in ["", "a;b", "a=b", "a b"] {
        assert!(!ok("rr_param", Arg::Str(bad.into())), "{bad:?}");
    }
    assert!(ok("default_timeout", Arg::Int(0)) && ok("early_timeout", Arg::Int(-5)) && ok("db_mode", Arg::Int(9)));
    assert_eq!((dlg.default_timeout.load(Ordering::Relaxed), dlg.early_timeout.load(Ordering::Relaxed), dlg.db_mode.load(Ordering::Relaxed)), (1, 1, 3));
    assert!(ok("bridge_contact", Arg::Str(String::new())));
    assert!(lock(&dlg.bridge_contact).is_none(), "empty: the default");
    assert!(ok("hash_size", Arg::Int(4)) && !ok("bogus", Arg::Int(1)));
}

// ------------------------------------- exported functions, $dlg*, RPC --

use sip_core::pv::{PvRef, parse_fmt, parse_pv};

/// Keeps what is sent (also the attempts that fail while `down`);
/// advertises 192.0.2.10:5060.
#[derive(Default)]
struct Wire {
    sent: Mutex<Vec<(Dest, String, bool)>>,
    down: AtomicBool,
    /// Every WebSocket connection is closed: a send that may not dial
    /// fails, as in the transport (one that may would open a new one).
    ws_closed: AtomicBool,
}

impl Outbound for Wire {
    fn send(&self, d: &Dest, m: &[u8]) -> std::io::Result<()> {
        let ok = !(self.down.load(Ordering::Relaxed) || self.ws_closed.load(Ordering::Relaxed) && d.proto.is_ws() && d.no_connect);
        lock(&self.sent).push((*d, String::from_utf8_lossy(m).into_owned(), ok));
        if ok { Ok(()) } else { Err(std::io::Error::other("network down")) }
    }
    fn advertise(&self, _: Proto) -> Option<SocketAddr> {
        Some(SocketAddr::from(([192, 0, 2, 10], 5060)))
    }
}

impl Wire {
    /// The distinct requests of this method sent (or tried), in order
    /// (UDP retransmissions are byte-identical and counted once).
    fn requests(&self, method: &str) -> Vec<(Dest, String)> {
        let mut v: Vec<(Dest, String)> = Vec::new();
        for (d, m, _) in lock(&self.sent).iter() {
            if m.starts_with(&format!("{method} ")) && !v.iter().any(|(_, x)| x == m) {
                v.push((*d, m.clone()));
            }
        }
        v
    }
}

/// The value of header `name` in `msg`.
fn hdr(msg: &str, name: &str) -> Option<String> {
    msg.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':').map(|v| v.trim().to_string()))
}

/// Feed tm a reply to `req` (one it sent), with a To tag.
fn answer(tm: &Tm, req: &str, status: &str, extra: &str) {
    let h = |n: &str| format!("{n}: {}", hdr(req, n).unwrap());
    let to = h("To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=rt") };
    let raw = format!("SIP/2.0 {status}\n{}\n{}\n{to}\n{}\n{}\n{extra}Content-Length: 0\n\n", h("Via"), h("From"), h("Call-ID"), h("CSeq"));
    assert!(with_ctx(&raw, src(CALLEE), |ctx| Module::on_reply(tm, ctx)), "tm knows the transaction of {raw}");
}

/// The core variables, tm and the dialog module (tm not started).
fn registry(dlg: &Arc<Dialog>) -> Registry {
    let mut reg = Registry::default();
    reg.load(Arc::new(sip_core::corefns::CoreModule)).unwrap();
    reg.load(Arc::new(Tm::default())).unwrap();
    reg.load(dlg.clone()).unwrap();
    reg
}

/// Start the registry's tm on a [`Wire`], which the dialog uses too
/// (the dialog's own timer is not started: tests call `tick`).
fn start(reg: &Registry, dlg: &Dialog) -> Arc<Wire> {
    let wire = Arc::new(Wire::default());
    Module::spawn(reg.api::<Tm>().unwrap(), wire.clone()).unwrap();
    let _ = dlg.net.set(wire.clone());
    wire
}

fn call(reg: &Registry, ctx: &mut Ctx<'_, '_>, name: &str, args: &[Arg]) -> i32 {
    let e = reg.get(name).unwrap_or_else(|| panic!("{name}"));
    let fixed = (e.fixup)(args).unwrap_or_else(|err| panic!("{name}: {err}"));
    (e.func)(ctx, &*fixed)
}

fn fixup_err(reg: &Registry, name: &str, args: &[Arg]) -> String {
    match (reg.get(name).unwrap().fixup)(args) {
        Ok(_) => panic!("{name}({args:?}) accepted"),
        Err(e) => e,
    }
}

fn s(x: &str) -> Arg {
    Arg::Str(x.into())
}

fn fmt(reg: &Registry, x: &str) -> Arg {
    Arg::Fmt(Arc::new(parse_fmt(x, reg.pvs()).unwrap()))
}

fn pv(reg: &Registry, x: &str) -> PvRef {
    parse_pv(x, reg.pvs()).unwrap()
}

/// Runs `f` on an in-dialog INFO from the caller whose dialog is `d`
/// (none: a message without a dialog).
fn with_dlg<R>(d: Option<&DlgRef>, f: impl FnOnce(&mut Ctx<'_, '_>) -> R) -> R {
    with_ctx(&in_dialog("INFO", 30, true, ""), src(CALLER), |ctx| {
        if let Some(d) = d {
            ctx.ext.push(Box::new(Current(d.clone())));
        }
        f(ctx)
    })
}

/// A JSON-RPC call: the result, or the error message.
fn rpc(reg: &Registry, method: &str, params: Value) -> Result<Value, String> {
    let r = reg.rpc.call(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
    match r.get("result") {
        Some(v) => Ok(v.clone()),
        None => Err(r["error"]["message"].as_str().unwrap_or_default().to_string()),
    }
}

#[test]
fn dialog_function_fixups_refuse_bad_arguments() {
    let dlg = Arc::new(Dialog::default());
    dlg.set_param("profiles_with_value", &s("caller")).unwrap();
    dlg.set_param("profiles_no_value", &s("calls")).unwrap();
    let reg = registry(&dlg);
    let var = fmt(&reg, "$var(n)");
    let cases: &[(&str, Vec<Arg>, &str)] = &[
        ("dlg_set_timeout", vec![], "expected timeout"),
        ("dlg_set_timeout", vec![Arg::Int(1), Arg::Int(2)], "expected timeout"),
        ("dlg_set_timeout", vec![Arg::Int(1), Arg::Int(2), Arg::Int(3), Arg::Int(4)], "expected timeout"),
        ("dlg_bye", vec![s("both")], "not all|caller|callee"),
        ("dlg_set_property", vec![s("ka-both")], "unknown dialog property"),
        ("dlg_reset_property", vec![s("")], "unknown dialog property"),
        ("set_dlg_profile", vec![], "expected profile[, value]"),
        ("set_dlg_profile", vec![s("calls"), s("a"), s("b")], "expected profile[, value]"),
        ("set_dlg_profile", vec![s("nope")], "no profile"),
        ("unset_dlg_profile", vec![s("caller")], "needs a value"),
        ("dlg_set_timeout_by_profile", vec![s("calls")], "expected profile, [value,] timeout"),
        ("dlg_set_timeout_by_profile", vec![s("nope"), Arg::Int(5)], "no profile"),
        ("is_in_profile", vec![], "expected profile[, value]"),
        ("get_profile_size", vec![s("calls")], "expected profile[, value], $var"),
        ("get_profile_size", vec![s("calls"), s("n")], "expected a variable like $var(n)"),
        ("get_profile_size", vec![s("calls"), fmt(&reg, "x$var(n)")], "expected a variable"),
        ("get_profile_size", vec![s("caller"), s("v"), var.clone(), var.clone()], "expected profile[, value], $var"),
        ("dlg_setflag", vec![Arg::Int(32)], "not 0..31"),
        ("dlg_resetflag", vec![Arg::Int(-1)], "not 0..31"),
        ("dlg_refer", vec![s("both"), s("sip:c@x")], "not caller|callee"),
        ("dlg_bridge", vec![s("sip:a@x"), s("sip:b@x")], "expected from, to, op[, sdp]"),
    ];
    for (name, args, want) in cases {
        let e = fixup_err(&reg, name, args);
        assert!(e.contains(want), "{name}({args:?}): {e}");
    }
}

#[test]
fn dlg_set_timeout_on_the_current_dialog_or_by_id() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let d = confirmed(&dlg, "", "");
    let (e, id) = {
        let g = lock(&d);
        (i64::from(g.h_entry), i64::from(g.h_id))
    };
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_set_timeout", &[Arg::Int(60)])), -1, "no dialog");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_set_timeout", &[Arg::Int(0)])), -1, "a timeout must be > 0");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_set_timeout", &[Arg::Int(60)])), 1);
    assert_eq!(lock(&d).lifetime, 60);
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_set_timeout", &[Arg::Int(70), Arg::Int(e), Arg::Int(id)])), 1, "by id");
    assert_eq!(lock(&d).lifetime, 70);
    for bad in [id + 1000, -1, 1 << 40] {
        assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_set_timeout", &[Arg::Int(80), Arg::Int(e), Arg::Int(bad)])), -1, "h_id {bad}");
    }
    assert_eq!(lock(&d).lifetime, 70);
}

#[test]
fn dlg_bye_sends_bye_to_the_chosen_sides_of_a_confirmed_dialog() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let wire = start(&reg, &dlg);
    let early = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    assert_eq!(with_dlg(Some(&early), |ctx| call(&reg, ctx, "dlg_bye", &[s("all")])), -1, "not before it's confirmed");
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_bye", &[s("all")])), -1, "no dialog");
    let d = confirmed(&dlg, "", "");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_bye", &[s("callee")])), 1);
    let byes = wire.requests("BYE");
    assert_eq!(byes.len(), 1);
    assert!(byes[0].1.starts_with("BYE sip:bob@203.0.113.2 SIP/2.0\r\n") && byes[0].1.contains("\r\nCSeq: 11 BYE\r\n"), "{}", byes[0].1);
    assert_eq!(state(&d), State::Confirmed, "one side only: the dialog stays");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_bye", &[s("caller")])), 1);
    let byes = wire.requests("BYE");
    assert!(byes.len() == 2 && byes[1].1.starts_with("BYE sip:alice@198.51.100.1 SIP/2.0\r\n") && byes[1].1.contains("\r\nCSeq: 2 BYE\r\n"), "{byes:?}");
    assert_eq!(byes[1].0, src(CALLER));
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_bye", &[s("all")])), 1);
    assert_eq!(wire.requests("BYE").len(), 4);
    assert!(wire.requests("BYE")[2].1.contains("\r\nCSeq: 12 BYE\r\n"), "the caller's CSeq space moved on");
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "admin"));
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_bye", &[s("all")])), -1, "once it ended");
}

#[test]
fn dlg_bye_without_a_running_tm_fails_but_still_ends_the_dialog() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let d = confirmed(&dlg, "", "");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_bye", &[s("callee")])), -1);
    assert_eq!(state(&d), State::Confirmed);
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_bye", &[s("all")])), -1);
    assert_eq!(state(&d), State::Deleted);
    // No tm at all: nothing is sent.
    let bare = Dialog::default();
    let d = confirmed(&bare, "", "");
    assert!(!bare.send_bye(&d, true, true) && !bare.refer(&d, true, "sip:x@y"));
}

#[test]
fn dialog_properties_go_to_the_dialog_or_the_context() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let props = ["timeout-bye", "ka-src", "ka-dst", "timeout-noreset"];
    let c = with_dlg(None, |ctx| {
        for p in props {
            assert_eq!(call(&reg, ctx, "dlg_set_property", &[s(p)]), 1, "{p}");
        }
        call(&reg, ctx, "dlg_reset_property", &[s("ka-dst")]);
        let c = ctx.ext::<DlgCtx>().unwrap();
        (c.timeout_bye, c.ka_src, c.ka_dst, c.noreset)
    });
    assert_eq!(c, (Some(true), Some(true), Some(false), Some(true)));
    let d = confirmed(&dlg, "", "");
    let flags = |d: &DlgRef| {
        let g = lock(d);
        (g.timeout_bye, g.ka_src, g.ka_dst, g.timeout_noreset)
    };
    for p in props {
        assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_set_property", &[s(p)])), 1);
    }
    assert_eq!(flags(&d), (true, true, true, true));
    for p in props {
        assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_reset_property", &[s(p)])), 1);
    }
    assert_eq!(flags(&d), (false, false, false, false));
}

#[test]
fn dialog_profiles_from_the_script() {
    let dlg = Arc::new(Dialog::default());
    dlg.set_param("profiles_with_value", &s("caller")).unwrap();
    dlg.set_param("profiles_no_value", &s("calls")).unwrap();
    let reg = registry(&dlg);
    let d = confirmed(&dlg, "", "");
    let on = |name: &str, args: &[Arg]| with_dlg(Some(&d), |ctx| call(&reg, ctx, name, args));
    for f in ["set_dlg_profile", "unset_dlg_profile", "is_in_profile"] {
        assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, f, &[s("calls")])), -1, "{f} without a dialog");
    }
    assert_eq!(on("is_in_profile", &[s("calls")]), -1);
    assert_eq!(on("set_dlg_profile", &[s("calls")]), 1);
    assert_eq!(on("set_dlg_profile", &[s("calls")]), 1);
    assert_eq!(on("set_dlg_profile", &[s("caller"), s("alice")]), 1);
    assert_eq!(on("set_dlg_profile", &[s("caller"), s("bob")]), 1);
    assert_eq!(lock(&d).profiles.len(), 3, "set twice, kept once");
    assert_eq!(on("is_in_profile", &[s("calls")]), 1);
    assert_eq!(on("is_in_profile", &[s("caller")]), 1, "any value");
    assert_eq!(on("is_in_profile", &[s("caller"), s("bob")]), 1);
    assert_eq!(on("is_in_profile", &[s("caller"), s("carol")]), -1);
    let size = |args: &[Arg]| {
        with_dlg(None, |ctx| {
            assert_eq!(call(&reg, ctx, "get_profile_size", args), 1);
            pv(&reg, "$var(n)").get(ctx)
        })
    };
    let var = fmt(&reg, "$var(n)");
    assert_eq!(size(&[s("caller"), var.clone()]), Val::Int(1));
    assert_eq!(size(&[s("caller"), s("bob"), var.clone()]), Val::Int(1));
    assert_eq!(size(&[s("caller"), s("carol"), var.clone()]), Val::Int(0));
    assert_eq!(on("unset_dlg_profile", &[s("caller"), s("carol")]), -1, "not in it");
    assert_eq!(on("unset_dlg_profile", &[s("caller"), s("bob")]), 1);
    assert_eq!(on("is_in_profile", &[s("caller"), s("bob")]), -1);
    assert_eq!(on("is_in_profile", &[s("caller"), s("alice")]), 1, "only that value went");
    assert_eq!(on("unset_dlg_profile", &[s("calls")]), 1);
    assert_eq!(on("unset_dlg_profile", &[s("calls")]), -1);
    // dlg_set_timeout_by_profile: an empty value matches nothing; a value
    // given for a profile without values is ignored.
    let by_profile = |args: &[Arg]| with_dlg(None, |ctx| call(&reg, ctx, "dlg_set_timeout_by_profile", args));
    assert_eq!(by_profile(&[s("caller"), s(""), Arg::Int(5)]), -1);
    assert_eq!(by_profile(&[s("caller"), s("alice"), Arg::Int(55)]), 1);
    assert_eq!(lock(&d).lifetime, 55);
    assert_eq!(on("set_dlg_profile", &[s("calls")]), 1);
    assert_eq!(by_profile(&[s("calls"), s("ignored"), Arg::Int(66)]), 1);
    assert_eq!(lock(&d).lifetime, 66);
}

#[test]
fn dialog_flags_on_the_dialog_or_the_context() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    with_dlg(None, |ctx| {
        assert_eq!(call(&reg, ctx, "dlg_isflagset", &[Arg::Int(3)]), -1);
        assert_eq!(call(&reg, ctx, "dlg_setflag", &[Arg::Int(3)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_setflag", &[Arg::Int(31)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_isflagset", &[Arg::Int(3)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_resetflag", &[Arg::Int(3)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_isflagset", &[Arg::Int(3)]), -1);
        assert_eq!(ctx.ext::<DlgCtx>().unwrap().flags, 1 << 31);
        // A flag from a variable out of range: refused when run.
        pv(&reg, "$var(f)").set(ctx, Val::Int(40)).unwrap();
        for f in ["dlg_setflag", "dlg_resetflag", "dlg_isflagset"] {
            assert_eq!(call(&reg, ctx, f, &[fmt(&reg, "$var(f)")]), -1, "{f}");
        }
    });
    let d = confirmed(&dlg, "", "");
    with_dlg(Some(&d), |ctx| {
        assert_eq!(call(&reg, ctx, "dlg_setflag", &[Arg::Int(0)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_setflag", &[Arg::Int(5)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_resetflag", &[Arg::Int(0)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_isflagset", &[Arg::Int(5)]), 1);
        assert_eq!(call(&reg, ctx, "dlg_isflagset", &[Arg::Int(0)]), -1);
    });
    assert_eq!(lock(&d).sflags, 1 << 5);
}

#[test]
fn dlg_refer_sends_refer_to_one_side_as_the_other() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let to = [s("callee"), s("sip:carol@c.example")];
    let d = confirmed(&dlg, "", "");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_refer", &to)), -1, "tm not started");
    let wire = start(&reg, &dlg);
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_refer", &to)), -1, "no dialog");
    let early = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    assert_eq!(with_dlg(Some(&early), |ctx| call(&reg, ctx, "dlg_refer", &to)), -1, "not confirmed");
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_refer", &to)), 1);
    let r = &wire.requests("REFER")[0].1;
    assert!(r.starts_with("REFER sip:bob@203.0.113.2 SIP/2.0\r\n"), "{r}");
    assert_eq!(hdr(r, "Refer-To").as_deref(), Some("<sip:carol@c.example>"));
    assert_eq!(hdr(r, "Referred-By").as_deref(), Some("<sip:controller@ferrosip.invalid>"));
    assert_eq!(hdr(r, "Contact").as_deref(), Some("<sip:alice@198.51.100.1>"), "the caller gets the NOTIFYs");
    assert_eq!(hdr(r, "CSeq").as_deref(), Some("12 REFER"), "11 went to the REFER that could not be sent");
    assert_eq!(lock(&d).caller.cseq, 12);
    // To the caller, whose peer has no Contact: none is added.
    lock(&d).callee.contact.clear();
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_refer", &[s("caller"), s("<sip:dave@d.example>")])), 1);
    let r = &wire.requests("REFER")[1].1;
    assert!(r.starts_with("REFER sip:alice@198.51.100.1 SIP/2.0\r\n") && hdr(r, "Contact").is_none(), "{r}");
    assert_eq!((hdr(r, "Refer-To").as_deref(), hdr(r, "CSeq").as_deref()), (Some("<sip:dave@d.example>"), Some("2 REFER")));
    assert_eq!(lock(&d).callee.cseq, 2);
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_refer", &to)), -1, "the callee has no Contact: nowhere to send it");
    lock(&d).caller.contact.clear();
    assert_eq!(with_dlg(Some(&d), |ctx| call(&reg, ctx, "dlg_refer", &[s("caller"), s("x")])), -1);
}

#[test]
fn dlg_bridge_calls_answers_refers_and_hangs_up() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let args = [s("<sip:alice@198.51.100.1>"), s("sip:bob@b.example"), s("")];
    let e = dlg.bridge("sip:alice@198.51.100.1", "sip:bob@b.example", "", None).unwrap_err();
    assert_eq!(e, "not started");
    let wire = start(&reg, &dlg);
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_bridge", &[s("sip:a@x"), s("sip:b@x"), s("not a uri")])), -1, "bad proxy");
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_bridge", &args)), 1);
    let tm = reg.api::<Tm>().unwrap();
    let inv = wire.requests("INVITE")[0].1.clone();
    assert!(inv.starts_with("INVITE sip:alice@198.51.100.1 SIP/2.0\r\n"), "{inv}");
    assert_eq!(hdr(&inv, "Contact").as_deref(), Some("<sip:controller@192.0.2.10:5060>"), "our address");
    assert!(hdr(&inv, "From").unwrap().starts_with("<sip:controller@ferrosip.invalid>;tag="));
    assert!(inv.ends_with(HOLD_SDP), "on hold");
    answer(&tm, &inv, "200 OK", "Contact: <sip:alice@198.51.100.1:5070>\n");
    let ack = &wire.requests("ACK")[0].1;
    assert!(ack.starts_with("ACK sip:alice@198.51.100.1:5070 SIP/2.0\r\n") && hdr(ack, "CSeq").as_deref() == Some("1 ACK"), "{ack}");
    let refer = wire.requests("REFER")[0].1.clone();
    assert_eq!((hdr(&refer, "Refer-To").as_deref(), hdr(&refer, "CSeq").as_deref()), (Some("<sip:bob@b.example>"), Some("2 REFER")));
    assert!(wire.requests("BYE").is_empty(), "not before the REFER is answered");
    answer(&tm, &refer, "603 Declined", "");
    let byes = wire.requests("BYE");
    assert_eq!(byes.len(), 1, "our leg is hung up even when the REFER fails");
    assert_eq!(hdr(&byes[0].1, "CSeq").as_deref(), Some("3 BYE"));
    // The callee refuses; or answers without a Contact: nothing more.
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_bridge", &[s("sip:x@198.51.100.2"), s("sip:y@b.example"), s(""), s("v=0\r\n")])), 1);
    let inv = wire.requests("INVITE").pop().unwrap().1;
    assert!(inv.starts_with("INVITE sip:x@198.51.100.2 ") && inv.ends_with("\r\n\r\nv=0\r\n"), "the given SDP: {inv}");
    answer(&tm, &inv, "486 Busy Here", "");
    assert_eq!(wire.requests("REFER").len(), 1);
    assert!(rpc(&reg, "dlg.bridge_dlg", json!(["sip:z@198.51.100.3", "sip:y@b.example", "."])).is_ok());
    let inv = wire.requests("INVITE").pop().unwrap().1;
    assert!(inv.starts_with("INVITE sip:z@198.51.100.3 "), "{inv}");
    let acks = wire.requests("ACK").len();
    answer(&tm, &inv, "200 OK", "");
    assert_eq!((wire.requests("ACK").len(), wire.requests("REFER").len()), (acks, 1), "a 2xx without Contact: no dialog");
    // bridge_contact and an outbound proxy.
    dlg.set_param("bridge_contact", &s("sip:me@192.0.2.10:5099")).unwrap();
    assert_eq!(with_dlg(None, |ctx| call(&reg, ctx, "dlg_bridge", &[s("sip:w@w.example"), s("sip:y@b.example"), s("sip:192.0.2.77")])), 1);
    let (dst, inv) = wire.requests("INVITE").pop().unwrap();
    assert_eq!((dst, hdr(&inv, "Contact").as_deref()), (src("192.0.2.77:5060"), Some("<sip:me@192.0.2.10:5099>")));
    assert!(rpc(&reg, "dlg.bridge_dlg", json!(["sip:w@w.example", "sip:y@b.example", "bad proxy"])).unwrap_err().contains("bad outbound proxy"));
}

#[test]
fn dlg_bridge_sends_one_bye_when_the_refer_cannot_be_sent() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let wire = start(&reg, &dlg);
    let tm = reg.api::<Tm>().unwrap();
    dlg.bridge("sip:alice@198.51.100.1", "sip:bob@b.example", "", None).unwrap();
    let inv = wire.requests("INVITE")[0].1.clone();
    wire.down.store(true, Ordering::Relaxed);
    answer(&tm, &inv, "200 OK", "Contact: <sip:alice@198.51.100.1>\n");
    assert_eq!((wire.requests("ACK").len(), wire.requests("REFER").len()), (1, 1), "tried");
    assert_eq!(wire.requests("BYE").len(), 1, "{:?}", wire.requests("BYE"));
}

#[test]
fn dialog_keepalives_probe_both_sides_and_end_the_call_on_481() {
    let dlg = Arc::new(Dialog::default());
    dlg.set_param("ka_interval", &Arg::Int(30)).unwrap();
    let reg = registry(&dlg);
    let (_, ends) = watch(&dlg);
    let d = confirmed(&dlg, "", "");
    dlg.tick();
    // No tm running yet: the OPTIONS can't go out (logged).
    lock(&d).ka_src = true;
    lock(&d).ka_dst = true;
    dlg.tick();
    assert_eq!(state(&d), State::Confirmed);
    let wire = start(&reg, &dlg);
    lock(&d).next_ka = 0;
    dlg.tick();
    let opts = wire.requests("OPTIONS");
    assert_eq!(opts.len(), 2, "{opts:?}");
    // The probes that could not go out used CSeq 11 and 2.
    assert!(opts[0].1.starts_with("OPTIONS sip:bob@203.0.113.2 ") && hdr(&opts[0].1, "CSeq").as_deref() == Some("12 OPTIONS"));
    assert!(opts[1].1.starts_with("OPTIONS sip:alice@198.51.100.1 ") && hdr(&opts[1].1, "CSeq").as_deref() == Some("3 OPTIONS"));
    assert!(lock(&d).next_ka >= unix_secs() + 29, "next probe in ka_interval");
    dlg.tick();
    assert_eq!(wire.requests("OPTIONS").len(), 2, "not due yet");
    let tm = reg.api::<Tm>().unwrap();
    answer(&tm, &opts[0].1, "200 OK", "");
    assert_eq!(state(&d), State::Confirmed);
    answer(&tm, &opts[1].1, "481 Call/Transaction Does Not Exist", "");
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "keepalive"));
    assert_eq!(wire.requests("BYE").len(), 2, "both sides");
    assert_eq!(lock(&ends).len(), 1);
    // Only the callee probed, on an unconfirmed dialog: never.
    let early = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    lock(&early).ka_dst = true;
    lock(&early).init_ts = unix_secs();
    dlg.tick();
    assert_eq!(wire.requests("OPTIONS").len(), 2);
    // Without tm: nothing.
    let bare = Arc::new(Dialog::default());
    let x = confirmed(&bare, "", "");
    bare.keepalive(&x);
    assert_eq!(lock(&x).caller.cseq, 10);
}

#[test]
fn keepalives_to_a_websocket_party_use_its_connection_and_a_closed_one_ends_the_call() {
    let dlg = Arc::new(Dialog::default());
    dlg.set_param("ka_interval", &Arg::Int(10)).unwrap();
    let reg = registry(&dlg);
    let (_, ends) = watch(&dlg);
    let wire = start(&reg, &dlg);
    let tm = reg.api::<Tm>().unwrap();
    // A browser called over WebSocket connection 7; the callee is on UDP.
    let ws = Dest { conn: Some(7), ..Dest::new(Proto::Ws, "127.0.0.1:58224".parse().unwrap()) };
    let d = confirmed(&dlg, "", "");
    lock(&d).caller.src = Some(ws);
    lock(&d).ka_src = true;
    lock(&d).next_ka = 0;
    dlg.tick();
    let (dst, opt) = wire.requests("OPTIONS").pop().unwrap();
    assert_eq!((dst, dst.no_connect), (ws, true), "over connection 7, never a new one");
    answer(&tm, &opt, "200 OK", "");
    assert_eq!(state(&d), State::Confirmed, "a live client keeps the call up");
    // The tab is closed: its connection is gone, the next probe can't go out.
    wire.ws_closed.store(true, Ordering::Relaxed);
    lock(&d).next_ka = 0;
    dlg.tick();
    assert_eq!(wire.requests("OPTIONS").len(), 2);
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "keepalive"), "a send failure is a failed probe");
    assert_eq!(lock(&ends).len(), 1);
    let byes = wire.requests("BYE");
    assert_eq!(byes.len(), 2, "BYE to both sides: {byes:?}");
    assert!(byes.iter().any(|(d, m)| d.proto == Proto::Udp && m.starts_with("BYE sip:bob@203.0.113.2 ")), "the callee's reaches it");
    assert!(byes.iter().any(|(d, _)| *d == ws && d.no_connect), "the browser's is tried on its connection only");
    // UDP/TCP/TLS legs: unchanged (a TCP leg may still be dialled).
    let tcp = Dest::new(Proto::Tcp, "198.51.100.1:5060".parse().unwrap());
    let d2 = confirmed(&dlg, "", "");
    lock(&d2).caller.src = Some(tcp);
    let r = dlg.uac_for(&lock(&d2), false, "OPTIONS").unwrap();
    assert_eq!(r.dst.map(|d| (d, d.no_connect)), Some((tcp, false)));
}

#[test]
fn dialog_timer_skips_ended_dialogs_still_listed() {
    let dlg = Arc::new(Dialog::default());
    let (_, ends) = watch(&dlg);
    let d = confirmed(&dlg, "", "");
    {
        let mut g = lock(&d);
        g.state = State::Deleted;
        g.timeout_at = 0;
    }
    dlg.tick();
    assert!(lock(&ends).is_empty() && lock(&d).end_reason.is_empty(), "not ended twice");
    assert_eq!(dlg.count.load(Ordering::Relaxed), 1);
}

#[test]
fn dialog_end_and_remove_happen_once() {
    let dlg = Dialog::default();
    let (states, ends) = watch(&dlg);
    let d = confirmed(&dlg, "", "");
    dlg.end(&d, None, false, "admin");
    dlg.end(&d, None, false, "timeout");
    dlg.remove(&d);
    assert_eq!((lock(&d).end_reason, dlg.count.load(Ordering::Relaxed), lock(&ends).len()), ("admin", 0, 1));
    assert_eq!(lock(&states).iter().filter(|s| **s == "terminated").count(), 1);
    dlg.fail(&d, None);
    assert_eq!(lock(&d).end_reason, "admin", "a failure after the end changes nothing");
}

#[test]
fn dialog_did_cookie_only_counts_on_our_own_route_entry() {
    let dlg = Dialog::default();
    let _ = dlg.net.set(Arc::new(Us));
    dlg.match_mode.store(0, Ordering::Relaxed);
    let d = confirmed(&dlg, "", "");
    let did = {
        let g = lock(&d);
        did_value(g.h_entry, g.h_id)
    };
    let matched = |route: &str| {
        with_ctx(&in_dialog("INFO", 12, true, &format!("Route: {route}\n")), src(CALLER), |ctx| {
            dlg.on_request(ctx);
            ctx.ext::<Current>().is_some()
        })
    };
    assert!(matched(&format!("<sip:192.0.2.10;lr;did={did}>")));
    assert!(!matched(&format!("<sip:10.9.9.9;lr;did={did}>")), "someone else's cookie");
    assert!(matched(&format!("<sip:10.9.9.9;lr;did=0.0>, <sip:192.0.2.10;lr;did={did}>")), "ours further down");
}

#[test]
fn dialog_is_not_found_for_a_rebuilt_non_invite() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    confirmed(&dlg, "", "");
    let rc = with_ctx(&in_dialog("BYE", 11, true, ""), src(CALLER), |ctx| {
        ctx.ext.push(Box::new(sip_core::module::FakedMsg));
        call(&reg, ctx, "is_known_dlg", &[])
    });
    assert_eq!(rc, -1);
}

#[test]
fn dialog_variables() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let d = confirmed(&dlg, "Record-Route: <sip:10.0.0.1;lr>\n", "Record-Route: <sip:10.0.0.3;lr>, <sip:10.0.0.1;lr>\n");
    {
        let mut g = lock(&d);
        (g.sflags, g.timeout_route, g.callee.cseq, g.start_ts) = (6, Some("tr".into()), 4, unix_secs() - 5);
    }
    let (e, id, start, timeout) = {
        let g = lock(&d);
        (i64::from(g.h_entry), i64::from(g.h_id), int_of(g.start_ts), int_of(g.timeout_at))
    };
    let cases: Vec<(&str, Val)> = vec![
        ("h_id", Val::Int(id)),
        ("h_entry", Val::Int(e)),
        ("state", Val::Int(3)),
        ("callid", Val::str("c1")),
        ("from_uri", Val::str("sip:alice@a.example")),
        ("from_tag", Val::str("ft")),
        ("to_uri", Val::str("sip:bob@b.example")),
        ("to_tag", Val::str("tt")),
        ("start_ts", Val::Int(start)),
        ("timeout", Val::Int(timeout)),
        ("lifetime", Val::Int(43200)),
        ("sflags", Val::Int(6)),
        ("from_contact", Val::str("sip:alice@198.51.100.1")),
        ("to_contact", Val::str("sip:bob@203.0.113.2")),
        ("from_cseq", Val::Int(10)),
        ("to_cseq", Val::Int(4)),
        ("from_rs", Val::str("<sip:10.0.0.1;lr>")),
        ("to_rs", Val::str("<sip:10.0.0.1;lr>,<sip:10.0.0.3;lr>")),
        ("toroute_name", Val::str("tr")),
        ("end_reason", Val::Null),
        ("bogus", Val::Null),
    ];
    with_dlg(Some(&d), |ctx| {
        for (name, want) in &cases {
            assert_eq!(pv(&reg, &format!("$dlg({name})")).get(ctx), *want, "$dlg({name})");
        }
        let Val::Int(dur) = pv(&reg, "$dlg(duration)").get(ctx) else { panic!("duration") };
        assert!((5..=7).contains(&dur), "running: until now ({dur})");
    });
    with_dlg(None, |ctx| assert_eq!(pv(&reg, "$dlg(callid)").get(ctx), Val::Null, "no dialog"));
    lock(&d).timeout_route = None;
    with_dlg(Some(&d), |ctx| assert_eq!(pv(&reg, "$dlg(toroute_name)").get(ctx), Val::Null));
    dlg.end(&d, None, false, "admin");
    {
        let mut g = lock(&d);
        g.end_ts = g.start_ts + 42;
    }
    with_dlg(Some(&d), |ctx| {
        assert_eq!(pv(&reg, "$dlg(end_reason)").get(ctx), Val::str("admin"));
        assert_eq!(pv(&reg, "$dlg(duration)").get(ctx), Val::Int(42), "ended: until the end");
    });
    // $dlg_var: set, read, removed by $null.
    let d = confirmed(&dlg, "", "");
    let var = pv(&reg, "$dlg_var(k)");
    with_dlg(Some(&d), |ctx| {
        var.set(ctx, Val::str("v")).unwrap();
        assert_eq!(var.get(ctx), Val::str("v"));
        var.set(ctx, Val::Null).unwrap();
        assert_eq!(var.get(ctx), Val::Null);
    });
    assert!(lock(&d).vars.is_empty());
    with_dlg(None, |ctx| assert!(var.set(ctx, Val::str("v")).is_err(), "no dialog"));
}

#[test]
fn dialog_context_variable() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let get = |ctx: &mut Ctx<'_, '_>, n: &str| pv(&reg, &format!("$dlg_ctx({n})")).get(ctx);
    let set = |ctx: &mut Ctx<'_, '_>, n: &str, v: Val| pv(&reg, &format!("$dlg_ctx({n})")).set(ctx, v);
    with_dlg(None, |ctx| {
        for (n, want) in [("on", 0), ("flags", 0), ("timeout", 0), ("timeout_bye", 0), ("set", 0), ("dir", 0)] {
            assert_eq!(get(ctx, n), Val::Int(want), "{n}");
        }
        assert_eq!((get(ctx, "timeout_route"), get(ctx, "bogus")), (Val::Null, Val::Null));
        set(ctx, "on", Val::str("1")).unwrap();
        set(ctx, "flags", Val::Int(-1)).unwrap();
        assert_eq!(ctx.ext::<DlgCtx>().unwrap().flags, u32::MAX, "-1: all 32 bits");
        set(ctx, "flags", Val::Int(5)).unwrap();
        assert!(set(ctx, "flags", Val::Int(1 << 33)).unwrap_err().contains("not 32 flag bits"));
        set(ctx, "timeout", Val::Int(0)).unwrap();
        set(ctx, "timeout_bye", Val::Int(1)).unwrap();
        set(ctx, "timeout_route", Val::str("tr")).unwrap();
        assert!(set(ctx, "on", Val::str("yes")).unwrap_err().contains("needs a number"));
        assert!(set(ctx, "set", Val::Int(1)).unwrap_err().contains("read-only or unknown"));
        for (n, want) in
            [("on", Val::Int(1)), ("flags", Val::Int(5)), ("timeout", Val::Int(1)), ("timeout_bye", Val::Int(1)), ("timeout_route", Val::str("tr"))]
        {
            assert_eq!(get(ctx, n), want, "{n}");
        }
        set(ctx, "timeout_route", Val::Null).unwrap();
        assert_eq!(get(ctx, "timeout_route"), Val::Null);
    });
    // With a dialog: applied to it too; the direction of the message.
    let d = confirmed(&dlg, "", "");
    with_dlg(Some(&d), |ctx| {
        assert_eq!((get(ctx, "set"), get(ctx, "dir")), (Val::Int(1), Val::Int(1)), "from the caller");
        set(ctx, "timeout", Val::Int(99)).unwrap();
        set(ctx, "timeout_bye", Val::Int(1)).unwrap();
        set(ctx, "timeout_route", Val::str("")).unwrap();
    });
    {
        let g = lock(&d);
        assert_eq!((g.lifetime, g.timeout_bye, g.timeout_route.as_deref()), (99, true, None), "an empty name: none");
    }
    with_dlg(Some(&d), |ctx| set(ctx, "timeout_route", Val::str("tr2")).unwrap());
    assert_eq!(lock(&d).timeout_route.as_deref(), Some("tr2"));
    let dir = |msg: &str, from: &str| {
        with_ctx(msg, src(from), |ctx| {
            ctx.ext.push(Box::new(Current(d.clone())));
            get(ctx, "dir")
        })
    };
    assert_eq!(dir(&in_dialog("INFO", 5, false, ""), CALLEE), Val::Int(2), "a request from the callee");
    let ok = String::from_utf8(reply("200 OK", "tt", "")).unwrap();
    assert_eq!(dir(&ok, CALLEE), Val::Int(2), "a reply to the caller's request");
    let ok_up = ok.replace("From: \"Alice\" <sip:alice@a.example>;tag=ft", "From: <sip:bob@b.example>;tag=tt");
    assert_eq!(dir(&ok_up, CALLER), Val::Int(1), "a reply to the callee's request");
    let broken = in_dialog("INFO", 5, false, "").replace(";tag=tt", "");
    assert_eq!(dir(&broken, CALLEE), Val::Int(0), "no From tag");
}

#[test]
fn dialog_rpc_commands() {
    let dlg = Arc::new(Dialog::default());
    dlg.set_param("profiles_with_value", &s("caller")).unwrap();
    let reg = registry(&dlg);
    let early = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    let d = confirmed(&dlg, "", "");
    dlg.join_profile(&mut lock(&d), "caller", Some("alice".into()));
    dlg.join_profile(&mut lock(&early), "caller", Some("bob".into()));
    assert_eq!(rpc(&reg, "dlg.stats_active", json!([])), Ok(json!({"starting": 1, "connecting": 0, "answering": 1, "ongoing": 0, "all": 2})));
    let ids = |p: Value| rpc(&reg, "dlg.profile_list", p).unwrap().as_array().unwrap().iter().map(|j| j["call-id"].clone()).collect::<Vec<_>>();
    assert_eq!(ids(json!(["caller", "alice"])), [json!("c1")]);
    assert_eq!(ids(json!(["caller"])).len(), 2);
    assert!(ids(json!(["calls"])).is_empty());
    assert!(rpc(&reg, "dlg.profile_list", json!([])).is_err());
    assert_eq!(rpc(&reg, "dlg.profile_get_size", json!(["caller", "bob"])), Ok(json!(1)));
    // Not confirmed yet: refused.
    let early_id = lock(&early).h_id;
    assert_eq!(rpc(&reg, "dlg.terminate_dlg", json!(["c2", "ft", ""])), Err("dialog not confirmed".into()));
    assert_eq!(rpc(&reg, "dlg.end_dlg", json!([0, early_id])), Err("dialog not confirmed".into()));
    assert_eq!(rpc(&reg, "dlg.is_alive", json!([0, early_id])), Err("dialog not confirmed".into()));
    assert_eq!(rpc(&reg, "dlg.end_dlg", json!([0, -1])), Err("dialog not found".into()));
    let id = lock(&d).h_id;
    assert_eq!(rpc(&reg, "dlg.is_alive", json!([0, id])), Ok(json!(0)));
    // dlg.set_state: every state, defaults to 5.
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft"])), Err("Need the callid, from tag,to tag and state".into()));
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft", "", 9])), Err("Invalid state value".into()));
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft", "", "x"])).unwrap_err(), "expected an integer, got \"x\"");
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c9", "ft", "", 2])), Err("Dialog not found".into()));
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft", "", 2])), Ok(json!("Done")));
    assert_eq!(state(&early), State::Early);
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft", "", 4])), Ok(json!("Done")));
    assert_eq!(state(&early), State::ConfirmedAck);
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft", "", 1])), Ok(json!("Done")));
    assert_eq!(state(&early), State::Unconfirmed);
    assert_eq!(rpc(&reg, "dlg.set_state", json!(["c2", "ft", ""])), Ok(json!("Done")));
    assert_eq!(state(&early), State::Deleted);
    assert_eq!(rpc(&reg, "dlg.stats_active", json!([])).unwrap()["all"], 1);
    assert_eq!(rpc(&reg, "dlg.terminate_dlg", json!(["c1", "ft", "tt"])), Ok(json!(0)));
    assert_eq!(state(&d), State::Deleted);
    assert_eq!(rpc(&reg, "dlg.terminate_dlg", json!(["c1", "ft", "tt"])), Err("dialog not found".into()));
}

#[test]
fn dialog_changes_are_published_as_events() {
    use sip_core::events::{Event, subscribe, topic};
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    // Other tests use Call-ID c1: this one is evt.
    let _sub = subscribe(
        topic::DIALOG,
        Arc::new(move |e| {
            if let Event::Dialog(d) = e
                && d.call_id == "evt"
            {
                lock(&g).push(d.clone());
            }
        }),
    );
    let evt = |s: &str| s.replace("Call-ID: c1", "Call-ID: evt");
    let dlg = Dialog::default();
    manage(&dlg, &evt(&invite(""))).1.unwrap();
    dlg.on_reply_out(evt(&String::from_utf8(reply("200 OK", "tt", "Contact: <sip:bob@203.0.113.2>\n")).unwrap()).as_bytes());
    with_ctx(&evt(&in_dialog("BYE", 1, false, "")), src(CALLEE), |ctx| dlg.on_request(ctx));
    let got = lock(&got).clone();
    let states: Vec<_> = got.iter().map(|d| (d.state, d.end_reason)).collect();
    assert_eq!(states, [("trying", ""), ("confirmed", ""), ("terminated", "callee_bye")]);
    let end = got.last().unwrap();
    assert_eq!((end.from_tag.as_str(), end.to_tag.as_str(), end.from_uri.as_str()), ("ft", "tt", "sip:alice@a.example"));
    assert!(end.start_unix > 0 && end.duration_secs < 5, "{end:?}");
}

#[test]
fn rpc_end_callid_and_refer_act_on_the_confirmed_call() {
    let dlg = Arc::new(Dialog::default());
    let reg = registry(&dlg);
    let wire = start(&reg, &dlg);
    let rpc = |m: &str, p: Value| reg.rpc.call(&json!({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}));
    let err = |r: &Value| r["error"]["message"].as_str().unwrap_or_default().to_string();
    // Nothing yet, or only an early dialog.
    let early = manage(&dlg, &invite("").replace("c1", "c2")).1.unwrap();
    assert_eq!(err(&rpc("dlg.end_callid", json!(["c2"]))), "no confirmed dialog with this Call-ID");
    assert_eq!(err(&rpc("dlg.refer", json!(["c2", "caller", "sip:x@y"]))), "no confirmed dialog with this Call-ID");
    assert_eq!(state(&early), State::Unconfirmed, "untouched");
    let d = confirmed(&dlg, "", "");
    assert_eq!(err(&rpc("dlg.refer", json!(["c1", "both", "sip:x@y"]))), "\"both\" is not caller|callee");
    assert_eq!(err(&rpc("dlg.refer", json!(["c1", "callee", " "]))), "an empty transfer target");
    assert_eq!(rpc("dlg.refer", json!(["c1", "callee", "sip:carol@c.example"]))["result"], json!(0));
    let r = &wire.requests("REFER")[0].1;
    assert!(r.starts_with("REFER sip:bob@203.0.113.2 SIP/2.0\r\n"), "{r}");
    assert_eq!(hdr(r, "Refer-To").as_deref(), Some("<sip:carol@c.example>"));
    assert_eq!(rpc("dlg.end_callid", json!(["c1"]))["result"], json!(0));
    assert_eq!(wire.requests("BYE").len(), 2, "both sides");
    assert_eq!((state(&d), lock(&d).end_reason), (State::Deleted, "admin"));
    assert_eq!(err(&rpc("dlg.end_callid", json!(["c1"]))), "no confirmed dialog with this Call-ID", "already ended");
}
