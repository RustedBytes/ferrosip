//! `await grpc.decide(context)`: ask your `ferrosip.v1.Router` service what
//! to do with the request. The transaction is suspended while the call is
//! in flight (the worker goes on with other messages) and the script
//! continues after the `await` with the decision in `$grpc(…)`:
//!
//! ```text
//! let d = await grpc.decide("inbound")
//! match d.action {
//!     "reject" => kamailio.call("sl_send_reply", d.code, d.reason)
//!     _ => relay(msg)
//! }
//! ```
//!
//! A decision's `request_uri`, `destination` and `add_headers` are applied
//! to the request before the script continues. When the router can't be
//! reached, answers with an error or takes longer than `router_timeout`,
//! `ok` is false, `error` says why and the request is unchanged.

use crate::pb;
use mod_txn::{Tm, TxnId};
use sip_core::pv::{PvSpec, Val};
use sip_core::sig::{AwaitTy, FieldTy};
use sip_core::{Continuation, Ctx};
use sip_parser::HdrFlags;
use std::time::{Duration, Instant};
use tonic::transport::Channel;

pub static DECISION: AwaitTy = AwaitTy {
    name: "RouteDecision",
    fields: &[
        ("ok", "$grpc(ok)", FieldTy::Bool),
        ("action", "$grpc(action)", FieldTy::Str),
        ("code", "$grpc(code)", FieldTy::Int),
        ("reason", "$grpc(reason)", FieldTy::Str),
        ("uri", "$grpc(uri)", FieldTy::Str),
        ("dst", "$grpc(dst)", FieldTy::Str),
        ("error", "$grpc(error)", FieldTy::Str),
        ("ms", "$grpc(ms)", FieldTy::Int),
    ],
};

/// The outcome the script reads through `$grpc(name)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    pub ok: bool,
    pub action: &'static str,
    pub code: u32,
    pub reason: String,
    pub uri: String,
    pub dst: String,
    pub headers: Vec<(String, String)>,
    pub error: String,
    pub ms: u64,
}

impl Decision {
    pub fn failed(error: impl Into<String>, ms: u64) -> Self {
        Self { error: error.into(), ms, ..Default::default() }
    }

    pub fn from_pb(d: pb::RouteDecision, ms: u64) -> Self {
        let action = match pb::route_decision::Action::try_from(d.action) {
            Ok(pb::route_decision::Action::Relay) => "relay",
            Ok(pb::route_decision::Action::Reject) => "reject",
            Ok(pb::route_decision::Action::Continue) | Err(_) => "continue",
        };
        Self {
            ok: true,
            action,
            code: d.code,
            reason: d.reason,
            uri: d.request_uri,
            dst: d.destination,
            headers: d.add_headers.into_iter().map(|h| (h.name, h.value)).collect(),
            error: String::new(),
            ms,
        }
    }
}

/// `$grpc(ok|action|code|reason|uri|dst|error|ms)`.
pub fn pv() -> PvSpec {
    PvSpec::ro(|c, p| {
        let Some(d) = c.ext::<Decision>() else { return Val::Null };
        match p.name.as_str() {
            "ok" => Val::Int(i64::from(d.ok)),
            "action" => Val::Str(d.action.into()),
            "code" => Val::Int(i64::from(d.code)),
            "reason" => Val::Str(d.reason.clone()),
            "uri" => Val::Str(d.uri.clone()),
            "dst" => Val::Str(d.dst.clone()),
            "error" => Val::Str(d.error.clone()),
            "ms" => Val::Int(i64::try_from(d.ms).unwrap_or(i64::MAX)),
            _ => Val::Null,
        }
    })
    .with_param()
}

/// The request as the router sees it.
pub fn request(ctx: &mut Ctx<'_, '_>, context: String) -> pb::RouteRequest {
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    // Headers come from the message as received (the parse may stop early
    // on a broken header: what was parsed is sent).
    #[allow(clippy::let_underscore_must_use, reason = "a header that doesn't parse ends the list; the rest is still useful")]
    let _ = ctx.msg.parse_headers(HdrFlags::EOH);
    let headers: Vec<pb::Header> = ctx.msg.headers.iter().map(|h| pb::Header { name: s(h.name), value: s(h.body) }).collect();
    let find = |name: &str, short: &str| {
        headers.iter().find(|h| h.name.eq_ignore_ascii_case(name) || h.name.eq_ignore_ascii_case(short)).map_or_else(String::new, |h| h.value.clone())
    };
    let uri_of = |v: String| s(sip_parser::uri::name_addr(v.as_bytes()).0);
    pb::RouteRequest {
        method: ctx.msg.method().map_or_else(String::new, |m| m.as_str().to_string()),
        request_uri: s(ctx.ruri()),
        from_uri: uri_of(find("from", "f")),
        to_uri: uri_of(find("to", "t")),
        call_id: find("call-id", "i"),
        source: ctx.src.to_string(),
        body: ctx.msg.body().unwrap_or_default().to_vec(),
        headers,
        context,
    }
}

/// Apply a decision to the resumed request: R-URI, next hop, headers.
pub fn apply(ctx: &mut Ctx<'_, '_>, d: &Decision) {
    if !d.ok {
        return;
    }
    if !d.uri.is_empty() {
        ctx.new_ruri = Some(d.uri.clone().into_bytes());
    }
    if !d.dst.is_empty() {
        match sip_core::pvcore::dest_from_uri(d.dst.as_bytes()) {
            Some(dst) => ctx.set_dst(Some(dst)),
            None => ctx.set_unresolved_dst(),
        }
    }
    if !d.headers.is_empty() && ctx.msg.parse_headers(HdrFlags::EOH).is_ok() {
        let at = ctx.msg.eoh_offset().unwrap_or(ctx.msg.buf.len());
        for (name, value) in &d.headers {
            // A name or value with a line break would inject headers.
            if name.is_empty() || [name, value].iter().any(|x| x.contains(['\r', '\n'])) {
                continue;
            }
            ctx.lumps.insert(at, format!("{name}: {value}\r\n"));
        }
    }
}

/// Call the router and resume the transaction with the answer.
pub async fn decide(client: pb::router_client::RouterClient<Channel>, req: pb::RouteRequest, timeout: Duration, tm: &Tm, id: &TxnId, cont: &Continuation) {
    let start = Instant::now();
    let mut client = client;
    let mut r = tonic::Request::new(req);
    r.set_timeout(timeout);
    let res = tokio::time::timeout(timeout, client.decide(r)).await;
    let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let d = match res {
        Ok(Ok(resp)) => Decision::from_pb(resp.into_inner(), ms),
        // tonic's deadline (grpc-timeout) and ours fire together: both are a timeout.
        Ok(Err(s)) if s.code() == tonic::Code::DeadlineExceeded || (s.code() == tonic::Code::Cancelled && s.message().contains("imeout")) => {
            Decision::failed("timeout", ms)
        }
        Ok(Err(s)) => Decision::failed(format!("{:?}: {}", s.code(), s.message()), ms),
        Err(_) => Decision::failed("timeout", ms),
    };
    tm.resume(id, move |runner, c| {
        apply(c, &d);
        c.ext.retain(|e| !e.is::<Decision>());
        c.ext.push(Box::new(d));
        runner.resume(cont, c);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bumpalo::Bump;
    use sip_core::{Dest, Lumps, Proto};
    use sip_parser::Msg;

    struct NoNet;
    impl sip_core::Outbound for NoNet {
        fn send(&self, _: &Dest, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn advertise(&self, _: Proto) -> Option<std::net::SocketAddr> {
            None
        }
    }

    const INVITE: &str = "INVITE sip:bob@b.example SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\r\n\
From: \"Alice\" <sip:alice@a.example>;tag=ft\r\nTo: <sip:bob@b.example>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n\
Content-Length: 3\r\n\r\nv=0";

    fn with_ctx<R>(f: impl FnOnce(&mut Ctx<'_, '_>) -> R) -> R {
        let arena = Bump::new();
        let mut m = Msg::parse(INVITE.as_bytes(), &arena).unwrap();
        let (mut lumps, mut out) = (Lumps::default(), Vec::new());
        let src = Dest::new(Proto::Udp, "192.0.2.1:5060".parse().unwrap());
        let mut ctx = Ctx::new(&mut m, &mut lumps, &mut out, &NoNet, None, src, 0);
        f(&mut ctx)
    }

    #[test]
    fn the_router_gets_the_request() {
        let r = with_ctx(|c| request(c, "inbound".into()));
        assert_eq!((r.method.as_str(), r.request_uri.as_str(), r.call_id.as_str()), ("INVITE", "sip:bob@b.example", "c1"));
        assert_eq!((r.from_uri.as_str(), r.to_uri.as_str()), ("sip:alice@a.example", "sip:bob@b.example"));
        assert_eq!((r.source.as_str(), r.context.as_str(), r.body.as_slice()), ("udp:192.0.2.1:5060", "inbound", &b"v=0"[..]));
        assert_eq!(r.headers.len(), 6);
        assert_eq!((r.headers[0].name.as_str(), r.headers[0].value.as_str()), ("Via", "SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1"));
    }

    #[test]
    fn a_decision_rewrites_the_request() {
        let d = Decision::from_pb(
            pb::RouteDecision {
                action: pb::route_decision::Action::Relay.into(),
                request_uri: "sip:bob@10.0.0.5".into(),
                destination: "sip:10.0.0.9:5080;transport=tcp".into(),
                add_headers: vec![
                    pb::Header { name: "X-Route".into(), value: "gw1".into() },
                    pb::Header { name: "X-Evil".into(), value: "a\r\nVia: x".into() },
                ],
                code: 0,
                reason: String::new(),
            },
            3,
        );
        assert_eq!(d.action, "relay");
        let (ruri, dst, out) = with_ctx(|c| {
            apply(c, &d);
            let mut out = Vec::new();
            c.lumps.apply(c.msg.buf, &mut out);
            (String::from_utf8_lossy(c.ruri()).into_owned(), c.dst.map(|d| d.to_string()), String::from_utf8(out).unwrap())
        });
        assert_eq!((ruri.as_str(), dst.as_deref()), ("sip:bob@10.0.0.5", Some("tcp:10.0.0.9:5080")));
        assert!(out.contains("X-Route: gw1\r\n\r\nv=0"), "{out}");
        assert!(!out.contains("X-Evil"), "a header with a line break is not added");
    }

    #[test]
    fn a_failed_call_changes_nothing() {
        let d = Decision::failed("timeout", 1000);
        let (ruri, dst) = with_ctx(|c| {
            apply(c, &d);
            (String::from_utf8_lossy(c.ruri()).into_owned(), c.dst)
        });
        assert_eq!((ruri.as_str(), dst), ("sip:bob@b.example", None));
        assert_eq!((d.ok, d.action, d.error.as_str()), (false, "", "timeout"));
    }
}
