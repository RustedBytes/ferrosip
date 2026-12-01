//! `ferrosip.v1.Calls`: list, hang up, transfer and originate calls. Each
//! method is a typed front for a dialog module command (`dlg.list`,
//! `dlg.dlg_list`, `dlg.end_callid`, `dlg.refer`, `dlg.bridge_dlg`), so
//! `ferroctl` can do the same.

use crate::control::{outcome, run};
use crate::pb;
use sip_core::rpc::RpcTable;
use sip_core::serde_json::{Value, json};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub struct CallsSvc {
    pub rpc: Arc<RpcTable>,
}

/// A dialog command's result; the dialog module not being loaded and "no
/// such call" get their own codes.
async fn dlg(rpc: &Arc<RpcTable>, method: &str, params: Value) -> Result<Value, Status> {
    let resp = run(rpc, method, params).await?;
    match outcome(&resp) {
        Ok(_) => Ok(resp.get("result").cloned().unwrap_or(Value::Null)),
        Err(e) if e.code() == tonic::Code::NotFound => Err(Status::failed_precondition("calls need the dialog module ([modules.dialog])")),
        Err(e) if e.message().starts_with("no confirmed dialog") => Err(Status::not_found(e.message())),
        Err(e) => Err(e),
    }
}

/// A SIP or SIPS URI (what a transfer target or a party must be).
fn sip_uri(what: &str, v: &str) -> Result<String, Status> {
    let v = v.trim().trim_start_matches('<').trim_end_matches('>');
    let lower = v.to_ascii_lowercase();
    if !(lower.starts_with("sip:") || lower.starts_with("sips:")) || v.len() < 5 || v.contains(['\r', '\n', '<', '>', ' ']) {
        return Err(Status::invalid_argument(format!("{what}: a SIP URI, like sip:alice@example.com")));
    }
    Ok(v.to_string())
}

fn state_name(n: u64) -> &'static str {
    match n {
        1 => "trying",
        2 => "early",
        3 | 4 => "confirmed",
        _ => "terminated",
    }
}

/// A `dlg.list` entry as a `Call`.
pub fn call_of(v: &Value, now: u64) -> pb::Call {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let start = n("start_ts");
    let state = state_name(n("state"));
    pb::Call {
        call_id: s("call-id"),
        from_uri: s("from_uri"),
        to_uri: s("to_uri"),
        from_tag: s("from_tag"),
        to_tag: s("to_tag"),
        state: state.into(),
        start_unix: start,
        duration_secs: if state == "confirmed" && start > 0 { now.saturating_sub(start) } else { 0 },
        caller_contact: s("caller_contact"),
        callee_contact: s("callee_contact"),
        h_entry: n("h_entry"),
        h_id: n("h_id"),
    }
}

#[tonic::async_trait]
impl pb::calls_server::Calls for CallsSvc {
    async fn list(&self, req: Request<pb::ListCallsRequest>) -> Result<Response<pb::ListCallsResponse>, Status> {
        let cid = req.into_inner().call_id;
        let v = if cid.is_empty() { dlg(&self.rpc, "dlg.list", json!([])).await? } else { dlg(&self.rpc, "dlg.dlg_list", json!([cid])).await? };
        let now = sip_core::time::unix_secs();
        let calls = v.as_array().map_or_else(Vec::new, |a| a.iter().map(|d| call_of(d, now)).filter(|c| c.state != "terminated").collect());
        Ok(Response::new(pb::ListCallsResponse { calls }))
    }

    async fn hangup(&self, req: Request<pb::HangupRequest>) -> Result<Response<pb::HangupResponse>, Status> {
        crate::auth::need_admin(&req)?;
        let cid = req.into_inner().call_id;
        if cid.is_empty() {
            return Err(Status::invalid_argument("call_id is empty"));
        }
        dlg(&self.rpc, "dlg.end_callid", json!([cid])).await?;
        Ok(Response::new(pb::HangupResponse {}))
    }

    async fn transfer(&self, req: Request<pb::TransferRequest>) -> Result<Response<pb::TransferResponse>, Status> {
        crate::auth::need_admin(&req)?;
        let r = req.into_inner();
        if r.call_id.is_empty() {
            return Err(Status::invalid_argument("call_id is empty"));
        }
        let party = match pb::Party::try_from(r.party) {
            Ok(pb::Party::Caller) => "caller",
            Ok(pb::Party::Callee) => "callee",
            Ok(pb::Party::Unspecified) | Err(_) => return Err(Status::invalid_argument("party: PARTY_CALLER or PARTY_CALLEE")),
        };
        let target = sip_uri("target", &r.target)?;
        dlg(&self.rpc, "dlg.refer", json!([r.call_id, party, target])).await?;
        Ok(Response::new(pb::TransferResponse {}))
    }

    async fn originate(&self, req: Request<pb::OriginateRequest>) -> Result<Response<pb::OriginateResponse>, Status> {
        crate::auth::need_admin(&req)?;
        if sip_core::shutdown::draining() {
            return Err(Status::unavailable("shutting down: no new calls"));
        }
        let r = req.into_inner();
        let (from, to) = (sip_uri("from", &r.from)?, sip_uri("to", &r.to)?);
        let proxy = if r.outbound_proxy.trim().is_empty() { String::new() } else { sip_uri("outbound_proxy", &r.outbound_proxy)? };
        dlg(&self.rpc, "dlg.bridge_dlg", json!([from, to, proxy])).await?;
        Ok(Response::new(pb::OriginateResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::calls_server::Calls;

    fn svc(with_dialog: bool) -> CallsSvc {
        let t = RpcTable::default();
        if with_dialog {
            t.add("dlg.list", "", |_| {
                Ok(json!([
                    {"h_entry": 3, "h_id": 7, "call-id": "c1", "from_uri": "sip:a@x", "from_tag": "ft", "to_uri": "sip:b@x", "to_tag": "tt",
                     "state": 4, "start_ts": 1000, "caller_contact": "sip:a@1.2.3.4", "callee_contact": "sip:b@5.6.7.8"},
                    {"h_entry": 1, "h_id": 2, "call-id": "c2", "state": 1, "start_ts": 0},
                    {"h_entry": 1, "h_id": 3, "call-id": "c3", "state": 5, "start_ts": 900}
                ]))
            });
            t.add("dlg.dlg_list", "", |p| Ok(json!([{"call-id": p[0], "state": 2}])));
            t.add("dlg.end_callid", "", |p| if p[0] == "c1" { Ok(json!(0)) } else { Err("no confirmed dialog with this Call-ID".into()) });
            t.add("dlg.refer", "", |p| Ok(json!(p)));
            t.add("dlg.bridge_dlg", "", |p| if p[2] == "" { Ok(json!(0)) } else { Err("bad outbound proxy".into()) });
        }
        CallsSvc { rpc: Arc::new(t) }
    }

    #[tokio::test]
    async fn list_maps_dialogs_to_calls_without_ended_ones() {
        let calls = svc(true).list(Request::new(pb::ListCallsRequest::default())).await.unwrap().into_inner().calls;
        assert_eq!(calls.len(), 2, "c3 has ended");
        let c = &calls[0];
        assert_eq!((c.call_id.as_str(), c.state.as_str(), c.from_tag.as_str(), c.h_entry, c.h_id), ("c1", "confirmed", "ft", 3, 7));
        assert!(c.duration_secs > 0 && c.start_unix == 1000);
        assert_eq!((calls[1].state.as_str(), calls[1].duration_secs), ("trying", 0));
        let one = svc(true).list(Request::new(pb::ListCallsRequest { call_id: "zz".into() })).await.unwrap().into_inner().calls;
        assert_eq!((one.len(), one[0].call_id.as_str(), one[0].state.as_str()), (1, "zz", "early"));
    }

    #[tokio::test]
    async fn errors_are_typed() {
        fn code<T>(r: Result<Response<T>, Status>) -> tonic::Code {
            r.map(|_| ()).unwrap_err().code()
        }
        let s = svc(true);
        assert!(s.hangup(Request::new(pb::HangupRequest { call_id: "c1".into() })).await.is_ok());
        assert_eq!(code(s.hangup(Request::new(pb::HangupRequest { call_id: "nope".into() })).await), tonic::Code::NotFound);
        assert_eq!(code(s.hangup(Request::new(pb::HangupRequest::default())).await), tonic::Code::InvalidArgument);
        let t = |party: pb::Party, target: &str| pb::TransferRequest { call_id: "c1".into(), party: party.into(), target: target.into() };
        assert!(s.transfer(Request::new(t(pb::Party::Callee, "<sip:carol@c.example>"))).await.is_ok());
        assert_eq!(code(s.transfer(Request::new(t(pb::Party::Unspecified, "sip:carol@c"))).await), tonic::Code::InvalidArgument);
        for bad in ["", "carol", "tel:+1", "sip:a@b>\r\nX: y", "sip:a b@c"] {
            assert_eq!(code(s.transfer(Request::new(t(pb::Party::Caller, bad))).await), tonic::Code::InvalidArgument, "{bad:?}");
        }
        let o = |from: &str, proxy: &str| pb::OriginateRequest { from: from.into(), to: "sip:bob@b".into(), outbound_proxy: proxy.into() };
        assert!(s.originate(Request::new(o("sip:agent@a", ""))).await.is_ok());
        assert_eq!(code(s.originate(Request::new(o("agent", ""))).await), tonic::Code::InvalidArgument);
        assert_eq!(code(s.originate(Request::new(o("sip:agent@a", "sip:p"))).await), tonic::Code::FailedPrecondition);
        // No dialog module.
        let e = svc(false).list(Request::new(pb::ListCallsRequest::default())).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
        assert!(e.message().contains("dialog module"), "{}", e.message());
    }
}
