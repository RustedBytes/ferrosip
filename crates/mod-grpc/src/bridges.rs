//! `ferrosip.v1.Bridges`: third-party call control. Each method is a typed
//! front for a `b2bua` module command (`b2bua.connect`, `b2bua.list`,
//! `b2bua.move`, `b2bua.hangup`), so `ferroctl` can do the same.

use crate::control::{outcome, run};
use crate::pb;
use sip_core::rpc::RpcTable;
use sip_core::serde_json::{Value, json};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub struct BridgesSvc {
    pub rpc: Arc<RpcTable>,
}

/// A b2bua command's result, with its failures given their codes.
async fn b2b(rpc: &Arc<RpcTable>, method: &str, params: Value) -> Result<Value, Status> {
    let resp = run(rpc, method, params).await?;
    match outcome(&resp) {
        Ok(_) => Ok(resp.get("result").cloned().unwrap_or(Value::Null)),
        Err(e) if e.code() == tonic::Code::NotFound => Err(Status::failed_precondition("bridges need the b2bua module ([modules.b2bua])")),
        Err(e) if e.message().starts_with("no bridge") => Err(Status::not_found(e.message())),
        Err(e) if e.message().contains(": a SIP URI") || e.message().contains("not a|b") => Err(Status::invalid_argument(e.message())),
        Err(e) if e.message().starts_with("shutting down") => Err(Status::unavailable(e.message())),
        Err(e) => Err(e),
    }
}

fn side(p: i32) -> Result<&'static str, Status> {
    match pb::Party::try_from(p) {
        Ok(pb::Party::Caller) => Ok("a"),
        Ok(pb::Party::Callee) => Ok("b"),
        Ok(pb::Party::Unspecified) | Err(_) => Err(Status::invalid_argument("party: PARTY_CALLER (a) or PARTY_CALLEE (b)")),
    }
}

/// A `b2bua.list` entry as a `Bridge`.
pub fn bridge_of(v: &Value) -> pb::Bridge {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let moving = v.get("moving").filter(|m| !m.is_null());
    let moving_party = match moving.and_then(|m| m.get("party")).and_then(Value::as_str) {
        Some("a") => pb::Party::Caller,
        Some("b") => pb::Party::Callee,
        _ => pb::Party::Unspecified,
    };
    pb::Bridge {
        id: n("id"),
        state: s("state"),
        a: s("a"),
        b: s("b"),
        a_call_id: s("a_call_id"),
        b_call_id: s("b_call_id"),
        created_unix: n("created_unix"),
        start_unix: n("start_unix"),
        duration_secs: n("duration_secs"),
        moving_party: moving_party.into(),
        moving_to: moving.and_then(|m| m.get("target")).and_then(Value::as_str).unwrap_or_default().to_string(),
    }
}

#[tonic::async_trait]
impl pb::bridges_server::Bridges for BridgesSvc {
    async fn create(&self, req: Request<pb::CreateBridgeRequest>) -> Result<Response<pb::CreateBridgeResponse>, Status> {
        crate::auth::need_admin(&req)?;
        let r = req.into_inner();
        let ring_ms = u64::from(r.ring_timeout_secs).saturating_mul(1000);
        let v = b2b(&self.rpc, "b2bua.connect", json!([r.a, r.b, r.outbound_proxy, ring_ms])).await?;
        Ok(Response::new(pb::CreateBridgeResponse { id: v.get("id").and_then(Value::as_u64).unwrap_or(0) }))
    }

    async fn list(&self, _req: Request<pb::ListBridgesRequest>) -> Result<Response<pb::ListBridgesResponse>, Status> {
        let v = b2b(&self.rpc, "b2bua.list", json!([])).await?;
        let bridges = v.as_array().map_or_else(Vec::new, |a| a.iter().map(bridge_of).collect());
        Ok(Response::new(pb::ListBridgesResponse { bridges }))
    }

    async fn r#move(&self, req: Request<pb::MoveRequest>) -> Result<Response<pb::MoveResponse>, Status> {
        crate::auth::need_admin(&req)?;
        let r = req.into_inner();
        b2b(&self.rpc, "b2bua.move", json!([r.id, side(r.party)?, r.target])).await?;
        Ok(Response::new(pb::MoveResponse {}))
    }

    async fn end(&self, req: Request<pb::EndRequest>) -> Result<Response<pb::EndResponse>, Status> {
        crate::auth::need_admin(&req)?;
        b2b(&self.rpc, "b2bua.hangup", json!([req.into_inner().id])).await?;
        Ok(Response::new(pb::EndResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::bridges_server::Bridges;

    fn code<T>(r: Result<Response<T>, Status>) -> tonic::Code {
        r.map(|_| ()).unwrap_err().code()
    }

    fn svc(with_b2bua: bool) -> BridgesSvc {
        let t = RpcTable::default();
        if with_b2bua {
            t.add("b2bua.connect", "", |p| if p[0] == "sip:a@x" { Ok(json!({"id": 7})) } else { Err("a: a SIP URI, like sip:alice@example.com".into()) });
            t.add("b2bua.list", "", |_| {
                Ok(json!([
                    {"id": 7, "state": "connected", "a": "sip:a@x", "b": "sip:b@x", "a_call_id": "ca", "b_call_id": "cb",
                     "moving": {"party": "b", "target": "sip:c@x"}, "created_unix": 5, "start_unix": 9, "duration_secs": 3},
                    {"id": 8, "state": "calling_a", "a": "sip:d@x", "b": "sip:e@x", "a_call_id": "cd", "b_call_id": "", "moving": null}
                ]))
            });
            t.add("b2bua.move", "", |p| if p[0] == 7 { Ok(json!(0)) } else { Err(format!("no bridge {}", p[0])) });
            t.add("b2bua.hangup", "", |p| if p[0] == 7 { Ok(json!(0)) } else { Err(format!("no bridge {}", p[0])) });
        }
        BridgesSvc { rpc: Arc::new(t) }
    }

    #[tokio::test]
    async fn bridges_map_to_b2bua_commands() {
        let s = svc(true);
        let c = |a: &str| pb::CreateBridgeRequest { a: a.into(), b: "sip:b@x".into(), ..Default::default() };
        assert_eq!(s.create(Request::new(c("sip:a@x"))).await.unwrap().into_inner().id, 7);
        assert_eq!(code(s.create(Request::new(c("nope"))).await), tonic::Code::InvalidArgument);
        let l = s.list(Request::new(pb::ListBridgesRequest {})).await.unwrap().into_inner().bridges;
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].id, l[0].state.as_str(), l[0].b_call_id.as_str(), l[0].moving_to.as_str()), (7, "connected", "cb", "sip:c@x"));
        assert_eq!((l[0].moving_party, l[0].duration_secs), (pb::Party::Callee as i32, 3));
        assert_eq!((l[1].moving_party, l[1].moving_to.as_str()), (pb::Party::Unspecified as i32, ""));
        let m = |id: u64, party: pb::Party| pb::MoveRequest { id, party: party.into(), target: "sip:c@x".into() };
        assert!(s.r#move(Request::new(m(7, pb::Party::Callee))).await.is_ok());
        assert_eq!(code(s.r#move(Request::new(m(9, pb::Party::Callee))).await), tonic::Code::NotFound);
        assert_eq!(code(s.r#move(Request::new(m(7, pb::Party::Unspecified))).await), tonic::Code::InvalidArgument);
        assert!(s.end(Request::new(pb::EndRequest { id: 7 })).await.is_ok());
        assert_eq!(code(s.end(Request::new(pb::EndRequest { id: 1 })).await), tonic::Code::NotFound);
        let e = svc(false).list(Request::new(pb::ListBridgesRequest {})).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
        assert!(e.message().contains("b2bua module"), "{}", e.message());
    }
}
