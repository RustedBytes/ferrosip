//! `ferrosip.v1.Control`: the JSON-RPC command table over gRPC.

use crate::pb;
use sip_core::rpc::RpcTable;
use sip_core::serde_json::{Value, json};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub struct ControlSvc {
    pub rpc: Arc<RpcTable>,
}

/// The JSON-RPC envelope `RpcTable::call` returns, as a gRPC result.
pub fn outcome(resp: &Value) -> Result<String, Status> {
    if let Some(r) = resp.get("result") {
        return Ok(r.to_string());
    }
    let e = resp.get("error");
    let msg = e.and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("error").to_string();
    Err(match e.and_then(|e| e.get("code")).and_then(Value::as_i64) {
        Some(-32601) => Status::not_found(msg),
        Some(-32600 | -32700) => Status::invalid_argument(msg),
        _ if msg == "internal error" => Status::internal(msg),
        _ => Status::failed_precondition(msg),
    })
}

/// Run one command and return its JSON-RPC envelope. Commands are
/// synchronous and some take a while (`cfg.reload`): off the async threads.
pub async fn run(rpc: &Arc<RpcTable>, method: &str, params: Value) -> Result<Value, Status> {
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let rpc = rpc.clone();
    tokio::task::spawn_blocking(move || rpc.call(&call)).await.map_err(|e| Status::internal(e.to_string()))
}

/// `params_json` as JSON-RPC params: empty is none.
pub fn params(s: &str) -> Result<Value, Status> {
    if s.trim().is_empty() {
        return Ok(Value::Array(vec![]));
    }
    sip_core::serde_json::from_str(s).map_err(|e| Status::invalid_argument(format!("params_json: {e}")))
}

#[tonic::async_trait]
impl pb::control_server::Control for ControlSvc {
    async fn call(&self, req: Request<pb::CallRequest>) -> Result<Response<pb::CallResponse>, Status> {
        let role = crate::auth::role(&req);
        let r = req.into_inner();
        if r.method.is_empty() {
            return Err(Status::invalid_argument("method is empty"));
        }
        if role == crate::auth::Role::Read && !crate::auth::read_only(&r.method) {
            return Err(Status::permission_denied(format!("{} changes state: it needs the admin token", r.method)));
        }
        let resp = run(&self.rpc, &r.method, params(&r.params_json)?).await?;
        Ok(Response::new(pb::CallResponse { result_json: outcome(&resp)? }))
    }

    async fn list_methods(&self, _req: Request<pb::ListMethodsRequest>) -> Result<Response<pb::ListMethodsResponse>, Status> {
        let methods = self.rpc.names().into_iter().map(|(name, help)| pb::Method { name, help }).collect();
        Ok(Response::new(pb::ListMethodsResponse { methods }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_rpc_outcomes_map_to_grpc_codes() {
        let t = RpcTable::default();
        t.add("ok.echo", "Echo", |p| Ok(json!(p)));
        t.add("ok.fail", "Fails", |_| Err("no such dialog".into()));
        let run = |m: &str, p: &str| outcome(&t.call(&json!({"jsonrpc": "2.0", "id": 1, "method": m, "params": params(p).unwrap()})));
        assert_eq!(run("ok.echo", "[1, \"a\"]").unwrap(), "[1,\"a\"]");
        assert_eq!(run("ok.echo", "").unwrap(), "[]", "no params");
        assert_eq!(run("ok.echo", "7").unwrap(), "[7]", "one bare value");
        let e = run("ok.fail", "").unwrap_err();
        assert_eq!((e.code(), e.message()), (tonic::Code::FailedPrecondition, "no such dialog"));
        assert_eq!(run("no.such", "").unwrap_err().code(), tonic::Code::NotFound);
        assert_eq!(params("[1,").unwrap_err().code(), tonic::Code::InvalidArgument);
    }
}
