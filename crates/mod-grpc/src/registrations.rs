//! `ferrosip.v1.Registrations`: the location table, typed. A front for the
//! usrloc commands (`ul.dump`, `ul.lookup`, `ul.rm`).

use crate::control::{outcome, run};
use crate::pb;
use sip_core::rpc::RpcTable;
use sip_core::serde_json::{Value, json};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub struct RegistrationsSvc {
    pub rpc: Arc<RpcTable>,
}

/// A usrloc command's result; usrloc not being loaded gets its own message.
async fn ul(rpc: &Arc<RpcTable>, method: &str, params: Value) -> Result<Value, Status> {
    let resp = run(rpc, method, params).await?;
    match outcome(&resp) {
        Ok(_) => Ok(resp.get("result").cloned().unwrap_or(Value::Null)),
        Err(e) if e.code() == tonic::Code::NotFound => Err(Status::failed_precondition("registrations need the usrloc module")),
        Err(e) => Err(e),
    }
}

/// A `ul.dump` / `ul.lookup` contact as a `Contact`.
pub fn contact_of(v: &Value) -> pb::Contact {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let n = |k: &str| u32::try_from(v.get(k).and_then(Value::as_u64).unwrap_or(0)).unwrap_or(u32::MAX);
    pb::Contact {
        uri: s("contact"),
        expires_secs: n("expires"),
        q: v.get("q").and_then(Value::as_f64),
        call_id: s("callid"),
        cseq: n("cseq"),
        received: s("received"),
        user_agent: s("user_agent"),
        path: s("path"),
        instance: s("instance"),
        reg_id: n("reg_id"),
        ruid: s("ruid"),
    }
}

#[tonic::async_trait]
impl pb::registrations_server::Registrations for RegistrationsSvc {
    async fn list(&self, req: Request<pb::ListRegistrationsRequest>) -> Result<Response<pb::ListRegistrationsResponse>, Status> {
        let aor = req.into_inner().aor.trim().to_string();
        let contacts = |v: &Value| v.as_array().map_or_else(Vec::new, |a| a.iter().map(contact_of).collect());
        let aors = if aor.is_empty() {
            let v = ul(&self.rpc, "ul.dump", json!([])).await?;
            v.as_object().map_or_else(Vec::new, |m| m.iter().map(|(aor, cs)| pb::AorContacts { aor: aor.clone(), contacts: contacts(cs) }).collect())
        } else {
            match ul(&self.rpc, "ul.lookup", json!([aor])).await {
                Ok(v) => vec![pb::AorContacts { aor, contacts: contacts(&v) }],
                Err(e) if e.message() == "AoR not found" => Vec::new(),
                Err(e) => return Err(e),
            }
        };
        Ok(Response::new(pb::ListRegistrationsResponse { aors }))
    }

    async fn remove(&self, req: Request<pb::RemoveRegistrationRequest>) -> Result<Response<pb::RemoveRegistrationResponse>, Status> {
        crate::auth::need_admin(&req)?;
        let aor = req.into_inner().aor.trim().to_string();
        if aor.is_empty() {
            return Err(Status::invalid_argument("aor is empty"));
        }
        let n = ul(&self.rpc, "ul.rm", json!([aor])).await?.as_u64().unwrap_or(0);
        if n == 0 {
            return Err(Status::not_found(format!("{aor} has no contacts")));
        }
        Ok(Response::new(pb::RemoveRegistrationResponse { removed: u32::try_from(n).unwrap_or(u32::MAX) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::registrations_server::Registrations;

    fn svc(with_usrloc: bool) -> RegistrationsSvc {
        let t = RpcTable::default();
        if with_usrloc {
            let c = json!({"contact": "sip:alice@192.0.2.1:5060", "expires": 3599, "q": 0.5, "callid": "c1", "cseq": 7,
                           "received": "udp:192.0.2.1:5060", "user_agent": "ua", "path": null, "cflags": 0, "ruid": "r1",
                           "instance": "<urn:uuid:1>", "reg_id": 1});
            let c2 = c.clone();
            t.add("ul.dump", "", move |_| Ok(json!({"alice@example.com": [c.clone()], "bob@example.com": [{"contact": "sip:bob@x", "q": null}]})));
            t.add("ul.lookup", "", move |p| if p[0] == "alice@example.com" { Ok(json!([c2.clone()])) } else { Err("AoR not found".into()) });
            t.add("ul.rm", "", |p| Ok(json!(u64::from(p[0] == "alice@example.com"))));
        }
        RegistrationsSvc { rpc: Arc::new(t) }
    }

    #[tokio::test]
    async fn registrations_are_typed() {
        let s = svc(true);
        let all = s.list(Request::new(pb::ListRegistrationsRequest::default())).await.unwrap().into_inner().aors;
        assert_eq!(all.len(), 2);
        let a = &all[0];
        assert_eq!((a.aor.as_str(), a.contacts.len()), ("alice@example.com", 1));
        let c = &a.contacts[0];
        assert_eq!(
            (c.uri.as_str(), c.expires_secs, c.q, c.cseq, c.instance.as_str(), c.reg_id, c.ruid.as_str()),
            ("sip:alice@192.0.2.1:5060", 3599, Some(0.5), 7, "<urn:uuid:1>", 1, "r1")
        );
        assert_eq!((all[1].contacts[0].q, all[1].contacts[0].path.as_str()), (None, ""), "no q, no path");
        let one = s.list(Request::new(pb::ListRegistrationsRequest { aor: "alice@example.com".into() })).await.unwrap().into_inner().aors;
        assert_eq!(one.len(), 1);
        let none = s.list(Request::new(pb::ListRegistrationsRequest { aor: "carol@example.com".into() })).await.unwrap().into_inner().aors;
        assert!(none.is_empty(), "an unknown AoR is an empty list");
        let rm = |aor: &str| pb::RemoveRegistrationRequest { aor: aor.into() };
        assert_eq!(s.remove(Request::new(rm("alice@example.com"))).await.unwrap().into_inner().removed, 1);
        assert_eq!(s.remove(Request::new(rm("carol@example.com"))).await.unwrap_err().code(), tonic::Code::NotFound);
        assert_eq!(s.remove(Request::new(rm(" "))).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        let e = svc(false).list(Request::new(pb::ListRegistrationsRequest::default())).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
    }
}
