//! `ferrosip.v1.Tables`: the shared tables (htable), read and pushed in
//! bulk. A front for `htable.listTables`, `htable.dump`, `htable.get` and
//! `htable.load`.

use crate::control::{outcome, run};
use crate::pb;
use sip_core::rpc::RpcTable;
use sip_core::serde_json::{Value, json};
use std::sync::Arc;
use tonic::{Request, Response, Status, Streaming};

/// The most entries one REPLACE push may hold (they are kept until it ends).
pub const MAX_REPLACE: usize = 5_000_000;

pub struct TablesSvc {
    pub rpc: Arc<RpcTable>,
}

/// An htable command's result, with its failures given their codes.
async fn ht(rpc: &Arc<RpcTable>, method: &str, params: Value) -> Result<Value, Status> {
    let resp = run(rpc, method, params).await?;
    match outcome(&resp) {
        Ok(_) => Ok(resp.get("result").cloned().unwrap_or(Value::Null)),
        Err(e) if e.code() == tonic::Code::NotFound => Err(Status::failed_precondition("tables need the htable module (an .fsr shared table loads it)")),
        Err(e) if e.message().starts_with("htable: no table") => Err(Status::not_found(e.message())),
        Err(e) if e.message().starts_with("items") || e.message().contains("not merge|replace") => Err(Status::invalid_argument(e.message())),
        Err(e) => Err(e),
    }
}

/// An entry as `htable.load` takes it.
fn entry_json(e: &pb::Entry) -> Value {
    let value = match &e.value {
        Some(pb::entry::Value::Str(s)) => json!(s),
        Some(pb::entry::Value::Int(n)) => json!(n),
        None => Value::Null,
    };
    json!({"key": e.key, "value": value, "ttl": e.ttl_secs})
}

/// A JSON value (`htable.dump` / `htable.get`) as an entry value.
fn value_of(v: &Value) -> Option<pb::entry::Value> {
    match v {
        Value::String(s) => Some(pb::entry::Value::Str(s.clone())),
        v => v.as_i64().map(pb::entry::Value::Int),
    }
}

#[tonic::async_trait]
impl pb::tables_server::Tables for TablesSvc {
    async fn list(&self, _req: Request<pb::ListTablesRequest>) -> Result<Response<pb::ListTablesResponse>, Status> {
        let v = ht(&self.rpc, "htable.listTables", json!([])).await?;
        let n = |t: &Value, k: &str| t.get(k).and_then(Value::as_u64).unwrap_or(0);
        let tables = v.as_array().map_or_else(Vec::new, |a| {
            a.iter()
                .map(|t| pb::TableInfo {
                    name: t.get("name").and_then(Value::as_str).unwrap_or_default().into(),
                    items: n(t, "items"),
                    autoexpire_secs: n(t, "autoexpire"),
                })
                .collect()
        });
        Ok(Response::new(pb::ListTablesResponse { tables }))
    }

    async fn get(&self, req: Request<pb::GetEntriesRequest>) -> Result<Response<pb::GetEntriesResponse>, Status> {
        let r = req.into_inner();
        let mut entries = Vec::new();
        if r.keys.is_empty() {
            let v = ht(&self.rpc, "htable.dump", json!([r.table])).await?;
            for e in v.as_array().into_iter().flatten() {
                entries.push(pb::Entry {
                    key: e.get("name").and_then(Value::as_str).unwrap_or_default().into(),
                    value: e.get("value").and_then(value_of),
                    ttl_secs: e.get("expires").and_then(Value::as_u64),
                });
            }
            entries.sort_by(|a, b| a.key.cmp(&b.key));
        } else {
            for key in r.keys {
                match ht(&self.rpc, "htable.get", json!([r.table, key])).await {
                    Ok(v) => entries.push(pb::Entry { key, value: value_of(&v), ttl_secs: None }),
                    Err(e) if e.message() == "key not found" => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(Response::new(pb::GetEntriesResponse { entries }))
    }

    async fn push(&self, req: Request<Streaming<pb::PushEntriesRequest>>) -> Result<Response<pb::PushEntriesResponse>, Status> {
        crate::auth::need_admin(&req)?;
        let mut stream = req.into_inner();
        let (mut table, mut replace) = (String::new(), false);
        let mut total = pb::PushEntriesResponse::default();
        let mut pending: Vec<Value> = Vec::new();
        let mut first = true;
        let add = |total: &mut pb::PushEntriesResponse, v: &Value| {
            let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
            total.set = total.set.saturating_add(n("set"));
            total.deleted = total.deleted.saturating_add(n("deleted"));
            total.removed = total.removed.saturating_add(n("removed"));
        };
        while let Some(msg) = stream.message().await? {
            if first {
                if msg.table.trim().is_empty() {
                    return Err(Status::invalid_argument("the first message names the table"));
                }
                table = msg.table.trim().to_string();
                replace = pb::PushMode::try_from(msg.mode) == Ok(pb::PushMode::Replace);
                first = false;
                // The table exists (before anything is applied or kept).
                ht(&self.rpc, "htable.load", json!([table, [], "merge"])).await?;
            } else if !msg.table.is_empty() && msg.table.trim() != table {
                return Err(Status::invalid_argument(format!("one push, one table: {table}, not {}", msg.table)));
            }
            if replace {
                if pending.len().saturating_add(msg.entries.len()) > MAX_REPLACE {
                    return Err(Status::resource_exhausted(format!("a REPLACE push holds at most {MAX_REPLACE} entries")));
                }
                pending.extend(msg.entries.iter().map(entry_json));
            } else if !msg.entries.is_empty() {
                let items: Vec<Value> = msg.entries.iter().map(entry_json).collect();
                let v = ht(&self.rpc, "htable.load", json!([table, items, "merge"])).await?;
                add(&mut total, &v);
            }
        }
        if first {
            return Err(Status::invalid_argument("an empty push: the first message names the table"));
        }
        if replace {
            let v = ht(&self.rpc, "htable.load", json!([table, pending, "replace"])).await?;
            add(&mut total, &v);
        }
        Ok(Response::new(total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_as_json_and_back() {
        let e = pb::Entry { key: "k".into(), value: Some(pb::entry::Value::Int(3)), ttl_secs: Some(0) };
        assert_eq!(entry_json(&e), json!({"key": "k", "value": 3, "ttl": 0}));
        let e = pb::Entry { key: "k".into(), value: None, ttl_secs: None };
        assert_eq!(entry_json(&e), json!({"key": "k", "value": null, "ttl": null}), "no value deletes; no ttl: the table's");
        assert_eq!(value_of(&json!("x")), Some(pb::entry::Value::Str("x".into())));
        assert_eq!(value_of(&json!(7)), Some(pb::entry::Value::Int(7)));
        assert_eq!(value_of(&Value::Null), None);
    }
}
