//! Persistence in the `dialog` table (`db_mode` 1–3).

use super::*;

impl Dialog {
    /// The dialog changed: written now (`db_mode` 1), at the next flush
    /// (2) or at shutdown (3).
    pub(crate) fn db_write(&self, d: &DlgRef) {
        if self.db.get().is_none() {
            return;
        }
        match self.db_mode.load(Ordering::Relaxed) {
            1 => self.db_store(d),
            2 => {
                let id = lock(d).h_id;
                lock(&self.db_dirty).insert(id, d.clone());
            }
            _ => {}
        }
    }

    /// Write `db_mode` 2's pending changes.
    pub(crate) fn db_flush(&self) {
        let Some(db) = self.db.get() else { return };
        let gone: Vec<u32> = lock(&self.db_gone).drain().collect();
        for id in gone {
            if let Err(e) = db.delete("dialog", &[("hash_id", sip_db::DbVal::Int(i64::from(id)))]) {
                sip_core::log::log(sip_core::log::L_ERR, &format!("dialog: db delete of dialog {id}: {e}"));
            }
        }
        let dirty: Vec<DlgRef> = lock(&self.db_dirty).drain().map(|(_, d)| d).collect();
        for d in dirty {
            if lock(&d).state != State::Deleted {
                self.db_store(&d);
            }
        }
    }

    pub(crate) fn db_store(&self, d: &DlgRef) {
        use sip_db::DbVal::{Int, Str};
        let Some(db) = self.db.get() else { return };
        let id = lock(d).h_id;
        // One write of a dialog at a time, each from the state then; the
        // dialog isn't locked during the query (the timer and every worker
        // handling the call would wait for the database).
        let _writing = usize::try_from(id).ok().and_then(|i| self.db_locks.get(i % 16)).map(lock);
        let g = lock(d);
        if g.state < State::Confirmed || g.state == State::Deleted {
            return;
        }
        let src = |l: &Leg| l.src.map_or_default(|s| sip_core::pvcore::dest_to_uri(&s));
        let xdata = json!({"from_hdr": g.from_hdr, "to_hdr": g.to_hdr, "vars": g.vars,
            "profiles": g.profiles.iter().map(|(p, v)| json!([p, v])).collect::<Vec<_>>(), "timeout_bye": g.timeout_bye,
            "sflags": g.sflags, "timeout_noreset": g.timeout_noreset, "timeout_route": g.timeout_route});
        let row = [
            Int(i64::from(g.h_entry)),
            Int(i64::from(g.h_id)),
            Str(g.callid.clone()),
            Str(g.from_uri.clone()),
            Str(g.caller.tag.clone()),
            Str(g.to_uri.clone()),
            Str(g.callee.tag.clone()),
            Int(i64::from(g.caller.cseq)),
            Int(i64::from(g.callee.cseq)),
            Str(g.caller.route.join(",")),
            Str(g.callee.route.join(",")),
            Str(g.caller.contact.clone()),
            Str(g.callee.contact.clone()),
            Str(src(&g.caller)),
            Str(src(&g.callee)),
            Int(g.state as i64),
            Int(int_of(g.start_ts)),
            Int(int_of(g.timeout_at)),
            Str(xdata.to_string()),
        ];
        drop(g);
        let res = db.delete("dialog", &[("hash_id", Int(i64::from(id)))]).and_then(|_| {
            db.insert(
                "dialog",
                &[
                    "hash_entry",
                    "hash_id",
                    "callid",
                    "from_uri",
                    "from_tag",
                    "to_uri",
                    "to_tag",
                    "caller_cseq",
                    "callee_cseq",
                    "caller_route_set",
                    "callee_route_set",
                    "caller_contact",
                    "callee_contact",
                    "caller_sock",
                    "callee_sock",
                    "state",
                    "start_time",
                    "timeout",
                    "xdata",
                ],
                &row,
            )
        });
        if let Err(e) = res {
            sip_core::log::log(sip_core::log::L_ERR, &format!("dialog: db write: {e}"));
        }
        // It ended meanwhile, and its row may have been deleted before this
        // one was written.
        if lock(d).state == State::Deleted {
            self.db_delete(d);
        }
    }

    pub(crate) fn db_load(&self) -> Result<usize, String> {
        let Some(db) = self.db.get() else { return Ok(0) };
        let rows = db.query(
            "dialog",
            &[
                "hash_entry",
                "hash_id",
                "callid",
                "from_uri",
                "from_tag",
                "to_uri",
                "to_tag",
                "caller_cseq",
                "callee_cseq",
                "caller_route_set",
                "callee_route_set",
                "caller_contact",
                "callee_contact",
                "caller_sock",
                "callee_sock",
                "state",
                "start_time",
                "timeout",
                "xdata",
            ],
            &[],
        )?;
        let t = unix_secs();
        let mut n = 0usize;
        for r in rows.rows {
            let int = |i: usize| r.get(i).and_then(sip_db::DbVal::int).unwrap_or(0);
            let txt = |i: usize| r.get(i).map_or_default(sip_db::DbVal::text);
            // Rows with a past (or negative) timeout, or ids / CSeqs out of
            // range, are stale or corrupt: skip them.
            let Some(timeout_at) = u64::try_from(int(17)).ok().filter(|&e| e > t) else { continue };
            let uint = |i: usize| u32::try_from(int(i)).ok();
            let (Some(h_entry), Some(id), Some(caller_cseq), Some(callee_cseq)) = (uint(0), uint(1), uint(7), uint(8)) else { continue };
            let start_ts = u64::try_from(int(16)).unwrap_or(0);
            let x: Value = sip_core::serde_json::from_str(&txt(18)).unwrap_or(Value::Null);
            let routes =
                |s: String| if s.is_empty() { vec![] } else { split_list(s.as_bytes()).iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect() };
            let src = |s: String| sip_core::pvcore::dest_from_uri(s.as_bytes());
            let d = Dlg {
                h_entry,
                h_id: id,
                callid: txt(2),
                from_uri: txt(3),
                to_uri: txt(5),
                from_hdr: x.get("from_hdr").and_then(Value::as_str).unwrap_or_default().to_string(),
                to_hdr: x.get("to_hdr").and_then(Value::as_str).unwrap_or_default().to_string(),
                state: if int(15) == 4 { State::ConfirmedAck } else { State::Confirmed },
                init_ts: start_ts,
                start_ts,
                lifetime: timeout_at.saturating_sub(start_ts),
                timeout_at,
                caller: Leg { tag: txt(4), contact: txt(11), cseq: caller_cseq, src: src(txt(13)), route: routes(txt(9)) },
                callee: Leg { tag: txt(6), contact: txt(12), cseq: callee_cseq, src: src(txt(14)), route: routes(txt(10)) },
                reply_src: HashMap::new(),
                sent_cseq: 0,
                vars: x
                    .get("vars")
                    .and_then(Value::as_object)
                    .map_or_default(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect()),
                end_reason: "",
                end_ts: 0,
                profiles: x.get("profiles").and_then(Value::as_array).map_or_default(|a| {
                    a.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1).and_then(Value::as_str).map(String::from)))).collect()
                }),
                timeout_bye: x.get("timeout_bye").and_then(Value::as_bool).unwrap_or(false),
                ka_src: false,
                ka_dst: false,
                next_ka: 0,
                req_uri: String::new(),
                flags: 0,
                sflags: x.get("sflags").and_then(Value::as_u64).and_then(|f| u32::try_from(f).ok()).unwrap_or(0),
                timeout_noreset: x.get("timeout_noreset").and_then(Value::as_bool).unwrap_or(false),
                timeout_route: x.get("timeout_route").and_then(Value::as_str).map(String::from),
            };
            let mut d = d;
            for (p, v) in std::mem::take(&mut d.profiles) {
                self.join_profile(&mut d, &p, v);
            }
            let key: Key = (d.callid.as_str().into(), d.caller.tag.as_str().into());
            self.dlgs.insert(key.clone(), Arc::new(Mutex::new(d)));
            self.by_hid.insert(id, key);
            self.count.fetch_add(1, Ordering::Relaxed);
            self.next_id.fetch_max(id.saturating_add(1), Ordering::Relaxed);
            n = n.saturating_add(1);
        }
        Ok(n)
    }
}
