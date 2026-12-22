//! `ims_usrloc_scscf`: IMPU records, contacts and subscriptions, with their database rows.

use super::*;

impl UsrlocScscf {
    pub fn get(&self, impu: &str) -> Option<ImpuRecord> {
        let primary = lock(&self.alias).get(impu).cloned().unwrap_or_else(|| impu.to_string());
        let t = unix_secs();
        lock(&self.records).get(&primary).cloned().map(|mut r| {
            r.contacts.retain(|c| c.expires_at > t);
            r
        })
    }

    /// Read, change and store the record of `impu` in one step: `f` gets
    /// the current one and returns the new one (`None`: remove it).
    pub(super) fn update<T>(&self, impu: &str, f: impl FnOnce(Option<ImpuRecord>) -> (Option<ImpuRecord>, T)) -> T {
        let _turn = lock(&self.changing);
        let (new, out) = f(self.get(impu));
        match new {
            Some(r) => self.put(r),
            None => self.remove(impu),
        }
        out
    }

    pub fn put(&self, r: ImpuRecord) {
        let mut a = lock(&self.alias);
        a.insert(r.impu.clone(), r.impu.clone());
        for id in &r.sub.public_ids {
            a.insert(id.clone(), r.impu.clone());
        }
        drop(a);
        self.db_write(&r);
        lock(&self.records).insert(r.impu.clone(), r);
    }

    pub fn remove(&self, impu: &str) {
        let primary = lock(&self.alias).get(impu).cloned().unwrap_or_else(|| impu.to_string());
        if let Some(r) = lock(&self.records).remove(&primary) {
            let mut a = lock(&self.alias);
            for id in r.sub.public_ids.iter().chain(std::iter::once(&r.impu)) {
                a.remove(id);
            }
        }
        self.db_delete(&primary);
    }

    /// Write-through: replace the rows of one record.
    pub(super) fn db_write(&self, r: &ImpuRecord) {
        let Some(db) = self.db.get() else { return };
        let res = (|| -> Result<(), String> {
            self.db_delete_rows(db.as_ref(), &r.impu)?;
            db.insert(
                "impu",
                IMPU_COLS,
                &[DbVal::Str(r.impu.clone()), DbVal::Str(r.impi.clone()), DbVal::Int(i64::from(r.registered)), DbVal::Str(r.user_data.clone())],
            )?;
            for c in &r.contacts {
                db.insert(
                    "contact",
                    CONTACT_COLS,
                    &[
                        DbVal::Str(r.impu.clone()),
                        DbVal::Str(c.uri.clone()),
                        DbVal::Str(sip_core::pvcore::dest_to_uri(&c.received)),
                        c.path.clone().map_or(DbVal::Null, DbVal::Str),
                        DbVal::Int(db_int(c.expires_at)),
                        DbVal::Str(c.callid.clone()),
                        DbVal::Int(i64::from(c.cseq)),
                    ],
                )?;
            }
            Ok(())
        })();
        if let Err(e) = res {
            sip_core::log::log(sip_core::log::L_ERR, &format!("ims_usrloc_scscf: writing {}: {e}", r.impu));
        }
    }

    pub(super) fn db_delete_rows(&self, db: &dyn sip_db::DbConn, impu: &str) -> Result<(), String> {
        db.delete("contact", &[("impu", DbVal::Str(impu.to_string()))])?;
        db.delete("impu", &[("impu", DbVal::Str(impu.to_string()))])?;
        Ok(())
    }

    pub(super) fn db_delete(&self, impu: &str) {
        let Some(db) = self.db.get() else { return };
        if let Err(e) = self.db_delete_rows(db.as_ref(), impu) {
            sip_core::log::log(sip_core::log::L_ERR, &format!("ims_usrloc_scscf: deleting {impu}: {e}"));
        }
    }

    /// Load the records (and their unexpired contacts) at startup.
    pub(super) fn db_load(&self) -> Result<usize, String> {
        let Some(db) = self.db.get() else { return Ok(0) };
        let t = unix_secs();
        let mut contacts: std::collections::HashMap<String, Vec<ScContact>> = std::collections::HashMap::new();
        for r in db.query("contact", CONTACT_COLS, &[])?.rows {
            let txt = |i: usize| r.get(i).filter(|v| !v.is_null()).map(sip_db::DbVal::text);
            let int = |i: usize| r.get(i).and_then(DbVal::int);
            let Some(exp) = int(4).and_then(|e| u64::try_from(e).ok()).filter(|&e| e > t) else { continue };
            let (Some(impu), Some(uri)) = (txt(0), txt(1)) else { continue };
            let Some(received) = txt(2).and_then(|u| sip_core::pvcore::dest_from_uri(u.as_bytes())) else { continue };
            contacts.entry(impu).or_default().push(ScContact {
                uri,
                expires_at: exp,
                received,
                path: txt(3).filter(|p| !p.is_empty()),
                callid: txt(5).unwrap_or_default(),
                cseq: int(6).and_then(|c| u32::try_from(c).ok()).unwrap_or(0),
            });
        }
        let mut n = 0usize;
        for r in db.query("impu", IMPU_COLS, &[])?.rows {
            let txt = |i: usize| r.get(i).filter(|v| !v.is_null()).map_or_default(sip_db::DbVal::text);
            let impu = txt(0);
            if impu.is_empty() {
                continue;
            }
            let user_data = txt(3);
            let mut sub = if user_data.is_empty() {
                Subscription::default()
            } else {
                subscription::parse(&user_data).unwrap_or_else(|e| {
                    sip_core::log::log(sip_core::log::L_ERR, &format!("ims_usrloc_scscf: {impu}: stored User-Data: {e}"));
                    Subscription::default()
                })
            };
            if sub.public_ids.is_empty() {
                sub.public_ids.push(impu.clone());
            }
            let rec = ImpuRecord {
                contacts: contacts.remove(&impu).unwrap_or_default(),
                registered: r.get(2).and_then(DbVal::int).unwrap_or(0) == 1,
                impi: txt(1),
                impu,
                sub,
                user_data,
            };
            if rec.registered && rec.contacts.is_empty() {
                // Expired while we were down.
                self.db_delete(&rec.impu);
                continue;
            }
            let mut a = lock(&self.alias);
            a.insert(rec.impu.clone(), rec.impu.clone());
            for id in &rec.sub.public_ids {
                a.insert(id.clone(), rec.impu.clone());
            }
            drop(a);
            lock(&self.records).insert(rec.impu.clone(), rec);
            n = n.saturating_add(1);
        }
        Ok(n)
    }

    /// Records whose last contact expired (for timeout deregistration),
    /// with those contacts.
    pub fn take_expired(&self) -> Vec<ImpuRecord> {
        let _turn = lock(&self.changing);
        let t = unix_secs();
        let mut gone = Vec::new();
        lock(&self.records).retain(|_, r| {
            let before = r.contacts.clone();
            r.contacts.retain(|c| c.expires_at > t);
            let keep = !(r.registered && r.contacts.is_empty());
            if !keep {
                // With the contacts that just expired (for the reg event).
                gone.push(ImpuRecord { contacts: before, ..r.clone() });
            }
            keep
        });
        let mut a = lock(&self.alias);
        for r in &gone {
            for id in r.sub.public_ids.iter().chain(std::iter::once(&r.impu)) {
                a.remove(id);
            }
        }
        drop(a);
        for r in &gone {
            self.db_delete(&r.impu);
        }
        gone
    }

    /// Write-through of a reg-event subscription: its `subscriber_scscf`
    /// row replaced (Kamailio's `db_insert_subscriber()` insert-update; the
    /// `impu_subscriber` link is the row's `presentity_uri`).
    pub(super) fn db_put_sub(&self, s: &RegSub) {
        let Some(db) = self.db.get() else { return };
        let res = (|| -> Result<(), sip_db::DbError> {
            Self::db_del_sub_rows(db.as_ref(), s)?;
            db.insert(
                "subscriber_scscf",
                SUB_COLS,
                &[
                    DbVal::Str(s.their_uri.clone()),
                    DbVal::Str(s.target.clone()),
                    DbVal::Str(s.impu.clone()),
                    DbVal::Int(IMS_EVENT_REG),
                    DbVal::Int(db_int(s.expires_at)),
                    DbVal::Int(db_int(s.version)),
                    DbVal::Int(i64::from(s.cseq)),
                    DbVal::Str(s.callid.clone()),
                    DbVal::Str(s.their_tag.clone()),
                    DbVal::Str(s.our_tag.clone()),
                    DbVal::Str(s.route.join(",")),
                    DbVal::Str(sip_core::pvcore::dest_to_uri(&s.dst)),
                ],
            )
        })();
        if let Err(e) = res {
            sip_core::log::log(sip_core::log::L_ERR, &format!("ims_usrloc_scscf: writing the subscription of {}: {e}", s.impu));
        }
    }

    /// A subscription's row is found by its dialog (Call-ID and the
    /// watcher's tag).
    pub(super) fn db_del_sub_rows(db: &dyn sip_db::DbConn, s: &RegSub) -> Result<usize, sip_db::DbError> {
        db.delete("subscriber_scscf", &[("call_id", DbVal::Str(s.callid.clone())), ("from_tag", DbVal::Str(s.their_tag.clone()))])
    }

    pub(super) fn db_del_sub(&self, s: &RegSub) {
        let Some(db) = self.db.get() else { return };
        if let Err(e) = Self::db_del_sub_rows(db.as_ref(), s) {
            sip_core::log::log(sip_core::log::L_ERR, &format!("ims_usrloc_scscf: deleting the subscription of {}: {e}", s.impu));
        }
    }

    /// The stored reg-event subscriptions that haven't expired (Kamailio's
    /// `preload_udomain()` reads them with their IMPU); expired rows go.
    pub(super) fn db_load_subs(&self) -> Vec<RegSub> {
        let Some(db) = self.db.get() else { return vec![] };
        let rows = match db.query("subscriber_scscf", SUB_COLS, &[]) {
            Ok(r) => r.rows,
            Err(e) => {
                sip_core::log::log(sip_core::log::L_ERR, &format!("ims_usrloc_scscf: loading subscriptions: {e}"));
                return vec![];
            }
        };
        let t = unix_secs();
        let mut out = Vec::new();
        for r in rows {
            let txt = |i: usize| r.get(i).filter(|v| !v.is_null()).map_or_default(sip_db::DbVal::text);
            let int = |i: usize| r.get(i).and_then(DbVal::int).unwrap_or(0);
            let sub = RegSub {
                impu: txt(2),
                callid: txt(7),
                our_tag: txt(9),
                their_tag: txt(8),
                their_uri: txt(0),
                target: txt(1),
                route: split_list(txt(10).as_bytes()).into_iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect(),
                dst: match sip_core::pvcore::dest_from_uri(txt(11).as_bytes()).or_else(|| sip_core::pvcore::dest_from_uri(txt(1).as_bytes())) {
                    Some(d) => d,
                    None => continue,
                },
                expires_at: int(4).max(0).unsigned_abs(),
                cseq: u32::try_from(int(6)).unwrap_or(0),
                version: int(5).max(0).unsigned_abs(),
            };
            if int(3) != IMS_EVENT_REG || sub.impu.is_empty() || sub.callid.is_empty() {
                continue;
            }
            if sub.expires_at <= t {
                self.db_del_sub(&sub);
                continue;
            }
            out.push(sub);
        }
        out
    }

    pub(super) fn json(r: &ImpuRecord) -> sip_core::serde_json::Value {
        let t = unix_secs();
        json!({"impu": r.impu, "impi": r.impi, "state": if r.registered { "registered" } else { "not registered" },
            "public_identities": r.sub.public_ids, "ifcs": r.sub.ifcs.len(),
            "contacts": r.contacts.iter().map(|c| json!({"contact": c.uri, "expires": c.expires_at.saturating_sub(t), "path": c.path, "received": c.received.to_string(), "callid": c.callid, "cseq": c.cseq})).collect::<Vec<_>>()})
    }
}

impl Module for UsrlocScscf {
    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p(
                "db_mode",
                Ty::Enum(&[("off", "0"), ("write-through", "1"), ("write-back", "2"), ("db-only", "3")]),
                "off",
                "Registrations in memory only, or also in the database (every mode but off writes through)",
            ),
            p("db_url", Ty::Str, "", "Database for db_mode (sqlite://, mysql://, postgres://, text://)"),
        ])
    }

    fn name(&self) -> &'static str {
        "ims_usrloc_scscf"
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        match name {
            "db_mode" => {
                let m = v.int()?;
                if !(0..=3).contains(&m) {
                    return Err(format!("ims_usrloc_scscf: db_mode {m} (0..3)"));
                }
                self.db_mode.store(u8::try_from(m).map_err(|_| format!("ims_usrloc_scscf: db_mode {m} (0..3)"))?, Ordering::Relaxed);
            }
            "db_url" => *lock(&self.db_url) = Some(v.str()?.to_string()),
            _ => {} // hash sizes, timers, notification settings
        }
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        if self.db_mode.load(Ordering::Relaxed) > 0 {
            let url = lock(&self.db_url).clone().unwrap_or_else(|| sip_db::default_url("ims_usrloc_scscf"));
            let _ = self.db.set(sip_db::connect(&url)?);
            let n = self.db_load()?;
            sip_core::log::log(sip_core::log::L_INFO, &format!("ims_usrloc_scscf: loaded {n} IMPU records from the database"));
        }
        reg.provide(self.clone());
        let me = self.clone();
        reg.rpc.add("ulscscf.showimpu", "ulscscf.showimpu <impu>", move |p| {
            let i = sip_core::rpc::str_param(p, 0)?;
            me.get(&i).map(|r| UsrlocScscf::json(&r)).ok_or_else(|| "IMPU not found".into())
        });
        let me = self.clone();
        reg.rpc.add("ulscscf.status", "Registered IMPUs", move |_| Ok(json!(lock(&me.records).values().map(UsrlocScscf::json).collect::<Vec<_>>())));
        Ok(())
    }
}
