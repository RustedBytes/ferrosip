//! SQLite (`sqlite://`, rusqlite with a bundled SQLite), feature `sqlite`.
//! Also runs raw SQL (`sqlops`).
//!
//! A file is opened in WAL mode with one writer connection and a pool of
//! reader connections (`sqlite:///file?readers=N`, default 4; 0 reads on
//! the writer). Readers run in parallel with each other and with the
//! writer, and see every committed write at once. Statements are prepared
//! once per connection and cached. `:memory:` (or a file that can't use
//! WAL) has the writer only.

use crate::{DbConn, DbError, DbVal, Filter, Rows, take_params};
use std::sync::Mutex;
use std::time::Duration;

/// Readers kept by default.
const READERS: usize = 4;
/// How long a statement waits for a lock (another process writing).
const BUSY: Duration = Duration::from_secs(5);
/// Prepared statements cached per connection.
const STMT_CACHE: usize = 128;

pub(crate) struct SqliteDb {
    writer: Mutex<rusqlite::Connection>,
    readers: Option<Readers>,
}

/// Idle reader connections (opened on demand, at most `max` kept).
struct Readers {
    path: String,
    idle: Mutex<Vec<rusqlite::Connection>>,
    max: usize,
}

impl Readers {
    fn open(&self) -> Result<rusqlite::Connection, rusqlite::Error> {
        let c = rusqlite::Connection::open(&self.path)?;
        c.busy_timeout(BUSY)?;
        c.set_prepared_statement_cache_capacity(STMT_CACHE);
        // A reader never writes: a write sent here fails instead of
        // taking the write lock.
        c.pragma_update(None, "query_only", true)?;
        Ok(c)
    }

    fn take(&self) -> Option<rusqlite::Connection> {
        let idle = self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop();
        idle.or_else(|| self.open().ok())
    }

    fn put(&self, c: rusqlite::Connection) {
        let mut g = self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.len() < self.max {
            g.push(c);
        }
    }
}

impl SqliteDb {
    /// `path` or `:memory:`, with `?readers=N`.
    pub(crate) fn open(spec: &str) -> Result<Self, DbError> {
        let (path, p) = take_params(spec, &["readers"]);
        let readers = match p.get("readers") {
            None => READERS,
            Some(n) => n.parse().map_err(|_| DbError::Config(format!("sqlite: readers={n:?} is not a number")))?,
        };
        let memory = path == ":memory:";
        let conn = if memory { rusqlite::Connection::open_in_memory() } else { rusqlite::Connection::open(&path) }
            .map_err(|e| DbError::Conn(format!("sqlite {path}: {e}")))?;
        #[allow(clippy::let_underscore_must_use, reason = "best effort: it works without it")]
        let _ = conn.busy_timeout(BUSY);
        conn.set_prepared_statement_cache_capacity(STMT_CACHE);
        // WAL: readers don't block the writer nor it them. Not possible in
        // memory, or for a file that isn't a database (the error then
        // comes with the first statement, as before).
        let wal = !memory && conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get::<_, String>(0)).is_ok_and(|m| m.eq_ignore_ascii_case("wal"));
        if wal {
            // Durable at each checkpoint rather than each commit: the WAL
            // default, and a large part of the write speed.
            #[allow(clippy::let_underscore_must_use, reason = "best effort: FULL is only slower")]
            let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        }
        let readers = (wal && readers > 0).then(|| Readers { path, idle: Mutex::new(Vec::new()), max: readers });
        Ok(Self { writer: Mutex::new(conn), readers })
    }
}

fn ident(s: &str) -> Result<String, DbError> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(DbError::Stmt(format!("bad identifier {s:?}")));
    }
    // Backticks, not double quotes: SQLite treats an unknown "column" as a
    // string literal, which would silently hide typos.
    Ok(format!("`{s}`"))
}

fn to_sql(v: &DbVal) -> rusqlite::types::Value {
    use rusqlite::types::Value;
    match v {
        DbVal::Null => Value::Null,
        DbVal::Int(i) => Value::Integer(*i),
        DbVal::Double(d) => Value::Real(*d),
        DbVal::Str(s) => Value::Text(s.clone()),
    }
}

fn from_sql(v: rusqlite::types::ValueRef<'_>) -> DbVal {
    use rusqlite::types::ValueRef;
    match v {
        ValueRef::Null => DbVal::Null,
        ValueRef::Integer(i) => DbVal::Int(i),
        ValueRef::Real(d) => DbVal::Double(d),
        ValueRef::Text(t) | ValueRef::Blob(t) => DbVal::Str(String::from_utf8_lossy(t).into_owned()),
    }
}

/// The database file can't be used (busy, locked, unreadable) vs. a
/// statement SQLite refused.
fn sqlite_err(e: rusqlite::Error) -> DbError {
    use rusqlite::ErrorCode::{CannotOpen, DatabaseBusy, DatabaseLocked, DiskFull, NotADatabase, SystemIoFailure};
    match e.sqlite_error_code() {
        Some(CannotOpen | DatabaseBusy | DatabaseLocked | DiskFull | NotADatabase | SystemIoFailure) => DbError::Conn(e.to_string()),
        _ => DbError::Stmt(e.to_string()),
    }
}

fn where_clause(filter: Filter<'_>, first: usize) -> Result<String, DbError> {
    if filter.is_empty() {
        return Ok(String::new());
    }
    let parts: Vec<String> = filter.iter().zip(first..).map(|((c, _), n)| Ok(format!("{} = ?{n}", ident(c)?))).collect::<Result<_, DbError>>()?;
    Ok(format!(" WHERE {}", parts.join(" AND ")))
}

/// Runs a SELECT on `c` (its statement cached).
fn select_on(c: &rusqlite::Connection, sql: &str, params: &[rusqlite::types::Value]) -> Result<Rows, rusqlite::Error> {
    let mut st = c.prepare_cached(sql)?;
    let cols: Vec<String> = st.column_names().map(str::to_string).collect();
    let n = cols.len();
    let mut q = st.query(rusqlite::params_from_iter(params))?;
    let mut rows = Vec::new();
    while let Some(r) = q.next()? {
        rows.push((0..n).map(|i| r.get_ref(i).map_or(DbVal::Null, from_sql)).collect());
    }
    Ok(Rows { cols, rows })
}

impl SqliteDb {
    fn writer(&self) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
        self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A read: on a reader when there are some. One that turns out to write
    /// (`WITH … DELETE`, a function with side effects) runs on the writer.
    fn select(&self, sql: &str, params: &[rusqlite::types::Value]) -> Result<Rows, DbError> {
        if let Some(rd) = &self.readers
            && let Some(c) = rd.take()
        {
            let r = select_on(&c, sql, params);
            rd.put(c);
            match r {
                Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ReadOnly) => {}
                r => return r.map_err(sqlite_err),
            }
        }
        select_on(&self.writer(), sql, params).map_err(sqlite_err)
    }

    fn exec(&self, sql: &str, params: &[rusqlite::types::Value]) -> Result<usize, DbError> {
        let c = self.writer();
        let mut st = c.prepare_cached(sql).map_err(sqlite_err)?;
        st.execute(rusqlite::params_from_iter(params)).map_err(sqlite_err)
    }
}

impl DbConn for SqliteDb {
    fn query(&self, table: &str, cols: &[&str], filter: Filter<'_>) -> Result<Rows, DbError> {
        let c = if cols.is_empty() { "*".to_string() } else { cols.iter().map(|c| ident(c)).collect::<Result<Vec<_>, _>>()?.join(", ") };
        let sql = format!("SELECT {c} FROM {}{}", ident(table)?, where_clause(filter, 1)?);
        self.select(&sql, &filter.iter().map(|(_, v)| to_sql(v)).collect::<Vec<_>>())
    }

    fn insert(&self, table: &str, cols: &[&str], vals: &[DbVal]) -> Result<(), DbError> {
        let c = cols.iter().map(|c| ident(c)).collect::<Result<Vec<_>, _>>()?.join(", ");
        let q = (1..=vals.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
        self.exec(&format!("INSERT INTO {} ({c}) VALUES ({q})", ident(table)?), &vals.iter().map(to_sql).collect::<Vec<_>>()).map(|_| ())
    }

    fn update(&self, table: &str, filter: Filter<'_>, set: &[(&str, DbVal)]) -> Result<usize, DbError> {
        let s = set.iter().zip(1usize..).map(|((c, _), n)| Ok(format!("{} = ?{n}", ident(c)?))).collect::<Result<Vec<_>, DbError>>()?.join(", ");
        let sql = format!("UPDATE {} SET {s}{}", ident(table)?, where_clause(filter, set.len().saturating_add(1))?);
        let params: Vec<_> = set.iter().map(|(_, v)| to_sql(v)).chain(filter.iter().map(|(_, v)| to_sql(v))).collect();
        self.exec(&sql, &params)
    }

    fn delete(&self, table: &str, filter: Filter<'_>) -> Result<usize, DbError> {
        let sql = format!("DELETE FROM {}{}", ident(table)?, where_clause(filter, 1)?);
        self.exec(&sql, &filter.iter().map(|(_, v)| to_sql(v)).collect::<Vec<_>>())
    }

    fn raw(&self, sql: &str) -> Result<Rows, DbError> {
        let t = sql.trim_start().to_ascii_lowercase();
        if t.starts_with("select") || t.starts_with("with") {
            self.select(sql, &[])
        } else if t.starts_with("pragma") {
            // A PRAGMA may set something: the writer's connection.
            select_on(&self.writer(), sql, &[]).map_err(sqlite_err)
        } else {
            let c = self.writer();
            if let Err(e) = c.execute_batch(sql) {
                // A batch that failed between BEGIN and COMMIT: every later
                // write would end up in its transaction, never committed.
                if !c.is_autocommit()
                    && let Err(e) = c.execute_batch("ROLLBACK")
                {
                    return Err(DbError::Conn(format!("sqlite rollback: {e}")));
                }
                return Err(sqlite_err(e));
            }
            Ok(Rows { cols: vec!["affected".into()], rows: vec![vec![DbVal::Int(crate::count_i64(c.changes()))]] })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("ferrosip-sqlite-{name}-{}", std::process::id()));
        #[allow(clippy::let_underscore_must_use, reason = "it may not exist")]
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("x.db").display().to_string()
    }

    #[test]
    fn a_failed_batch_leaves_no_transaction_open() {
        let path = temp("batch");
        let db = SqliteDb::open(&path).unwrap();
        db.raw("CREATE TABLE t (a INTEGER)").unwrap();
        assert!(db.raw("BEGIN; INSERT INTO t VALUES (1); INSERT INTO nope VALUES (1); COMMIT").is_err());
        db.insert("t", &["a"], &[DbVal::Int(2)]).unwrap();
        assert_eq!(db.query("t", &["a"], &[]).unwrap().rows, [[DbVal::Int(2)]], "committed, and only that");
    }

    #[test]
    fn a_file_has_a_writer_and_readers_in_wal_mode() {
        let db = SqliteDb::open(&temp("wal")).unwrap();
        assert!(db.readers.is_some());
        let mode = db.raw("PRAGMA journal_mode").unwrap();
        assert_eq!(mode.rows, [[DbVal::Str("wal".into())]]);
        db.raw("CREATE TABLE t (k TEXT, v INTEGER)").unwrap();
        db.insert("t", &["k", "v"], &["a".into(), DbVal::Int(1)]).unwrap();
        // A reader sees the write at once.
        assert_eq!(db.query("t", &["v"], &[("k", "a".into())]).unwrap().rows, [[DbVal::Int(1)]]);
        db.update("t", &[("k", "a".into())], &[("v", DbVal::Int(2))]).unwrap();
        assert_eq!(db.query("t", &["v"], &[("k", "a".into())]).unwrap().rows, [[DbVal::Int(2)]]);
        // A raw statement that writes, sent as a read, still runs (on the writer).
        db.raw("WITH x AS (SELECT 'a' AS k) DELETE FROM t WHERE k IN (SELECT k FROM x)").unwrap();
        assert!(db.query("t", &[], &[]).unwrap().rows.is_empty());
        db.insert("t", &["k", "v"], &["b".into(), DbVal::Int(3)]).unwrap();
        assert_eq!(db.raw("DELETE FROM t").unwrap().rows, [[DbVal::Int(1)]]);
    }

    #[test]
    fn readers_param() {
        assert!(SqliteDb::open(&format!("{}?readers=0", temp("r0"))).unwrap().readers.is_none(), "0: reads on the writer");
        assert_eq!(SqliteDb::open(&format!("{}?readers=2", temp("r2"))).unwrap().readers.unwrap().max, 2);
        assert!(matches!(SqliteDb::open(&format!("{}?readers=x", temp("rx"))), Err(DbError::Config(_))));
        assert!(SqliteDb::open(":memory:").unwrap().readers.is_none(), "memory: one connection");
    }

    #[test]
    fn a_reader_refuses_writes() {
        let db = SqliteDb::open(&temp("ro")).unwrap();
        db.raw("CREATE TABLE t (k TEXT)").unwrap();
        let c = db.readers.as_ref().unwrap().take().unwrap();
        let e = c.execute("INSERT INTO t VALUES ('x')", []).unwrap_err();
        assert_eq!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::ReadOnly), "{e}");
    }

    /// Readers in parallel with a writer: every read sees a consistent
    /// table, nothing fails with "database is locked".
    #[test]
    fn reads_and_writes_in_parallel() {
        let db = Arc::new(SqliteDb::open(&temp("par")).unwrap());
        db.raw("CREATE TABLE t (k INTEGER PRIMARY KEY, v INTEGER)").unwrap();
        let w = {
            let db = db.clone();
            std::thread::spawn(move || {
                for i in 0..500 {
                    db.insert("t", &["k", "v"], &[DbVal::Int(i), DbVal::Int(i)]).unwrap();
                }
            })
        };
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let db = db.clone();
                std::thread::spawn(move || {
                    let mut last = 0;
                    for _ in 0..200 {
                        let n = db.raw("SELECT count(*) FROM t").unwrap().rows[0][0].int().unwrap();
                        assert!(n >= last, "a reader went back in time: {n} < {last}");
                        last = n;
                    }
                })
            })
            .collect();
        w.join().unwrap();
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(db.raw("SELECT count(*) FROM t").unwrap().rows, [[DbVal::Int(500)]]);
        assert!(db.readers.as_ref().unwrap().idle.lock().unwrap().len() <= READERS);
    }
}
