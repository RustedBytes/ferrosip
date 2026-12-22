//! Production SQL drivers: `mysql://user:pass@host[:port]/db` (Kamailio
//! `db_mysql`) and `postgres://user:pass@host[:port]/db` (`db_postgres`).
//! Both share one query builder (identifier quoting and placeholders per
//! dialect) and a connection pool: a connection that fails at the
//! transport level is dropped and the statement retried once on a fresh
//! one, so a restarted database server is picked up without a restart.
//!
//! Writers and readers: writes (and raw SQL) go to the URL's server, the
//! primary. Reads (`query`) go to the replicas named by
//! `?replica=host[:port][,host[:port]…]` (same user, password and
//! database), in turn; a replica that can't be reached is left alone for
//! a few seconds and its reads go to the primary. Each server has its own
//! pool of at most `?pool_size=N` connections (default 8); a caller waits
//! for a free one rather than opening more.
//!
//! TLS: `postgres://…?sslmode=require` (encrypted, server not verified, as
//! in libpq), `sslmode=verify-full&sslrootcert=/path/ca.pem` (verified);
//! `mysql://…?ssl=1[&ssl_ca=/path/ca.pem][&ssl_verify=0|1]` (verified
//! against `ssl_ca` when given).

use crate::{DbConn, DbError, DbVal, Filter, Rows, take_params};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[cfg_attr(not(all(feature = "mysql", feature = "postgres")), allow(dead_code, reason = "one driver alone leaves the other dialect unused"))]
#[derive(Clone, Copy)]
enum Dialect {
    MySql,
    Pg,
}

impl Dialect {
    fn ident(self, s: &str) -> Result<String, String> {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("bad identifier {s:?}"));
        }
        Ok(match self {
            Dialect::MySql => format!("`{s}`"),
            Dialect::Pg => format!("\"{s}\""),
        })
    }

    fn ph(self, i: usize) -> String {
        match self {
            Dialect::MySql => "?".into(),
            Dialect::Pg => format!("${i}"),
        }
    }

    fn where_clause(self, filter: Filter<'_>, first: usize) -> Result<String, String> {
        if filter.is_empty() {
            return Ok(String::new());
        }
        let parts: Vec<String> =
            filter.iter().zip(first..).map(|((c, _), n)| Ok(format!("{} = {}", self.ident(c)?, self.ph(n)))).collect::<Result<_, String>>()?;
        Ok(format!(" WHERE {}", parts.join(" AND ")))
    }

    fn select(self, table: &str, cols: &[&str], filter: Filter<'_>) -> Result<(String, Vec<DbVal>), String> {
        let c = if cols.is_empty() { "*".to_string() } else { cols.iter().map(|c| self.ident(c)).collect::<Result<Vec<_>, _>>()?.join(", ") };
        Ok((format!("SELECT {c} FROM {}{}", self.ident(table)?, self.where_clause(filter, 1)?), filter.iter().map(|(_, v)| v.clone()).collect()))
    }

    fn insert(self, table: &str, cols: &[&str], vals: &[DbVal]) -> Result<(String, Vec<DbVal>), String> {
        let c = cols.iter().map(|c| self.ident(c)).collect::<Result<Vec<_>, _>>()?.join(", ");
        let q = (1..=vals.len()).map(|i| self.ph(i)).collect::<Vec<_>>().join(", ");
        Ok((format!("INSERT INTO {} ({c}) VALUES ({q})", self.ident(table)?), vals.to_vec()))
    }

    fn update(self, table: &str, filter: Filter<'_>, set: &[(&str, DbVal)]) -> Result<(String, Vec<DbVal>), String> {
        let s = set.iter().zip(1..).map(|((c, _), n)| Ok(format!("{} = {}", self.ident(c)?, self.ph(n)))).collect::<Result<Vec<_>, String>>()?.join(", ");
        let sql = format!("UPDATE {} SET {s}{}", self.ident(table)?, self.where_clause(filter, set.len().saturating_add(1))?);
        Ok((sql, set.iter().map(|(_, v)| v.clone()).chain(filter.iter().map(|(_, v)| v.clone())).collect()))
    }

    fn delete(self, table: &str, filter: Filter<'_>) -> Result<(String, Vec<DbVal>), String> {
        Ok((format!("DELETE FROM {}{}", self.ident(table)?, self.where_clause(filter, 1)?), filter.iter().map(|(_, v)| v.clone()).collect()))
    }
}

fn is_select(sql: &str) -> bool {
    let t = sql.trim_start().to_ascii_lowercase();
    t.starts_with("select") || t.starts_with("with") || t.starts_with("show") || t.starts_with("explain") || t.starts_with("describe")
}

/// Connections per server by default (`pool_size`).
const POOL_SIZE: usize = 8;
/// How long a caller waits for a free connection.
const POOL_WAIT: Duration = Duration::from_secs(10);
/// How long a replica that can't be reached is left alone.
const REPLICA_DOWN: Duration = Duration::from_secs(5);

/// At most `max` connections to one server: idle ones are reused, a caller
/// waits when all are in use.
struct Pool<C> {
    st: Mutex<PoolState<C>>,
    freed: Condvar,
    max: usize,
}

struct PoolState<C> {
    idle: Vec<C>,
    /// Open connections, idle or in use (or being opened).
    open: usize,
}

impl<C> Pool<C> {
    fn new(max: usize) -> Self {
        Self { st: Mutex::new(PoolState { idle: Vec::new(), open: 0 }), freed: Condvar::new(), max: max.max(1) }
    }

    /// Seeded with the connection opened to validate the URL.
    #[cfg(feature = "mysql")]
    fn with(max: usize, first: C) -> Self {
        let p = Self::new(max);
        p.lock().open = 1;
        p.put(Some(first));
        p
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState<C>> {
        self.st.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An idle connection, or `None`: a slot to open one in. Waits while
    /// every connection is in use.
    fn take(&self) -> Result<Option<C>, DbError> {
        let deadline = Instant::now().checked_add(POOL_WAIT);
        let mut g = self.lock();
        loop {
            if let Some(c) = g.idle.pop() {
                return Ok(Some(c));
            }
            if g.open < self.max {
                g.open = g.open.saturating_add(1);
                return Ok(None);
            }
            let left = deadline.map_or(POOL_WAIT, |d| d.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return Err(DbError::Conn(format!("all {} connections busy for {}s", self.max, POOL_WAIT.as_secs())));
            }
            g = self.freed.wait_timeout(g, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// Gives a connection back (`None`: it was closed, its slot is free).
    fn put(&self, c: Option<C>) {
        let mut g = self.lock();
        match c {
            Some(c) => g.idle.push(c),
            None => g.open = g.open.saturating_sub(1),
        }
        drop(g);
        self.freed.notify_one();
    }

    /// Runs `f` on a pooled connection. A broken connection
    /// ([`DbError::Conn`]) is dropped and `f` retried once on a fresh one;
    /// a refused statement is returned as is.
    fn run<R>(&self, connect: impl Fn() -> Result<C, DbError>, mut f: impl FnMut(&mut C) -> Result<R, DbError>) -> Result<R, DbError> {
        for attempt in 0..2 {
            let mut c = match self.take()? {
                Some(c) if attempt == 0 => c,
                // The retry: on a fresh connection (the idle ones likely
                // broke the same way), in this one's slot.
                _ => match connect() {
                    Ok(c) => c,
                    Err(e) => {
                        self.put(None);
                        return Err(e);
                    }
                },
            };
            match f(&mut c) {
                Ok(r) => {
                    self.put(Some(c));
                    return Ok(r);
                }
                Err(e @ (DbError::Stmt(_) | DbError::Config(_))) => {
                    self.put(Some(c));
                    return Err(e);
                }
                Err(e @ DbError::Conn(_)) => {
                    self.put(None);
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(DbError::Conn("no connection".into()))
    }
}

/// A read replica: its own pool, and when it last failed.
struct Replica<T, C> {
    target: T,
    pool: Pool<C>,
    down_until: Mutex<Option<Instant>>,
}

/// Where reads go: the replicas in turn (one that is down skipped). Empty:
/// the primary.
struct Reads<T, C> {
    replicas: Vec<Replica<T, C>>,
    next: AtomicUsize,
}

impl<T, C> Reads<T, C> {
    fn new(targets: Vec<T>, pool_size: usize) -> Self {
        let replicas = targets.into_iter().map(|target| Replica { target, pool: Pool::new(pool_size), down_until: Mutex::new(None) }).collect();
        Self { replicas, next: AtomicUsize::new(0) }
    }

    /// Runs a read on a replica that is up. `None`: none is (or there are
    /// none), the primary should. A replica that can't be reached is
    /// marked down and the read goes to the next one.
    fn run<R>(&self, connect: impl Fn(&T) -> Result<C, DbError>, mut f: impl FnMut(&mut C) -> Result<R, DbError>) -> Option<Result<R, DbError>> {
        let n = self.replicas.len();
        let first = self.next.fetch_add(1, Ordering::Relaxed);
        for k in 0..n {
            let rep = self.replicas.get(first.wrapping_add(k).checked_rem(n)?)?;
            let mut down = rep.down_until.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if down.is_some_and(|t| Instant::now() < t) {
                continue;
            }
            *down = None;
            drop(down);
            match rep.pool.run(|| connect(&rep.target), &mut f) {
                Err(DbError::Conn(_)) => {
                    *rep.down_until.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now().checked_add(REPLICA_DOWN);
                }
                r => return Some(r),
            }
        }
        None
    }
}

/// How long a server may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an open connection may stay silent while we wait on it.
const IO_TIMEOUT: Duration = Duration::from_secs(20);

/// Our own URL parameters: the pool size and the replicas' `host[:port]`s.
struct Topology {
    url: String,
    pool_size: usize,
    replicas: Vec<String>,
}

fn topology(url: &str) -> Result<Topology, DbError> {
    let (url, p) = take_params(url, &["pool_size", "replica"]);
    let pool_size = match p.get("pool_size") {
        None => POOL_SIZE,
        Some(n) => n.parse().ok().filter(|n| *n > 0).ok_or_else(|| DbError::Config(format!("pool_size={n:?}: a number of connections, 1 or more")))?,
    };
    let replicas = match p.get("replica") {
        None => Vec::new(),
        Some(list) => list.split(',').map(str::trim).filter(|h| !h.is_empty()).map(|h| with_host(&url, h)).collect::<Result<_, _>>()?,
    };
    Ok(Topology { url, pool_size, replicas })
}

/// `url` with its `host[:port]` replaced (user, password, database and
/// parameters kept).
fn with_host(url: &str, host: &str) -> Result<String, DbError> {
    let bad = || DbError::Config(format!("replica {host:?}: not usable with {url:?}"));
    if host.contains(['/', '@', '?']) {
        return Err(bad());
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let user = authority.rfind('@').map_or("", |i| authority.get(..=i).unwrap_or(""));
    Ok(format!("{scheme}://{user}{host}{tail}"))
}

#[cfg(feature = "mysql")]
mod my;
#[cfg(feature = "postgres")]
mod pg;
#[cfg(feature = "mysql")]
pub use my::MySqlDb;
#[cfg(feature = "postgres")]
pub use pg::PgDb;

#[cfg(test)]
mod tests {
    use super::*;

    /// A local TCP port nothing listens on (bound, then released): a
    /// connection attempt is refused at once.
    pub(super) fn closed_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn builder() {
        let (s, p) = Dialect::Pg.update("location", &[("username", "a".into())], &[("expires", DbVal::Int(5))]).unwrap();
        assert_eq!(s, r#"UPDATE "location" SET "expires" = $1 WHERE "username" = $2"#);
        assert_eq!(p, vec![DbVal::Int(5), DbVal::Str("a".into())]);
        let (s, _) = Dialect::MySql.select("subscriber", &["ha1"], &[("username", "a".into()), ("domain", "d".into())]).unwrap();
        assert_eq!(s, "SELECT `ha1` FROM `subscriber` WHERE `username` = ? AND `domain` = ?");
        assert!(Dialect::Pg.select("x; drop", &[], &[]).is_err());
    }

    #[test]
    fn url_params() {
        let (u, p) = take_params("postgres://u@h/db?sslmode=verify-full&sslrootcert=/ca.pem&connect_timeout=5", &["sslmode", "sslrootcert"]);
        assert_eq!(u, "postgres://u@h/db?connect_timeout=5");
        assert_eq!(p["sslmode"], "verify-full");
        assert_eq!(take_params("mysql://u@h/db?ssl=1", &["ssl"]).0, "mysql://u@h/db");
        let (_, p) = take_params("postgres://h/db?sslrootcert=%2Fetc%2Fmy%20ca.pem&sslmode=bad%zz%4", &["sslrootcert", "sslmode"]);
        assert_eq!(p["sslrootcert"], "/etc/my ca.pem", "values are percent-decoded");
        assert_eq!(p["sslmode"], "bad%zz%4", "malformed escapes stay as written");
    }

    fn s(v: &str) -> DbVal {
        DbVal::Str(v.into())
    }

    #[test]
    fn statements_per_dialect() {
        type Built = Result<(String, Vec<DbVal>), String>;
        let f: &[(&str, DbVal)] = &[("username", s("a")), ("domain", s("d"))];
        let set: &[(&str, DbVal)] = &[("expires", DbVal::Int(5)), ("q", DbVal::Null)];
        let cases: Vec<(Built, &str)> = vec![
            (Dialect::MySql.select("t", &[], &[]), "SELECT * FROM `t`"),
            (Dialect::Pg.select("t", &[], &[]), r#"SELECT * FROM "t""#),
            (Dialect::Pg.select("t", &["a", "b"], f), r#"SELECT "a", "b" FROM "t" WHERE "username" = $1 AND "domain" = $2"#),
            (Dialect::MySql.insert("t", &["a", "b", "c"], &[DbVal::Int(1), s("x"), DbVal::Null]), "INSERT INTO `t` (`a`, `b`, `c`) VALUES (?, ?, ?)"),
            (Dialect::Pg.insert("t", &["a", "b", "c"], &[DbVal::Int(1), s("x"), DbVal::Null]), r#"INSERT INTO "t" ("a", "b", "c") VALUES ($1, $2, $3)"#),
            (Dialect::MySql.update("t", f, set), "UPDATE `t` SET `expires` = ?, `q` = ? WHERE `username` = ? AND `domain` = ?"),
            (Dialect::Pg.update("t", f, set), r#"UPDATE "t" SET "expires" = $1, "q" = $2 WHERE "username" = $3 AND "domain" = $4"#),
            (Dialect::Pg.update("t", &[], set), r#"UPDATE "t" SET "expires" = $1, "q" = $2"#),
            (Dialect::MySql.delete("t", f), "DELETE FROM `t` WHERE `username` = ? AND `domain` = ?"),
            (Dialect::Pg.delete("t", &[]), r#"DELETE FROM "t""#),
        ];
        for (got, want) in cases {
            assert_eq!(got.unwrap().0, want);
        }
        let (_, params) = Dialect::Pg.update("t", f, set).unwrap();
        assert_eq!(params, [DbVal::Int(5), DbVal::Null, s("a"), s("d")], "SET values first, then the filter");
        let (_, params) = Dialect::MySql.select("t", &[], f).unwrap();
        assert_eq!(params, [s("a"), s("d")]);
    }

    #[test]
    fn identifiers_are_checked_everywhere() {
        let bad = ["", "a b", "a;b", "a`b", "a\"b", "a-b", "a.b", "é", "x)--"];
        for d in [Dialect::MySql, Dialect::Pg] {
            for b in bad {
                assert!(d.ident(b).is_err(), "{b:?}");
                assert!(d.select(b, &[], &[]).is_err() && d.select("t", &[b], &[]).is_err() && d.select("t", &[], &[(b, DbVal::Null)]).is_err(), "{b:?}");
                assert!(d.insert("t", &[b], &[DbVal::Null]).is_err() && d.update("t", &[], &[(b, DbVal::Null)]).is_err(), "{b:?}");
                assert!(d.delete("t", &[(b, DbVal::Null)]).is_err(), "{b:?}");
            }
            assert!(d.ident("Abc_123").is_ok());
        }
    }

    #[test]
    fn url_param_edge_cases() {
        // (url, url without our parameters, parameters taken)
        type Case = (&'static str, &'static str, &'static [(&'static str, &'static str)]);
        let cases: &[Case] = &[
            ("mysql://u@h/db", "mysql://u@h/db", &[]),
            ("mysql://u@h/db?", "mysql://u@h/db?", &[]),
            ("mysql://u@h/db?ssl", "mysql://u@h/db", &[("ssl", "")]),
            ("mysql://u@h/db?a=1&ssl=1&b=2", "mysql://u@h/db?a=1&b=2", &[("ssl", "1")]),
            ("mysql://u@h/db?ssl_ca=/a=b.pem&ssl=1", "mysql://u@h/db", &[("ssl_ca", "/a=b.pem"), ("ssl", "1")]),
            ("mysql://u@h/db?ssl=0&ssl=1", "mysql://u@h/db", &[("ssl", "1")]),
            ("mysql://u@h/db?sslx=1", "mysql://u@h/db?sslx=1", &[]),
        ];
        for (url, base, taken) in cases {
            let (u, p) = take_params(url, &["ssl", "ssl_ca"]);
            assert_eq!(u, *base, "{url}");
            let want: std::collections::HashMap<String, String> = taken.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            assert_eq!(p, want, "{url}");
        }
    }

    #[test]
    fn select_like_statements() {
        let cases = [
            ("SELECT 1", true),
            ("  select * from t", true),
            ("\nWITH x AS (SELECT 1) SELECT * FROM x", true),
            ("show tables", true),
            ("EXPLAIN SELECT 1", true),
            ("describe t", true),
            ("INSERT INTO t VALUES (1)", false),
            ("update t set a = 1", false),
            ("", false),
        ];
        for (sql, want) in cases {
            assert_eq!(is_select(sql), want, "{sql:?}");
        }
    }

    /// A pool of numbered fake connections, `idle` open and idle.
    fn pool(max: usize, idle: Vec<u32>) -> Pool<u32> {
        let p = Pool::new(max);
        p.lock().open = idle.len();
        p.lock().idle = idle;
        p
    }

    fn idle(p: &Pool<u32>) -> Vec<u32> {
        p.lock().idle.clone()
    }

    #[test]
    fn pool_retries_a_broken_connection_once() {
        use std::cell::Cell;
        let next = Cell::new(100u32);
        let connect = || {
            next.set(next.get() + 1);
            Ok(next.get())
        };
        let p = pool(8, vec![1]);
        // A statement error: no retry, the connection goes back.
        let calls = Cell::new(0);
        let r: Result<(), _> = p.run(connect, |_| {
            calls.set(calls.get() + 1);
            Err(DbError::Stmt("syntax".into()))
        });
        assert_eq!((r, calls.get()), (Err(DbError::Stmt("syntax".into())), 1));
        assert_eq!(idle(&p), [1]);
        // A broken pooled connection: dropped, the statement runs again on a new one.
        let used = std::cell::RefCell::new(Vec::new());
        let r = p.run(connect, |c| {
            used.borrow_mut().push(*c);
            if *c == 1 { Err(DbError::Conn("reset".into())) } else { Ok(*c) }
        });
        assert_eq!(r, Ok(101));
        assert_eq!(*used.borrow(), [1, 101]);
        assert_eq!(idle(&p), [101], "the broken one is gone, the new one kept");
        assert_eq!(p.lock().open, 1);
        // Broken twice: the error is returned and nothing is pooled.
        let r: Result<(), _> = p.run(connect, |_| Err(DbError::Conn("down".into())));
        assert_eq!(r, Err(DbError::Conn("down".into())));
        assert!(idle(&p).is_empty());
        assert_eq!(p.lock().open, 0, "both slots given back");
        // Connecting fails: that error, and the slot is free again.
        let r: Result<(), _> = p.run(|| Err(DbError::Conn("refused".into())), |_| Ok(()));
        assert_eq!(r, Err(DbError::Conn("refused".into())));
        assert_eq!(p.lock().open, 0);
    }

    #[test]
    fn pool_reuses_the_most_recent_connection() {
        let p = pool(2, vec![1, 2]);
        let r = p.run(|| Ok(9), |c| Ok(*c));
        assert_eq!(r, Ok(2), "the most recently pooled connection is used first");
        assert_eq!(p.lock().open, 2, "none opened");
    }

    /// At most `max` connections: the next caller waits for one to be
    /// given back, it doesn't open another.
    #[test]
    fn pool_is_bounded() {
        let p = std::sync::Arc::new(Pool::<u32>::new(2));
        let opened = std::sync::Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel();
        let threads: Vec<_> = (0..6)
            .map(|_| {
                let (p, opened, tx) = (p.clone(), opened.clone(), tx.clone());
                std::thread::spawn(move || {
                    p.run(
                        || Ok(u32::try_from(opened.fetch_add(1, Ordering::SeqCst)).unwrap()),
                        |_| {
                            tx.send(()).unwrap();
                            std::thread::sleep(Duration::from_millis(20));
                            Ok(())
                        },
                    )
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap().unwrap();
        }
        assert_eq!(rx.try_iter().count(), 6, "every statement ran");
        assert_eq!(opened.load(Ordering::SeqCst), 2, "only two connections were opened");
        assert_eq!(p.lock().open, 2);
    }

    #[test]
    fn replicas_take_turns_and_one_that_is_down_is_skipped() {
        fn connect(t: &&'static str) -> Result<&'static str, DbError> {
            if *t == "r2" { Err(DbError::Conn("refused".into())) } else { Ok(*t) }
        }
        let reads: Reads<&'static str, &'static str> = Reads::new(vec!["r1", "r2"], 2);
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(reads.run(connect, |c| Ok(c.to_string())));
        }
        // r2 is refused: its read goes to r1, and r2 is then left alone.
        assert!(seen.iter().all(|r| r.as_ref() == Some(&Ok("r1".to_string()))), "{seen:?}");
        assert!(reads.replicas[1].down_until.lock().unwrap().is_some());
        // A refused statement is the answer (not retried elsewhere).
        let r: Option<Result<(), _>> = reads.run(connect, |_| Err(DbError::Stmt("no table".into())));
        assert_eq!(r, Some(Err(DbError::Stmt("no table".into()))));
        // Every replica down: the primary answers.
        let none: Reads<&'static str, &'static str> = Reads::new(vec!["r2"], 2);
        assert!(none.run(connect, |c| Ok(c.to_string())).is_none());
        assert!(Reads::<&'static str, &'static str>::new(vec![], 2).run(connect, |_| Ok(())).is_none(), "no replicas");
    }

    #[test]
    fn topology_params() {
        let t = topology("postgres://u:p@db1:5432/k?sslmode=require&replica=db2,db3:5433&pool_size=3").unwrap();
        assert_eq!(t.url, "postgres://u:p@db1:5432/k?sslmode=require");
        assert_eq!(t.pool_size, 3);
        assert_eq!(t.replicas, ["postgres://u:p@db2/k?sslmode=require", "postgres://u:p@db3:5433/k?sslmode=require"]);
        let t = topology("mysql://u@h/k").unwrap();
        assert_eq!((t.pool_size, t.replicas.len()), (POOL_SIZE, 0));
        assert_eq!(with_host("mysql://h/k", "[::1]:3306").unwrap(), "mysql://[::1]:3306/k");
        assert_eq!(with_host("mysql://a:b@c@h", "r").unwrap(), "mysql://a:b@c@r", "the password may hold an @");
        for bad in ["postgres://h/k?pool_size=0", "postgres://h/k?pool_size=x", "postgres://h/k?replica=a/b", "postgres://h/k?replica=u@r"] {
            assert!(matches!(topology(bad), Err(DbError::Config(_))), "{bad}");
        }
    }
}
