//! Against real servers, when given (skipped otherwise):
//!
//! ```text
//! FERROSIP_TEST_PG=postgres://u:p@127.0.0.1:5432/db \
//! FERROSIP_TEST_MYSQL=mysql://u:p@127.0.0.1:3306/db \
//! cargo test -p sip-db --features postgres,mysql --test servers
//! ```
//!
//! Each URL is used as the primary and, again, as its own replica (so reads
//! go through the reader pool), and with a replica that can't be reached.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::string_slice, reason = "a test")]

use sip_db::{DbConn, DbVal, connect};
use std::sync::Arc;

fn urls() -> Vec<String> {
    ["FERROSIP_TEST_PG", "FERROSIP_TEST_MYSQL"].iter().filter_map(|k| std::env::var(k).ok()).collect()
}

/// The URL's `host:port`.
fn host(url: &str) -> &str {
    let rest = url.split_once("://").unwrap().1;
    let auth = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    auth.rsplit_once('@').map_or(auth, |(_, h)| h)
}

fn with(url: &str, q: &str) -> String {
    format!("{url}{}{q}", if url.contains('?') { '&' } else { '?' })
}

fn s(v: &str) -> DbVal {
    DbVal::Str(v.into())
}

fn crud(db: &Arc<dyn DbConn>, table: &str) {
    #[allow(clippy::let_underscore_must_use, reason = "it may not exist")]
    let _ = db.raw(&format!("DROP TABLE {table}"));
    db.raw(&format!("CREATE TABLE {table} (k VARCHAR(64) PRIMARY KEY, v BIGINT)")).unwrap();
    for i in 0..50 {
        db.insert(table, &["k", "v"], &[s(&format!("k{i}")), DbVal::Int(i)]).unwrap();
    }
    // The same statements again and again: prepared once per connection.
    for i in 0..50 {
        let r = db.query(table, &["v"], &[("k", s(&format!("k{i}")))]).unwrap();
        assert_eq!(r.rows, [[DbVal::Int(i)]], "{table} k{i}");
    }
    assert_eq!(db.update(table, &[("k", s("k1"))], &[("v", DbVal::Int(100))]).unwrap(), 1);
    assert_eq!(db.query(table, &["v"], &[("k", s("k1"))]).unwrap().rows, [[DbVal::Int(100)]]);
    assert_eq!(db.delete(table, &[("k", s("k2"))]).unwrap(), 1);
    assert!(db.query(table, &[], &[("k", s("k2"))]).unwrap().rows.is_empty());
    // A refused statement, then the same text works once the table exists.
    assert!(!db.query("nosuch_t", &[], &[]).unwrap_err().is_conn());
    let n = db.raw(&format!("SELECT count(*) AS n FROM {table}")).unwrap();
    assert_eq!(n.rows[0][0].int(), Some(49));
    db.raw(&format!("DROP TABLE {table}")).unwrap();
}

#[test]
fn primary_only() {
    for url in urls() {
        crud(&connect(&url).unwrap(), "fs_t_primary");
    }
}

#[test]
fn reads_on_a_replica() {
    for url in urls() {
        let db = connect(&with(&url, &format!("replica={}", host(&url)))).unwrap();
        crud(&db, "fs_t_replica");
    }
}

#[test]
fn a_replica_that_is_down_leaves_reads_to_the_primary() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    for url in urls() {
        let db = connect(&with(&url, &format!("replica=127.0.0.1:{closed}"))).unwrap();
        crud(&db, "fs_t_down");
    }
}

/// Many threads on a pool of 2: they wait their turn, nothing fails.
#[test]
fn a_small_pool_serves_many_threads() {
    for url in urls() {
        let db = connect(&with(&url, "pool_size=2")).unwrap();
        #[allow(clippy::let_underscore_must_use, reason = "it may not exist")]
        let _ = db.raw("DROP TABLE fs_t_pool");
        db.raw("CREATE TABLE fs_t_pool (k VARCHAR(64) PRIMARY KEY, v BIGINT)").unwrap();
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let db = db.clone();
                std::thread::spawn(move || {
                    for i in 0..20 {
                        let k = format!("t{t}-{i}");
                        db.insert("fs_t_pool", &["k", "v"], &[s(&k), DbVal::Int(i)]).unwrap();
                        assert_eq!(db.query("fs_t_pool", &["v"], &[("k", s(&k))]).unwrap().rows, [[DbVal::Int(i)]]);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(db.raw("SELECT count(*) FROM fs_t_pool").unwrap().rows[0][0].int(), Some(160));
        db.raw("DROP TABLE fs_t_pool").unwrap();
    }
}
