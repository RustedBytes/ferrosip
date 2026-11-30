use super::*;

#[test]
fn refused_ip_unit_releases_nothing() {
    // Regression: the guard was built eagerly (`then_some`) and its Drop
    // gave back a unit on every refusal, letting one extra connection in.
    let lim = KeyedLimiter::new(1);
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let held = IpUnit::acquire(&lim, ip).expect("first");
    assert!(IpUnit::acquire(&lim, ip).is_none(), "at the limit");
    assert_eq!(lim.in_use(&ip), 1, "a refusal must not release the held unit");
    drop(held);
    assert_eq!(lim.in_use(&ip), 0);
}

#[test]
fn connection_slots_are_reserved_atomically_and_given_back() {
    let t = TcpService::new(TcpOpts { max_connections: 2, ..TcpOpts::default() }, None).unwrap();
    let a = t.reserve().expect("first slot");
    let b = t.reserve().expect("second slot");
    assert!(t.reserve().is_none(), "limit reached");
    assert_eq!(t.active_connections(), 2);
    drop(a); // an early return before adopt() gives the slot back
    assert_eq!(t.active_connections(), 1);
    b.keep(); // adopted: stays counted until release()
    let c = t.reserve().expect("freed slot is reusable");
    assert_eq!(t.active_connections(), 2);
    drop(c);
    assert_eq!(t.active_connections(), 1);
}

#[test]
fn slots_never_overshoot_under_concurrency() {
    let t = TcpService::new(TcpOpts { max_connections: 64, ..TcpOpts::default() }, None).unwrap();
    let got: usize = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    let mut n = 0;
                    for _ in 0..100 {
                        if let Some(slot) = t.reserve() {
                            slot.keep();
                            n += 1;
                        }
                    }
                    n
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(got, 64);
    assert_eq!(t.active_connections(), 64);
}

/// A plain TCP connection to a loopback listener, published in `t` as if
/// accepted from `peer`.
fn fake_conn(t: &TcpService, l: &std::net::TcpListener, proto: Proto, peer: &str) -> Arc<Conn> {
    let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let conn = t.new_conn(TcpStream::from_std(s), peer.parse().unwrap(), proto, ConnIo::Plain(Vec::new()), false);
    t.adopt(&conn, t.reserve().unwrap(), None);
    conn
}

fn to(proto: Proto, addr: &str) -> Dest {
    Dest::new(proto, addr.parse().unwrap())
}

#[test]
fn aliases_route_to_their_connection_until_it_dies() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let t = TcpService::new(TcpOpts { accept_aliases: true, ..TcpOpts::default() }, None).unwrap();
    let c = fake_conn(&t, &l, Proto::Tcp, "192.0.2.1:40000");
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:40000")), Some(c.id), "by peer address");
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:5060")), None);
    t.add_alias(c.id, "192.0.2.1:5060".parse().unwrap());
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:5060")), Some(c.id), "by alias");
    assert_eq!(t.conn_to(&to(Proto::Tls, "192.0.2.1:5060")), None, "per transport");
    t.add_alias(c.id, "192.0.2.1:40000".parse().unwrap()); // the peer itself
    t.add_alias(c.id, "192.0.2.1:5060".parse().unwrap()); // again
    t.add_alias(9999, "192.0.2.1:6000".parse().unwrap()); // no such connection
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:6000")), None);
    let info = t.connections();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].aliases, ["192.0.2.1:5060".parse::<SocketAddr>().unwrap()], "no duplicates, not the peer");
    for port in 6001..6020 {
        t.add_alias(c.id, SocketAddr::new("192.0.2.1".parse().unwrap(), port));
    }
    assert_eq!(t.connections()[0].aliases.len(), 8, "at most 8 aliases per connection");
    t.kill(&c);
    for a in ["192.0.2.1:40000", "192.0.2.1:5060", "192.0.2.1:6001"] {
        assert_eq!(t.conn_to(&to(Proto::Tcp, a)), None, "{a} after the connection died");
    }
    t.add_alias(c.id, "192.0.2.1:7000".parse().unwrap());
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:7000")), None, "no alias for a dead connection");
}

#[test]
fn aliases_are_ignored_unless_enabled() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let t = TcpService::new(TcpOpts::default(), None).unwrap();
    assert!(!t.accepts_aliases());
    let c = fake_conn(&t, &l, Proto::Tcp, "192.0.2.1:40000");
    t.add_alias(c.id, "192.0.2.1:5060".parse().unwrap());
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:5060")), None);
    assert!(t.connections()[0].aliases.is_empty());
}

#[test]
fn lookup_by_connection_id_and_address() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let t = TcpService::new(TcpOpts { accept_aliases: true, ..TcpOpts::default() }, None).unwrap();
    let old = fake_conn(&t, &l, Proto::Tcp, "192.0.2.1:40000");
    let new = fake_conn(&t, &l, Proto::Tcp, "192.0.2.1:40000");
    let tls = fake_conn(&t, &l, Proto::Tls, "192.0.2.2:5061");
    assert!(old.id < new.id && new.id < tls.id, "ids increase");
    let mut d = to(Proto::Tcp, "192.0.2.1:40000");
    assert_eq!(t.conn_to(&d), Some(new.id), "the newest connection to an address wins");
    d.conn = Some(old.id);
    assert_eq!(t.conn_to(&d), Some(old.id), "an explicit connection id wins");
    d.conn = Some(tls.id);
    assert_eq!(t.conn_to(&d), Some(new.id), "an id of another transport falls back to the address");
    t.kill(&old);
    assert_eq!(t.conn_to(&to(Proto::Tcp, "192.0.2.1:40000")), Some(new.id), "killing the old one keeps the newer mapping");
    d.conn = Some(old.id);
    assert_eq!(t.conn_to(&d), Some(new.id), "a dead id falls back to the address");
    assert_eq!(t.conn_to(&to(Proto::Udp, "192.0.2.1:40000")), None);
    let ids: Vec<ConnId> = t.connections().iter().map(|c| c.id).collect();
    assert_eq!(ids, [new.id, tls.id], "sorted by id, dead ones gone");
}

#[test]
fn complete_message_checks() {
    let mut inflated = Vec::new();
    assert_eq!(complete_message(b"OPTIONS", op::TEXT, false, None, &mut inflated, 100), Ok(&b"OPTIONS"[..]));
    assert_eq!(complete_message(&[0xff, 0xfe], op::BINARY, false, None, &mut inflated, 100), Ok(&[0xff, 0xfe][..]), "binary need not be UTF-8");
    assert_eq!(complete_message(&[0xff, 0xfe], op::TEXT, false, None, &mut inflated, 100), Err((ws::close::INVALID_DATA, "TEXT message is not valid UTF-8")));
    assert_eq!(complete_message(b"x", op::TEXT, true, None, &mut inflated, 100).unwrap_err().0, ws::close::PROTOCOL_ERROR, "RSV1 without deflate");
    let mut inf = ws::Inflater::new(ws::Deflate { client_no_context_takeover: false });
    let z = ws::with_deflated("héllo".as_bytes(), <[u8]>::to_vec).unwrap();
    let mut inflated = Vec::new();
    assert_eq!(complete_message(&z, op::TEXT, true, Some(&mut inf), &mut inflated, 100), Ok("héllo".as_bytes()));
    let mut inflated = Vec::new();
    assert_eq!(
        complete_message(b"plain", op::TEXT, false, Some(&mut inf), &mut inflated, 100),
        Ok(&b"plain"[..]),
        "uncompressed frames on a deflate connection"
    );
    let z = ws::with_deflated(&[0xff; 10], <[u8]>::to_vec).unwrap();
    let mut inflated = Vec::new();
    assert_eq!(complete_message(&z, op::TEXT, true, Some(&mut inf), &mut inflated, 100).unwrap_err().0, ws::close::INVALID_DATA, "checked after inflating");
}
