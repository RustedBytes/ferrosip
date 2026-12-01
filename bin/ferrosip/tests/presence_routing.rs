//! The presence server through a real routing (`ferrosip test`): SUBSCRIBE
//! gets 200 and a first NOTIFY, a PUBLISH notifies the watcher, an
//! unsubscribe ends the subscription, and the error replies.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

use std::path::PathBuf;
use std::process::Command;

const ROUTING: &str = r#"
route main(msg: Request) {
    match msg.method {
        PUBLISH => kamailio.call("handle_publish")
        SUBSCRIBE => kamailio.call("handle_subscribe")
        _ => reply(MethodNotAllowed)
    }
}

test "a SUBSCRIBE is accepted and the watcher gets a first NOTIFY" {
    send("""SUBSCRIBE sip:alice@example.com
From: <sip:bob@example.com>;tag=w1
Call-ID: sub-1
Contact: <sip:bob@192.0.2.9:5060>
Event: presence
Expires: 300
""")
    assert(reply_code() == OK)
    assert(relays() == 1)
    assert(relay_uri() == "sip:bob@192.0.2.9:5060")
    // No route set: back to where the SUBSCRIBE came from (a watcher behind NAT).
    assert(relay_dest() == "127.0.0.1:5060")
}

test "a PUBLISH notifies the watcher with the new state" {
    send("""SUBSCRIBE sip:alice@example.com
From: <sip:bob@example.com>;tag=w2
Call-ID: sub-2
Contact: <sip:bob@192.0.2.9:5060>
Event: presence
Expires: 300
""")
    assert(reply_code() == OK)
    answer(OK)
    send("""PUBLISH sip:alice@example.com
From: <sip:alice@example.com>;tag=p1
Event: presence
Expires: 60
Content-Type: application/pidf+xml

<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" entity="sip:alice@example.com"><tuple id="t1"><status><basic>open</basic></status></tuple></presence>""")
    assert(reply_code() == OK)
    assert(relays() == 1)
    assert(relay_uri() == "sip:bob@192.0.2.9:5060")
}

test "an unsubscribe (Expires: 0) is answered and ends with a final NOTIFY" {
    send("""SUBSCRIBE sip:alice@example.com
From: <sip:bob@example.com>;tag=w3
Call-ID: sub-3
Contact: <sip:bob@192.0.2.9:5060>
Event: presence
Expires: 0
""")
    assert(reply_code() == OK)
    assert(relays() == 1)
}

test "an unknown event package gets 489" {
    send("""SUBSCRIBE sip:alice@example.com
Contact: <sip:bob@192.0.2.9:5060>
Event: no-such-package
""")
    assert(reply_code() == 489)
    assert(relays() == 0)
}

test "a PUBLISH without a body for a new publication gets 400" {
    send("""PUBLISH sip:alice@example.com
Event: presence
""")
    assert(reply_code() == BadRequest)
}

test "a PUBLISH with an unknown entity tag gets 412" {
    send("""PUBLISH sip:alice@example.com
Event: presence
SIP-If-Match: nope
""")
    assert(reply_code() == 412)
}
"#;

fn fixture() -> PathBuf {
    let d = std::env::temp_dir().join(format!("ferrosip-presence-routing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("ferrosip.toml"), "[modules.presence]\n[modules.presence_xml]\n\n[routing]\nentry = \"main.fsr\"\n").unwrap();
    std::fs::write(d.join("main.fsr"), ROUTING).unwrap();
    d
}

#[test]
fn presence_behaves_as_the_routing_tests_say() {
    let d = fixture();
    let out = Command::new(env!("CARGO_BIN_EXE_ferrosip")).current_dir(&d).args(["test", "--config", "ferrosip.toml"]).output().unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&d);
    assert!(out.status.success(), "routing tests failed:\n{stdout}\n{stderr}");
}
