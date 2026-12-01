//! tm through a real routing (`ferrosip test`: the real modules, a network
//! that records what is sent): failure routes, forking in parallel and by
//! q-value, branch and reply routes, CANCEL, timers and tm's own replies.
//! Each `test` block below is one case; the Rust test checks they all pass.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

use std::path::PathBuf;
use std::process::Command;

const ROUTING: &str = r#"
route main(msg: Request) {
    if msg.method == CANCEL {
        relay(msg)
    }
    match msg.ruri.user {
        "fail" => {
            kamailio.call("t_on_failure", "TO_VM")
            msg.dst_uri = "sip:10.0.0.5:5060"
            relay(msg)
        }
        "failreply" => {
            kamailio.call("t_on_failure", "OWN_REPLY")
            msg.dst_uri = "sip:10.0.0.5:5060"
            relay(msg)
        }
        "fork" => {
            kamailio.call("append_branch", "sip:carol@10.0.0.7:5060")
            txn.set_timeout(1s, 1s)
            msg.dst_uri = "sip:10.0.0.5:5060"
            relay(msg)
        }
        "serial" => {
            kamailio.call("append_branch", "sip:hi@10.0.0.8:5060", "0.9")
            kamailio.call("append_branch", "sip:lo@10.0.0.9:5060", "0.1")
            kamailio.call("t_load_contacts")
            kamailio.call("t_next_contacts")
            kamailio.call("t_on_failure", "NEXT")
            relay(msg)
        }
        "branch" => {
            kamailio.call("append_branch", "sip:dropme@10.0.0.7:5060")
            kamailio.call("t_on_branch", "BR")
            msg.dst_uri = "sip:10.0.0.5:5060"
            relay(msg)
        }
        "onreply" => {
            kamailio.call("t_on_reply", "RPL")
            msg.dst_uri = "sip:10.0.0.5:5060"
            relay(msg)
        }
        "await" => {
            msg.dst_uri = "sip:10.0.0.5:5060"
            let res = await txn.relay(msg, timeout: 1s)
            match res {
                Final(r) if r.code == BusyHere => reply(TemporarilyUnavailable, "Busy, retry")
                Timeout => reply(ServiceUnavailable, "Nobody home")
                Final(r) => forward(r)
            }
        }
        "slow" => {
            txn.set_timeout(500ms, 500ms)
            msg.dst_uri = "sip:10.0.0.5:5060"
            relay(msg)
        }
        "unresolvable" => {
            msg.dst_uri = "sip:no-such-host.invalid:5060"
            relay(msg)
        }
        "asyncbad" => {
            msg.dst_uri = "sip:no-such-host.invalid:5060"
            kamailio.call("async_sleep", "1")
            relay(msg)
        }
        "isset" => {
            if kamailio.call("t_is_set", "failure_route") {
                reply(500, "armed too early")
            }
            kamailio.call("t_on_failure", "TO_VM")
            if kamailio.call("t_is_set", "failure_route") && !kamailio.call("t_is_set", "branch_route") {
                reply(OK, "failure armed")
            }
            reply(500, "not armed")
        }
        "uacsend" => {
            kamailio.call("t_uac_send", "MESSAGE", "sip:x@10.0.0.30:5060", "", "", "X-From-Uac: 1\r\nContent-Type: text/plain\r\n", "hi")
            if !kamailio.call("t_uac_send", "INVITE", "sip:x@10.0.0.30:5060", "", "", "", "") {
                reply(OK, "sent, INVITE refused")
            }
            reply(500, "INVITE accepted")
        }
        "park" => {
            kamailio.call("t_suspend")
            pv("$shv(idx)") = pv("$T(id_index)")
            pv("$shv(lbl)") = pv("$T(id_label)")
            exit
        }
        "unpark" => {
            if kamailio.call("t_continue", pv("$shv(idx)"), pv("$shv(lbl)"), "resumed") {
                reply(OK, "continued")
            }
            reply(500, "no such transaction")
        }
        "local" => {
            txn.create()
            txn.reply(Accepted, "Taken here")
        }
        _ => relay(msg)
    }
}

fn resumed(msg: Request) -> Action {
    msg.dst_uri = "sip:10.0.0.40:5060"
    relay(msg)
}

on kamailio.failure_route(msg: Request, name: "TO_VM") {
    if txn.code == BusyHere || txn.code == RequestTimeout {
        msg.ruri = "sip:vm@10.0.0.20:5060"
        msg.dst_uri = "sip:10.0.0.20:5060"
        txn.relay(msg)
    }
}

on kamailio.failure_route(msg: Request, name: "OWN_REPLY") {
    if txn.status_is("4[0-9][0-9]") {
        txn.reply(Forbidden, "Rewritten in failure_route")
    }
}

on kamailio.failure_route(msg: Request, name: "NEXT") {
    if kamailio.call("t_next_contacts") {
        kamailio.call("t_on_failure", "NEXT")
        txn.relay(msg)
    }
}

on kamailio.branch_route(msg: Request, name: "BR") {
    if msg.ruri.user == "dropme" {
        drop
    }
}

on kamailio.onreply_route(msg: Reply, name: "RPL") {
    if txn.code == Ringing {
        drop
    }
}

test "a 486 runs the failure route, which relays to voicemail" {
    send("INVITE sip:fail@example.com")
    assert(relays() == 1)
    assert(relay_dest() == "10.0.0.5:5060")
    answer(BusyHere)
    assert(relays() == 2)
    assert(relay_uri(2) == "sip:vm@10.0.0.20:5060")
    assert(reply_code() == 0)
    answer(OK)
    assert(reply_code() == OK)
}

test "a 404 the failure route ignores goes upstream as received" {
    send("INVITE sip:fail@example.com")
    answer(NotFound)
    assert(relays() == 1)
    assert(reply_code() == NotFound)
}

test "a failure route may answer with its own reply" {
    send("INVITE sip:failreply@example.com")
    answer(NotFound)
    assert(reply_code() == Forbidden)
    assert(reply_reason() == "Rewritten in failure_route")
}

test "a 5xx is not matched by the failure route's 4xx pattern" {
    send("INVITE sip:failreply@example.com")
    answer(ServiceUnavailable)
    assert(reply_code() == 500)
}

test "append_branch forks in parallel" {
    send("INVITE sip:fork@example.com")
    assert(relays() == 2)
    assert(relay_dest(1) == "10.0.0.5:5060")
    assert(relay_uri(2) == "sip:carol@10.0.0.7:5060")
}

test "a 486 from one branch waits for the other, then wins over its 408" {
    send("INVITE sip:fork@example.com")
    answer(BusyHere)
    assert(reply_code() == 0)
    wait(2500ms)
    assert(reply_code() == BusyHere)
}

test "a 200 from one branch goes upstream at once" {
    send("INVITE sip:fork@example.com")
    answer(OK)
    assert(reply_code() == OK)
}

test "t_load_contacts / t_next_contacts fork by q-value, one group at a time" {
    send("INVITE sip:serial@10.0.0.4:5060")
    assert(relays() == 1)
    assert(relay_uri(1) == "sip:hi@10.0.0.8:5060")
    answer(TemporarilyUnavailable)
    assert(relays() == 2)
    assert(relay_uri(2) == "sip:lo@10.0.0.9:5060")
    answer(BusyHere)
    // An R-URI without a q-value comes last (Kamailio's Q_UNSPECIFIED).
    assert(relays() == 3)
    assert(relay_uri(3) == "sip:serial@10.0.0.4:5060")
    answer(Decline)
    assert(reply_code() == Decline)
}

test "serial forking stops at the first 2xx" {
    send("INVITE sip:serial@10.0.0.4:5060")
    answer(OK)
    assert(relays() == 1)
    assert(reply_code() == OK)
}

test "a branch route can drop one branch" {
    send("INVITE sip:branch@example.com")
    assert(relays() == 1)
    assert(relay_dest() == "10.0.0.5:5060")
}

test "an onreply route can drop a provisional, not the final" {
    send("INVITE sip:onreply@example.com")
    answer(Ringing)
    answer(OK)
    assert(reply_code() == OK)
}

test "await: a 486 is handled by the code after it" {
    send("INVITE sip:await@example.com")
    answer(BusyHere)
    assert(reply_code() == TemporarilyUnavailable)
    assert(reply_reason() == "Busy, retry")
}

test "await: no answer within the timeout is a Timeout" {
    send("INVITE sip:await@example.com")
    wait(1500ms)
    assert(reply_code() == ServiceUnavailable)
    assert(reply_reason() == "Nobody home")
}

test "await: a 2xx goes upstream" {
    send("INVITE sip:await@example.com")
    answer(OK)
    assert(reply_code() == OK)
}

test "a silent next hop gets tm's own 408 after fr_timer" {
    send("MESSAGE sip:slow@example.com")
    assert(relays() == 1)
    wait(1500ms)
    assert(reply_code() == RequestTimeout)
}

test "a ringing INVITE times out on fr_inv_timer" {
    send("INVITE sip:slow@example.com")
    answer(Ringing)
    assert(reply_code() == 0)
    wait(1500ms)
    assert(reply_code() == RequestTimeout)
}

test "an unresolvable $du fails the relay: tm answers 478, nothing goes to the R-URI" {
    send("INVITE sip:unresolvable@10.0.0.4:5060")
    assert(relays() == 0)
    assert(reply_code() == 478)
}

test "an unresolvable $du survives async_sleep: still 478 after resuming" {
    send("INVITE sip:asyncbad@10.0.0.4:5060")
    wait(1500ms)
    assert(relays() == 0)
    assert(reply_code() == 478)
}

test "t_is_set tells which routes are armed" {
    send("MESSAGE sip:isset@example.com")
    assert(reply_code() == OK)
    assert(reply_reason() == "failure armed")
}

test "t_uac_send sends its own request; an INVITE is refused" {
    send("MESSAGE sip:uacsend@example.com")
    assert(reply_code() == OK)
    assert(reply_reason() == "sent, INVITE refused")
    assert(relays() == 1)
    assert(relay_uri() == "sip:x@10.0.0.30:5060")
}

test "t_suspend parks a request and t_continue resumes it in a named route" {
    send("""INVITE sip:park@example.com
Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKpark1
From: <sip:a@example.com>;tag=pk
Call-ID: park-1
CSeq: 1 INVITE
""")
    assert(relays() == 0)
    assert(reply_code() == 0)
    send("MESSAGE sip:unpark@example.com")
    assert(reply_code() == OK)
    assert(relays() == 1)
    assert(relay_dest() == "10.0.0.40:5060")
    // The same transaction can't be continued twice.
    send("MESSAGE sip:unpark@example.com")
    assert(reply_reason() == "no such transaction")
}

test "a transaction answered locally with t_reply" {
    send("MESSAGE sip:local@example.com")
    assert(relays() == 0)
    assert(reply_code() == Accepted)
    assert(reply_reason() == "Taken here")
}

test "a retransmitted INVITE is absorbed, not relayed again" {
    send("""INVITE sip:bob@10.0.0.5:5060
Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKretx1
From: <sip:a@example.com>;tag=r1
Call-ID: retx-1
CSeq: 1 INVITE
""")
    assert(relays() == 1)
    send("""INVITE sip:bob@10.0.0.5:5060
Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKretx1
From: <sip:a@example.com>;tag=r1
Call-ID: retx-1
CSeq: 1 INVITE
""")
    assert(relays() == 0)
}

test "a CANCEL ends the ringing INVITE with 487" {
    send("""INVITE sip:bob@10.0.0.5:5060
Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKcan1
From: <sip:a@example.com>;tag=c1
Call-ID: cancel-1
CSeq: 1 INVITE
""")
    answer(Ringing)
    send("""CANCEL sip:bob@10.0.0.5:5060
Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bKcan1
From: <sip:a@example.com>;tag=c1
Call-ID: cancel-1
CSeq: 1 CANCEL
""")
    assert(reply_code() == OK)
}
"#;

fn fixture() -> PathBuf {
    let d = std::env::temp_dir().join(format!("ferrosip-tm-routing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("ferrosip.toml"), "[routing]\nentry = \"main.fsr\"\n").unwrap();
    std::fs::write(d.join("main.fsr"), ROUTING).unwrap();
    d
}

#[test]
fn tm_behaves_as_the_routing_tests_say() {
    let d = fixture();
    let out = Command::new(env!("CARGO_BIN_EXE_ferrosip")).current_dir(&d).args(["test", "--config", "ferrosip.toml"]).output().unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&d);
    assert!(out.status.success(), "routing tests failed:\n{stdout}\n{stderr}");
    assert!(!stdout.contains("FAIL"), "{stdout}");
}
