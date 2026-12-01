#!/usr/bin/env python3
"""Smoke test of these examples against a running ferrosip: routing.fsr and
ferrosip.toml (on free ports), the router and the client.

    python3 smoke_test.py                       # the Python client and router
    python3 smoke_test.py --client go/ferrosipctl --router "go/ferrosipctl router"
    FERROSIP=path/to/ferrosip python3 smoke_test.py

Run gen.sh first (python/ and, for Go, go/). It needs grpcio installed and
a ferrosip build (default: target/release/ferrosip of this checkout). It
registers a phone, uses each client command, and sends calls through the
router: carrier-a busy then carrier-b answers, both failing, a premium
number refused. Then it pushes blocked.csv into the blocked table: a
blocked number is refused, and passes again once deleted.
"""

import os
import re
import socket
import subprocess
import shutil
import sys
import tempfile
import time

EX = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(EX))
FERROSIP = os.environ.get("FERROSIP", f"{ROOT}/target/release/ferrosip")
PY = sys.executable


def command(flag, default):
    """A command line from --client / --router; a relative program is in this directory."""
    if flag not in sys.argv:
        return default
    cmd = sys.argv[sys.argv.index(flag) + 1].split()
    return [os.path.join(EX, cmd[0]) if os.sep in cmd[0] and not os.path.isabs(cmd[0]) else cmd[0]] + cmd[1:]


CLIENT = command("--client", [PY, f"{EX}/python/ferrosipctl.py"])
ROUTER = command("--router", [PY, f"{EX}/python/router.py"])
WORK = tempfile.mkdtemp(prefix="ferrosip-grpc-examples-")


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(5)
    return s


SIP, GRPC, RTR = port(), port(), port()
TOKEN = "s3cret"
os.makedirs(WORK, exist_ok=True)
toml = open(f"{EX}/ferrosip.toml").read()
toml = toml.replace("127.0.0.1:5060", f"127.0.0.1:{SIP}").replace("127.0.0.1:50051", f"127.0.0.1:{GRPC}").replace("127.0.0.1:50052", f"127.0.0.1:{RTR}")
toml = toml.replace("[core]\n", '[core]\nrpc_socket = "none"\n')
open(f"{WORK}/ferrosip.toml", "w").write(toml)
open(f"{WORK}/routing.fsr", "w").write(open(f"{EX}/routing.fsr").read())

ca, cb, caller = udp(), udp(), udp()
procs = []
fails = 0


def check(ok, what):
    global fails
    print(("ok   " if ok else "FAIL ") + what, flush=True)
    fails += not ok


try:
    env = dict(os.environ, GRPC_TOKEN=TOKEN)
    router = subprocess.Popen(
        ROUTER
        + [
            "--listen",
            f"127.0.0.1:{RTR}",
            "--carrier",
            f"carrier-a=sip:127.0.0.1:{ca.getsockname()[1]}",
            "--carrier",
            f"carrier-b=sip:127.0.0.1:{cb.getsockname()[1]}",
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    procs.append(router)
    print(router.stdout.readline().strip())
    fs = subprocess.Popen([FERROSIP, "--config", "ferrosip.toml"], cwd=WORK, env=env, stderr=subprocess.PIPE, text=True)
    procs.append(fs)
    for line in fs.stderr:
        if "grpc: listening on" in line:
            break
    cenv = dict(os.environ, FERROSIP_GRPC=f"127.0.0.1:{GRPC}", FERROSIP_TOKEN=TOKEN)

    def ctl(*args, token=True):
        e = cenv if token else {k: v for k, v in cenv.items() if k != "FERROSIP_TOKEN"}
        r = subprocess.run(CLIENT + list(args), env=e, capture_output=True, text=True, timeout=20, cwd=f"{EX}/python")
        return r.returncode, r.stdout + r.stderr

    proxy = ("127.0.0.1", SIP)
    at = "127.0.0.1:%d" % caller.getsockname()[1]

    def register(cseq):
        caller.sendto(
            (
                f"REGISTER sip:example.com SIP/2.0\r\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-r{cseq}\r\nMax-Forwards: 70\r\n"
                f"From: <sip:alice@example.com>;tag=r1\r\nTo: <sip:alice@example.com>\r\nCall-ID: reg-1\r\nCSeq: {cseq} REGISTER\r\n"
                f"Contact: <sip:alice@{at}>\r\nExpires: 300\r\nUser-Agent: example-phone\r\nContent-Length: 0\r\n\r\n"
            ).encode(),
            proxy,
        )
        return caller.recv(65535).decode()

    # Events in the background, then a registration.
    ev = subprocess.Popen(CLIENT + ["events", "registration"], env=cenv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=f"{EX}/python")
    procs.append(ev)
    time.sleep(1.0)
    check(register(1).startswith("SIP/2.0 200"), "REGISTER answered")
    line = ev.stdout.readline()
    check("registration" in line and "alice" in line and "ADDED" in line, f"events: {line.strip()}")
    ev.kill()

    # Resume: a refresh while the client is away comes first on reconnect.
    mark = re.match(r"\[(\d+:\d+)\] ", line)
    check(mark is not None, "events carry [EPOCH:SEQ]")
    check(register(2).startswith("SIP/2.0 200"), "REGISTER refreshed while away")
    ev = subprocess.Popen(
        CLIENT + ["events", "--resume", mark.group(1), "registration"],
        env=cenv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=f"{EX}/python",
    )
    procs.append(ev)
    line = ev.stdout.readline()
    check("REFRESHED" in line and "alice" in line, f"resumed: {line.strip()}")
    ev.kill()

    rc, out = ctl("regs")
    check(rc == 0 and "alice" in out and f"sip:alice@{at}" in out and "example-phone" in out, "regs:\n" + out)
    rc, out = ctl("regs", "nobody")
    check(rc == 0 and out.strip() == "", "regs of an unknown AoR is empty")
    rc, out = ctl("stats", "usrloc:registered_users")
    check(rc == 0 and "usrloc:registered_users = 1" in out, "stats: " + out.strip())
    w = subprocess.Popen(CLIENT + ["stats", "usrloc:registered_users", "--watch", "200"], env=cenv, stdout=subprocess.PIPE, text=True, cwd=f"{EX}/python")
    procs.append(w)
    first = [w.stdout.readline(), w.stdout.readline()]
    check(any("registered_users = 1" in x for x in first), "stats --watch: " + "".join(first).strip())
    w.kill()
    rc, out = ctl("call", "ul.dump")
    check(rc == 0 and '"alice"' in out, "call ul.dump")
    rc, out = ctl("call", "ul.lookup", '["alice"]')
    check(rc == 0 and "example-phone" in out, "call with params")
    rc, out = ctl("methods")
    check(rc == 0 and "b2bua.connect" in out and "ul.dump" in out, "methods")
    rc, out = ctl("call", "no.such")
    check(rc == 1 and "NOT_FOUND" in out, "an unknown command: " + out.strip())
    rc, out = ctl("regs", token=False)
    check(rc == 1 and "UNAUTHENTICATED" in out, "no token: " + out.strip())
    rc, out = ctl("calls")
    check(rc == 1 and "FAILED_PRECONDITION" in out, "calls without dialog: " + out.strip())
    rc, out = ctl("bridge", "alice", "sip:bob@x")
    check(rc == 1 and "INVALID_ARGUMENT" in out, "bridge with a bad URI: " + out.strip())
    rc, out = ctl("end", "99")
    check(rc == 1 and "NOT_FOUND" in out, "end an unknown bridge: " + out.strip())

    # Failover: carrier-a is busy, carrier-b answers.
    caller.sendto(
        (
            f"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-i1\r\nMax-Forwards: 70\r\n"
            f"From: <sip:alice@example.com>;tag=f1\r\nTo: <sip:bob@example.com>\r\nCall-ID: inv-1\r\nCSeq: 1 INVITE\r\n"
            f"Contact: <sip:alice@{at}>\r\nContent-Length: 0\r\n\r\n"
        ).encode(),
        proxy,
    )

    def invite_at(sock):
        while True:
            data, src = sock.recvfrom(65535)
            m = data.decode()
            if m.startswith("INVITE"):
                return m, src

    def answer(m, status):
        keep = [l for l in m.split("\r\n")[1:] if re.match(r"(?i)(via|from|call-id|cseq):", l)]
        to = next(l for l in m.split("\r\n") if l.lower().startswith("to:"))
        return ("\r\n".join([f"SIP/2.0 {status}"] + keep + [to + ";tag=c1", "Content-Length: 0", "", ""])).encode()

    m, src = invite_at(ca)
    check("X-Carrier: carrier-a" in m, "first try: carrier-a")
    ca.sendto(answer(m, "486 Busy Here"), src)
    m, src = invite_at(cb)
    check("X-Carrier: carrier-b" in m, "failover: carrier-b")
    cb.sendto(answer(m, "200 OK"), src)
    while True:
        r = caller.recv(65535).decode()
        if not r.startswith("SIP/2.0 1"):
            break
    check(r.startswith("SIP/2.0 200"), "the caller sees only the 200: " + r.split("\r\n")[0])

    # Both carriers fail: the router says no carrier is left.
    caller.sendto(
        (
            f"INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-i2\r\nMax-Forwards: 70\r\n"
            f"From: <sip:alice@example.com>;tag=f2\r\nTo: <sip:bob@example.com>\r\nCall-ID: inv-2\r\nCSeq: 1 INVITE\r\n"
            f"Contact: <sip:alice@{at}>\r\nContent-Length: 0\r\n\r\n"
        ).encode(),
        proxy,
    )
    m, src = invite_at(ca)
    ca.sendto(answer(m, "503 Service Unavailable"), src)
    m, src = invite_at(cb)
    cb.sendto(answer(m, "486 Busy Here"), src)
    while True:
        r = caller.recv(65535).decode()
        if not r.startswith("SIP/2.0 1"):
            break
    check(r.startswith("SIP/2.0 403 No carrier left"), "no carrier left: " + r.split("\r\n")[0])

    # Premium numbers are refused by the router.
    caller.sendto(
        (
            f"INVITE sip:+19005551234@example.com SIP/2.0\r\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-i3\r\nMax-Forwards: 70\r\n"
            f"From: <sip:alice@example.com>;tag=f3\r\nTo: <sip:+19005551234@example.com>\r\nCall-ID: inv-3\r\nCSeq: 1 INVITE\r\n"
            f"Contact: <sip:alice@{at}>\r\nContent-Length: 0\r\n\r\n"
        ).encode(),
        proxy,
    )
    while True:
        r = caller.recv(65535).decode()
        if not r.startswith("SIP/2.0 1"):
            break
    check(r.startswith("SIP/2.0 403 Premium numbers barred"), "premium refused: " + r.split("\r\n")[0])

    # Tables: push blocked.csv, then a blocked number is refused.
    def call(user, n):
        caller.sendto(
            (
                f"INVITE sip:{user}@example.com SIP/2.0\r\nVia: SIP/2.0/UDP {at};branch=z9hG4bK-t{n}\r\nMax-Forwards: 70\r\n"
                f"From: <sip:alice@example.com>;tag=t{n}\r\nTo: <sip:{user}@example.com>\r\nCall-ID: tbl-{n}\r\nCSeq: 1 INVITE\r\n"
                f"Contact: <sip:alice@{at}>\r\nContent-Length: 0\r\n\r\n"
            ).encode(),
            proxy,
        )

    def final():
        while True:
            r = caller.recv(65535).decode()
            if not r.startswith("SIP/2.0 1"):
                return r.split("\r\n")[0]

    rc, out = ctl("tables")
    check(rc == 0 and re.search(r"blocked\s+0 entries", out) is not None, "tables: " + out.strip())
    # Flags first: Go's flag package stops at the first argument.
    rc, out = ctl("push", "--replace", "blocked", f"{EX}/blocked.csv")
    check(rc == 0 and "set 2, deleted 0, removed 0" in out, "push --replace: " + out.strip())
    rc, out = ctl("get", "blocked", "+15550100", "+1nobody")
    check(rc == 0 and out.strip() == "+15550100\tBlocked by the customer", "get by key: " + out.strip())
    rc, out = ctl("get", "blocked")
    check(
        rc == 0 and "+15550100\tBlocked by the customer" in out and re.search(r"\+15550199\tFraud suspected  \(3[56]\d\ds left\)", out) is not None,
        "get all:\n" + out,
    )
    call("+15550100", 1)
    r = final()
    check(r == "SIP/2.0 403 Blocked by the customer", "a blocked number: " + r)

    # An empty value deletes: the number goes to the router again.
    unblock = os.path.join(WORK, "unblock.csv")
    open(unblock, "w").write("+15550100,\n")
    rc, out = ctl("push", "blocked", unblock)
    check(rc == 0 and "set 0, deleted 1, removed 0" in out, "push a delete: " + out.strip())
    call("+15550100", 2)
    m, src = invite_at(ca)
    check("+15550100" in m.split("\r\n")[0], "unblocked: to carrier-a")
    ca.sendto(answer(m, "200 OK"), src)
    r = final()
    check(r.startswith("SIP/2.0 200"), "unblocked: answered: " + r)

    rc, out = ctl("push", "--ints", "blocked", f"{EX}/blocked.csv")
    check(rc == 1 and "+15550100" in out, "--ints with text values: " + out.strip())
    rc, out = ctl("push", "nosuch", unblock)
    check(rc == 1 and "NOT_FOUND" in out, "push to an unknown table: " + out.strip())
finally:
    for p in procs:
        p.kill()
    shutil.rmtree(WORK, ignore_errors=True)
print("FAILED" if fails else "ALL OK", fails)
sys.exit(1 if fails else 0)
