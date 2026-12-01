#!/usr/bin/env python3
"""A small command-line client for ferrosip's gRPC API.

    export FERROSIP_GRPC=127.0.0.1:50051 FERROSIP_TOKEN=...
    ./ferrosipctl.py call ul.dump
    ./ferrosipctl.py regs [aor]
    ./ferrosipctl.py stats tm: --watch 5000
    ./ferrosipctl.py events registration dialog bridge
    ./ferrosipctl.py events sip --call-id a84b4c76e66710
    ./ferrosipctl.py events registration --resume 1796136775332:1042
    ./ferrosipctl.py bridge sip:agent7@pbx.example.com sip:+15551234567@pbx.example.com
    ./ferrosipctl.py move 1 b sip:supervisor@pbx.example.com
    ./ferrosipctl.py end 1
    ./ferrosipctl.py tables
    ./ferrosipctl.py get routes 15551234567
    ./ferrosipctl.py push routes routes.csv --replace

Run ./gen.sh first (it writes ferrosip/v1/ferrosip_pb2*.py).
"""

import argparse
import csv
import json
import os
import sys

import grpc

from ferrosip.v1 import ferrosip_pb2 as pb
from ferrosip.v1 import ferrosip_pb2_grpc as rpc


def channel():
    return grpc.insecure_channel(os.environ.get("FERROSIP_GRPC", "127.0.0.1:50051"))


def auth():
    """The bearer token, as call metadata (none when FERROSIP_TOKEN is unset)."""
    token = os.environ.get("FERROSIP_TOKEN")
    return [("authorization", f"Bearer {token}")] if token else []


def cmd_call(ch, a):
    r = rpc.ControlStub(ch).Call(pb.CallRequest(method=a.method, params_json=a.params), metadata=auth())
    print(json.dumps(json.loads(r.result_json), indent=2))


def cmd_methods(ch, a):
    for m in rpc.ControlStub(ch).ListMethods(pb.ListMethodsRequest(), metadata=auth()).methods:
        print(f"{m.name:32} {m.help}")


def cmd_regs(ch, a):
    r = rpc.RegistrationsStub(ch).List(pb.ListRegistrationsRequest(aor=a.aor), metadata=auth())
    for aor in r.aors:
        print(aor.aor)
        for c in aor.contacts:
            q = f" q={c.q:g}" if c.HasField("q") else ""
            print(f"  {c.uri}  {c.expires_secs}s{q}  from {c.received}  {c.user_agent}")


def show_stats(snap):
    for s in snap.stats:
        change = f"  ({s.delta:+d})" if s.delta else ""
        print(f"{s.group}:{s.name} = {s.value}{change}")


def cmd_stats(ch, a):
    stub = rpc.StatsStub(ch)
    if a.watch:
        for snap in stub.Watch(pb.WatchStatsRequest(spec=a.spec, interval_ms=a.watch), metadata=auth()):
            print(f"--- {snap.time_unix_ms}")
            show_stats(snap)
    else:
        show_stats(stub.Get(pb.GetStatsRequest(spec=a.spec), metadata=auth()))


TOPICS = {
    "registration": pb.TOPIC_REGISTRATION,
    "dialog": pb.TOPIC_DIALOG,
    "destination": pb.TOPIC_DESTINATION,
    "security": pb.TOPIC_SECURITY,
    "sip": pb.TOPIC_SIP,
    "bridge": pb.TOPIC_BRIDGE,
}


def cmd_events(ch, a):
    req = pb.SubscribeRequest(topics=[TOPICS[t] for t in a.topics], trace=pb.TraceFilter(call_id=a.call_id or ""))
    if a.resume:
        epoch, seq = a.resume.split(":")
        req.epoch, req.resume_after = int(epoch), int(seq)
    for ev in rpc.EventsStub(ch).Subscribe(req, metadata=auth()):
        if ev.dropped:
            print(f"(lost {ev.dropped} events: reading too slowly)")
        if ev.gap:
            print("(events may be missing before this one: resync with regs / calls)")
        # epoch:seq is what --resume takes to carry on after this event.
        if ev.seq:
            print(f"[{ev.epoch}:{ev.seq}] ", end="")
        kind = ev.WhichOneof("kind")
        e = getattr(ev, kind)
        if kind == "sip":
            print(f"--- {pb.SipMessage.Direction.Name(e.direction)} {e.src} -> {e.dst}\n{e.data.decode(errors='replace')}")
        elif kind == "registration":
            print(f"registration {pb.Registration.Change.Name(e.change)} {e.aor} {e.contact} {e.expires}s")
        elif kind == "dialog":
            print(f"dialog {e.state} {e.call_id} {e.from_uri} -> {e.to_uri} {e.end_reason}")
        elif kind == "bridge":
            print(f"bridge {e.id} {e.state} a={e.a} b={e.b} {e.cause}")
        else:
            print(kind, str(e).replace("\n", " "))


def cmd_calls(ch, a):
    for c in rpc.CallsStub(ch).List(pb.ListCallsRequest(), metadata=auth()).calls:
        print(f"{c.call_id}  {c.state:9}  {c.from_uri} -> {c.to_uri}  {c.duration_secs}s")


def cmd_bridge(ch, a):
    req = pb.CreateBridgeRequest(a=a.a, b=a.b, outbound_proxy=a.proxy or "", ring_timeout_secs=a.ring)
    print(rpc.BridgesStub(ch).Create(req, metadata=auth()).id)


def cmd_move(ch, a):
    party = pb.PARTY_CALLER if a.party == "a" else pb.PARTY_CALLEE
    rpc.BridgesStub(ch).Move(pb.MoveRequest(id=a.id, party=party, target=a.target), metadata=auth())


def cmd_end(ch, a):
    rpc.BridgesStub(ch).End(pb.EndRequest(id=a.id), metadata=auth())


def cmd_tables(ch, a):
    for t in rpc.TablesStub(ch).List(pb.ListTablesRequest(), metadata=auth()).tables:
        expire = f"  autoexpire {t.autoexpire_secs}s" if t.autoexpire_secs else ""
        print(f"{t.name:24} {t.items} entries{expire}")


def cmd_get(ch, a):
    for e in rpc.TablesStub(ch).Get(pb.GetEntriesRequest(table=a.table, keys=a.keys), metadata=auth()).entries:
        ttl = f"  ({e.ttl_secs}s left)" if e.HasField("ttl_secs") and e.ttl_secs else ""
        print(f"{e.key}\t{getattr(e, e.WhichOneof('value'))}{ttl}")


def entry(row, ints):
    """A CSV row key,value[,ttl_secs]: an empty value deletes the key."""
    if not row or not row[0] or row[0].startswith("#"):
        return None
    e = pb.Entry(key=row[0])
    value = row[1] if len(row) > 1 else ""
    try:
        if value:
            if ints:
                e.int = int(value)
            else:
                e.str = value
        if len(row) > 2 and row[2]:
            e.ttl_secs = int(row[2])
    except ValueError as err:
        raise ValueError(f"{row[0]}: {err}") from None
    return e


def cmd_push(ch, a):
    mode = pb.PUSH_MODE_REPLACE if a.replace else pb.PUSH_MODE_MERGE

    # The whole file is checked before anything is sent: a bad row midway
    # would leave a MERGE half applied.
    with open(a.file, newline="") as f:
        entries = [e for e in (entry(row, a.ints) for row in csv.reader(f)) if e is not None]

    def batches():
        # At least one message: it names the table and mode (a REPLACE
        # with nothing empties the table).
        for i in range(0, max(len(entries), 1), a.batch):
            yield pb.PushEntriesRequest(table=a.table, mode=mode, entries=entries[i : i + a.batch])

    r = rpc.TablesStub(ch).Push(batches(), metadata=auth())
    print(f"set {r.set}, deleted {r.deleted}, removed {r.removed}")


def main():
    p = argparse.ArgumentParser(description="ferrosip gRPC client")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("call", help="run a management command (what ferroctl runs)")
    s.add_argument("method")
    s.add_argument("params", nargs="?", default="", help="parameters as a JSON array, e.g. '[\"alice\"]'")
    s.set_defaults(f=cmd_call)
    sub.add_parser("methods", help="every command").set_defaults(f=cmd_methods)
    s = sub.add_parser("regs", help="registrations")
    s.add_argument("aor", nargs="?", default="")
    s.set_defaults(f=cmd_regs)
    s = sub.add_parser("stats", help="statistics")
    s.add_argument("spec", nargs="?", default="", help="tm:, tm:rpl_received, … (empty: all)")
    s.add_argument("--watch", type=int, metavar="MS", help="a snapshot every MS milliseconds")
    s.set_defaults(f=cmd_stats)
    s = sub.add_parser("events", help="follow events")
    s.add_argument("topics", nargs="*", choices=sorted(TOPICS), help="none: all but sip")
    s.add_argument("--call-id", help="sip only: this Call-ID")
    s.add_argument("--resume", metavar="EPOCH:SEQ", help="first the events after this one (as printed in [EPOCH:SEQ])")
    s.set_defaults(f=cmd_events)
    sub.add_parser("calls", help="calls in progress (dialog module)").set_defaults(f=cmd_calls)
    s = sub.add_parser("bridge", help="call a, then b, and join them (b2bua module)")
    s.add_argument("a")
    s.add_argument("b")
    s.add_argument("--proxy", help="outbound proxy (SIP URI)")
    s.add_argument("--ring", type=int, default=0, help="seconds each party may ring")
    s.set_defaults(f=cmd_bridge)
    s = sub.add_parser("move", help="replace a party of a bridge")
    s.add_argument("id", type=int)
    s.add_argument("party", choices=["a", "b"])
    s.add_argument("target")
    s.set_defaults(f=cmd_move)
    s = sub.add_parser("end", help="end a bridge")
    s.add_argument("id", type=int)
    s.set_defaults(f=cmd_end)
    sub.add_parser("tables", help="the shared tables").set_defaults(f=cmd_tables)
    s = sub.add_parser("get", help="entries of a table (every one, or these keys)")
    s.add_argument("table")
    s.add_argument("keys", nargs="*")
    s.set_defaults(f=cmd_get)
    s = sub.add_parser("push", help="load a table from a CSV file: key,value[,ttl_secs] (empty value: delete)")
    s.add_argument("table")
    s.add_argument("file")
    s.add_argument("--replace", action="store_true", help="the table becomes exactly the file")
    s.add_argument("--ints", action="store_true", help="the values are integers (Int, Counter and Bool tables)")
    s.add_argument("--batch", type=int, default=5000, help="entries per message")
    s.set_defaults(f=cmd_push)
    a = p.parse_args()
    # Streams (events, stats --watch) print each line as it comes, piped too.
    sys.stdout.reconfigure(line_buffering=True)
    try:
        with channel() as ch:
            a.f(ch, a)
    except grpc.RpcError as e:
        print(f"{e.code().name}: {e.details()}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError) as e:
        print(e, file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
