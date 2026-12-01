# mod-grpc

The `grpc` [module](../../docs/glossary.md#module) is ferrosip's
[gRPC](../../docs/glossary.md#grpc) API. Use it to:
- run management commands from code in any language, with generated clients;
- list, hang up, transfer and originate calls;
- set up calls between two parties that ferrosip stays in, and move or end
  them;
- list and remove registrations, and read statistics once or as a stream;
- fill the routing's shared tables in bulk from your own systems;
- follow registrations, calls and destination health as a live stream,
  instead of polling;
- let a service of your own decide where calls go.

The API is [`proto/ferrosip/v1/ferrosip.proto`](proto/ferrosip/v1/ferrosip.proto).
Ready-to-run Python and Go clients and a Router are in
[`examples/grpc`](../../examples/grpc/README.md).

| Service | Who serves it | What it does |
|---|---|---|
| `ferrosip.v1.Control` | ferrosip | `Call(method, params_json)`: every [RPC](../../docs/glossary.md#rpc) command `ferroctl` can send; `ListMethods` |
| `ferrosip.v1.Calls` | ferrosip | `List`, `Hangup`, `Transfer`, `Originate`: call control (needs the dialog module) |
| `ferrosip.v1.Bridges` | ferrosip | `Create`, `List`, `Move`, `End`: third-party call control (needs the b2bua module) |
| `ferrosip.v1.Registrations` | ferrosip | `List`, `Remove`: the location table (needs usrloc) |
| `ferrosip.v1.Stats` | ferrosip | `Get`, `Watch`: statistics, once or every interval |
| `ferrosip.v1.Tables` | ferrosip | `List`, `Get`, `Push`: the shared tables (htable, an .fsr `shared table`), pushed in bulk |
| `ferrosip.v1.Events` | ferrosip | `Subscribe(topics)`: a stream of events |
| `grpc.health.v1.Health` | ferrosip | Health checks, for load balancers and Kubernetes probes |
| `grpc.reflection.v1` | ferrosip | Server reflection: `grpcurl` works without the `.proto` |
| `ferrosip.v1.Router` | **you** | `Decide(request)`: what the routing script gets from `await grpc.decide(…)` |

```toml
# ferrosip.toml
[modules.grpc]
listen = "127.0.0.1:50051"
token = "${GRPC_TOKEN}"                 # clients send `authorization: Bearer <token>`
read_token = "${GRPC_READ_TOKEN}"       # optional: may only watch and read
# tls_cert = "/etc/ferrosip/grpc.pem"   # serve over TLS
# tls_key = "/etc/ferrosip/grpc.key.pem"
# tls_client_ca = "/etc/ferrosip/ca.pem"  # mutual TLS: clients need a certificate from this CA
router = "http://127.0.0.1:50052"       # your Router service, for grpc.decide
router_timeout = "500ms"
```

| Parameter | Default | Meaning |
|---|---|---|
| `listen` | empty | `ip:port` of the gRPC server. Empty: no server (only the `router` client) |
| `token` | empty | Admin bearer token: every call (except health and reflection) must send it, or `read_token`. Empty: no check |
| `read_token` | empty | Read-only bearer token (needs `token`, and must differ from it): see [Security](#security) |
| `tls_cert`, `tls_key` | empty | Server certificate and key (PEM): serve over TLS |
| `tls_client_ca` | empty | Client certificates must chain to this CA (mutual TLS) |
| `stream_buffer` | 1024 | Events queued per subscriber before new ones are dropped |
| `replay_events` | 10000 | Last events kept for clients that resume a stream (see [Resuming](#resuming)); 0: none |
| `router` | empty | URL of your `Router` service (`http://` or `https://`) |
| `router_ca` | empty | The CA that signed an `https://` router's certificate (required for https) |
| `router_timeout` | 1s | How long `grpc.decide` waits for the router |

The module needs `tm`, which is loaded with it. It is in the default
build. `--no-default-features` leaves it out, and the `grpc` cargo feature
brings it back.

## Control

`Call` runs one command, with its parameters as a JSON array, and returns
the result as JSON. A command that doesn't exist gets `NOT_FOUND`, bad
`params_json` gets `INVALID_ARGUMENT`, and a command that fails gets
`FAILED_PRECONDITION` with its message.

```bash
H='authorization: Bearer s3cret'
grpcurl -plaintext -H "$H" 127.0.0.1:50051 ferrosip.v1.Control/ListMethods
grpcurl -plaintext -H "$H" -d '{"method": "ul.dump"}' 127.0.0.1:50051 ferrosip.v1.Control/Call
grpcurl -plaintext -H "$H" -d '{"method": "dlg.end_dlg", "params_json": "[1234, 5678]"}' \
  127.0.0.1:50051 ferrosip.v1.Control/Call
```

## Calls

Call control works on the calls the dialog module tracks, so the routing
script must call `dialog.manage()` (or set `dlg_flag`). Each method has a
dialog RPC command behind it, so `ferroctl` can do the same.

| Method | What it does | RPC command |
|---|---|---|
| `List(call_id)` | Calls in progress: Call-ID, URIs, tags, `state` (`trying`, `early`, `confirmed`), `start_unix`, `duration_secs`, contacts, `h_entry`/`h_id` | `dlg.list`, `dlg.dlg_list` |
| `Hangup(call_id)` | BYE to both parties of an answered call | `dlg.end_callid` |
| `Transfer(call_id, party, target)` | Blind transfer: REFER `party` (`PARTY_CALLER` or `PARTY_CALLEE`) to `target` | `dlg.refer` |
| `Originate(from, to, outbound_proxy)` | Click-to-dial: call `from`. Once it answers, REFER it to `to` and leave the call | `dlg.bridge_dlg` |

`Hangup` and `Transfer` return `NOT_FOUND` when no answered call has that
Call-ID. URIs that aren't `sip:` or `sips:` get `INVALID_ARGUMENT`.
Without the dialog module, every method returns `FAILED_PRECONDITION`.
`Originate` returns once the first INVITE is sent. Follow what happens
next with `TOPIC_SIP` events or `List`. `Originate` leaves the call once
the REFER is sent. For a call that stays under control, use `Bridges`.

```bash
grpcurl -plaintext -H "$H" 127.0.0.1:50051 ferrosip.v1.Calls/List
grpcurl -plaintext -H "$H" -d '{"call_id": "a84b4c76e66710", "party": "PARTY_CALLEE", "target": "sip:carol@example.com"}' \
  127.0.0.1:50051 ferrosip.v1.Calls/Transfer
grpcurl -plaintext -H "$H" -d '{"from": "sip:agent7@pbx.example.com", "to": "sip:+15551234567@pbx.example.com"}' \
  127.0.0.1:50051 ferrosip.v1.Calls/Originate
```

## Bridges

A bridge is a call that ferrosip sets up between two parties and stays in,
as a back-to-back user agent (the [`b2bua`](../mod-b2bua/README.md)
module, `[modules.b2bua]`). Unlike `Calls.Originate`, the call stays under
control: either party can be moved, and the call ended, at any time. The
phones don't need to support REFER.

| Method | What it does | RPC command |
|---|---|---|
| `Create(a, b, outbound_proxy, ring_timeout_secs)` | Call `a`; once it answers (it waits on hold), call `b` and join them. Returns the bridge `id` once `a` is being called | `b2bua.connect` |
| `List()` | Bridges in progress: `id`, `state` (`calling_a`, `calling_b`, `connected`), parties, Call-IDs, times, and a move in progress | `b2bua.list` |
| `Move(id, party, target)` | Replace `party` (`PARTY_CALLER` is a, `PARTY_CALLEE` is b) with `target`. The target is joined first, then the replaced party gets a BYE. If the target doesn't answer, the call goes on as it was | `b2bua.move` |
| `End(id)` | BYE every party (CANCEL one still ringing) | `b2bua.hangup` |

`Create` and `Move` return as soon as the INVITE is sent. Follow the
outcome on the `Events` stream (`TOPIC_BRIDGE`):
- `calling_a`, `calling_b`, `connected`;
- `connected` with `cause` `moved` or `move_failed: b_busy`;
- `ended` with `a_hangup`, `b_no_answer`, `b_busy`, `hangup` (`End`), and
  so on.

`Move` and `End` return `NOT_FOUND` for an unknown id. Bad URIs get
`INVALID_ARGUMENT`. Without the b2bua module, every method returns
`FAILED_PRECONDITION`. While ferrosip drains, `Create` returns
`UNAVAILABLE`.

```bash
grpcurl -plaintext -H "$H" -d '{"a": "sip:agent7@pbx.example.com", "b": "sip:+15551234567@pbx.example.com"}' \
  127.0.0.1:50051 ferrosip.v1.Bridges/Create
grpcurl -plaintext -H "$H" -d '{"id": 1, "party": "PARTY_CALLEE", "target": "sip:supervisor@pbx.example.com"}' \
  127.0.0.1:50051 ferrosip.v1.Bridges/Move
grpcurl -plaintext -H "$H" -d '{"id": 1}' 127.0.0.1:50051 ferrosip.v1.Bridges/End
```

## Registrations

The location table, typed: each AoR with its contacts (URI, seconds left,
q, Call-ID, CSeq, where the REGISTER came from, User-Agent, Path,
`+sip.instance`, reg-id, ruid).

| Method | What it does | RPC command |
|---|---|---|
| `List(aor)` | Every AoR, or only `aor` (an unknown one gives an empty list) | `ul.dump`, `ul.lookup` |
| `Remove(aor)` | Remove every contact of `aor`; returns how many. `NOT_FOUND`: it had none | `ul.rm` |

AoRs are written as the location table keys them: `alice`, or
`alice@example.com` with `use_domain`. Without usrloc, both methods return
`FAILED_PRECONDITION`. Changes as they happen are `TOPIC_REGISTRATION`
events.

```bash
grpcurl -plaintext -H "$H" -d '{"aor": "alice@example.com"}' 127.0.0.1:50051 ferrosip.v1.Registrations/List
```

## Stats

The statistics `ferroctl stats.get_statistics` shows: every module's
counters and gauges.

- `Get(spec)` returns them now.
- `Watch(spec, interval_ms)` streams a snapshot every interval (default
  1000 ms, at least 100). Each value comes with `delta`, its change since
  the previous snapshot, so a counter's rate needs no bookkeeping in the
  client.
- `spec` is `tm:` (a group), `tm:rpl_received` (one), a bare name (in any
  group), or empty (every statistic).
- `counter` tells a counter, which only goes up until reset, from a gauge,
  which is a current value.

```bash
grpcurl -plaintext -H "$H" -d '{"spec": "tm:", "interval_ms": 5000}' 127.0.0.1:50051 ferrosip.v1.Stats/Watch
```

## Tables

The shared tables the routing reads: htable tables in a `.cfg`, or
`shared table` declarations in an `.fsr`. Fill them from your own systems,
for example blocklists, number → route maps, or customer flags, instead of
a database the proxy polls.

| Method | What it does | RPC command |
|---|---|---|
| `List()` | The tables: name, entries, `autoexpire_secs` | `htable.listTables` |
| `Get(table, keys)` | The entries of `keys` (missing ones are left out), or every entry with its seconds left | `htable.get`, `htable.dump` |
| `Push(stream)` | Entries in batches (a client stream) | `htable.load` |

`Push` takes one message per batch. The first message names the `table`
and the `mode`:
- `PUSH_MODE_MERGE` applies each batch as it arrives and leaves other keys
  alone.
- `PUSH_MODE_REPLACE` applies the whole push when the stream ends: the
  table becomes exactly what was pushed. The new entries are written
  first, then the keys that weren't pushed are removed, so the routing
  never sees an empty or half-loaded table. A REPLACE push holds at most 5
  million entries.

Each entry has a `str` or `int` value. An `.fsr` `Bool` is an int, 1 or 0.
An entry without a value deletes its key. `ttl_secs` is how long the entry
lives: 0 means forever, and absent means the table's own `autoexpire`. A
bad entry fails the push with `INVALID_ARGUMENT`; in MERGE, the batches
before it stay.

The reply counts the entries `set`, `deleted`, and `removed` (by REPLACE).
An unknown table gets `NOT_FOUND`. `Push` needs the admin token; `List`
and `Get` work with the read-only token.

```python
# Load a number → route map: the routing reads it with routes.get(msg.ruri.user).
def batches(rows, size=5000):
    first = True
    for i in range(0, len(rows), size):
        yield pb.PushEntriesRequest(
            table="routes" if first else "", mode=pb.PUSH_MODE_REPLACE,
            entries=[pb.Entry(key=k, str=v) for k, v in rows[i:i + size]])
        first = False

r = rpc.TablesStub(channel).Push(batches(rows), metadata=auth)
print(r.set, "routes,", r.removed, "removed")
```

## Events

`Subscribe` streams events until the client cancels. Choose the topics
(none means every topic but `TOPIC_SIP`):

| Topic | Event | When |
|---|---|---|
| `TOPIC_REGISTRATION` | `Registration` | A contact is added, refreshed, removed or expires (or its connection closes) |
| `TOPIC_DIALOG` | `Dialog` | A dialog goes to `trying`, `early`, `confirmed`, `terminated` (with `end_reason` and `duration_secs`) |
| `TOPIC_DESTINATION` | `Destination` | A `dispatcher` or `keepalive` destination goes up or down |
| `TOPIC_SECURITY` | `Security` | `pike` blocks a flooding address |
| `TOPIC_BRIDGE` | `BridgeEvent` | A bridge changes state, a party is moved, or the bridge ends (with `cause`) |
| `TOPIC_SIP` | `SipMessage` | Every SIP message received and sent. It is busy, so narrow it with `trace` (Call-ID, method, address) |

```bash
grpcurl -plaintext -H "$H" -d '{"topics": ["TOPIC_REGISTRATION", "TOPIC_DIALOG"]}' \
  127.0.0.1:50051 ferrosip.v1.Events/Subscribe
grpcurl -plaintext -H "$H" -d '{"topics": ["TOPIC_SIP"], "trace": {"call_id": "a84b4c76e66710"}}' \
  127.0.0.1:50051 ferrosip.v1.Events/Subscribe
```

Events never slow SIP down. A subscriber that reads too slowly loses
events once its `stream_buffer` is full, and the next event it gets says
how many it lost (`dropped`). SIP messages (`TOPIC_SIP`) are only built
while someone subscribes to them. The other topics are built and kept
whenever the server listens, for resuming. They are a few events per
registration or call, not per message.

### Resuming

A client that loses its connection, or restarts, can carry on where it
left off, without missing events:

- Every event except `TOPIC_SIP` messages has a `seq`: its position in
  this run of ferrosip, from 1, in the order events happened. Its `epoch`
  identifies the run.
- ferrosip keeps the last `replay_events` of them.
- To resume, subscribe with `resume_after` set to the last `seq` you
  handled, and `epoch` set to its epoch. The events you missed come first
  (with the times they happened), then the live ones.
- If some of the missed events are no longer kept, or ferrosip restarted
  (another epoch), you get every event still kept, and the first one has
  `gap` set. Reconcile with `Registrations.List`, `Calls.List` or
  `Bridges.List` then.

```bash
grpcurl -plaintext -H "$H" -d '{"topics": ["TOPIC_REGISTRATION"], "resume_after": 1042, "epoch": 1796136775332}' \
  127.0.0.1:50051 ferrosip.v1.Events/Subscribe
```

Store the `seq` once an event is handled, not when it arrives. A client
that crashes halfway then gets that event again.

## Routing decisions: `grpc.decide`

```fsr
import grpc

route main(msg: Request) {
    guard msg.method == INVITE else reply(MethodNotAllowed)
    let d = await grpc.decide("inbound")     // the argument is RouteRequest.context
    if d.ok && d.action == "relay" {
        relay(msg)
    }
    if d.ok && d.action == "reject" {
        reply(Forbidden, d.reason)
    }
    reply(ServiceUnavailable, "router: {d.error}")
}
```

Your `Router.Decide` gets the request: method, URIs, Call-ID, source, every
header, the body and `context`. While it answers, the transaction is
suspended and the SIP worker goes on with other messages. The decision's
`request_uri`, `destination` (like `$du`) and `add_headers` are applied
before the script continues. A header with a line break in its name or
value is skipped.

`grpc.decide` also works after `await txn.relay`, which makes failover
external. When the first carrier answers 486 or 503, or doesn't answer,
the transaction holds that reply and asks again, for example with
`grpc.decide("failover {code}")`. The router picks the next hop, and
`relay(msg)` sends the call there. The caller sees only the final
outcome. A CANCEL while the router is deciding sends the held reply at
once.

The router is asked about the request as the script got it. Headers that
an earlier decision added aren't on it (as in Kamailio), so a router that
tracks which carrier a call is on keeps that by Call-ID. The
[examples](../../examples/grpc/README.md) do this, with a script that
fails over through any number of carriers.

The script reads the decision as `d.ok`, `d.action` (`continue`, `relay`,
`reject`), `d.code`, `d.reason`, `d.uri`, `d.dst`, `d.error` and `d.ms`. A
`.cfg` script reads the same values as `$grpc(name)`. When the router
can't be reached, fails, or takes longer than `router_timeout`, `ok` is
false and `error` says why (`timeout`, or the gRPC status). The request
is then left unchanged.

A Router in Python (`python -m grpc_tools.protoc -Iproto --python_out=. --grpc_python_out=. proto/ferrosip/v1/ferrosip.proto`):

```python
import grpc
from concurrent import futures
from ferrosip.v1 import ferrosip_pb2 as pb, ferrosip_pb2_grpc as rpc

class Router(rpc.RouterServicer):
    def Decide(self, req, ctx):
        if req.request_uri.startswith("sip:+1900"):
            return pb.RouteDecision(action=pb.RouteDecision.ACTION_REJECT, code=403, reason="Premium numbers barred")
        return pb.RouteDecision(action=pb.RouteDecision.ACTION_RELAY, destination="sip:10.0.0.5:5060",
                                add_headers=[pb.Header(name="X-Route", value="carrier-a")])

server = grpc.server(futures.ThreadPoolExecutor(8))
rpc.add_RouterServicer_to_server(Router(), server)
server.add_insecure_port("127.0.0.1:50052")
server.start()
server.wait_for_termination()
```

## Security

`Control`, `Calls` and `Bridges` can end and place calls, change routing tables and
reload the configuration. Listen on 127.0.0.1, or set a `token` and use
TLS. With `tls_client_ca`, only clients holding a certificate from your CA
can connect.

Two tokens give two roles:

| Role | Token | May call |
|---|---|---|
| admin | `token` | everything |
| read-only | `read_token` | `Events.Subscribe`, `Stats`, `Calls.List`, `Bridges.List`, `Registrations.List`, `Tables.List`, `Tables.Get`, `Control.ListMethods`, and `Control.Call` of read-only commands |

Anything else with the read-only token gets `PERMISSION_DENIED`. A command
counts as read-only when every word of its name after the module is a
reading word: `ul.dump`, `dlg.list_ctx`, `dlg.profile_get_size`,
`stats.get_statistics`, `core.info`. One other word (`reload`, `set`,
`end`, `reset`, `enable`, or a word of a command added later) makes it
admin-only. Give dashboards and event consumers the read-only token.

Health and reflection don't need a token, because they reveal only the
schema and whether the server is up.

## Health and shutdown

`grpc.health.v1` reports `SERVING` for the server (`""`) and for each
service. On SIGTERM ferrosip drains: calls in progress finish, and new
ones get 503. Health turns `NOT_SERVING` as soon as draining starts, so
load balancers and Kubernetes readiness probes move traffic away before
the process exits. The server keeps answering until then: streams go on
and commands still work, but `Calls.Originate` and `Bridges.Create` return
`UNAVAILABLE`.

```yaml
readinessProbe:
  grpc:
    port: 50051
```

## Compatibility

Version 1 (`ferrosip.v1`) only gains fields and RPCs. Anything that has to
change incompatibly will go into `ferrosip.v2`, served next to v1.
