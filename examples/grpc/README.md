# gRPC client examples

Python and Go programs for ferrosip's [gRPC API](../../crates/mod-grpc/README.md).
Each has two parts:
- a command-line client (`ferrosipctl`) that uses every service:
  commands, registrations, statistics, events, calls, bridges and tables;
- a `Router` service for `await grpc.decide(…)`: carrier selection with
  failover.

Copy what you need. The API is
[`ferrosip.proto`](../../crates/mod-grpc/proto/ferrosip/v1/ferrosip.proto).
Generate the code from it as below rather than committing it.

| File | What it is |
|---|---|
| [`ferrosip.toml`](ferrosip.toml) | ferrosip for the examples: SIP on 5060, gRPC on 50051, the router on 50052, the b2bua module |
| [`routing.fsr`](routing.fsr) | Asks the router for each call, and asks again after each failed carrier; refuses blocked numbers |
| [`blocked.csv`](blocked.csv) | Numbers to block, for `push blocked blocked.csv` |
| [`python/ferrosipctl.py`](python/ferrosipctl.py), [`python/router.py`](python/router.py) | The Python client and router |
| [`go/main.go`](go/main.go) | The Go client, with the router as `ferrosipctl router` |
| [`smoke_test.py`](smoke_test.py) | Runs all of it against a real ferrosip |

## Run it

```bash
# ferrosip (from the repository root: cargo build --release -p ferrosip)
cd examples/grpc
GRPC_TOKEN=s3cret ../../target/release/ferrosip --config ferrosip.toml
```

**Python** (3.9 or newer):

```bash
cd examples/grpc/python
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
./gen.sh                                   # writes ferrosip/v1/ferrosip_pb2*.py
./router.py --carrier carrier-a=sip:10.0.0.5:5060 --carrier carrier-b=sip:10.0.0.6:5060 &

export FERROSIP_GRPC=127.0.0.1:50051 FERROSIP_TOKEN=s3cret
./ferrosipctl.py regs
./ferrosipctl.py stats tm: --watch 5000
./ferrosipctl.py events registration dialog bridge
./ferrosipctl.py call ul.lookup '["alice"]'
./ferrosipctl.py bridge sip:agent7@pbx.example.com sip:+15551234567@pbx.example.com
./ferrosipctl.py push blocked ../blocked.csv --replace
```

**Go** (1.24 or newer; `protoc` and its two Go plugins):

```bash
cd examples/grpc/go
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
./gen.sh                                   # writes gen/ferrosipv1
go build -o ferrosipctl .
./ferrosipctl router -carrier carrier-a=sip:10.0.0.5:5060 -carrier carrier-b=sip:10.0.0.6:5060 &

export FERROSIP_GRPC=127.0.0.1:50051 FERROSIP_TOKEN=s3cret
./ferrosipctl regs
./ferrosipctl stats tm: -watch 5000
./ferrosipctl events registration dialog bridge
```

Both clients take the same commands:

| Command | Service |
|---|---|
| `call <method> [params_json]`, `methods` | `Control`: any management command, as `ferroctl` |
| `regs [aor]` | `Registrations.List` |
| `stats [spec] [--watch MS]` | `Stats.Get`, `Stats.Watch` (each value with its change) |
| `events [topic…]` | `Events.Subscribe`: `registration`, `dialog`, `destination`, `security`, `sip`, `bridge`. Each event starts with `[EPOCH:SEQ]`; `--resume EPOCH:SEQ` (Go: `-resume`) first replays what came after it |
| `calls` | `Calls.List` (needs the dialog module) |
| `bridge <a> <b>`, `move <id> <a\|b> <target>`, `end <id>` | `Bridges` (the b2bua module) |
| `tables`, `get <table> [key…]` | `Tables.List`, `Tables.Get` |
| `push <table> <file.csv>` | `Tables.Push`: rows `key,value[,ttl_secs]` (`#` comments; an empty value deletes the key), 5000 per message. `--replace` (Go: `-replace`, before the table) makes the table exactly the file; `--ints` sends the values as integers (Int, Counter and Bool tables) |

`routing.fsr` refuses calls to the numbers in its `blocked` table with
their reason: `push blocked ../blocked.csv` fills it from
[`blocked.csv`](blocked.csv).

On an error they print the gRPC status and exit 1, for example
`NOT_FOUND: no bridge 99`.

## The router

[`routing.fsr`](routing.fsr) asks `grpc.decide("inbound")` for each new
INVITE and relays it where the router says. When that carrier fails, the
script asks `grpc.decide("failover <code>")` and tries again, up to four
times. The caller sees only the final outcome.

The router:
- answers "inbound" with the first carrier, and each "failover" with the
  next one;
- rejects the call once no carrier is left (503 "No carrier left");
- refuses premium-rate numbers (`+1900…`) outright.

It remembers each call's carrier by Call-ID. It can't read that back from
the request: the router is asked about the request as the routing script
got it, so headers that an earlier decision added (here `X-Carrier`)
aren't on it. This is also how Kamailio treats headers added during
routing.

## Smoke test

```bash
python3 smoke_test.py                                       # Python client and router
python3 smoke_test.py --client go/ferrosipctl --router "go/ferrosipctl router"
```

It starts ferrosip with `ferrosip.toml` and `routing.fsr` on free ports,
then:
- registers a phone and checks it through events, `regs`, `stats` and
  `call`;
- checks the errors: an unknown command, no token, a missing module, a bad
  URI, an unknown bridge;
- sends calls through the router: the first carrier is busy and the second
  answers, both carriers fail, and a premium number is refused.
