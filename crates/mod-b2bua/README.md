# mod-b2bua

The `b2bua` [module](../../docs/glossary.md#module) is third-party call
control. ferrosip calls two parties itself and joins them (RFC 3725). It
stays in the call as a [B2BUA](../../docs/glossary.md#b2bua), so it can
hang the call up, or move either party to someone else, at any time. The
phones don't have to support REFER or anything else.

Use it for:
- click-to-dial that stays under control: call an agent, then the
  customer, and hang up from your application when needed;
- moving a caller between agents or to a queue, without asking a phone to
  transfer;
- a call your application starts, watches and ends.

The [gRPC `Bridges` service](../mod-grpc/README.md#bridges) is the usual
way in. The same commands work from `ferroctl`.

```toml
# ferrosip.toml
[modules.b2bua]
ring_timeout = "30s"
```

| Parameter | Default | Meaning |
|---|---|---|
| `ring_timeout` | 30s | How long a party may ring before it counts as not answering (at least 1s) |
| `max_bridges` | 1000 | Bridges at once. Beyond this, `b2bua.connect` fails |
| `contact_user` | b2bua | User part of ferrosip's Contact in the legs |

## How a call is set up

```text
ferrosip                 A                       B
   | INVITE (no SDP) ---> |                       |
   | <--- 200 (A's offer) |                       |
   | ACK (hold answer) -> |   A waits in silence  |
   | INVITE (no SDP) -----------------------------> |
   | <----------------------------- 200 (B's offer) |
   | re-INVITE (B's offer) -> |                   |
   | <--- 200 (A's answer)    |                   |
   | ACK (A's answer) -----------------------------> |
   |          A and B talk; the media goes directly |
```

A is asked for its offer first. Its answer is "on hold": the same streams,
inactive, with no address. A hears nothing while B rings, and B's ringing
time doesn't count against A's 200 (no retransmission timeout). The media
flows directly between the phones, and ferrosip carries only signalling.

A sees B's URI as the caller, and B sees A's.

**Move.** `b2bua.move` replaces one party. ferrosip calls the target, and
once it answers, joins it with the party that stays (a re-INVITE carries
the target's offer). Only then does the replaced party get a BYE. If the
target doesn't answer, is busy, or the media can't be agreed, the call goes
on as it was.

**Once connected:**
- A re-INVITE or UPDATE from one party goes to the other, and its answer
  comes back, so hold and codec changes work end to end.
- INFO (DTMF) is passed on.
- REFER is declined. Move parties with `b2bua.move` instead.
- A BYE from either party ends the call: the other party gets a BYE.

## Commands

| Command | What it does |
|---|---|
| `b2bua.connect <a> <b> [outbound_proxy] [ring_timeout_ms]` | Call `a`, then `b`, and join them. Returns `{"id": n}` once `a` is being called |
| `b2bua.move <id> <a\|b> <target>` | Replace that party with `target` |
| `b2bua.hangup <id>` | End the bridge: BYE each party, or CANCEL one still ringing |
| `b2bua.list` | Bridges in progress: `id`, `state` (`calling_a`, `calling_b`, `connected`), `a`, `b`, their Call-IDs, `moving`, `created_unix`, `start_unix`, `duration_secs` |

```bash
ferroctl b2bua.connect sip:agent7@pbx.example.com sip:+15551234567@pbx.example.com
ferroctl b2bua.move 1 b sip:supervisor@pbx.example.com
ferroctl b2bua.hangup 1
```

`b2bua:bridges` (statistics) is the number of bridges in progress. Each
change is also an event on the gRPC `Events` stream (`TOPIC_BRIDGE`), for
example:
- `calling_a`, `calling_b`, `connected`;
- `connected` with `moved` or `move_failed: b_busy`;
- `ended` with `a_hangup`, `b_no_answer`, `b_busy` or `hangup`.

## Routing

The legs are ferrosip's own calls. Their in-dialog requests (BYE,
re-INVITE, INFO) are taken before the routing script runs, and so are the
replies to ferrosip's own requests. The routing script needs no changes.

A party can be a phone registered with this ferrosip. Pass the proxy itself
as `outbound_proxy`: each leg's INVITE then goes through the routing script
(`lookup`, record-route) like any call. If the script authenticates
INVITEs, let ferrosip's own address through. A request with a Route header
belongs to the routing script, even within one of the legs. Once the
script has routed it to the leg's Contact (ferrosip again), the module
takes it.

## Limits

- There is no media of its own: ferrosip doesn't play ringback to A while B
  rings, and doesn't record.
- Bridges live in memory, so a restart ends them.
- A body-less re-INVITE from a party gets back the SDP that party was last
  sent.
