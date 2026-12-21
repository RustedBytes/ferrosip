# mod-ai

Answer SIP calls with a realtime voice AI. Use it when you want a phone
number that a caller can talk to, such as an automated front desk. The `ai`
module lets a caller talk to **OpenAI Realtime**, **Gemini Live** or an
**ElevenLabs agent** (Agents Platform).

ferrosip answers the call itself. It bridges the caller's audio to the
provider's voice model. The system prompt comes from the call, for example
from a header that the calling system sets.

| Module | Kamailio module (`loadmodule`) | Purpose |
|---|---|---|
| `ai` | none (ferrosip's own) | Answer calls with OpenAI Realtime, Gemini Live or ElevenLabs |

```
caller ──SIP──▶ ferrosip ──WebSocket (TLS)──▶ OpenAI Realtime / Gemini Live / ElevenLabs
       ◀─RTP──▶ (G.711 ⇄ provider audio)
```

| Provider | `provider` | Connects with | Audio to and from the provider |
|---|---|---|---|
| OpenAI Realtime | `openai` | `openai_url?model=…`, `Authorization: Bearer` (the key, or a token from your own `session_url`) | G.711 µ-law both ways |
| Gemini Live | `gemini` (or `google`) | `gemini_url?key=…`, or `gemini_token_url?access_token=…` with a token from `session_url` | 16 kHz PCM up, 24 kHz PCM down |
| ElevenLabs Agents | `elevenlabs` | a signed URL from `elevenlabs_url` (`xi-api-key`) or from your own `session_url`, then its WebSocket | what the agent is set to: `ulaw_8000` or `pcm_*` |

The caller's audio arrives as [RTP](../../docs/glossary.md#rtp). ferrosip
talks to the provider over a [WebSocket](../../docs/glossary.md#websocket).

```toml
# ferrosip.toml
[modules.ai]
media_ip = "203.0.113.10"                    # the address callers send RTP to
openai_key_file = "/run/secrets/openai"      # or OPENAI_API_KEY in the environment
```

```rust
// routing (.fsr)
import ai, acl

route main(msg: Request) {
    if ai.dialog() { exit }                  // ACK, BYE, CANCEL… of AI calls
    if msg.method == INVITE && msg.ruri.user == "ai" {
        // Only trusted callers may choose the prompt (see Security).
        guard acl.source_allowed(1) else reply(Forbidden, "Forbidden")
        ai.answer("openai", msg.headers["X-AI-Prompt"])
    }
    …
}
```

The module loads when the routing calls `ai.*`. `[modules.ai]` in
[`ferrosip.toml`](../../docs/glossary.md#ferrosiptoml) sets its parameters.

Example: a call to `sip:ai@…` carries
`X-AI-Prompt: You are the front desk of Hotel Lumen. Be brief.`
An assistant that follows that prompt answers it.

## Functions

In [`.fsr`](../../docs/glossary.md#fsr):
`ai.answer(provider, prompt[, voice[, tools[, context[, language[, agent[, hold]]]]]])` and `ai.dialog()`. In a Kamailio-style [`.cfg`](../../docs/glossary.md#cfg):
`ai_answer()` and `ai_dialog()`.

**`ai_answer(provider, prompt [, voice [, tools [, context [, language [, agent [, hold]]]]]])`**: answers an
[initial](../../docs/glossary.md#initial-request)
[INVITE](../../docs/glossary.md#invite) with the AI. Every argument may
contain variables.

- `provider`: `openai`, `gemini` or `elevenlabs` (in `.fsr`, a literal).
- `prompt`: the system prompt / instructions.
  - A header can't carry line breaks. So a value that starts with `b64:` is
    base64-decoded first: `X-AI-Prompt: b64:TGluZSBvbmUKTGluZSB0d28=`.
  - An empty prompt uses `default_prompt`.
- `voice`: overrides the provider's default voice for this call (`""`:
  the default). For ElevenLabs, a voice id (the agent's own voice when
  empty).
- `tools`: the company's own functions for this call, offered to the
  model next to `end_call` (see [Tools](#tools)). `""` or a JSON array
  `[{"name", "description", "parameters"}]`; `b64:…` is base64, as for the
  prompt.
- `context`: an opaque string (at most 512 bytes) sent back with each tool
  call (and to the [session hook](#the-session-hook)), so the system
  answering it knows the company and the call.
- `language`: the conversation's language for ElevenLabs, a code such as
  `uk`, `en`, `tr` or `pt-br` (`""`: the agent's own). OpenAI and Gemini
  ignore it: they follow the caller and the prompt (Gemini's native-audio
  models take no language code). A value that isn't letters, digits and
  `-` (at most 16) is ignored with a log line.
- `agent`: ElevenLabs only, the agent to talk to on this call instead of
  `elevenlabs_agent` (same key and URL), e.g. a company's own agent with
  its tools attached. 1-64 of `A-Z a-z 0-9 _ -`; `""` is the configured
  agent, and so is an invalid id (with a log line). With an agent here,
  `elevenlabs_agent` may be unset. `ai.list` and `ai.recent` still say
  `elevenlabs`; the agent id isn't logged. With the session hook the
  agent (or `""`) goes to it, and it decides.
- `hold`: `Bool` (default `false`; in `.cfg` `1`/`yes`/`true`). Answer the
  call, prepare the greeting, and wait for [`ai.release`](#held-calls)
  before playing anything (see [Held calls](#held-calls)).

The function sends `100 Trying` and opens the provider session. Then it
answers `200 OK` with an [SDP](../../docs/glossary.md#sdp) answer. It
returns 1, and the script should `exit`. In `.fsr` the route ends by itself.

If it can't take the call, it replies and returns -1. A `Warning:` header
says why:

| Reply | When |
|---|---|
| 488 | No PCMU/PCMA in the offer, SRTP, or no SDP |
| 486 | `max_calls` reached |
| 503 | The provider is unreachable or refused the session (e.g. a bad key: `Warning: 399 ferrosip "AI provider unavailable: HTTP/1.1 401 …"`; ElevenLabs: `… HTTP 401 (invalid_api_key)`; or `… session hook: HTTP 500` from the [session hook](#the-session-hook)), no key (ElevenLabs: no key or no agent) and no session hook is configured, or no RTP port is free |
| 400 | Prompt too long, bad base64, no Contact |
| 500 | Unknown provider name |

**`ai_dialog()`**: handles requests that belong to an AI call. Call it
first in `request_route` (`route main`). It returns -1 for anything else.

- INVITE retransmissions get the last reply again.
- It handles ACK, BYE, and CANCEL. A CANCEL before the answer gets 200, and
  the INVITE then gets 487.
- It handles a [re-INVITE](../../docs/glossary.md#re-invite): a new media
  address for the same stream.
- It handles OPTIONS/INFO/UPDATE.

The SIP side of every AI call runs on the shared UA engine
([`sip-ua`](../sip-ua/README.md)): the INVITE server transaction, 100
Trying, the 200 OK retransmitted until the ACK (BYE after 32 s without
one), CANCEL/487, BYE in both directions, re-INVITE and session timers a
caller asks for. Callers that resend their INVITE, or send their CANCEL,
with a new Via branch are still matched, by Call-ID, From tag, CSeq and
Via sent-by (`lenient_matching`). The module no longer needs `tm`.

## The call

- **Media:**
  - G.711 PCMU or PCMA at 8 kHz, in 20 ms packets. ferrosip picks the first
    of these that the caller offers. It sends and receives the RTP itself,
    from a port in `rtp_port_min`–`rtp_port_max`.
  - Symmetric RTP: it sends to where the caller's packets come from. This
    gets through [NAT](../../docs/glossary.md#nat).
  - It sends silence while the AI is quiet. This keeps NAT bindings open.
- **OpenAI:** µ-law both ways, so audio passes through without
  transcoding. A-law callers are transcoded. Turn-taking is tuned for
  phone lines: `semantic_vad` with low eagerness (the model judges when
  the caller has finished, so breaths, line noise and the echo of its own
  voice don't start a new turn) and `near_field` input noise reduction.
  `openai_vad = "server_vad"` switches to silence-based detection with its
  own threshold, silence and prefix (`openai_vad_*`).
- **Gemini:** caller audio is resampled to 16 kHz PCM. The answer (24 kHz
  PCM) is resampled to 8 kHz with a windowed-sinc filter. Its automatic
  activity detection gets low start and end sensitivities (noise doesn't
  start a turn, a short pause doesn't end it), 300 ms of prefix and 700 ms
  of silence (`gemini_vad_*`).
- **ElevenLabs:** the formats come from the agent's configuration, in
  `conversation_initiation_metadata`. `ulaw_8000` passes through like
  OpenAI's (set it both ways on the agent for telephony); `pcm_8000` …
  `pcm_48000` (the default is `pcm_16000`) is resampled. Any other format
  (MP3, Opus) ends the call with a log line saying which. Caller audio
  before the metadata is dropped.
- **Barge-in:** the caller may talk over the AI. OpenAI signals this with
  `input_audio_buffer.speech_started`, Gemini with `interrupted`,
  ElevenLabs with `interruption`. Queued audio is then dropped at once
  (ElevenLabs: so are late chunks of the interrupted answer, by event id). OpenAI is told how much was heard
  (`conversation.item.truncate`), so its transcript matches.
- **Greeting:** once connected, the AI gets `first_message`, a one-time
  instruction, so it speaks first. OpenAI gets it as a `system` message
  item followed by `response.create`: as a user turn the model would
  answer it again after a barge-in with little or no speech and greet a
  second time. Gemini (a `clientContent` user turn after `setupComplete`)
  and ElevenLabs (a `user_message` after the metadata) have no other way
  to make the agent speak first, so the default text says it is a service
  note, not the caller's words, to be followed once.
  Set it to `""` to let the caller speak first. For ElevenLabs, leave the
  agent's own first message empty, or the agent greets twice.
- **Ending:**
  - The caller's BYE closes the provider session.
  - The model can hang up. It is given an `end_call` function, and ferrosip
    sends BYE once the goodbye has played. An ElevenLabs agent uses its
    own `end_call` system tool (enable it on the agent): ferrosip sees the
    `agent_tool_response` and the normal close that follows, plays what is
    queued, then sends BYE.
  - Other functions the routing declares are answered over HTTP (see
    [Tools](#tools)).
  - ferrosip also sends BYE when:
    - the provider closes the session (for ElevenLabs a normal close is
      the agent ending the call, as above);
    - ElevenLabs reports a `client_error` (logged with its code and name);
    - no RTP arrives for `rtp_timeout`;
    - `max_duration` passes;
    - no ACK arrives for the 200 within 32 s;
    - ferrosip shuts down.
- **One thread per call** runs the RTP and the WebSocket.

## Held calls

For outbound calls the application can connect the AI first and the
customer second, so the customer hears the greeting the moment they
answer instead of ~2 s of silence (session hook, WebSocket, then the model
generating the greeting):

1. The application calls ferrosip's AI target with `hold` true. ferrosip
   answers as usual (the provider session opens first, then `200 OK`) and
   the application parks this leg.
2. It dials the customer. Meanwhile:
   - **OpenAI, Gemini:** the session is set up and asked for the greeting
     (`first_message`) as usual. The provider's audio is kept, not sent over
     RTP (silence goes out instead, keeping NATs open). At most 30 s of it
     is kept; beyond that the oldest is dropped (one log line). The leg's
     own RTP is read but not sent to the provider: a parked leg sends
     silence, comfort noise or nothing, and the model must not answer it.
     `rtp_timeout` doesn't apply while held.
   - **ElevenLabs** (billed per connected minute): the signed URL is fetched
     at once (from `get-signed-url` or the session hook), but the WebSocket
     opens only on release; the greeting then comes as for any call
     (a signed URL is valid for 15 minutes, well over `hold_timeout`). The
     customer hears the agent's usual connect time after release. A failure
     to connect then ends the call with BYE, outcome `failed`.
3. When the customer answers, the application bridges the two legs and
   calls `ai.release` with the AI leg's Call-ID. The kept greeting plays at
   once, in real time (20 ms per packet), then the conversation goes on as
   for any call.

`ai.release` (JSON-RPC, `ferroctl ai.release <Call-ID>`): params are the
Call-ID positionally, `["<Call-ID>"]`, or named, `{"call_id": "<Call-ID>"}`.
The result is `{"released": true}` or `{"released": false, "reason": …}`
with `unknown call` (no such call, or it has ended), `not held` (answered
without `hold`) or `already released`. A release that arrives while the
session is still opening is kept: the greeting then plays as it comes.

A call never released ends when the application hangs up its leg (the
customer didn't answer), or after `hold_timeout` (default 120 s; reason
`hold_timeout reached`). Either way `ai.recent` gives it the outcome
`unreleased`, not `answered`. `max_duration` counts from the release.

`ai.list` and `ai.recent` add, for a held call: `hold: true`, `invited`
(the INVITE's time, Unix seconds) and `released` (the release's time, or
`null`). `started` is then the release's time and `duration` counts from
it, so per-minute billing covers the conversation only (`0` while held and
for an unreleased call).

The log has one line when a call is held and one on release (`released
after N ms, greeting buffered M ms of audio`, N from the INVITE); never
audio or the prompt.

## Tools

The routing can give each call its own functions, on top of `end_call`:
look up an order, book a visit, check a balance. ferrosip doesn't run them.
It declares them to the model and, when the model calls one, asks
`tools_url` for the result. The system behind `tools_url` (a PBX, an MCP
client) holds any credentials the tools need. All providers work the same
way; ElevenLabs needs its tools created in advance (see below).

```rust
ai.answer("openai", prompt, "", tools_json, "tenant=42")
```

**Declaring.** `tools` is a JSON array, each entry:

| Field | Required | |
|---|---|---|
| `name` | yes | `^[A-Za-z0-9_-]{1,64}$`; not `end_call` |
| `description` | no | What it does and when to use it (the model reads it) |
| `parameters` | no | A JSON Schema object; default `{"type":"object","properties":{}}`. Gemini takes an OpenAPI subset of JSON Schema: it gets the schema as given |
| `id` | no | ElevenLabs only: the tool's id in the ElevenLabs workspace, `^[A-Za-z0-9_-]{1,64}$`. Ignored by the others |

**ElevenLabs tools.** An ElevenLabs conversation can't declare tools
inline. Tools are created in the workspace as *client* tools (the name
matching `name` here, the parameters, and "wait for response" on), and
the call picks them with `conversation_config_override.agent.prompt.tool_ids`:
ferrosip sends the `id`s of this call's tools. A `client_tool_call` is
then answered through `tools_url` like the other providers' calls, and
goes back as `client_tool_result` with `result` the JSON text of the
result (`is_error: false`), or `{"error":"the tool is unavailable"}` with
`is_error: true`. A call that says `expects_response: false` still runs,
but nothing is sent back (the agent isn't waiting for it). A name not
declared on this call gets `unknown function` with `is_error: true`.

The whole list is ignored, with a log line, and the call goes on with
`end_call` only, when: it is not valid JSON, it has more than 32 tools or a
duplicate or bad name, it is over 64 KiB, `context` is over 512 bytes, or
`tools_url` is not set.

**The callback.** When the model calls a declared tool, ferrosip sends:

```http
POST /your/path HTTP/1.1
Content-Type: application/json
X-Hv-Timestamp: 1766300000
X-Hv-Signature: 3f1c…(64 hex digits)
Connection: close

{"arguments":{"order":"A-1"},"call":"07d52306a5a36edb","context":"tenant=42","name":"find_order"}
```

- `call`: the AI call's id as ferrosip logs it (the SIP Call-ID).
- `arguments`: always an object. OpenAI sends them as a JSON string, which
  is parsed; anything unparsable becomes `{}`. ElevenLabs' `parameters`
  are passed as they come.
- `X-Hv-Signature`: lowercase hex HMAC-SHA256 with `tools_secret` over
  `<X-Hv-Timestamp>.<body>` (the exact bytes sent).

Answer `200` with `{"result": <any JSON>}`. The result goes to the model:
OpenAI gets a `function_call_output` item and a `response.create`, so it
speaks the answer (if a response is still running, the `response.create`
waits for its `response.done`: OpenAI runs one at a time); Gemini a
`toolResponse`; ElevenLabs a `client_tool_result`. Anything else — another status,
a body that is not JSON or has no `result`, more than 64 KiB, no answer
within `tools_timeout`, no connection — gives the model
`{"error": "the tool is unavailable"}`.

- The call doesn't wait: audio flows both ways while a request runs (each
  on its own thread). A result for a call that has ended is dropped.
- At most 4 requests run per call. A fifth call gets the error at once.
- Each function call id is answered once.
- `end_call` works as before. A name that was not declared gets
  `unknown function`.

**Security.**

- Check the signature, and that the timestamp is recent (say within 5
  minutes), before running anything: the signed timestamp stops a captured
  request being replayed later.
- `tools_url` needs a secret: ferrosip refuses to start without one.
- Prefer `https://`. Its certificate is checked against the Mozilla roots
  or `tls_ca_file`.
- Arguments and results can carry customer data, so ferrosip never logs
  them: only the tool's name, the status and how long it took.
- The model chooses the arguments, from what the caller says. Treat them as
  untrusted input, like a form field.

## Parameters

| Name | Default | Description |
|---|---|---|
| `openai_key` / `openai_key_file` | `$OPENAI_API_KEY` | API key (the file is read at startup) |
| `openai_model` | `gpt-realtime` | Realtime model |
| `openai_voice` | `marin` | Default voice |
| `openai_url` | `wss://api.openai.com/v1/realtime` | Endpoint (`?model=` is appended) |
| `openai_vad` | `semantic_vad` | OpenAI turn detection (`session.audio.input.turn_detection`): `semantic_vad` (the model judges the end of the caller's turn) or `server_vad` (silence). Interruption and automatic responses stay on |
| `openai_vad_eagerness` | `low` | `semantic_vad` only: `low` (lets the caller finish), `medium`, `high` or `auto` |
| `openai_vad_threshold` | 0.6 | `server_vad` only: speech threshold, 0.0 … 1.0 (higher: less sensitive to noise) |
| `openai_vad_silence_ms` | 700 | `server_vad` only: silence that ends the caller's turn (100 … 10000 ms) |
| `openai_vad_prefix_ms` | 300 | `server_vad` only: audio kept before detected speech (at most 5000 ms) |
| `openai_noise_reduction` | `near_field` | Input noise reduction (`session.audio.input.noise_reduction`): `near_field` (phones, headsets), `far_field` (speakerphones) or `off` / `""` |
| `gemini_key` / `gemini_key_file` | `$GEMINI_API_KEY` | API key |
| `gemini_model` | `gemini-2.5-flash-native-audio-preview-09-2025` | Live model (`models/` is added) |
| `gemini_voice` | `Puck` | Default voice |
| `gemini_vad_start_sensitivity` | `low` | Gemini activity detection (`realtimeInputConfig.automaticActivityDetection`): how readily speech starts a turn, `low` or `high` |
| `gemini_vad_end_sensitivity` | `low` | How readily a pause ends the caller's turn, `low` or `high` |
| `gemini_vad_prefix_ms` | 300 | Audio kept before detected speech (at most 5000 ms) |
| `gemini_vad_silence_ms` | 700 | Silence that ends the caller's turn (100 … 10000 ms) |
| `gemini_url` | `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent` | Endpoint (`?key=` is appended) |
| `gemini_token_url` | `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContentConstrained` | Endpoint used with a token from `session_url` (`?access_token=` is appended): the one that takes ephemeral tokens |
| `elevenlabs_key` / `elevenlabs_key_file` | `$ELEVENLABS_API_KEY` | ElevenLabs API key, sent as `xi-api-key` to fetch the signed URL |
| `elevenlabs_agent` | `$ELEVENLABS_AGENT_ID` | The default agent's id. ElevenLabs is configured only with a key and an agent (this one, or one in the provider argument) |
| `elevenlabs_url` | `https://api.elevenlabs.io` | API base (a regional host, a proxy or a mock); `/v1/convai/conversation/get-signed-url` is appended |
| `session_url` | (empty: off) | `http://` or `https://` URL of your own [session hook](#the-session-hook): it hands out each call's credential for every provider (an OpenAI or Gemini token, an ElevenLabs signed URL), so ferrosip needs no API key (`*_key` are ignored while it is set) and no ElevenLabs agent. Signed with `tools_secret` (required with it); the request counts against `connect_timeout` |
| `elevenlabs_session_url` | (empty: off) | The 0.4.8 form of the session hook, for ElevenLabs only (OpenAI and Gemini keep their keys). Ignored when `session_url` is the same URL; a different one is a startup error |
| `media_ip` | the SIP address | IP put in the SDP answer. Set it when listening on 0.0.0.0 or behind NAT |
| `rtp_port_min`, `rtp_port_max` | 30000, 30999 | RTP ports (even ones are used) |
| `max_calls` | 100 | Concurrent AI calls. Beyond that: 486 |
| `max_duration` | 1800 | Seconds before ferrosip hangs up (a [held call](#held-calls): from its release) |
| `hold_timeout` | 120 | Seconds a [held call](#held-calls) waits for `ai.release` before ferrosip hangs up (outcome `unreleased`) |
| `rtp_timeout` | 30 | Seconds without RTP from the caller before hanging up |
| `connect_timeout` | 5000 | ms to open the provider session: the session hook's answer (or ElevenLabs' `get-signed-url`) and the WebSocket together. The caller hears ringing silence meanwhile |
| `first_message` | "(Service note, not the caller's words: the call has just connected. Greet the caller once, briefly; never greet again.)" | One-time instruction so the AI speaks first: a `system` item for OpenAI, a user turn for Gemini and ElevenLabs. `""`: the AI waits |
| `default_prompt` | a short generic assistant prompt | Used when the prompt argument is empty |
| `prompt_max` | 16384 | Longest prompt accepted (bytes, after base64) |
| `end_call_tool` | 1 | Offer the model the `end_call` function |
| `rtp_latch` | 1 | Send RTP to where the caller's RTP comes from |
| `tls_ca_file` | Mozilla roots | PEM CAs for `wss://` and `https://` (a self-hosted gateway or a private CA) |
| `tools_url` | (empty: tools off) | `http://` or `https://` URL that answers tool calls ([Tools](#tools)) |
| `tools_secret` / `tools_secret_file` | `$FERROSIP_AI_TOOLS_SECRET` | HMAC-SHA256 key for tool requests and session-hook requests (the file is read at startup). Required with `tools_url`, `session_url` or `elevenlabs_session_url` |
| `tools_timeout` | 8000 | ms for one tool request: connection, TLS and the answer. At most 30000 |

Model names and voices change often. They are parameters, so new ones need
no rebuild.

## ElevenLabs

Each call opens a conversation with one agent:

1. `GET {elevenlabs_url}/v1/convai/conversation/get-signed-url?agent_id=…`
   with `xi-api-key`, on the call's thread, gives a `wss://` URL (valid for
   15 minutes to start a conversation). With `session_url`, the
   [session hook](#the-session-hook) gives it instead.
2. ferrosip opens that WebSocket and sends
   `conversation_initiation_client_data` with
   `conversation_config_override`: `agent.prompt.prompt` (the call's
   prompt), `agent.prompt.tool_ids` (when tools carry ids),
   `agent.language` and `tts.voice_id` (when set). Nothing else: the LLM,
   the voice settings and the turn-taking are the agent's.
3. On `conversation_initiation_metadata` it reads the audio formats, sends
   the greeting, and starts sending `{"user_audio_chunk": …}`.

What the agent must allow and have, set where it is created:

- overrides of the prompt, and of the language, voice and tool ids when
  the routing passes them (the agent's security settings); without them
  ElevenLabs refuses the conversation;
- `ulaw_8000` for input and output (the TTS output format and the ASR
  input format), which saves resampling on phone calls;
- an empty first message (ferrosip greets with `first_message`);
- the `end_call` system tool, so it can hang up;
- the company's client tools, if any (see [Tools](#tools)). ElevenLabs
  refuses a `tool_ids` override naming tools that are not attached to the
  agent (it closes with 1008 "Tool IDs not attached to this agent"). So a
  company with its own tools needs its own agent with them attached,
  passed as the `agent` argument; companies without tools can share the
  default `elevenlabs_agent`.

Checked against the live API: an agent set to `ulaw_8000` reports it both
ways in `conversation_initiation_metadata`; the `user_message` greeting
works; a `client_tool_call` → `client_tool_result` round trip works.

Messages handled: `conversation_initiation_metadata`, `audio`,
`interruption`, `ping` (answered with `pong` at once), `client_tool_call`,
`agent_tool_response` (`end_call` only), `client_error`. Others
(`agent_response`, `user_transcript`, `vad_score`, …) are ignored, and
their text is never logged.

## The session hook

When each company brings its own OpenAI, Gemini or ElevenLabs account, its
API key should stay in the system that serves it (a PBX), not in ferrosip
or its config. Set `session_url` and ferrosip asks that system for each
call's credential instead of using a configured key:

| `provider` | The hook answers | ferrosip connects to |
|---|---|---|
| `openai` | `{"token": "ek_…"}`: an ephemeral key (`POST /v1/realtime/client_secrets`) | `openai_url?model=<openai_model>` with `Authorization: Bearer <token>` (the same URL as with a key) |
| `gemini` | `{"token": "auth_tokens/…"}`: an ephemeral token (`POST /v1beta/auth_tokens`) | `gemini_token_url?access_token=<token, URL-encoded>` (v1beta `BidiGenerateContentConstrained`, which takes these tokens) |
| `elevenlabs` | `{"signed_url": "wss://…"}` (`get-signed-url` with the company's key and agent) | that URL |

Everything after the connection is the same as with a key: the session
setup (model, prompt, voice, tools), the greeting, the audio. A token is
used for one call only, so it can expire a minute after it is minted.
While `session_url` is set the providers' keys (`openai_key`, `gemini_key`,
`elevenlabs_key` and their files and environment variables) are ignored,
and every provider counts as configured; `elevenlabs_agent` isn't needed
(the hook picks the agent).

`elevenlabs_session_url` (0.4.8) is the same hook for ElevenLabs only:
OpenAI and Gemini keep their keys. It still works when `session_url` is
empty; set to the same URL as `session_url` it changes nothing, to a
different one it is a startup error (one hook answers for all providers).

For each call, on the call's thread, ferrosip sends a POST signed exactly
like a [tool call](#tools) (same `tools_secret`, same headers):

```http
POST /internal/ai/session HTTP/1.1
Content-Type: application/json
X-Hv-Timestamp: 1766300000
X-Hv-Signature: 9a4e…(64 hex digits)
Connection: close

{"agent":"agent_company-7","call":"07d52306a5a36edb","context":"t:42","provider":"elevenlabs"}
```

- `provider`: `openai`, `gemini` or `elevenlabs` (`google` arrives as
  `gemini`).
- `agent`: ElevenLabs only, the call's `agent` argument, or `""` when it
  gave none (or an invalid one): the hook picks the agent then. Always `""`
  for OpenAI and Gemini.
- `call`: the SIP Call-ID; `context`: the `context` argument (`""` when it
  is over 512 bytes, with a log line).

Answer `200` with the JSON above (other fields are ignored). A
`signed_url` must be `wss://` (`ws://` is accepted too, for tests); a
`token` must be 1-8192 printable ASCII characters without spaces. Anything
else — another status, a body that is not JSON or lacks the field, a bad
URL or token, no answer within `connect_timeout`, no connection — refuses
the call like a provider failure: `503` with `Warning: 399 ferrosip "AI
provider unavailable: session hook: HTTP 500"` (the status, or the kind of
failure), and `ai.recent` gives the same reason.

`connect_timeout` covers the hook's answer and the provider's WebSocket
together.

Security:

- Check the signature and that the timestamp is recent before answering:
  the answer opens a session billed to the company.
- No API key reaches ferrosip. Neither the token, the signed URL (it
  carries a signature) nor the hook's response body is logged: only the
  hook's host and the status or failure.
- Prefer `https://`; the certificate is checked as for `tools_url`.
- Mint tokens that expire soon and allow one session: ferrosip connects at
  once.

## Management

- `ferroctl ai.list` lists the calls in progress, with:
  - provider, state, From/To, codec, RTP addresses;
  - duration, and packets each way.
- `ferroctl ai.recent` lists the last 100 finished calls, newest first.
  Each has:
  - its `outcome`: `answered`, `failed`, `cancelled` or `unreleased` (a
    [held call](#held-calls) never released);
  - the `reason` it ended, e.g. `caller hung up`, `the AI ended the call`,
    `no RTP from the caller`, `provider unavailable: HTTP/1.1 401 …`;
  - when it `ended`.

  Calls refused before ferrosip tries the provider (488, 486, 400, 500) are
  not listed. They keep their `Warning:` header and log line.
- Both lists include each call's prompt (and voice override, language,
  and the names of its tools).
- The [web UI](../../docs/glossary.md#web-ui) (`[modules.webui]`) shows
  them under **Calls → AI calls**: tiles, calls in progress, and recently
  ended calls. The tables show a preview of the prompt. The call's details
  show it in full.
- [Statistics](../../docs/glossary.md#statistics): `ai:active_calls`,
  `ai:calls`, `ai:failed_calls`.

## Security and cost

- **The prompt is power.** Anyone who can reach `ai_answer` with their own
  header decides what the AI says, and runs up your provider bill.
  - Take the prompt only from trusted sources:
    - an authenticated subscriber;
    - your own PBX, by address (`acl.source_allowed()`, Kamailio
      `allow_source_address`);
    - a fixed prompt chosen by the dialled number (`msg.ruri.user` → a
      [shared table](../../docs/glossary.md#shared-table) or dialplan).
  - Remove the header from anything else
    (`msg.headers.remove("X-AI-Prompt")`).
- **Bounding use:**
  - `max_calls` and `max_duration` limit concurrency and length;
  - `limits` (`pike` / `ratelimit`) in front of `ai.answer` limits call
    attempts.
- **Keys:**
  - Keep them in files or the environment, not in the config. Or not in
    ferrosip at all: `session_url` (see
    [The session hook](#the-session-hook)).
  - The Gemini key travels in the URL query, as that API requires. Error
    logs name only the provider's host.
  - The ElevenLabs signed URL carries a signature: it is never logged
    either, nor is the `xi-api-key`.
- **Unencrypted media.** Audio between the caller and ferrosip is plain RTP,
  not [SRTP](../../docs/glossary.md#srtp). The provider leg is TLS.

## Testing

`tests/e2e_ai.py` runs real SIP calls against a mock OpenAI, a mock
Gemini and a mock ElevenLabs. Each mock is a local WebSocket server. The
Gemini and ElevenLabs ones run over TLS with a private CA, as does the
ElevenLabs signed-URL endpoint. It covers:

- prompt, model, key and voice delivery;
- audio both ways: byte-exact for the OpenAI echo, audible after Gemini's
  resampling;
- the greeting;
- retransmissions and `ai.list`;
- BYE in both directions;
- `end_call`, a provider drop and the RTP timeout;
- company tools: the declaration, the signed POST to a local `tools_url`,
  audio flowing while it runs, the result and the error sent back, and a
  log free of arguments and results;
- ElevenLabs: the signed-URL request (key, agent), the initiation message
  (prompt, tool ids, language, voice — and only the prompt when nothing
  else is set), the greeting after the metadata, µ-law audio byte for byte
  and 16 kHz PCM audibly, ping/pong, a tool call round trip and a failing
  tool, `end_call` with a normal close (the goodbye plays, then BYE), a 401
  from get-signed-url, a per-call agent (the `agent` argument) and a bad
  agent id (the configured agent instead), and a log free of the key, the
  signature and transcripts;
- held calls: the greeting generated while held but only silence on RTP,
  no caller audio sent up, the greeting at once and in real time after
  `ai.release`, its refusals, `unreleased` for a call hung up or timed out
  while held, and ElevenLabs opening its WebSocket only on release;
- the session hook, on a second ferrosip without any key or ElevenLabs
  agent: the signed POST (provider, agent, Call-ID, context) checked by the
  mock hook; for ElevenLabs no `get-signed-url` and the WebSocket opened on
  the URL it returned (the call's agent, or the hook's choice for `""`);
  for OpenAI the token as the bearer on `openai_url`, for Gemini on
  `gemini_token_url` as `access_token`, with the usual session setup and
  audio; a 500, a non-WebSocket URL and an empty token refused with 503;
  and a log free of tokens, the signed URL and the hook's body;
- an `.fsr` routing that passes the language and agent in variables compiles;
- CANCEL while connecting, a 401 from the provider, and the codec, SRTP and
  provider-name refusals.

The wire formats follow the providers' published realtime protocols: OpenAI
GA events, also accepting the beta `response.audio.delta`; the ElevenLabs
Agents WebSocket API. They are tested against the mocks; the ElevenLabs
points listed above were also checked live.
