#!/usr/bin/env python3
"""Voice AI calls (loadmodule "ai") against mock OpenAI Realtime, Gemini
Live and ElevenLabs Agents servers (a local WebSocket server that speaks
just enough of each, and an HTTPS server for ElevenLabs' signed URLs).

- OpenAI, PCMU: the INVITE's X-AI-Prompt becomes the session's
  instructions (with the model, key and voice from modparams); 100 then
  200 with an SDP answer; the mock echoes the caller's audio and it comes
  back over RTP byte for byte; phone-line turn-taking (semantic_vad, low
  eagerness, near_field noise reduction); the greeting is a system item
  (never a user turn) and is requested once; a retransmitted
  INVITE is answered again without a second session; ai.list shows the
  call; BYE closes the provider session.
- Gemini, PCMA, over wss:// (a self-signed CA given as tls_ca_file): a base64 multi-line prompt and a per-call voice reach the
  setup message; caller audio goes up as 16 kHz PCM, the mock's 24 kHz
  tone comes down as audible 8 kHz A-law; activity detection with low
  sensitivities (end sensitivity from a modparam).
- The model's end_call function makes ferrosip send BYE (after answering
  the function call); a provider that drops the session gets the caller a
  BYE too; so does a caller who stops sending RTP.
- Company tools (tools_url): the declared functions reach the session next
  to end_call; the model's call becomes a signed POST (HMAC over
  timestamp.body) with the call id, context and parsed arguments; RTP keeps
  flowing while the slow callback runs; the result goes back as
  function_call_output + response.create, a failing tool as "the tool is
  unavailable"; the log names the tool but never its arguments or result.
- ElevenLabs (signed URL over https://, then wss://, both with the private
  CA): the key goes in xi-api-key, the agent id in the query; the
  initiation message carries the prompt, the tool ids, the language and the
  voice; the greeting is a user_message after the metadata; µ-law audio
  comes back byte for byte, 16 kHz PCM audibly; pings are answered; a
  client_tool_call goes through tools_url and back as client_tool_result
  (is_error for a failing tool); end_call plus a normal close plays what is
  queued, then BYE; a 401 from get-signed-url is a 503; the agent argument
  picks the call's agent, a bad id falls back to elevenlabs_agent; an .fsr
  routing may pass the language and agent in variables. The key, the signed
  URL's signature and the transcripts never reach the log.
- The session hook (session_url; a second ferrosip with no provider key
  or ElevenLabs agent, elevenlabs_session_url set to the same URL): each
  call's credential comes from a POST of {provider, agent, call, context}
  signed like tool calls. ElevenLabs: get-signed-url is never called; the
  call's agent, or "" (the hook picks), reaches the hook and the WebSocket
  is the URL it returned. OpenAI: the hook's token is the bearer on
  openai_url (same model, session.update, echoed audio). Gemini: the token
  is the access_token on gemini_token_url, URL-encoded (same setup, audio).
  A 500, a non-ws:// URL or an empty token from the hook is a 503 (also in
  ai.recent); the log names the hook's host and status, never a token, the
  signed URL or the hook's body.
- Held calls (ai_answer's hold, then ai.release): an OpenAI call answers at
  once and its greeting is generated while held, but only silence goes out
  over RTP and the caller's audio isn't sent up; ai.release (a positional
  Call-ID) plays the 1 s greeting at once and in real time, then the
  caller's audio goes up; a second release, a call without hold and an
  unknown or ended Call-ID are refused with a reason; a held call hung up
  is "unreleased" in ai.recent, as is one ended by hold_timeout (a held leg
  sending no RTP outlives rtp_timeout); a released call's started is its
  release. A held ElevenLabs call fetches its signed URL at once but opens
  the WebSocket only on release. .fsr takes hold as a literal or a Bool.
- CANCEL while the provider is still connecting: 200, then 487.
- Provider refusing the session (401): 503 with a Warning. No PCMU/PCMA,
  or SRTP: 488.
- The web UI (/api/v1/ai-calls) shows the call in progress with its
  prompt; ai-calls/recent and ai.recent list the ended ones newest first
  with outcome and reason.
Run from the repo root after `cargo build --release`.
"""
import base64, hashlib, hmac, http.client, itertools, json, math, os, random, socket, ssl, struct, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import wait_listening  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROXY, UAC, WS, WSS, WEB, TOOLS, ELAPI, HOOK = 7600, 7602, 7690, 7691, 7695, 7696, 7697, 7698
EL_SIG = "sig-NEVER-LOGGED"
GREETING = "(Service note, not the caller's words: the call has just connected. Greet the caller once, briefly; never greet again.)"  # first_message's default
HOOK_SIG = "hooksig-NEVER-LOGGED"
OA_TOKEN = "ek_hooktoken-NEVER-LOGGED"
GM_TOKEN = "auth_tokens/hook+tok/NEVER-LOGGED="
TOOL_SECRET = b"tool-secret"
RTP_PORTS = iter(itertools.chain(range(7650, 7680, 2), range(7700, 7740, 2)))
failures = 0


def check(name, cond, detail=""):
    global failures
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -- {detail}"))
    failures += 0 if cond else 1


# ---------------------------------------------------------------- G.711 ---
def lin2ulaw(s):
    s = s >> 2
    mask = 0x7F if s < 0 else 0xFF
    s = min(abs(s), 8159) + (0x84 >> 2)
    ends = [0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF]
    seg = next((i for i, e in enumerate(ends) if s <= e), 8)
    return (0x7F ^ mask) if seg >= 8 else (((seg << 4) | ((s >> (seg + 1)) & 0xF)) ^ mask)


def alaw2lin(a):
    a ^= 0x55
    t = (a & 0x0F) << 4
    seg = (a & 0x70) >> 4
    t = t + 8 if seg == 0 else (t + 0x108) << max(0, seg - 1)
    return t if a & 0x80 else -t


def lin2alaw(s):
    s = s >> 3
    if s >= 0:
        mask = 0xD5
    else:
        mask, s = 0x55, -s - 1
    ends = [0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF]
    seg = next((i for i, e in enumerate(ends) if s <= e), 8)
    if seg >= 8:
        return 0x7F ^ mask
    q = (s >> 1) & 0xF if seg < 2 else (s >> seg) & 0xF
    return ((seg << 4) | q) ^ mask


def tone(hz, rate, n, start=0, amp=8000):
    return [int(amp * math.sin(2 * math.pi * hz * (start + i) / rate)) for i in range(n)]


# ------------------------------------------------------ mock providers ---
class Conn:
    def __init__(self, sock, path, headers):
        self.sock, self.path, self.headers = sock, path, headers
        self.msgs, self.closed, self.lock = [], False, threading.Lock()

    def send(self, obj, binary=False):
        data = json.dumps(obj).encode()
        n = len(data)
        hdr = bytes([0x82 if binary else 0x81]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack(">H", n) if n < 65536 else bytes([127]) + struct.pack(">Q", n))
        with self.lock:
            try:
                self.sock.sendall(hdr + data)
            except OSError:
                pass

    def of(self, key):
        return [m for m in self.msgs if key(m)]

    def close(self, code=1000):
        with self.lock:
            try:
                self.sock.sendall(bytes([0x88, 2]) + struct.pack(">H", code))
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Mock:
    def __init__(self):
        self.conns, self.delay_next, self.refuse_next = [], 0, False
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(CERT, KEY)
        for port, ctx in ((WS, None), (WSS, tls)):
            ls = socket.socket()
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", port))
            ls.listen(16)
            threading.Thread(target=self.accept, args=(ls, ctx), daemon=True).start()

    def accept(self, ls, tls):
        while True:
            s, _ = ls.accept()
            threading.Thread(target=self.serve, args=(s, tls), daemon=True).start()

    def serve(self, s, tls=None):
        if tls:
            try:
                s = tls.wrap_socket(s, server_side=True)
            except (ssl.SSLError, OSError) as e:
                print("mock: TLS handshake failed:", e)
                return
        head = b""
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                return
            head += d
        lines = head.split(b"\r\n\r\n")[0].decode().split("\r\n")
        path = lines[0].split()[1]
        headers = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        c = Conn(s, path, headers)
        self.conns.append(c)
        if self.delay_next:
            d, self.delay_next = self.delay_next, 0
            time.sleep(d)
        if self.refuse_next:
            self.refuse_next = False
            body = b'{"error":{"message":"Incorrect API key provided"}}'
            s.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
            s.close()
            c.closed = True
            return
        accept = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        try:
            s.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
        except OSError:
            c.closed = True
            return
        buf, t_phase = b"", 0
        try:
            while True:
                d = s.recv(65536)
                if not d:
                    break
                buf += d
                while len(buf) >= 2:
                    op, n, off = buf[0] & 0x0F, buf[1] & 0x7F, 2
                    if n == 126:
                        n, off = struct.unpack(">H", buf[2:4])[0], 4
                    elif n == 127:
                        n, off = struct.unpack(">Q", buf[2:10])[0], 10
                    if len(buf) < off + 4 + n:
                        break
                    mask, payload = buf[off:off + 4], bytearray(buf[off + 4:off + 4 + n])
                    buf = buf[off + 4 + n:]
                    for i in range(n):
                        payload[i] ^= mask[i & 3]
                    if op == 8:
                        raise EOFError
                    if op in (1, 2):
                        m = json.loads(payload)
                        c.msgs.append(m)
                        t_phase = self.react(c, m, t_phase)
        except (EOFError, OSError):
            pass
        c.closed = True
        s.close()

    def eleven(self, c, m):
        """Just enough of the ElevenLabs Agents WebSocket protocol."""
        c.events = getattr(c, "events", 0) + 1
        ev = c.events
        if m.get("type") == "conversation_initiation_client_data":
            prompt = m["conversation_config_override"]["agent"]["prompt"]["prompt"]
            c.prompt = prompt
            fmt = "pcm_16000" if "PCM" in prompt else "ulaw_8000"
            c.send({"type": "conversation_initiation_metadata", "conversation_initiation_metadata_event": {
                "conversation_id": "conv_1", "agent_output_audio_format": fmt, "user_input_audio_format": fmt}})
            # Text that must never reach ferrosip's log.
            c.send({"type": "agent_response", "agent_response_event": {"agent_response": "SECRET-TRANSCRIPT", "event_id": 1}})
            c.send({"type": "user_transcript", "user_transcription_event": {"user_transcript": "SECRET-TRANSCRIPT", "event_id": 1}})
            c.send({"type": "ping", "ping_event": {"event_id": 7, "ping_ms": 50}})
            if "TOOLS" in prompt:
                threading.Timer(0.5, lambda: (
                    c.send({"type": "client_tool_call", "client_tool_call": {"tool_name": "find_order", "tool_call_id": "el_t1", "parameters": {"order": "A-1"}, "event_id": 2, "expects_response": True}}),
                    c.send({"type": "client_tool_call", "client_tool_call": {"tool_name": "broken", "tool_call_id": "el_t2", "parameters": {}, "event_id": 3, "expects_response": True}}),
                )).start()
            if "HANGUP" in prompt:
                def goodbye():
                    tone_1s = bytes(lin2ulaw(v) for v in tone(600, 8000, 8000))
                    for i in range(0, 8000, 800):
                        c.send({"type": "audio", "audio_event": {"audio_base_64": base64.b64encode(tone_1s[i:i + 800]).decode(), "event_id": 100 + i}})
                    c.send({"type": "agent_tool_response", "agent_tool_response": {"tool_name": "end_call", "tool_call_id": "sys_1", "tool_type": "system", "is_error": False, "status": "success"}})
                    c.ended_at = time.time()
                    c.close(1000)
                threading.Timer(0.5, goodbye).start()
        elif "user_audio_chunk" in m and "HANGUP" not in getattr(c, "prompt", ""):
            # An echo: µ-law byte for byte, 16 kHz PCM as it came.
            c.send({"type": "audio", "audio_event": {"audio_base_64": m["user_audio_chunk"], "event_id": 1000 + ev}})

    def react(self, c, m, phase):
        if c.path.startswith("/v1/convai/"):
            self.eleven(c, m)
        elif c.path.startswith("/v1/realtime"):
            t = m.get("type")
            if t == "session.update":
                instr = m["session"]["instructions"]
                c.instr = instr
                if "HANGUP" in instr:
                    threading.Timer(1.0, lambda: c.send({"type": "response.output_item.done", "item": {"type": "function_call", "name": "end_call", "call_id": "call_9", "arguments": "{}"}})).start()
                if "TOOLS" in instr:
                    threading.Timer(0.5, lambda: (
                        c.send({"type": "response.function_call_arguments.done", "name": "find_order", "call_id": "call_t1", "arguments": '{"order":"A-1"}'}),
                        c.send({"type": "response.output_item.done", "item": {"type": "function_call", "name": "broken", "call_id": "call_t2", "arguments": "{}"}}),
                    )).start()
                if "CLOSE" in instr:
                    threading.Timer(1.0, lambda: (c.sock.shutdown(socket.SHUT_RDWR))).start()
            elif t == "response.create":
                # One response at a time, as OpenAI runs them.
                c.send({"type": "response.created"})
                if "GREET" in getattr(c, "instr", ""):
                    # A 1 s greeting, all at once (faster than real time).
                    greet = bytes(lin2ulaw(v) for v in tone(600, 8000, 8000))
                    for i in range(0, 8000, 800):
                        c.send({"type": "response.output_audio.delta", "item_id": "greet_1", "delta": base64.b64encode(greet[i:i + 800]).decode()})
                    c.greeted_at = time.time()
                threading.Timer(0.1, lambda: c.send({"type": "response.done"})).start()
            elif t == "input_audio_buffer.append":
                c.send({"type": "response.output_audio.delta", "item_id": "item_1", "delta": m["audio"]})
        else:
            if "setup" in m:
                c.send({"setupComplete": {}}, binary=True)
            elif "realtimeInput" in m:
                n = len(base64.b64decode(m["realtimeInput"]["audio"]["data"])) // 2
                out = tone(1000, 24000, n * 3 // 2, phase)
                c.send({"serverContent": {"modelTurn": {"parts": [{"inlineData": {"mimeType": "audio/pcm;rate=24000", "data": base64.b64encode(struct.pack("<%dh" % len(out), *out)).decode()}}]}}}, binary=True)
                return phase + len(out)
        return phase


class ToolServer:
    """tools_url: records each request; find_order answers after 1 s, anything else 500."""

    def __init__(self):
        self.reqs = []
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", TOOLS))
        ls.listen(8)
        threading.Thread(target=lambda: [threading.Thread(target=self.serve, args=(ls.accept()[0],), daemon=True).start() for _ in iter(int, 1)], daemon=True).start()

    def serve(self, s):
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += s.recv(4096)
        head, body = buf.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        while len(body) < int(headers["content-length"]):
            body += s.recv(4096)
        self.reqs.append((lines[0], headers, body, time.time()))
        req = json.loads(body)
        if req["name"] == "find_order":
            time.sleep(1.0)
            out = json.dumps({"result": {"status": "shipped", "order": req["arguments"].get("order")}}).encode()
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(out), out))
        else:
            s.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
        s.close()


class ElevenApi:
    """https:// get-signed-url: records each request; 401 when told to."""

    def __init__(self):
        self.reqs, self.refuse_next = [], False
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(CERT, KEY)
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", ELAPI))
        ls.listen(8)
        threading.Thread(target=lambda: [threading.Thread(target=self.serve, args=(ls.accept()[0], tls), daemon=True).start() for _ in iter(int, 1)], daemon=True).start()

    def serve(self, s, tls):
        try:
            s = tls.wrap_socket(s, server_side=True)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += s.recv(4096)
        except (ssl.SSLError, OSError) as e:
            print("elevenlabs api mock:", e)
            return
        lines = buf.split(b"\r\n\r\n")[0].decode().split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        self.reqs.append((lines[0], headers))
        if self.refuse_next:
            self.refuse_next = False
            out, status = b'{"detail":{"status":"invalid_api_key","message":"Invalid API key"}}', b"401 Unauthorized"
        else:
            agent = lines[0].split("agent_id=")[1].split()[0]
            out, status = json.dumps({"signed_url": f"wss://localhost:{WSS}/v1/convai/conversation?agent_id={agent}&conversation_signature={EL_SIG}"}).encode(), b"200 OK"
        s.sendall(b"HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (status, len(out), out))
        s.close()


class SessionHook:
    """session_url: records each request and whether its signature is valid;
    the context picks the answer: "fail" a 500, "bad" an https:// URL,
    "empty" an empty token, anything else ElevenLabs' mock agent's wss://
    URL for the requested agent (or agent-platform when the call named
    none), or the OpenAI / Gemini token."""

    def __init__(self):
        self.reqs = []
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", HOOK))
        ls.listen(8)
        threading.Thread(target=lambda: [threading.Thread(target=self.serve, args=(ls.accept()[0],), daemon=True).start() for _ in iter(int, 1)], daemon=True).start()

    def serve(self, s):
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += s.recv(4096)
        head, body = buf.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
        while len(body) < int(headers["content-length"]):
            body += s.recv(4096)
        ts = headers.get("x-hv-timestamp", "")
        good = hmac.compare_digest(hmac.new(TOOL_SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest(), headers.get("x-hv-signature", ""))
        fresh = ts.isdigit() and abs(time.time() - int(ts)) < 60
        self.reqs.append((lines[0], headers, body, good and fresh))
        req = json.loads(body)
        if not (good and fresh):
            s.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        elif req["context"] == "fail":
            s.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 16\r\n\r\nHOOK-BODY-SECRET")
        elif req["provider"] in ("openai", "gemini"):
            token = "" if req["context"] == "empty" else OA_TOKEN if req["provider"] == "openai" else GM_TOKEN
            out = json.dumps({"token": token, "expires_at": 1766300060}).encode()
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(out), out))
        else:
            agent = req["agent"] or "agent-platform"
            scheme = "https" if req["context"] == "bad" else "wss"
            out = json.dumps({"signed_url": f"{scheme}://localhost:{WSS}/v1/convai/conversation?agent_id={agent}&conversation_signature={HOOK_SIG}"}).encode()
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(out), out))
        s.close()


# --------------------------------------------------------------- SIP UAC ---
sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sip.bind(("127.0.0.1", UAC))


def sdp(port, pts=(0, 8, 101), proto="RTP/AVP"):
    body = f"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {port} {proto} {' '.join(map(str, pts))}\r\na=rtpmap:101 telephone-event/8000\r\n"
    return body


def request(method, cid, cseq, extra="", body="", to_tag="", branch=None, ruri=f"sip:ai@127.0.0.1:{PROXY}"):
    branch = branch or f"z9hG4bK{random.randrange(1 << 30)}"
    tt = f";tag={to_tag}" if to_tag else ""
    ctype = "Content-Type: application/sdp\r\n" if body else ""
    msg = (f"{method} {ruri} SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:{UAC};branch={branch};rport\r\n"
           f"From: <sip:caller@127.0.0.1>;tag=c{cid}\r\nTo: <sip:ai@127.0.0.1>{tt}\r\nCall-ID: {cid}\r\nCSeq: {cseq} {method}\r\n"
           f"Contact: <sip:caller@127.0.0.1:{UAC}>\r\nMax-Forwards: 70\r\n{extra}{ctype}Content-Length: {len(body.encode())}\r\n\r\n{body}")
    sip.sendto(msg.encode(), ("127.0.0.1", PROXY))
    return branch


inbox = []


def recv_sip(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        for m in inbox:
            if pred(m):
                inbox.remove(m)
                return m
        sip.settimeout(max(0.01, end - time.time()))
        try:
            inbox.append(sip.recv(65535).decode(errors="replace"))
        except socket.timeout:
            pass
    return None


def hdr(m, name):
    for l in m.split("\r\n"):
        if l.lower().startswith(name.lower() + ":"):
            return l.split(":", 1)[1].strip()
    return ""


def resp(cid, code=None, method="INVITE"):
    return lambda m: m.startswith("SIP/2.0") and hdr(m, "Call-ID") == cid and hdr(m, "CSeq").endswith(method) and (code is None or m.split()[1] == str(code))


def answer_bye(m):
    """200 to a BYE from the proxy."""
    vias = "".join(l + "\r\n" for l in m.split("\r\n") if l.lower().startswith("via:"))
    r = f"SIP/2.0 200 OK\r\n{vias}From: {hdr(m, 'From')}\r\nTo: {hdr(m, 'To')}\r\nCall-ID: {hdr(m, 'Call-ID')}\r\nCSeq: {hdr(m, 'CSeq')}\r\nContent-Length: 0\r\n\r\n"
    sip.sendto(r.encode(), ("127.0.0.1", PROXY))


def media(m):
    body = m.split("\r\n\r\n", 1)[1]
    ma = next(l for l in body.split("\r\n") if l.startswith("m=audio"))
    port, pt = int(ma.split()[1]), int(ma.split()[3])
    return port, pt


def rtp_packet(seq, ts, pt, payload):
    return struct.pack(">BBHII", 0x80, pt, seq, ts, 0x1234) + bytes(payload)


def converse(rtp, dst, pt, frames, encode, seconds=1.0):
    """Send `frames` 20 ms frames (tone) and collect what comes back."""
    got, seq = [], 0
    rtp.settimeout(0.005)
    start = time.time()
    for i in range(frames):
        pcm = tone(440, 8000, 160, i * 160)
        rtp.sendto(rtp_packet(seq, i * 160, pt, [encode(s) for s in pcm]), dst)
        seq += 1
        until = start + (i + 1) * 0.02
        while time.time() < until:
            try:
                got.append(rtp.recv(2048))
            except socket.timeout:
                pass
    end = time.time() + seconds
    while time.time() < end:
        try:
            got.append(rtp.recv(2048))
        except socket.timeout:
            pass
    return got


def ferroctl(*a):
    r = subprocess.run([f"{ROOT}/target/release/ferroctl", "-s", f"{ROOT}/target/e2e_ai.sock", *a], capture_output=True, text=True)
    return r.stdout


def web(path):
    c = http.client.HTTPConnection("127.0.0.1", WEB, timeout=5)
    c.request("GET", "/api/v1/" + path, headers={"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()})
    r = c.getresponse()
    return r.status, json.loads(r.read() or b"null")


def invite(cid, provider, prompt, rtp_port, extra="", pts=(0, 8, 101), proto="RTP/AVP"):
    hdrs = f"X-AI-Provider: {provider}\r\nX-AI-Prompt: {prompt}\r\n{extra}"
    return request("INVITE", cid, 1, hdrs, sdp(rtp_port, pts, proto))


def call_up(cid, provider, prompt, extra="", pts=(0, 8, 101)):
    port = next(RTP_PORTS)
    rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rtp.bind(("127.0.0.1", port))
    invite(cid, provider, prompt, port, extra, pts)
    ok = recv_sip(resp(cid, 200))
    if ok:
        request("ACK", cid, 1, to_tag=hdr(ok, "To").split("tag=")[1])
    return ok, rtp


# A private CA (given to ferrosip as tls_ca_file) and a localhost
# certificate it signed: the mock's wss:// listener.
CA, CAKEY = f"{ROOT}/target/e2e_ai_ca.crt", f"{ROOT}/target/e2e_ai_ca.key"
CERT, KEY = f"{ROOT}/target/e2e_ai.crt", f"{ROOT}/target/e2e_ai.key"
ossl = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True)
ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=e2e test CA", "-keyout", CAKEY, "-out", CA)
ossl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", KEY, "-out", CERT + ".csr")
ext = f"{ROOT}/target/e2e_ai.ext"
open(ext, "w").write("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
ossl("x509", "-req", "-in", CERT + ".csr", "-CA", CA, "-CAkey", CAKEY, "-CAcreateserial", "-days", "2", "-extfile", ext, "-out", CERT)

CFG = f"""loadmodule "sl"
loadmodule "textops"
loadmodule "tm"
loadmodule "ai"
loadmodule "webui"
modparam("webui", "listen", "127.0.0.1:{WEB}")
modparam("webui", "user", "admin")
modparam("webui", "password_hash", "sha256:s:{hashlib.sha256(b"spw").hexdigest()}")
modparam("ai", "openai_url", "ws://127.0.0.1:{WS}/v1/realtime")
modparam("ai", "openai_model", "test-model")
modparam("ai", "openai_key", "sk-test")
modparam("ai", "openai_voice", "verse")
modparam("ai", "gemini_vad_end_sensitivity", "high")
modparam("ai", "gemini_url", "wss://localhost:{WSS}/gemini")
modparam("ai", "tls_ca_file", "{CA}")
modparam("ai", "gemini_model", "gem-test")
modparam("ai", "gemini_key", "gk-test")
modparam("ai", "media_ip", "127.0.0.1")
modparam("ai", "rtp_port_min", 7620)
modparam("ai", "rtp_port_max", 7639)
modparam("ai", "rtp_timeout", 3)
modparam("ai", "hold_timeout", 5)
modparam("ai", "connect_timeout", 5000)
modparam("ai", "tools_url", "http://127.0.0.1:{TOOLS}/hooks/ai-tools")
modparam("ai", "tools_secret", "{TOOL_SECRET.decode()}")
modparam("ai", "elevenlabs_url", "https://localhost:{ELAPI}")
modparam("ai", "elevenlabs_key", "xi-test-key")
modparam("ai", "elevenlabs_agent", "agent-e2e")

request_route {{
    if (ai_dialog()) exit;
    if (is_method("INVITE")) {{
        if (is_present_hf("X-AI-Hold")) {{
            ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)", "", "", "", "", "", "$hdr(X-AI-Hold)");
        }} else if (is_present_hf("X-AI-Agent")) {{
            ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)", "", "", "", "", "$hdr(X-AI-Agent)");
        }} else if (is_present_hf("X-AI-Language")) {{
            ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)", "$hdr(X-AI-Voice)", "$hdr(X-AI-Tools)", "$hdr(X-AI-Context)", "$hdr(X-AI-Language)");
        }} else if (is_present_hf("X-AI-Tools")) {{
            ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)", "", "$hdr(X-AI-Tools)", "$hdr(X-AI-Context)");
        }} else if (is_present_hf("X-AI-Voice")) {{
            ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)", "$hdr(X-AI-Voice)");
        }} else {{
            ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)");
        }}
        exit;
    }}
    sl_send_reply(404, "Not Here");
}}
"""

mock = Mock()
tools = ToolServer()
elapi = ElevenApi()
cfg = f"{ROOT}/target/e2e_ai.cfg"
open(cfg, "w").write(CFG)
proxy = subprocess.Popen([f"{ROOT}/target/release/ferrosip", "-f", cfg, "-l", f"udp:127.0.0.1:{PROXY}", "--rpc-socket", f"{ROOT}/target/e2e_ai.sock"],
                         stderr=subprocess.PIPE, text=True)
wait_listening(proxy)
log = []
threading.Thread(target=lambda: [log.append(l) for l in proxy.stderr], daemon=True).start()

try:
    # ---------------------------------------------------- OpenAI, PCMU ---
    PROMPT = "You are Ada, a test bot. Answer in one word."
    port = next(RTP_PORTS)
    rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rtp.bind(("127.0.0.1", port))
    br = invite("oa-1", "openai", PROMPT, port)
    check("openai: 100 Trying first", recv_sip(resp("oa-1", 100), 1) is not None)
    time.sleep(0.05)
    invite("oa-1", "openai", PROMPT, port)  # retransmission (new branch is fine for the test)
    ok = recv_sip(resp("oa-1", 200))
    check("openai: 200 OK with an SDP answer", ok is not None and "m=audio" in ok, ok)
    port_ai, pt = media(ok)
    check("openai: PCMU chosen, RTP port from the range", pt == 0 and 7620 <= port_ai <= 7639, (pt, port_ai))
    check("openai: Contact in the 200", "sip:ai@127.0.0.1" in hdr(ok, "Contact"), hdr(ok, "Contact"))
    to_tag = hdr(ok, "To").split("tag=")[1]
    request("ACK", "oa-1", 1, to_tag=to_tag)
    got = converse(rtp, ("127.0.0.1", port_ai), 0, 50, lin2ulaw)
    sent = {bytes(lin2ulaw(s) for s in tone(440, 8000, 160, i * 160)) for i in range(50)}
    payloads = [p[12:] for p in got]
    check("openai: RTP flows back (~50 packets/s)", len(got) >= 50, len(got))
    check("openai: the echoed audio arrives byte for byte", sum(p in sent for p in payloads) >= 40, sum(p in sent for p in payloads))
    oa = [c for c in mock.conns if c.path.startswith("/v1/realtime")]
    check("openai: one session for a retransmitted INVITE", len(oa) == 1, len(oa))
    c = oa[0]
    check("openai: model in the URL, key as a bearer token", "model=test-model" in c.path and c.headers.get("authorization") == "Bearer sk-test", (c.path, c.headers.get("authorization")))
    su = c.of(lambda m: m.get("type") == "session.update")
    s = su[0]["session"] if su else {}
    check("openai: the header's prompt is the instructions", s.get("instructions") == PROMPT, s.get("instructions"))
    check("openai: µ-law both ways, the configured voice, end_call tool",
          s.get("audio", {}).get("input", {}).get("format", {}).get("type") == "audio/pcmu" and s.get("audio", {}).get("output", {}).get("voice") == "verse"
          and s.get("tools", [{}])[0].get("name") == "end_call", s)
    check("openai: phone-line turn-taking (semantic_vad low, near_field noise reduction)",
          s.get("audio", {}).get("input", {}).get("turn_detection") == {"type": "semantic_vad", "eagerness": "low"}
          and s.get("audio", {}).get("input", {}).get("noise_reduction") == {"type": "near_field"}, s.get("audio"))
    items = c.of(lambda m: m.get("type") == "conversation.item.create" and m.get("item", {}).get("type") == "message")
    check("openai: the greeting is a system item, never a user turn",
          [(i["item"]["role"], i["item"]["content"][0]["text"]) for i in items] == [("system", GREETING)], items)
    check("openai: asks the model to greet the caller", len(c.of(lambda m: m.get("type") == "response.create")) == 1)
    check("openai: caller audio sent as input_audio_buffer.append", len(c.of(lambda m: m.get("type") == "input_audio_buffer.append")) >= 45)
    invite("oa-1", "openai", PROMPT, port)
    check("openai: a late INVITE retransmission gets the 200 again", recv_sip(resp("oa-1", 200), 2) is not None)
    lst = json.loads(ferroctl("ai.list") or "[]")
    code, page = web("ai-calls")
    row = (page or {}).get("rows", [{}])[0] if page and page.get("rows") else {}
    check("webui: /api/v1/ai-calls shows the call with its prompt", code == 200 and page["total"] == 1 and row.get("state") == "up" and row.get("provider") == "openai" and row.get("prompt") == PROMPT, (code, page))
    check("webui: meta lists the AI paths under calls", {"ai-calls", "ai-calls/recent"} <= set(web("meta")[1]["sections"].get("calls", [])))
    check("openai: ai.list shows the call", len(lst) == 1 and lst[0]["provider"] == "openai" and lst[0]["state"] == "up" and lst[0]["rtp_in"] >= 50, lst)
    request("BYE", "oa-1", 2, to_tag=to_tag)
    check("openai: BYE answered 200", recv_sip(resp("oa-1", 200, "BYE")) is not None)
    time.sleep(0.5)
    check("openai: provider session closed on BYE", c.closed)
    check("openai: ai.list empty afterwards", json.loads(ferroctl("ai.list") or "null") == [])
    rtp.close()

    # ---------------------------------------------------- Gemini, PCMA ---
    GPROMPT = "Line one: you are Gemma.\nLine two: speak slowly."
    b64 = "b64:" + base64.b64encode(GPROMPT.encode()).decode()
    ok, rtp = call_up("gm-1", "gemini", b64, "X-AI-Voice: Kore\r\n", pts=(8, 101))
    check("gemini: 200 OK", ok is not None)
    port_ai, pt = media(ok)
    check("gemini: PCMA chosen", pt == 8, pt)
    time.sleep(0.3)
    got = converse(rtp, ("127.0.0.1", port_ai), 8, 50, lin2alaw)
    loud = [p for p in got if (sum(alaw2lin(b) ** 2 for b in p[12:]) / 160) ** 0.5 > 3000]
    check("gemini: the 24 kHz answer arrives as audible 8 kHz A-law", len(loud) >= 30, f"{len(loud)} loud of {len(got)}")
    gm = [c for c in mock.conns if c.path.startswith("/gemini")][0]
    check("gemini: API key in the URL", "key=gk-test" in gm.path, gm.path)
    check("gemini: over TLS (wss://)", isinstance(gm.sock, ssl.SSLSocket))
    st = gm.msgs[0].get("setup", {})
    check("gemini: setup carries model, the decoded prompt and the call's voice",
          st.get("model") == "models/gem-test" and st.get("systemInstruction", {}).get("parts", [{}])[0].get("text") == GPROMPT
          and st["generationConfig"]["speechConfig"]["voiceConfig"]["prebuiltVoiceConfig"]["voiceName"] == "Kore", st)
    ups = gm.of(lambda m: "realtimeInput" in m)
    rates = {m["realtimeInput"]["audio"]["mimeType"] for m in ups}
    avg = sum(len(base64.b64decode(m["realtimeInput"]["audio"]["data"])) // 2 for m in ups) / max(1, len(ups))
    check("gemini: caller audio up as 16 kHz PCM", rates == {"audio/pcm;rate=16000"} and 300 <= avg <= 330, (rates, avg))
    check("gemini: activity detection for phone lines (low start, end from the modparam)", st.get("realtimeInputConfig") == {"automaticActivityDetection": {
        "startOfSpeechSensitivity": "START_SENSITIVITY_LOW", "endOfSpeechSensitivity": "END_SENSITIVITY_HIGH", "prefixPaddingMs": 300, "silenceDurationMs": 700}},
        st.get("realtimeInputConfig"))
    check("gemini: greeting sent after setupComplete, once, as the service note",
          [m["clientContent"]["turns"][0]["parts"][0]["text"] for m in gm.of(lambda m: "clientContent" in m)] == [GREETING])
    to_tag = hdr(ok, "To").split("tag=")[1]
    request("BYE", "gm-1", 2, to_tag=to_tag)
    check("gemini: BYE answered", recv_sip(resp("gm-1", 200, "BYE")) is not None)
    rtp.close()

    # ------------------------------------------------- AI ends the call ---
    ok, rtp = call_up("hang-1", "openai", "HANGUP after one second")
    port_ai, _ = media(ok)
    converse(rtp, ("127.0.0.1", port_ai), 0, 10, lin2ulaw, 0)
    bye = recv_sip(lambda m: m.startswith("BYE ") and hdr(m, "Call-ID") == "hang-1", 5)
    check("end_call: ferrosip sends BYE to the caller", bye is not None)
    if bye:
        answer_bye(bye)
        check("end_call: BYE goes to the caller's Contact, from our To-tag",
              bye.startswith(f"BYE sip:caller@127.0.0.1:{UAC} ") and f"tag={hdr(ok, 'To').split('tag=')[1]}" in hdr(bye, "From") and "tag=chang-1" in hdr(bye, "To"), bye)
        # Timer E resends an unanswered BYE after 0.5 s, then 1 s later.
        check("end_call: the 200 stops the BYE", recv_sip(lambda m: m.startswith("BYE ") and hdr(m, "Call-ID") == "hang-1", 1.8) is None)
    hc = [c for c in mock.conns if any("HANGUP" in m.get("session", {}).get("instructions", "") for m in c.msgs)][0]
    check("end_call: the function call is answered", len(hc.of(lambda m: m.get("item", {}).get("type") == "function_call_output")) == 1)
    rtp.close()

    # ------------------------------------------------- company tools ---
    TOOLS_JSON = json.dumps([
        {"name": "find_order", "description": "Find an order by its number",
         "parameters": {"type": "object", "properties": {"order": {"type": "string"}}, "required": ["order"]}},
        {"name": "broken"},
    ])
    th = "X-AI-Tools: b64:" + base64.b64encode(TOOLS_JSON.encode()).decode() + "\r\nX-AI-Context: tenant=42\r\n"
    ok, rtp = call_up("tool-1", "openai", "TOOLS: look the order up", th)
    check("tools: 200 OK", ok is not None)
    port_ai, _ = media(ok)
    t0 = time.time()
    got = converse(rtp, ("127.0.0.1", port_ai), 0, 100, lin2ulaw, 0.5)
    tc = [c for c in mock.conns if any("TOOLS" in m.get("session", {}).get("instructions", "") for m in c.msgs)][0]
    st = tc.of(lambda m: m.get("type") == "session.update")[0]["session"]
    check("tools: declared next to end_call, schema as given",
          [t["name"] for t in st.get("tools", [])] == ["end_call", "find_order", "broken"]
          and st["tools"][1]["parameters"]["required"] == ["order"] and st["tools"][2]["parameters"] == {"type": "object", "properties": {}}, st.get("tools"))
    for _ in range(40):
        if len(tc.of(lambda m: m.get("item", {}).get("type") == "function_call_output")) >= 2:
            break
        time.sleep(0.05)
    by_name = {json.loads(b)["name"]: (line, h, b, at) for line, h, b, at in tools.reqs}
    check("tools: one POST per call to tools_url", sorted(by_name) == ["broken", "find_order"] and len(tools.reqs) == 2, tools.reqs)
    line, h, b, at = by_name.get("find_order", ("", {}, b"{}", 0))
    check("tools: the body carries the call id, context, name and parsed arguments",
          line == "POST /hooks/ai-tools HTTP/1.1" and json.loads(b) == {"call": "tool-1", "context": "tenant=42", "name": "find_order", "arguments": {"order": "A-1"}},
          (line, b))
    want = hmac.new(TOOL_SECRET, h.get("x-hv-timestamp", "").encode() + b"." + b, hashlib.sha256).hexdigest()
    check("tools: signed (X-Hv-Signature = HMAC-SHA256 over timestamp.body), timestamp now",
          h.get("x-hv-signature") == want and abs(int(h.get("x-hv-timestamp", "0")) - at) <= 2 and h.get("content-type") == "application/json", h)
    check("tools: RTP keeps flowing while the tool runs (1 s)", len(got) >= 100, len(got))
    outs = tc.of(lambda m: m.get("item", {}).get("type") == "function_call_output")
    o1 = [m for m in outs if m["item"]["call_id"] == "call_t1"]
    o2 = [m for m in outs if m["item"]["call_id"] == "call_t2"]
    check("tools: the result goes back to the model",
          len(o1) == 1 and json.loads(o1[0]["item"]["output"]) == {"result": {"status": "shipped", "order": "A-1"}}, outs)
    check("tools: a failing tool is 'unavailable'", len(o2) == 1 and json.loads(o2[0]["item"]["output"]) == {"error": "the tool is unavailable"}, outs)
    after = [m.get("type") for m in tc.msgs[tc.msgs.index(o1[0]):] if m.get("type") != "input_audio_buffer.append"] if o1 else []
    check("tools: response.create after the result, so the model speaks", after[1:2] == ["response.create"], after[:4])
    check("tools: the result came after the slow tool, not before", o1 and time.time() - t0 >= 1.0)
    lst = json.loads(ferroctl("ai.list") or "[]")
    check("tools: ai.list names the call's tools", any(c.get("tools") == ["find_order", "broken"] for c in lst), lst)
    request("BYE", "tool-1", 2, to_tag=hdr(ok, "To").split("tag=")[1])
    check("tools: BYE answered", recv_sip(resp("tool-1", 200, "BYE")) is not None)
    rtp.close()

    # ------------------------------------------------------ ElevenLabs ---
    EL_TOOLS = json.dumps([{"name": "find_order", "id": "tool_find", "parameters": {"type": "object", "properties": {"order": {"type": "string"}}}},
                           {"name": "broken"}])
    eh = ("X-AI-Voice: voice-e2e\r\nX-AI-Tools: b64:" + base64.b64encode(EL_TOOLS.encode()).decode()
          + "\r\nX-AI-Context: tenant=42\r\nX-AI-Language: uk\r\n")
    EPROMPT = "You are Ela. TOOLS when asked."
    n_reqs = len(tools.reqs)
    ok, rtp = call_up("el-1", "elevenlabs", EPROMPT, eh)
    check("elevenlabs: 200 OK", ok is not None)
    port_ai, pt = media(ok)
    line, h = elapi.reqs[0] if elapi.reqs else ("", {})
    check("elevenlabs: signed URL fetched with the key and the agent id",
          line == "GET /v1/convai/conversation/get-signed-url?agent_id=agent-e2e HTTP/1.1" and h.get("xi-api-key") == "xi-test-key", (line, h))
    time.sleep(0.2)
    got = converse(rtp, ("127.0.0.1", port_ai), 0, 100, lin2ulaw, 0.5)
    ec = [c for c in mock.conns if c.path.startswith("/v1/convai/")][0]
    check("elevenlabs: the WebSocket is the signed URL, over TLS",
          ec.path == f"/v1/convai/conversation?agent_id=agent-e2e&conversation_signature={EL_SIG}" and isinstance(ec.sock, ssl.SSLSocket), ec.path)
    check("elevenlabs: the initiation carries the prompt, tool ids, language and voice", ec.msgs[0] == {
        "type": "conversation_initiation_client_data",
        "conversation_config_override": {"agent": {"prompt": {"prompt": EPROMPT, "tool_ids": ["tool_find"]}, "language": "uk"}, "tts": {"voice_id": "voice-e2e"}}},
        ec.msgs[0])
    typed = [m.get("type") for m in ec.msgs if "user_audio_chunk" not in m]
    check("elevenlabs: greeting as a user_message after the metadata",
          ec.of(lambda m: m.get("type") == "user_message") == [{"type": "user_message", "text": GREETING}], typed)
    check("elevenlabs: the ping is answered", ec.of(lambda m: m.get("type") == "pong") == [{"type": "pong", "event_id": 7}], typed)
    sent = {bytes(lin2ulaw(v) for v in tone(440, 8000, 160, i * 160)) for i in range(100)}
    chunks = ec.of(lambda m: "user_audio_chunk" in m)
    check("elevenlabs: caller audio up as µ-law user_audio_chunk", len(chunks) >= 90 and all(base64.b64decode(m["user_audio_chunk"]) in sent for m in chunks), len(chunks))
    check("elevenlabs: the echoed µ-law arrives byte for byte", sum(p[12:] in sent for p in got) >= 80, sum(p[12:] in sent for p in got))
    for _ in range(40):
        if len(ec.of(lambda m: m.get("type") == "client_tool_result")) >= 2:
            break
        time.sleep(0.05)
    new = tools.reqs[n_reqs:]
    fo = [json.loads(b) for _, _, b, _ in new if json.loads(b)["name"] == "find_order"]
    check("elevenlabs: a client_tool_call becomes the signed POST", fo == [{"call": "el-1", "context": "tenant=42", "name": "find_order", "arguments": {"order": "A-1"}}], new)
    res = {m["tool_call_id"]: m for m in ec.of(lambda m: m.get("type") == "client_tool_result")}
    check("elevenlabs: the result goes back as client_tool_result (a JSON string)",
          res.get("el_t1", {}).get("is_error") is False and json.loads(res["el_t1"]["result"]) == {"status": "shipped", "order": "A-1"}, res)
    check("elevenlabs: a failing tool is an error result",
          res.get("el_t2", {}).get("is_error") is True and json.loads(res["el_t2"]["result"]) == {"error": "the tool is unavailable"}, res)
    lst = json.loads(ferroctl("ai.list") or "[]")
    check("elevenlabs: ai.list shows the provider, language and tools",
          any(c.get("provider") == "elevenlabs" and c.get("language") == "uk" and c.get("tools") == ["find_order", "broken"] for c in lst), lst)
    request("BYE", "el-1", 2, to_tag=hdr(ok, "To").split("tag=")[1])
    check("elevenlabs: BYE answered", recv_sip(resp("el-1", 200, "BYE")) is not None)
    time.sleep(0.3)
    check("elevenlabs: the session closes on BYE", ec.closed)
    rtp.close()

    # 16 kHz PCM both ways (the ElevenLabs default), A-law caller.
    ok, rtp = call_up("el-pcm", "elevenlabs", "PCM please", "X-AI-Voice: \r\nX-AI-Tools: \r\nX-AI-Context: \r\nX-AI-Language: \r\n", pts=(8, 101))
    port_ai, _ = media(ok)
    time.sleep(0.2)
    got = converse(rtp, ("127.0.0.1", port_ai), 8, 50, lin2alaw)
    pc = [c for c in mock.conns if getattr(c, "prompt", "") == "PCM please"][0]
    check("elevenlabs: only the prompt is overridden when nothing else is set",
          pc.msgs[0] == {"type": "conversation_initiation_client_data", "conversation_config_override": {"agent": {"prompt": {"prompt": "PCM please"}}}}, pc.msgs[0])
    ups = pc.of(lambda m: "user_audio_chunk" in m)
    avg = sum(len(base64.b64decode(m["user_audio_chunk"])) // 2 for m in ups) / max(1, len(ups))
    check("elevenlabs: caller audio up as 16 kHz PCM", len(ups) >= 45 and 300 <= avg <= 330, (len(ups), avg))
    loud = [p for p in got if (sum(alaw2lin(b) ** 2 for b in p[12:]) / 160) ** 0.5 > 3000]
    check("elevenlabs: the 16 kHz echo arrives as audible 8 kHz A-law", len(loud) >= 30, f"{len(loud)} loud of {len(got)}")
    request("BYE", "el-pcm", 2, to_tag=hdr(ok, "To").split("tag=")[1])
    recv_sip(resp("el-pcm", 200, "BYE"))
    rtp.close()

    # end_call, then a normal close: the goodbye plays out, then BYE.
    ok, rtp = call_up("el-hang", "elevenlabs", "HANGUP after a goodbye", "X-AI-Voice: \r\nX-AI-Tools: \r\nX-AI-Context: \r\nX-AI-Language: \r\n")
    port_ai, _ = media(ok)
    got = converse(rtp, ("127.0.0.1", port_ai), 0, 10, lin2ulaw, 0)
    bye = recv_sip(lambda m: m.startswith("BYE ") and hdr(m, "Call-ID") == "el-hang", 6)
    hc = [c for c in mock.conns if getattr(c, "prompt", "").startswith("HANGUP after a goodbye")][0]
    played = time.time() - getattr(hc, "ended_at", time.time())
    check("elevenlabs: end_call and a normal close end the call with a BYE", bye is not None)
    check("elevenlabs: the queued goodbye (1 s) plays before the BYE", played >= 0.8, played)
    if bye:
        answer_bye(bye)
    rtp.close()

    # A per-call agent (the company's own): the agent argument.
    before = len(elapi.reqs)
    ok, rtp = call_up("el-agent", "elevenlabs", "Company agent.", "X-AI-Agent: agent_company-7\r\n")
    check("elevenlabs: a per-call agent answers", ok is not None)
    reqs = elapi.reqs[before:]
    check("elevenlabs: the signed URL is asked for the call's agent",
          len(reqs) == 1 and reqs[0][0] == "GET /v1/convai/conversation/get-signed-url?agent_id=agent_company-7 HTTP/1.1", reqs)
    time.sleep(0.2)
    ac = [c for c in mock.conns if getattr(c, "prompt", "") == "Company agent."]
    check("elevenlabs: the WebSocket is the call's agent", len(ac) == 1 and "agent_id=agent_company-7&" in ac[0].path, [c.path for c in ac])
    lst = json.loads(ferroctl("ai.list") or "[]")
    check("elevenlabs: ai.list still says elevenlabs", any(c.get("call_id") == "el-agent" and c.get("provider") == "elevenlabs" for c in lst), lst)
    if ok:
        request("BYE", "el-agent", 2, to_tag=hdr(ok, "To").split("tag=")[1])
    recv_sip(resp("el-agent", 200, "BYE"))
    rtp.close()
    before = len(elapi.reqs)
    ok, rtp = call_up("el-badagent", "elevenlabs", "Bad agent.", "X-AI-Agent: no/such agent\r\n")
    reqs = elapi.reqs[before:]
    check("elevenlabs: a bad agent id falls back to elevenlabs_agent",
          ok is not None and len(reqs) == 1 and "agent_id=agent-e2e " in reqs[0][0], reqs)
    if ok:
        request("BYE", "el-badagent", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        recv_sip(resp("el-badagent", 200, "BYE"))
    rtp.close()
    invite("el-openai-agent", "openai", "x", next(RTP_PORTS), "X-AI-Agent: agent_1\r\n")
    r = recv_sip(resp("el-openai-agent", 200), 5)
    check("openai: the agent argument is ignored", r is not None, r)
    if r:
        request("ACK", "el-openai-agent", 1, to_tag=hdr(r, "To").split("tag=")[1])
        request("BYE", "el-openai-agent", 2, to_tag=hdr(r, "To").split("tag=")[1])
        recv_sip(resp("el-openai-agent", 200, "BYE"))

    elapi.refuse_next = True
    invite("el-401", "elevenlabs", "x", next(RTP_PORTS))
    r = recv_sip(resp("el-401", 503), 5)
    check("elevenlabs: a 401 from get-signed-url is a 503 with the reason", r is not None and "401 (invalid_api_key)" in hdr(r, "Warning"), r)

    ok, rtp = call_up("drop-1", "openai", "CLOSE after one second")
    port_ai, _ = media(ok)
    converse(rtp, ("127.0.0.1", port_ai), 0, 10, lin2ulaw, 0)
    bye = recv_sip(lambda m: m.startswith("BYE ") and hdr(m, "Call-ID") == "drop-1", 5)
    check("provider drop: the caller gets a BYE", bye is not None)
    if bye:
        answer_bye(bye)
    rtp.close()

    ok, rtp = call_up("quiet-1", "openai", "Say nothing.")
    t0 = time.time()
    bye = recv_sip(lambda m: m.startswith("BYE ") and hdr(m, "Call-ID") == "quiet-1", 8)
    check("no RTP from the caller: BYE after rtp_timeout", bye is not None and 2.5 < time.time() - t0 < 6, time.time() - t0)
    if bye:
        answer_bye(bye)
    rtp.close()

    # ------------------------------------------------------ failures ---
    mock.delay_next = 3
    invite("cancel-1", "openai", "x", next(RTP_PORTS))
    recv_sip(resp("cancel-1", 100), 1)
    time.sleep(0.3)
    request("CANCEL", "cancel-1", 1)
    check("CANCEL while connecting: 200 for the CANCEL", recv_sip(resp("cancel-1", 200, "CANCEL"), 2) is not None)
    r487 = recv_sip(resp("cancel-1", 487), 2)
    check("CANCEL while connecting: 487 for the INVITE (without waiting out the connect)", r487 is not None)
    if r487:
        request("ACK", "cancel-1", 1, to_tag=hdr(r487, "To").split("tag=")[1])
    # The 487 comes from the SIP stack at once; the call's own thread
    # notices the CANCEL a moment later. Let it finish before the next call,
    # so "newest first" below compares calls that ended in a known order.
    for _ in range(40):
        if any(c.get("call_id") == "cancel-1" for c in json.loads(ferroctl("ai.recent") or "[]")):
            break
        time.sleep(0.05)

    mock.refuse_next = True
    invite("refused-1", "openai", "x", next(RTP_PORTS))
    r = recv_sip(resp("refused-1", 503), 5)
    check("provider refuses (401): 503 with the reason in a Warning", r is not None and "401" in hdr(r, "Warning"), r)

    invite("codec-1", "openai", "x", next(RTP_PORTS), pts=(9, 101))
    r = recv_sip(resp("codec-1", 488), 2)
    check("no PCMU/PCMA offered: 488", r is not None and "PCMU" in hdr(r, "Warning"), r)
    invite("srtp-1", "openai", "x", next(RTP_PORTS), proto="RTP/SAVP")
    check("SRTP offer: 488", recv_sip(resp("srtp-1", 488), 2) is not None)
    invite("prov-1", "watson", "x", next(RTP_PORTS))
    check("unknown provider: 500", recv_sip(resp("prov-1", 500), 2) is not None)

    time.sleep(0.5)
    code, page = web("ai-calls/recent?limit=50")
    rows = page["rows"] if code == 200 else []
    by = {r["call_id"]: r for r in rows}
    check("webui: recent calls, newest first", [r["call_id"] for r in rows][:3] == ["refused-1", "cancel-1", "quiet-1"], [r["call_id"] for r in rows])
    want = {
        "oa-1": ("answered", "caller hung up"),
        "gm-1": ("answered", "caller hung up"),
        "hang-1": ("answered", "the AI ended the call"),
        "drop-1": ("answered", "AI session closed"),
        "el-1": ("answered", "caller hung up"),
        "el-agent": ("answered", "caller hung up"),
        "el-badagent": ("answered", "caller hung up"),
        "el-hang": ("answered", "the AI ended the call"),
        "el-401": ("failed", "provider unavailable: HTTP 401 (invalid_api_key)"),
        "quiet-1": ("answered", "no RTP from the caller"),
        "cancel-1": ("cancelled", "cancelled by the caller"),
        "refused-1": ("failed", "provider unavailable: HTTP/1.1 401"),
    }
    for cid, (outcome, reason) in want.items():
        r = by.get(cid, {})
        check(f"webui: {cid} ended '{outcome}': {reason}", r.get("outcome") == outcome and r.get("reason", "").startswith(reason) and r.get("state") == "ended", r)
    check("webui: the Gemini call keeps its decoded prompt and voice", by.get("gm-1", {}).get("prompt") == GPROMPT and by.get("gm-1", {}).get("voice") == "Kore", by.get("gm-1"))
    code, page = web("ai-calls/recent?q=gemini")
    check("webui: recent calls searchable", code == 200 and page["total"] == 1, page)
    check("ai.recent over RPC matches", [r["call_id"] for r in json.loads(ferroctl("ai.recent") or "[]")] == [r["call_id"] for r in rows])

    # .fsr: the optional arguments (language, agent) may come from
    # variables, e.g. a lookup; the provider is a literal.
    fsr = f"{ROOT}/target/e2e_ai_vars.fsr"
    open(fsr, "w").write('''import ai

route main(msg: Request) {
    if ai.dialog() { exit }
    let language = msg.headers["X-AI-Language"]
    let agent = msg.headers["X-AI-Agent"]
    ai.answer("elevenlabs", msg.headers["X-AI-Prompt"], "", "", "", language, agent)
}
''')
    r = subprocess.run([f"{ROOT}/target/release/ferrosip", "check", "-f", fsr], capture_output=True, text=True)
    check("fsr: ai.answer takes the language and agent from variables", r.returncode == 0, r.stderr[-400:])
    open(fsr, "w").write('''import ai

route main(msg: Request) {
    if ai.dialog() { exit }
    let held = msg.headers["X-AI-Hold"] == "1"
    if held {
        ai.answer("openai", msg.headers["X-AI-Prompt"], "", "", "", "", "", true)
    }
    ai.answer("openai", msg.headers["X-AI-Prompt"], "", "", "", "", "", held)
}
''')
    r = subprocess.run([f"{ROOT}/target/release/ferrosip", "check", "-f", fsr], capture_output=True, text=True)
    check("fsr: ai.answer takes hold as a literal or a Bool variable", r.returncode == 0, r.stderr[-400:])

    # ------------------------------------------------- held calls (hold) ---
    # The application calls the AI first (held: answered, greeting prepared),
    # dials the customer meanwhile, then ai.release plays the greeting.
    SILENCE = bytes([lin2ulaw(0)]) * 160
    release = lambda cid: json.loads(ferroctl("ai.release", cid) or "null")
    conns_before = len(mock.conns)
    ok, rtp = call_up("held-1", "openai", "GREET held.", "X-AI-Hold: 1\r\n")
    check("held: answered at once", ok is not None)
    port_ai, _ = media(ok) if ok else (0, 0)
    got = converse(rtp, ("127.0.0.1", port_ai), 0, 60, lin2ulaw, 0.3)  # ~1.5 s held, the caller talking
    hc = [c for c in mock.conns[conns_before:] if c.path.startswith("/v1/realtime")]
    c = hc[0] if hc else Conn(None, "", {})
    check("held: the session is open and the greeting generated while held", len(hc) == 1 and hasattr(c, "greeted_at"), [x.path for x in hc])
    check("held: RTP flows while held (~50 packets/s), only silence",
          len(got) >= 50 and all(p[12:] == SILENCE for p in got), (len(got), [p[12:16] for p in got if p[12:] != SILENCE][:3]))
    check("held: the caller's audio is not sent up while held", not c.of(lambda m: m.get("type") == "input_audio_buffer.append"))
    row = next((x for x in json.loads(ferroctl("ai.list") or "[]") if x.get("call_id") == "held-1"), {})
    check("held: ai.list shows it held, not released, duration 0", row.get("hold") is True and row.get("released") is None and row.get("duration") == 0, row)
    t_rel = time.time()
    check("ai.release: a held call (positional Call-ID) is released", release("held-1") == {"released": True})
    rtp.settimeout(0.005)
    after, end = [], time.time() + 1.6
    while time.time() < end:
        try:
            after.append((time.time(), rtp.recv(2048)))
        except socket.timeout:
            pass
    greet = [(t, p) for t, p in after if p[12:] != SILENCE]
    check("held: the greeting starts right after ai.release", bool(greet) and greet[0][0] - t_rel < 0.2, greet[0][0] - t_rel if greet else None)
    check("held: the whole greeting plays (1 s, 50 packets)", len(greet) >= 48, len(greet))
    check("held: ...in real time, not a burst", len(greet) >= 2 and greet[-1][0] - greet[0][0] > 0.85, greet[-1][0] - greet[0][0] if greet else None)
    check("ai.release: twice is already released", release("held-1") == {"released": False, "reason": "already released"})
    converse(rtp, ("127.0.0.1", port_ai), 0, 10, lin2ulaw, 0.2)
    check("held: after release the caller's audio goes up", len(c.of(lambda m: m.get("type") == "input_audio_buffer.append")) >= 8)
    if ok:
        request("BYE", "held-1", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        recv_sip(resp("held-1", 200, "BYE"))
    rtp.close()

    ok, rtp = call_up("plain-r", "openai", "Not held.")
    check("ai.release: a call answered without hold is not held", release("plain-r") == {"released": False, "reason": "not held"})
    check("ai.release: an unknown Call-ID", release("no-such-call") == {"released": False, "reason": "unknown call"})
    if ok:
        request("BYE", "plain-r", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        recv_sip(resp("plain-r", 200, "BYE"))
    rtp.close()

    # The customer didn't answer: the application hangs up the held AI leg.
    ok, rtp = call_up("held-2", "openai", "GREET never released.", "X-AI-Hold: 1\r\n")
    time.sleep(0.5)
    if ok:
        request("BYE", "held-2", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        recv_sip(resp("held-2", 200, "BYE"))
    rtp.close()

    # Nobody releases nor hangs up: hold_timeout (5 s) ends it, while the
    # leg's silence (no RTP at all) doesn't (rtp_timeout is 3 s).
    t0 = time.time()
    ok, rtp = call_up("held-3", "openai", "GREET forgotten.", "X-AI-Hold: 1\r\n")
    bye = recv_sip(lambda m: m.startswith("BYE ") and hdr(m, "Call-ID") == "held-3", 8)
    check("held: hold_timeout ends a call never released (rtp_timeout doesn't, while held)", bye is not None and 4.5 < time.time() - t0 < 7, time.time() - t0)
    if bye:
        answer_bye(bye)
    rtp.close()

    # ElevenLabs bills a connected conversation: the signed URL comes at
    # once, the WebSocket opens only on release.
    el_before, conns_before = len(elapi.reqs), len(mock.conns)
    ok, rtp = call_up("el-held", "elevenlabs", "Held agent.", "X-AI-Hold: 1\r\n")
    check("held elevenlabs: answered, the signed URL fetched while held", ok is not None and len(elapi.reqs) == el_before + 1, elapi.reqs[el_before:])
    time.sleep(1.0)
    convai = lambda: [x for x in mock.conns[conns_before:] if x.path.startswith("/v1/convai/")]
    check("held elevenlabs: no WebSocket before ai.release", convai() == [], [x.path for x in convai()])
    check("held elevenlabs: released", release("el-held") == {"released": True})
    for _ in range(40):
        if convai() and convai()[0].msgs:
            break
        time.sleep(0.05)
    ec = convai()
    check("held elevenlabs: the WebSocket opens on release, with the initiation",
          len(ec) == 1 and ec[0].msgs[:1] and ec[0].msgs[0].get("type") == "conversation_initiation_client_data", [x.msgs[:1] for x in ec])
    if ok:
        port_ai, _ = media(ok)
        got = converse(rtp, ("127.0.0.1", port_ai), 0, 30, lin2ulaw, 0.5)
        sent = {bytes(lin2ulaw(v) for v in tone(440, 8000, 160, i * 160)) for i in range(30)}
        check("held elevenlabs: audio flows after release", sum(p[12:] in sent for p in got) >= 20, sum(p[12:] in sent for p in got))
        request("BYE", "el-held", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        recv_sip(resp("el-held", 200, "BYE"))
    rtp.close()

    for _ in range(40):
        recent = {x["call_id"]: x for x in json.loads(ferroctl("ai.recent") or "[]")}
        if "el-held" in recent:
            break
        time.sleep(0.05)
    h1, h2, h3, eh = (recent.get(k, {}) for k in ("held-1", "held-2", "held-3", "el-held"))
    check("ai.recent: a released call is answered, started at its release",
          h1.get("outcome") == "answered" and h1.get("hold") is True and h1.get("started") == h1.get("released") and h1.get("released", 0) >= h1.get("invited", 1)
          and h1.get("duration", 99) <= 4, h1)
    check("ai.recent: a call hung up while held is unreleased", h2.get("outcome") == "unreleased" and h2.get("released", 0) is None and h2.get("duration") == 0, h2)
    check("ai.recent: hold_timeout is unreleased too", h3.get("outcome") == "unreleased" and h3.get("reason") == "hold_timeout reached", h3)
    check("ai.recent: the held ElevenLabs call is answered", eh.get("outcome") == "answered" and eh.get("released") is not None, eh)
    check("ai.release: an ended call is unknown", release("held-2") == {"released": False, "reason": "unknown call"})

    stats = ferroctl("stats.get_statistics", "ai:")
    check("stats: ai counters", "ai:calls" in stats and "ai:failed_calls" in stats, stats)
finally:
    proxy.terminate()
    proxy.wait(5)

text = "".join(log)
check("proxy: no panics", "panicked" not in text, text[-600:])
check("proxy: hold and release are logged",
      "call held-1: held until ai.release (the greeting is kept)" in text and "call held-1: released after" in text and "greeting buffered 1000 ms of audio" in text
      and "call el-held: held until ai.release (the session opens on release)" in text, text[-1200:])
check("proxy: no prompt of a held call is logged", "GREET held" not in text)
check("proxy: the Gemini key never appears in the log", "gk-test" not in text)
check("proxy: tool calls are logged by name and status", "tool find_order: 200 in" in text and "tool broken: failed" in text, text[-800:])
check("proxy: tool arguments, results and context are never logged", not any(x in text for x in ("A-1", "shipped", "tenant=42")))
check("proxy: the ElevenLabs key, the URL's signature and transcripts never appear in the log",
      not any(x in text for x in ("xi-test-key", EL_SIG, "SECRET-TRANSCRIPT", "conversation_signature")), text[-800:])
check("proxy: ElevenLabs tool calls are logged by name and status", text.count("tool find_order: 200 in") >= 2, text[-800:])

# ----------------------------------------------------- session hook ---
# A second ferrosip: no provider key or ElevenLabs agent, the session hook
# instead (elevenlabs_session_url, the 0.4.8 name, may repeat it).
HOOK_CFG = f"""loadmodule "sl"
loadmodule "textops"
loadmodule "ai"
modparam("ai", "tls_ca_file", "{CA}")
modparam("ai", "media_ip", "127.0.0.1")
modparam("ai", "rtp_port_min", 7620)
modparam("ai", "rtp_port_max", 7639)
modparam("ai", "connect_timeout", 5000)
modparam("ai", "elevenlabs_url", "https://localhost:{ELAPI}")
modparam("ai", "openai_url", "ws://127.0.0.1:{WS}/v1/realtime")
modparam("ai", "openai_model", "test-model")
modparam("ai", "gemini_url", "wss://localhost:{WSS}/gemini-with-key")
modparam("ai", "gemini_token_url", "wss://localhost:{WSS}/gemini-constrained")
modparam("ai", "gemini_model", "gem-test")
modparam("ai", "session_url", "http://127.0.0.1:{HOOK}/internal/ai/session")
modparam("ai", "elevenlabs_session_url", "http://127.0.0.1:{HOOK}/internal/ai/session")
modparam("ai", "tools_secret", "{TOOL_SECRET.decode()}")

request_route {{
    if (ai_dialog()) exit;
    if (is_method("INVITE")) {{
        ai_answer("$hdr(X-AI-Provider)", "$hdr(X-AI-Prompt)", "", "", "$hdr(X-AI-Context)", "", "$hdr(X-AI-Agent)");
        exit;
    }}
    sl_send_reply(404, "Not Here");
}}
"""
hook = SessionHook()
hcfg = f"{ROOT}/target/e2e_ai_hook.cfg"
open(hcfg, "w").write(HOOK_CFG)
env = {k: v for k, v in os.environ.items() if not k.startswith(("ELEVENLABS_", "OPENAI_", "GEMINI_"))}
proxy = subprocess.Popen([f"{ROOT}/target/release/ferrosip", "-f", hcfg, "-l", f"udp:127.0.0.1:{PROXY}", "--rpc-socket", f"{ROOT}/target/e2e_ai_hook.sock"],
                         stderr=subprocess.PIPE, text=True, env=env)
hlog = wait_listening(proxy)
threading.Thread(target=lambda: [hlog.append(l) for l in proxy.stderr], daemon=True).start()
try:
    el_before, conns_before = len(elapi.reqs), len(mock.conns)
    ok, rtp = call_up("hook-1", "elevenlabs", "Hooked agent.", "X-AI-Context: t:42\r\nX-AI-Agent: agent_company-7\r\n")
    check("hook: an ElevenLabs call without a key or agent configured answers", ok is not None)
    line, h, body, good = hook.reqs[0] if hook.reqs else ("", {}, b"", False)
    check("hook: one signed POST (HMAC-SHA256 over timestamp.body with tools_secret, timestamp now)",
          len(hook.reqs) == 1 and line == "POST /internal/ai/session HTTP/1.1" and good and h.get("content-type") == "application/json", hook.reqs)
    check("hook: the body is the provider, the call's agent, Call-ID and context",
          json.loads(body or b"null") == {"provider": "elevenlabs", "agent": "agent_company-7", "call": "hook-1", "context": "t:42"}, body)
    check("hook: no xi-api-key from ferrosip", "xi-api-key" not in h, h)
    check("hook: get-signed-url is never called", len(elapi.reqs) == el_before, elapi.reqs[el_before:])
    time.sleep(0.2)
    hc = [c for c in mock.conns[conns_before:] if c.path.startswith("/v1/convai/")]
    check("hook: the WebSocket is the URL the hook returned, over TLS",
          len(hc) == 1 and hc[0].path == f"/v1/convai/conversation?agent_id=agent_company-7&conversation_signature={HOOK_SIG}" and isinstance(hc[0].sock, ssl.SSLSocket),
          [c.path for c in hc])
    check("hook: the initiation carries the prompt", bool(hc) and hc[0].msgs[:1] == [{
        "type": "conversation_initiation_client_data", "conversation_config_override": {"agent": {"prompt": {"prompt": "Hooked agent."}}}}],
        hc[0].msgs[:1] if hc else None)
    if ok:
        port_ai, _ = media(ok)
        got = converse(rtp, ("127.0.0.1", port_ai), 0, 50, lin2ulaw, 0.5)
        sent = {bytes(lin2ulaw(v) for v in tone(440, 8000, 160, i * 160)) for i in range(50)}
        check("hook: the echoed µ-law arrives byte for byte", sum(p[12:] in sent for p in got) >= 40, sum(p[12:] in sent for p in got))
        request("BYE", "hook-1", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        check("hook: BYE answered", recv_sip(resp("hook-1", 200, "BYE")) is not None)
    rtp.close()

    conns_before = len(mock.conns)
    ok, rtp = call_up("hook-2", "elevenlabs", "Platform agent.", "X-AI-Context: t:43\r\nX-AI-Agent: \r\n")
    check("hook: an empty agent argument reaches the hook as \"\"",
          ok is not None and len(hook.reqs) == 2 and json.loads(hook.reqs[1][2]) == {"provider": "elevenlabs", "agent": "", "call": "hook-2", "context": "t:43"},
          hook.reqs[1:])
    time.sleep(0.2)
    hc = [c for c in mock.conns[conns_before:] if c.path.startswith("/v1/convai/")]
    check("hook: ...and the hook's choice of agent is used", len(hc) == 1 and "agent_id=agent-platform&" in hc[0].path, [c.path for c in hc])
    if ok:
        request("BYE", "hook-2", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        recv_sip(resp("hook-2", 200, "BYE"))
    rtp.close()

    # OpenAI: the hook's token as the bearer, on the usual URL and model.
    conns_before, n = len(mock.conns), len(hook.reqs)
    ok, rtp = call_up("hook-oa", "openai", "Hooked OpenAI.", "X-AI-Context: t:44\r\nX-AI-Agent: agent_x\r\n")
    check("hook: an OpenAI call without a key answers", ok is not None)
    line, h, body, good = hook.reqs[n] if len(hook.reqs) > n else ("", {}, b"", False)
    check("hook: OpenAI asks the hook once, signed, with provider openai and no agent",
          len(hook.reqs) == n + 1 and good and json.loads(body or b"null") == {"provider": "openai", "agent": "", "call": "hook-oa", "context": "t:44"}, hook.reqs[n:])
    oa = [c for c in mock.conns[conns_before:] if c.path.startswith("/v1/realtime")]
    check("hook: the OpenAI WebSocket is openai_url?model=… with the token as the bearer",
          len(oa) == 1 and oa[0].path == "/v1/realtime?model=test-model" and oa[0].headers.get("authorization") == f"Bearer {OA_TOKEN}",
          [(c.path, c.headers.get("authorization")) for c in oa])
    if ok:
        port_ai, _ = media(ok)
        got = converse(rtp, ("127.0.0.1", port_ai), 0, 50, lin2ulaw, 0.5)
        sent = {bytes(lin2ulaw(v) for v in tone(440, 8000, 160, i * 160)) for i in range(50)}
        check("hook: OpenAI's echoed µ-law arrives byte for byte", sum(p[12:] in sent for p in got) >= 40, sum(p[12:] in sent for p in got))
        su = oa[0].of(lambda m: m.get("type") == "session.update") if oa else []
        check("hook: OpenAI's session.update is the usual one", bool(su) and su[0]["session"].get("instructions") == "Hooked OpenAI.", su[:1])
        request("BYE", "hook-oa", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        check("hook: OpenAI BYE answered", recv_sip(resp("hook-oa", 200, "BYE")) is not None)
    rtp.close()

    # Gemini: the token as access_token on gemini_token_url, URL-encoded.
    conns_before, n = len(mock.conns), len(hook.reqs)
    ok, rtp = call_up("hook-gm", "gemini", "Hooked Gemini.", "X-AI-Context: t:45\r\nX-AI-Agent: \r\n", pts=(8, 101))
    check("hook: a Gemini call without a key answers", ok is not None)
    check("hook: Gemini asks the hook with provider gemini",
          len(hook.reqs) == n + 1 and hook.reqs[n][3] and json.loads(hook.reqs[n][2]) == {"provider": "gemini", "agent": "", "call": "hook-gm", "context": "t:45"},
          hook.reqs[n:])
    time.sleep(0.3)
    gm = [c for c in mock.conns[conns_before:] if c.path.startswith("/gemini")]
    enc = GM_TOKEN.replace("/", "%2F").replace("+", "%2B").replace("=", "%3D")
    check("hook: the Gemini WebSocket is gemini_token_url?access_token=<token>, URL-encoded, over TLS",
          len(gm) == 1 and gm[0].path == f"/gemini-constrained?access_token={enc}" and isinstance(gm[0].sock, ssl.SSLSocket) and "authorization" not in gm[0].headers,
          [c.path for c in gm])
    if ok:
        port_ai, _ = media(ok)
        got = converse(rtp, ("127.0.0.1", port_ai), 8, 50, lin2alaw)
        loud = [p for p in got if (sum(alaw2lin(b) ** 2 for b in p[12:]) / 160) ** 0.5 > 3000]
        check("hook: Gemini's answer arrives as audible A-law", len(loud) >= 30, f"{len(loud)} loud of {len(got)}")
        st = gm[0].msgs[0].get("setup", {}) if gm and gm[0].msgs else {}
        check("hook: Gemini's setup is the usual one", st.get("model") == "models/gem-test" and st.get("systemInstruction", {}).get("parts", [{}])[0].get("text") == "Hooked Gemini.", st)
        request("BYE", "hook-gm", 2, to_tag=hdr(ok, "To").split("tag=")[1])
        check("hook: Gemini BYE answered", recv_sip(resp("hook-gm", 200, "BYE")) is not None)
    rtp.close()

    for cid, prov in (("hook-oa-fail", "openai"), ("hook-gm-fail", "gemini")):
        invite(cid, prov, "x", next(RTP_PORTS), "X-AI-Context: fail\r\nX-AI-Agent: \r\n")
        r = recv_sip(resp(cid, 503), 5)
        check(f"hook: {prov}: a 500 from the hook is a 503 with the status", r is not None and "session hook: HTTP 500" in hdr(r, "Warning") and "HOOK-BODY" not in r, r)
    invite("hook-oa-empty", "openai", "x", next(RTP_PORTS), "X-AI-Context: empty\r\nX-AI-Agent: \r\n")
    r = recv_sip(resp("hook-oa-empty", 503), 5)
    check("hook: an empty token is a 503", r is not None and "session hook: HTTP 200, token is empty" in hdr(r, "Warning"), r)
    check("hook: a failed hook opens no provider session",
          not any(c.path.startswith(("/v1/realtime", "/gemini")) for c in mock.conns[conns_before + 1:]), [c.path for c in mock.conns[conns_before + 1:]])

    invite("hook-fail", "elevenlabs", "x", next(RTP_PORTS), "X-AI-Context: fail\r\nX-AI-Agent: \r\n")
    r = recv_sip(resp("hook-fail", 503), 5)
    check("hook: a 500 from the hook is a 503 with the status", r is not None and "session hook: HTTP 500" in hdr(r, "Warning") and "HOOK-BODY" not in r, r)
    invite("hook-bad", "elevenlabs", "x", next(RTP_PORTS), "X-AI-Context: bad\r\nX-AI-Agent: \r\n")
    r = recv_sip(resp("hook-bad", 503), 5)
    check("hook: a URL that is not ws:// or wss:// is a 503", r is not None and "not a ws:// or wss:// URL" in hdr(r, "Warning") and HOOK_SIG not in r, r)
    check("hook: get-signed-url is never called", len(elapi.reqs) == el_before, elapi.reqs[el_before:])
    # A call joins ai.recent when its thread winds down, just after its BYE
    # is answered: wait for the last answered one (Gemini's).
    for _ in range(40):
        recent = {c["call_id"]: c for c in json.loads(subprocess.run([f"{ROOT}/target/release/ferroctl", "-s", f"{ROOT}/target/e2e_ai_hook.sock", "ai.recent"],
                                                                     capture_output=True, text=True).stdout or "[]")}
        if "hook-gm" in recent:
            break
        time.sleep(0.05)
    check("hook: ai.recent says why the hooked calls failed",
          recent.get("hook-fail", {}).get("reason") == "provider unavailable: session hook: HTTP 500" and recent.get("hook-1", {}).get("outcome") == "answered"
          and recent.get("hook-oa-fail", {}).get("reason") == "provider unavailable: session hook: HTTP 500"
          and recent.get("hook-oa-empty", {}).get("reason", "").startswith("provider unavailable: session hook: HTTP 200, token is empty")
          and recent.get("hook-oa", {}).get("outcome") == "answered" and recent.get("hook-gm", {}).get("outcome") == "answered", recent)
finally:
    proxy.terminate()
    proxy.wait(5)

text = "".join(hlog)
check("hook proxy: no panics", "panicked" not in text, text[-600:])
check("hook proxy: the failure is logged with the hook's host and status", "(127.0.0.1): session hook: HTTP 500" in text, text[-800:])
check("hook proxy: tokens, the signed URL, its signature and the hook's body never appear in the log",
      not any(x in text for x in (HOOK_SIG, "conversation_signature", "HOOK-BODY-SECRET", "t:42", "NEVER-LOGGED", "hooktoken", "hook+tok", "hook%2Btok", "access_token")),
      text[-800:])
print(f"\n{failures} FAILED" if failures else "\nall passed")
sys.exit(1 if failures else 0)
