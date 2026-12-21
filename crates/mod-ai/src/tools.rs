//! Company tools: functions the routing declares per call (`ai.answer`'s
//! `tools` argument) on top of `end_call`. When the model calls one,
//! ferrosip POSTs the call to `tools_url` — signed with HMAC-SHA256 — and
//! hands the answer back to the model. The system behind `tools_url` (for
//! example an MCP client) keeps any secrets; ferrosip only relays.
//!
//! The HTTP exchange runs on its own thread, so the call's audio keeps
//! flowing; its result comes back to the call loop over a channel.

use crate::wsc::{self, Stream, Url};
use rustls::ClientConfig;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant, SystemTime};

/// Most tools one call may declare.
pub const MAX_TOOLS: usize = 32;
/// Longest `tools` argument (bytes).
pub const MAX_TOOLS_JSON: usize = 64 << 10;
/// Longest `context` argument (bytes).
pub const MAX_CONTEXT: usize = 512;
/// Largest response body accepted from `tools_url`.
pub const MAX_BODY: usize = 64 << 10;
/// Tool requests one call may have running at once.
pub const MAX_IN_FLIGHT: usize = 4;
/// What the model hears when a tool fails, whatever the reason.
pub const UNAVAILABLE: &str = "the tool is unavailable";
/// Default and longest `tools_timeout`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(8);
pub const MAX_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest response header block.
const MAX_HEAD: usize = 16 << 10;

/// One declared function.
#[derive(Clone, Debug, PartialEq)]
pub struct Tool {
    pub name: String,
    pub description: String,
    /// A JSON Schema object (passed to the provider as given).
    pub parameters: Value,
    /// The provider's own id for this tool ("" = none). `ElevenLabs` can't
    /// take tool declarations per conversation: its tools live in the
    /// workspace and the conversation selects them by id.
    pub id: String,
}

/// `[{"name", "description", "parameters", "id"}]` → the tools; "" → none. Any
/// problem refuses the whole list (the caller then offers `end_call` only).
/// Like the prompt, a value that starts with `b64:` is base64 (a header
/// can carry it).
pub fn parse(s: &str) -> Result<Vec<Tool>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    // base64 is 4/3 the size: twice the limit is a safe first bound.
    if s.len() > MAX_TOOLS_JSON.saturating_mul(2) {
        return Err(format!("longer than {MAX_TOOLS_JSON} bytes"));
    }
    let decoded;
    let s = match s.strip_prefix("b64:") {
        Some(b) => {
            decoded = crate::provider::base64_decode(b).ok_or("bad base64")?;
            std::str::from_utf8(&decoded).map_err(|_| "not UTF-8")?.trim()
        }
        None => s,
    };
    if s.len() > MAX_TOOLS_JSON {
        return Err(format!("longer than {MAX_TOOLS_JSON} bytes"));
    }
    let v: Value = serde_json::from_str(s).map_err(|e| format!("not JSON: {e}"))?;
    let list = v.as_array().ok_or("not a JSON array")?;
    if list.len() > MAX_TOOLS {
        return Err(format!("more than {MAX_TOOLS} tools"));
    }
    let mut tools: Vec<Tool> = Vec::with_capacity(list.len());
    for (i, t) in list.iter().enumerate() {
        let o = t.as_object().ok_or_else(|| format!("tool {i}: not an object"))?;
        let name = o.get("name").and_then(Value::as_str).ok_or_else(|| format!("tool {i}: no name"))?;
        if !valid_name(name) {
            return Err(format!("tool {i}: bad name (want 1-64 of A-Z a-z 0-9 _ -)"));
        }
        if name == crate::provider::END_CALL {
            return Err(format!("tool {i}: {name} is reserved"));
        }
        if tools.iter().any(|t| t.name == name) {
            return Err(format!("tool {i}: {name} declared twice"));
        }
        let description = match o.get("description") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(d)) => d.clone(),
            Some(_) => return Err(format!("tool {name}: description is not a string")),
        };
        let parameters = match o.get("parameters") {
            None | Some(Value::Null) => json!({"type": "object", "properties": {}}),
            Some(p @ Value::Object(_)) => p.clone(),
            Some(_) => return Err(format!("tool {name}: parameters is not an object")),
        };
        let id = match o.get("id") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(d)) if valid_name(d) => d.clone(),
            Some(_) => return Err(format!("tool {name}: bad id (want 1-64 of A-Z a-z 0-9 _ -)")),
        };
        tools.push(Tool { name: name.to_string(), description, parameters, id });
    }
    Ok(tools)
}

/// `^[A-Za-z0-9_-]{1,64}$`
pub fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Where tool calls go (`tools_url`, `tools_secret`, `tools_timeout`).
pub struct Callback {
    pub url: Url,
    pub secret: Vec<u8>,
    pub timeout: Duration,
    pub tls: Arc<ClientConfig>,
}

/// One tool call the model made.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    /// The provider's id for this function call.
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// Its answer, back in the call loop.
#[derive(Debug)]
pub struct Done {
    pub id: String,
    pub name: String,
    /// The `result` for the model, or why there is none (for the log only).
    pub result: Result<Value, String>,
    /// Status (or failure) and duration, for the log.
    pub log: String,
}

/// The POST body. `call` is the AI call's id (its SIP Call-ID, as logged).
pub fn body(call: &str, context: &str, name: &str, arguments: &Value) -> String {
    json!({"call": call, "context": context, "name": name, "arguments": arguments}).to_string()
}

/// Lowercase hex HMAC-SHA256(secret, "<timestamp>.<body>").
pub fn sign(secret: &[u8], timestamp: u64, body: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body.as_bytes());
    sip_core::hex::lower(ctx.sign().as_ref())
}

/// The whole HTTP/1.1 request.
pub fn http_request(u: &Url, secret: &[u8], timestamp: u64, body: &str) -> String {
    format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ferrosip\r\nContent-Type: application/json\r\nAccept: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\nX-Hv-Timestamp: {timestamp}\r\nX-Hv-Signature: {}\r\n\r\n{body}",
        u.path,
        wsc::host_header(u),
        body.len(),
        sign(secret, timestamp, body),
    )
}

/// `OpenAI` passes the arguments as a JSON string, Gemini as an object;
/// anything that is not an object becomes `{}`.
pub fn arguments(v: Option<&Value>) -> Value {
    match v {
        Some(o @ Value::Object(_)) => o.clone(),
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
            Ok(o @ Value::Object(_)) => o,
            _ => json!({}),
        },
        _ => json!({}),
    }
}

/// Run one tool call against the callback (blocking: on its own thread).
pub fn run(cb: &Callback, call: &str, context: &str, req: &Request) -> Done {
    let start = Instant::now();
    let ts = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let body = body(call, context, &req.name, &req.arguments);
    let http = http_request(&cb.url, &cb.secret, ts, &body);
    let result = post(&cb.url, &cb.tls, cb.timeout, http.as_bytes()).and_then(|(status, body)| answer(status, &body).map_err(|e| format!("{status}: {e}")));
    let ms = start.elapsed().as_millis();
    let log = match &result {
        Ok(_) => format!("200 in {ms} ms"),
        Err(e) => format!("failed after {ms} ms: {e}"),
    };
    Done { id: req.id.clone(), name: req.name.clone(), result, log }
}

/// Start `run` on its own thread; the result goes to `tx` (dropped if the
/// call has ended and its receiver is gone). False: no thread.
pub fn spawn(cb: Arc<Callback>, call: String, context: String, req: Request, tx: Sender<Done>) -> bool {
    std::thread::Builder::new()
        .name("ai-tool".into())
        .spawn(move || {
            let _ = tx.send(run(&cb, &call, &context, &req));
        })
        .is_ok()
}

/// A 200 with `{"result": …}` → the result.
fn answer(status: u16, body: &[u8]) -> Result<Value, String> {
    if status != 200 {
        return Err("not 200".into());
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| "not JSON")?;
    match v {
        Value::Object(mut o) => o.remove("result").ok_or_else(|| "no result".to_string()),
        _ => Err("not a JSON object".into()),
    }
}

/// Send `request` and read the response: (status, body). The timeout
/// covers the connection, TLS and the whole exchange.
pub fn post(u: &Url, tls: &Arc<ClientConfig>, timeout: Duration, request: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let deadline = Instant::now().checked_add(timeout).ok_or("timeout out of range")?;
    let late = || if Instant::now() >= deadline { Err("timed out".to_string()) } else { Ok(()) };
    let mut s: Stream = wsc::open(u, tls, deadline)?;
    let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    s.tcp().set_write_timeout(Some(left)).map_err(|e| e.to_string())?;
    let mut rest = request;
    while !rest.is_empty() {
        late()?;
        match s.write(rest) {
            Ok(0) => return Err("connection closed".into()),
            Ok(n) => rest = rest.get(n..).unwrap_or_default(),
            Err(e) if wsc::would_block(&e) || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    while let Err(e) = s.flush() {
        if !wsc::would_block(&e) {
            return Err(e.to_string());
        }
        late()?;
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    // Headers, the body and chunked framing: well past MAX_BODY is an
    // oversized answer whatever its framing.
    let cap = MAX_HEAD.saturating_add(MAX_BODY.saturating_mul(2));
    loop {
        if let Some(r) = response(&buf, false)? {
            return Ok(r);
        }
        late()?;
        match s.read(&mut chunk) {
            Ok(0) => return response(&buf, true)?.ok_or_else(|| "connection closed early".into()),
            Ok(n) => {
                buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if buf.len() > cap {
                    return Err("response too big".into());
                }
            }
            Err(e) if wsc::would_block(&e) || e.kind() == std::io::ErrorKind::Interrupted => {}
            // A TLS peer that closes without close_notify: what came is all.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return response(&buf, true)?.ok_or_else(|| "connection closed early".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Parse an HTTP/1.1 response read so far: None until it is complete
/// (`eof`: the server closed the connection).
fn response(buf: &[u8], eof: bool) -> Result<Option<(u16, Vec<u8>)>, String> {
    let mut buf = buf;
    loop {
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            if buf.len() > MAX_HEAD {
                return Err("response headers too long".into());
            }
            return if eof { Err("connection closed early".into()) } else { Ok(None) };
        };
        let head = String::from_utf8_lossy(buf.get(..end).unwrap_or_default()).into_owned();
        let rest = buf.get(end.saturating_add(4)..).unwrap_or_default();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = match status_line.split(' ').collect::<Vec<_>>().as_slice() {
            [v, code, ..] if v.starts_with("HTTP/1.") => code.parse::<u16>().map_err(|_| "bad status line")?,
            _ => return Err("bad status line".into()),
        };
        // An interim answer (100 Continue): the real one follows.
        if (100..200).contains(&status) {
            buf = rest;
            continue;
        }
        let (mut length, mut chunked) = (None, false);
        for l in lines {
            let Some((n, v)) = l.split_once(':') else { continue };
            let (n, v) = (n.trim(), v.trim());
            if n.eq_ignore_ascii_case("content-length") {
                length = Some(v.parse::<usize>().map_err(|_| "bad Content-Length")?);
            } else if n.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked"));
            }
        }
        if chunked {
            return Ok(dechunk(rest, eof)?.map(|b| (status, b)));
        }
        if let Some(n) = length {
            if n > MAX_BODY {
                return Err("response too big".into());
            }
            return match rest.get(..n) {
                Some(b) => Ok(Some((status, b.to_vec()))),
                None if eof => Err("connection closed early".into()),
                None => Ok(None),
            };
        }
        // No length: the body runs to the end of the connection.
        if rest.len() > MAX_BODY {
            return Err("response too big".into());
        }
        return Ok(eof.then(|| (status, rest.to_vec())));
    }
}

/// A chunked body (RFC 9112 §7.1) up to its last chunk; trailers are not
/// needed. None: not all there yet.
fn dechunk(mut b: &[u8], eof: bool) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    let incomplete = || if eof { Err("connection closed early".to_string()) } else { Ok(None) };
    loop {
        let Some(nl) = b.windows(2).position(|w| w == b"\r\n") else {
            if b.len() > 1024 {
                return Err("bad chunk size".into());
            }
            return incomplete();
        };
        let line = String::from_utf8_lossy(b.get(..nl).unwrap_or_default()).into_owned();
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| "bad chunk size")?;
        if size == 0 {
            return Ok(Some(out));
        }
        if size > MAX_BODY.saturating_sub(out.len()) {
            return Err("response too big".into());
        }
        let data_start = nl.saturating_add(2);
        let data_end = data_start.saturating_add(size);
        let (Some(data), Some(crlf)) = (b.get(data_start..data_end), b.get(data_end..data_end.saturating_add(2))) else { return incomplete() };
        if crlf != b"\r\n" {
            return Err("bad chunk".into());
        }
        out.extend_from_slice(data);
        b = b.get(data_end.saturating_add(2)..).unwrap_or_default();
    }
}

/// What the model gets for a finished tool call.
pub fn output(result: Result<&Value, ()>) -> Value {
    match result {
        Ok(v) => json!({"result": v}),
        Err(()) => json!({"error": UNAVAILABLE}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn tools_json_validation() {
        assert_eq!(parse("").unwrap(), []);
        assert_eq!(parse("  ").unwrap(), []);
        let t = parse(r#"[{"name":"find_order","description":"Look up an order","parameters":{"type":"object","properties":{"n":{"type":"string"}},"required":["n"]}},{"name":"a-B_9"}]"#).unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!((t[0].name.as_str(), t[0].description.as_str()), ("find_order", "Look up an order"));
        assert_eq!(t[0].parameters["required"], json!(["n"]));
        assert_eq!(t[1], Tool { name: "a-B_9".into(), description: String::new(), parameters: json!({"type": "object", "properties": {}}), id: String::new() });
        let t = parse(r#"[{"name":"find_order","id":"tool_01jx-AB"},{"name":"b","id":null}]"#).unwrap();
        assert_eq!((t[0].id.as_str(), t[1].id.as_str()), ("tool_01jx-AB", ""));
        let long_id = format!(r#"[{{"name":"x","id":"{}"}}]"#, "i".repeat(65));
        for bad in [r#"[{"name":"x","id":""}]"#, r#"[{"name":"x","id":"a/b"}]"#, r#"[{"name":"x","id":7}]"#, long_id.as_str()] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let too_many = format!("[{}]", (0..33).map(|i| format!(r#"{{"name":"t{i}"}}"#)).collect::<Vec<_>>().join(","));
        let max = format!("[{}]", (0..32).map(|i| format!(r#"{{"name":"t{i}"}}"#)).collect::<Vec<_>>().join(","));
        assert_eq!(parse(&max).unwrap().len(), 32);
        let b64 = format!("b64:{}", sip_transport::ws::base64(br#"[{"name":"x","description":"Line one\nLine two"}]"#));
        assert_eq!(parse(&b64).unwrap()[0].description, "Line one\nLine two");
        assert!(parse("b64:!!").is_err());
        let long_name = format!(r#"[{{"name":"{}"}}]"#, "x".repeat(65));
        let ok_name = format!(r#"[{{"name":"{}"}}]"#, "x".repeat(64));
        assert!(parse(&ok_name).is_ok());
        let huge = format!(r#"[{{"name":"x","description":"{}"}}]"#, "d".repeat(MAX_TOOLS_JSON));
        for bad in [
            "{",
            r#"{"name":"x"}"#,
            "[1]",
            r#"[{"description":"no name"}]"#,
            r#"[{"name":""}]"#,
            r#"[{"name":"a b"}]"#,
            r#"[{"name":"ünï"}]"#,
            r#"[{"name":"end_call"}]"#,
            r#"[{"name":"x"},{"name":"x"}]"#,
            r#"[{"name":"x","description":1}]"#,
            r#"[{"name":"x","parameters":"object"}]"#,
            r#"[{"name":7}]"#,
            too_many.as_str(),
            long_name.as_str(),
            huge.as_str(),
        ] {
            assert!(parse(bad).is_err(), "{}", bad.get(..80).unwrap_or(bad));
        }
    }

    #[test]
    fn arguments_from_either_provider() {
        assert_eq!(arguments(Some(&json!({"a": 1}))), json!({"a": 1}));
        assert_eq!(arguments(Some(&json!("{\"a\":1}"))), json!({"a": 1}));
        for v in [json!("not json"), json!("[1]"), json!("3"), json!(5), json!(null), json!([1])] {
            assert_eq!(arguments(Some(&v)), json!({}), "{v}");
        }
        assert_eq!(arguments(None), json!({}));
    }

    fn url(s: &str) -> Url {
        wsc::parse_http_url(s).unwrap()
    }

    #[test]
    fn request_body_and_signature() {
        let b = body("07d52306a5a36edb", "tenant=7;sig=x", "find_order", &json!({"n": "A-1"}));
        assert_eq!(b, r#"{"arguments":{"n":"A-1"},"call":"07d52306a5a36edb","context":"tenant=7;sig=x","name":"find_order"}"#);
        assert_eq!(
            serde_json::from_str::<Value>(&b).unwrap(),
            json!({"call": "07d52306a5a36edb", "context": "tenant=7;sig=x", "name": "find_order", "arguments": {"n": "A-1"}})
        );
        // RFC 4231 test case 2: ring's HMAC-SHA256 as used by sign().
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"Jefe");
        assert_eq!(
            sip_core::hex::lower(ring::hmac::sign(&key, b"what do ya want for nothing?").as_ref()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let sig = sign(b"s3cret", 1_766_000_000, &b);
        let want = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"s3cret"), format!("1766000000.{b}").as_bytes());
        assert_eq!(sig, sip_core::hex::lower(want.as_ref()));
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        let verify = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"s3cret");
        let raw: Vec<u8> = sig.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect();
        assert!(ring::hmac::verify(&verify, format!("1766000000.{b}").as_bytes(), &raw).is_ok());

        let r = http_request(&url("https://hv.example/internal/ai/tools?x=1"), b"s3cret", 1_766_000_000, &b);
        assert_eq!(
            r,
            format!(
                "POST /internal/ai/tools?x=1 HTTP/1.1\r\nHost: hv.example\r\nUser-Agent: ferrosip\r\nContent-Type: application/json\r\n\
                 Accept: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Hv-Timestamp: 1766000000\r\nX-Hv-Signature: {sig}\r\n\r\n{b}",
                b.len()
            )
        );
        assert!(http_request(&url("http://127.0.0.1:8080"), b"k", 1, "{}").starts_with("POST / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n"));
    }

    #[test]
    fn answers() {
        assert_eq!(answer(200, br#"{"result":{"status":"shipped"}}"#), Ok(json!({"status": "shipped"})));
        assert_eq!(answer(200, br#"{"result":null}"#), Ok(Value::Null));
        assert_eq!(answer(200, br#"{"result":"ok","x":1}"#), Ok(json!("ok")));
        for (status, body) in [(500, &br#"{"result":1}"#[..]), (200, b"nope"), (200, b"[1]"), (200, br#"{"error":"x"}"#), (201, br#"{"result":1}"#)] {
            assert!(answer(status, body).is_err(), "{status} {}", String::from_utf8_lossy(body));
        }
        assert_eq!(output(Ok(&json!({"a": 1}))), json!({"result": {"a": 1}}));
        assert_eq!(output(Err(())), json!({"error": "the tool is unavailable"}));
    }

    #[test]
    fn response_framing() {
        let full = |s: &str| response(s.as_bytes(), false);
        assert_eq!(full("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap(), Some((200, b"{}".to_vec())));
        assert_eq!(full("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}").unwrap(), None, "waits for the rest");
        assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}", true).is_err());
        assert_eq!(full("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap(), Some((204, vec![])));
        assert_eq!(
            full("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=1\r\n{\"\r\n0a\r\nresult\":1}\r\n0\r\n\r\n").unwrap(),
            Some((200, b"{\"result\":1}".to_vec()))
        );
        assert_eq!(full("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}").unwrap(), None);
        assert_eq!(full("HTTP/1.1 200 OK\r\n\r\n{}").unwrap(), None, "no length: until the close");
        assert_eq!(response(b"HTTP/1.1 200 OK\r\n\r\n{}", true).unwrap(), Some((200, b"{}".to_vec())));
        assert_eq!(full("HTTP/1.0 503 Busy\r\nContent-Length: 0\r\n\r\n").unwrap(), Some((503, vec![])));
        for bad in [
            "SIP/2.0 200 OK\r\n\r\n",
            "HTTP/1.1 abc OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}xx",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n",
        ] {
            assert!(full(bad).is_err(), "{bad:?}");
        }
        let big = format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(MAX_BODY + 1));
        assert!(full(&big).is_err());
    }

    /// An HTTP server for one request: reads it whole, checks it with
    /// `check`, then writes `answer` in pieces (None: never answers).
    fn server(answer: Option<Vec<Vec<u8>>>, check: fn(&str)) -> Url {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let u = url(&format!("http://{}/tools", l.local_addr().unwrap()));
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 4096];
            loop {
                let n = s.read(&mut b).unwrap();
                buf.extend_from_slice(&b[..n]);
                let t = String::from_utf8_lossy(&buf).to_string();
                if let Some(i) = t.find("\r\n\r\n") {
                    let len: usize = t.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().trim().parse().unwrap();
                    if buf.len() >= i.saturating_add(4).saturating_add(len) {
                        check(&t);
                        break;
                    }
                }
                if n == 0 {
                    return;
                }
            }
            let Some(parts) = answer else {
                std::thread::sleep(Duration::from_secs(3));
                return;
            };
            for p in parts {
                s.write_all(&p).unwrap();
                s.flush().unwrap();
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        u
    }

    fn cb(u: Url, timeout: Duration) -> Callback {
        Callback { url: u, secret: b"k".to_vec(), timeout, tls: wsc::tls_config(None).unwrap() }
    }

    fn req() -> Request {
        Request { id: "c1".into(), name: "find_order".into(), arguments: json!({"n": "A-1"}) }
    }

    fn check_request(t: &str) {
        assert!(t.starts_with("POST /tools HTTP/1.1\r\n"), "{t}");
        let (head, body) = t.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, r#"{"arguments":{"n":"A-1"},"call":"call-1@h","context":"ctx","name":"find_order"}"#);
        let ts: u64 = head.lines().find_map(|l| l.strip_prefix("X-Hv-Timestamp: ")).unwrap().parse().unwrap();
        let sig = head.lines().find_map(|l| l.strip_prefix("X-Hv-Signature: ")).unwrap();
        assert_eq!(sig, sign(b"k", ts, body));
        assert!(head.contains("\r\nConnection: close\r\n") && head.contains("\r\nContent-Type: application/json\r\n"));
    }

    fn run_against(answer: Option<Vec<Vec<u8>>>, timeout: Duration) -> Done {
        let u = server(answer, check_request);
        run(&cb(u, timeout), "call-1@h", "ctx", &req())
    }

    #[test]
    fn a_200_with_a_result() {
        let body = br#"{"result":{"status":"shipped"}}"#;
        let d =
            run_against(Some(vec![format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes(), body.to_vec()]), Duration::from_secs(5));
        assert_eq!(d.result, Ok(json!({"status": "shipped"})));
        assert_eq!((d.id.as_str(), d.name.as_str()), ("c1", "find_order"));
        assert!(d.log.starts_with("200 in "), "{}", d.log);
    }

    #[test]
    fn a_chunked_answer() {
        let d = run_against(
            Some(vec![
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
                b"5\r\n{\"res\r\n".to_vec(),
                b"7\r\nult\":[1\r\n2\r\n]}\r\n0\r\n\r\n".to_vec(),
            ]),
            Duration::from_secs(5),
        );
        assert_eq!(d.result, Ok(json!([1])));
    }

    #[test]
    fn a_body_to_the_close() {
        let d = run_against(Some(vec![b"HTTP/1.1 200 OK\r\n\r\n{\"result\":true}".to_vec()]), Duration::from_secs(5));
        assert_eq!(d.result, Ok(json!(true)));
    }

    #[test]
    fn failures_are_unavailable() {
        let d = run_against(Some(vec![b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 12\r\n\r\n{\"result\":1}".to_vec()]), Duration::from_secs(5));
        assert_eq!(d.result, Err("500: not 200".into()));
        assert!(d.log.starts_with("failed after ") && d.log.ends_with("500: not 200"), "{}", d.log);
        let d = run_against(Some(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".to_vec()]), Duration::from_secs(5));
        assert_eq!(d.result, Err("200: not JSON".into()));
        // Oversized: declared, and sent with no length.
        let d = run_against(Some(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n".to_vec()]), Duration::from_secs(5));
        assert_eq!(d.result, Err("response too big".into()));
        let mut big = b"HTTP/1.1 200 OK\r\n\r\n{\"result\":\"".to_vec();
        big.extend(std::iter::repeat_n(b'x', MAX_BODY));
        let d = run_against(Some(vec![big]), Duration::from_secs(5));
        assert_eq!(d.result, Err("response too big".into()));
        // Nothing listening.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let d = run(&cb(url(&format!("http://127.0.0.1:{port}/")), Duration::from_secs(1)), "c", "", &req());
        assert!(d.result.is_err());
    }

    #[test]
    fn a_silent_server_times_out() {
        let t = Instant::now();
        let d = run_against(None, Duration::from_millis(300));
        assert_eq!(d.result, Err("timed out".into()));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn spawned_results_come_back_or_are_dropped() {
        let body = br#"{"result":1}"#;
        let u = server(Some(vec![format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes(), body.to_vec()]), check_request);
        let (tx, rx) = mpsc::channel();
        assert!(spawn(Arc::new(cb(u, Duration::from_secs(5))), "call-1@h".into(), "ctx".into(), req(), tx));
        let d = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(d.result, Ok(json!(1)));
        // The call ended (receiver gone): the thread just drops its result.
        let u = server(Some(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"result\":1}".to_vec()]), check_request);
        let (tx, rx) = mpsc::channel();
        drop(rx);
        assert!(spawn(Arc::new(cb(u, Duration::from_secs(5))), "call-1@h".into(), "ctx".into(), req(), tx));
    }
}
