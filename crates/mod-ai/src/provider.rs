//! The three realtime voice APIs, as message translation only: what to send
//! after connecting, how caller audio goes up, and what the provider's
//! messages mean for the call. No I/O here.
//!
//! - `OpenAI` Realtime (GA protocol): `wss://api.openai.com/v1/realtime?model=…`,
//!   `Authorization: Bearer`. G.711 µ-law both ways, so no resampling.
//!   The beta event names (`response.audio.delta`) are accepted too.
//! - Gemini Live: `BidiGenerateContent` with `?key=` (with a session-hook
//!   token: `BidiGenerateContentConstrained` with `?access_token=`). 16 kHz
//!   PCM up, 24 kHz PCM down (the rate is read from each chunk's MIME type).
//! - `ElevenLabs` Agents Platform: a signed URL fetched over HTTPS with
//!   `xi-api-key` (`get-signed-url?agent_id=…`), then its WebSocket. The
//!   agent's audio formats arrive in `conversation_initiation_metadata`
//!   (µ-law 8 kHz or PCM at any listed rate, each way). Its tools live in
//!   the `ElevenLabs` workspace and are picked per conversation by id.

use crate::audio::{self, Codec, Resampler};
use crate::tools::{self, Tool};
use crate::wsc::{self, Url};
use serde_json::{Value, json};
use sip_transport::ws::base64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    OpenAi,
    Gemini,
    ElevenLabs,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai" => Some(Kind::OpenAi),
            "gemini" | "google" => Some(Kind::Gemini),
            "elevenlabs" => Some(Kind::ElevenLabs),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::OpenAi => "openai",
            Kind::Gemini => "gemini",
            Kind::ElevenLabs => "elevenlabs",
        }
    }
}

/// One provider's settings (modparams).
#[derive(Clone, Debug)]
pub struct Cfg {
    /// The WebSocket endpoint (`ElevenLabs`: the HTTPS API base).
    pub url: String,
    /// The model (`ElevenLabs`: the agent id).
    pub model: String,
    pub key: String,
    pub voice: String,
    /// Turn-taking: `OpenAI`'s turn detection and noise reduction, Gemini's
    /// activity detection (`ElevenLabs`: the agent's own settings).
    pub turns: Turns,
}

/// `OpenAI` Realtime turn detection (`session.audio.input.turn_detection`).
#[derive(Clone, Debug, PartialEq)]
pub enum Vad {
    /// The model decides when the caller has finished (`eagerness`: `low`,
    /// `medium`, `high` or `auto`); robust to breaths and line noise.
    Semantic { eagerness: String },
    /// Plain voice activity detection.
    Server { threshold: f64, silence_ms: u64, prefix_ms: u64 },
}

/// Gemini Live activity detection
/// (`realtimeInputConfig.automaticActivityDetection`). Low sensitivities
/// suit phone lines: breaths and line noise neither start nor cut a turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeminiVad {
    pub start_low: bool,
    pub end_low: bool,
    pub prefix_ms: u64,
    pub silence_ms: u64,
}

impl Default for GeminiVad {
    fn default() -> Self {
        GeminiVad { start_low: true, end_low: true, prefix_ms: 300, silence_ms: 700 }
    }
}

impl GeminiVad {
    /// From the modparams' values ("" / None = the default), checked.
    pub fn parse(start: &str, end: &str, prefix_ms: Option<u64>, silence_ms: Option<u64>) -> Result<GeminiVad, String> {
        let low = |k: &str, v: &str| match v.trim().to_ascii_lowercase().as_str() {
            "" | "low" => Ok(true),
            "high" => Ok(false),
            other => Err(format!("ai: {k} {other:?} must be low or high")),
        };
        let d = GeminiVad::default();
        let (prefix_ms, silence_ms) = (prefix_ms.unwrap_or(d.prefix_ms), silence_ms.unwrap_or(d.silence_ms));
        if prefix_ms > 5000 {
            return Err("ai: gemini_vad_prefix_ms must be at most 5000 ms".into());
        }
        if !(100..=10_000).contains(&silence_ms) {
            return Err("ai: gemini_vad_silence_ms must be within 100..10000 ms".into());
        }
        Ok(GeminiVad { start_low: low("gemini_vad_start_sensitivity", start)?, end_low: low("gemini_vad_end_sensitivity", end)?, prefix_ms, silence_ms })
    }

    fn json(&self) -> Value {
        json!({"automaticActivityDetection": {
            "startOfSpeechSensitivity": if self.start_low { "START_SENSITIVITY_LOW" } else { "START_SENSITIVITY_HIGH" },
            "endOfSpeechSensitivity": if self.end_low { "END_SENSITIVITY_LOW" } else { "END_SENSITIVITY_HIGH" },
            "prefixPaddingMs": self.prefix_ms,
            "silenceDurationMs": self.silence_ms,
        }})
    }
}

/// Turn-taking on phone lines. `OpenAI`: who decides the caller's turn,
/// and the noise reduction applied before it (`""`: none). Gemini: its
/// activity detection.
#[derive(Clone, Debug, PartialEq)]
pub struct Turns {
    pub vad: Vad,
    pub noise_reduction: String,
    pub gemini: GeminiVad,
}

impl Default for Turns {
    fn default() -> Self {
        Turns { vad: Vad::Semantic { eagerness: "low".into() }, noise_reduction: "near_field".into(), gemini: GeminiVad::default() }
    }
}

impl Turns {
    /// `OpenAI`'s part from the modparams' values ("" = the default),
    /// checked (Gemini's: the default).
    pub fn parse(vad: &str, eagerness: &str, threshold: &str, silence_ms: Option<u64>, prefix_ms: Option<u64>, noise: &str) -> Result<Turns, String> {
        let vad = match vad.trim().to_ascii_lowercase().as_str() {
            "" | "semantic_vad" => {
                let eagerness = match eagerness.trim().to_ascii_lowercase().as_str() {
                    "" => "low".to_string(),
                    e @ ("low" | "medium" | "high" | "auto") => e.to_string(),
                    other => return Err(format!("ai: openai_vad_eagerness {other:?} must be low, medium, high or auto")),
                };
                Vad::Semantic { eagerness }
            }
            "server_vad" => {
                let threshold = match threshold.trim() {
                    "" => 0.6,
                    t => match t.parse::<f64>() {
                        Ok(v) if (0.0..=1.0).contains(&v) => v,
                        _ => return Err(format!("ai: openai_vad_threshold {t:?} must be a number from 0.0 to 1.0")),
                    },
                };
                let silence_ms = silence_ms.unwrap_or(700);
                let prefix_ms = prefix_ms.unwrap_or(300);
                if !(100..=10_000).contains(&silence_ms) {
                    return Err("ai: openai_vad_silence_ms must be within 100..10000 ms".into());
                }
                if prefix_ms > 5000 {
                    return Err("ai: openai_vad_prefix_ms must be at most 5000 ms".into());
                }
                Vad::Server { threshold, silence_ms, prefix_ms }
            }
            other => return Err(format!("ai: openai_vad {other:?} must be semantic_vad or server_vad")),
        };
        let noise_reduction = match noise.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" => String::new(),
            n @ ("near_field" | "far_field") => n.to_string(),
            other => return Err(format!("ai: openai_noise_reduction {other:?} must be near_field, far_field or off")),
        };
        Ok(Turns { vad, noise_reduction, gemini: GeminiVad::default() })
    }

    /// `session.audio.input` without its format. Interruption and
    /// automatic responses stay on (the API's defaults).
    fn input(&self) -> Value {
        let td = match &self.vad {
            Vad::Semantic { eagerness } => json!({"type": "semantic_vad", "eagerness": eagerness}),
            Vad::Server { threshold, silence_ms, prefix_ms } => {
                json!({"type": "server_vad", "threshold": threshold, "silence_duration_ms": silence_ms, "prefix_padding_ms": prefix_ms})
            }
        };
        let nr = if self.noise_reduction.is_empty() { Value::Null } else { json!({"type": self.noise_reduction}) };
        json!({"format": {"type": "audio/pcmu"}, "turn_detection": td, "noise_reduction": nr})
    }
}

/// What this call's session asks for.
pub struct Setup<'a> {
    pub prompt: &'a str,
    pub voice: &'a str,
    /// The one-time instruction sent once connected so the AI speaks first
    /// ("" = wait for the caller). `OpenAI`: a system item (not a user
    /// turn, which the model would answer again after an interruption);
    /// Gemini and `ElevenLabs`: a user turn (they have no other way to make
    /// the agent speak first), so the text says it is a one-time note.
    pub first_message: &'a str,
    /// Offer an `end_call` function the model can use to hang up.
    pub end_call_tool: bool,
    /// The company's own functions (answered through `tools_url`).
    pub tools: &'a [Tool],
    /// The conversation's language code ("" = the agent's own; used by
    /// `ElevenLabs` only).
    pub language: &'a str,
}

pub const END_CALL: &str = "end_call";
const END_CALL_HELP: &str = "Hang up the phone call. Use it after saying goodbye, when the caller is done or asks to end the call.";

/// The WebSocket URL and headers to open a session (`ElevenLabs`: the
/// signed URL, with no headers).
pub fn target(kind: Kind, cfg: &Cfg) -> (String, Vec<(&'static str, String)>) {
    let sep = if cfg.url.contains('?') { '&' } else { '?' };
    match kind {
        Kind::OpenAi => (format!("{}{sep}model={}", cfg.url, url_enc(&cfg.model)), vec![("Authorization", format!("Bearer {}", cfg.key))]),
        Kind::Gemini => (format!("{}{sep}key={}", cfg.url, url_enc(&cfg.key)), vec![]),
        Kind::ElevenLabs => (cfg.url.clone(), vec![]),
    }
}

/// `ElevenLabs`: the request for a signed WebSocket URL
/// (`GET {base}/v1/convai/conversation/get-signed-url?agent_id=…`, the key
/// in `xi-api-key`), and where to send it.
pub fn signed_url_request(cfg: &Cfg) -> Result<(Url, String), String> {
    let base = cfg.url.trim_end_matches('/');
    let u = wsc::parse_http_url(&format!("{base}/v1/convai/conversation/get-signed-url?agent_id={}", url_enc(&cfg.model)))?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ferrosip\r\nAccept: application/json\r\nxi-api-key: {}\r\nConnection: close\r\n\r\n",
        u.path,
        wsc::host_header(&u),
        cfg.key
    );
    Ok((u, req))
}

/// `ElevenLabs`: the signed URL from a `get-signed-url` answer. Errors
/// carry the status and the API's short error code, never the URL (it
/// holds a signature).
pub fn signed_url_answer(status: u16, body: &[u8]) -> Result<String, String> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if status != 200 {
        // {"detail": {"status": "invalid_api_key", "message": …}}
        let code = v.pointer("/detail/status").and_then(Value::as_str).filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_graphic()));
        return Err(match code {
            Some(c) => format!("HTTP {status} ({c})"),
            None => format!("HTTP {status}"),
        });
    }
    let url = v.get("signed_url").and_then(Value::as_str).ok_or("no signed_url in the answer")?;
    wsc::parse_url(url).map_err(|_| "signed_url is not a ws:// or wss:// URL")?;
    Ok(url.to_string())
}

/// The session hook's request body: `{"agent", "call", "context",
/// "provider"}` (`agent`: the call's agent argument, "" when it gave none,
/// always "" for `OpenAI` and Gemini; `provider`: `openai`, `gemini` or
/// `elevenlabs`).
pub fn session_body(kind: Kind, agent: &str, call: &str, context: &str) -> String {
    json!({"provider": kind.name(), "agent": agent, "call": call, "context": context}).to_string()
}

/// The longest token the session hook may hand out (bytes).
pub const MAX_TOKEN: usize = 8192;

/// The session hook's answer: a 200 with `{"signed_url": "wss://…"}` for
/// `ElevenLabs`, `{"token": "…"}` for `OpenAI` (an ephemeral key, `ek_…`)
/// and Gemini (`auth_tokens/…`). A token must be printable ASCII without
/// spaces (it goes into a header or a query). Errors name the status
/// only: the body is the hook's, and a credential is never logged.
pub fn session_answer(kind: Kind, status: u16, body: &[u8]) -> Result<String, String> {
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| "HTTP 200, not JSON")?;
    if kind == Kind::ElevenLabs {
        let url = v.get("signed_url").and_then(Value::as_str).ok_or("HTTP 200, no signed_url")?;
        wsc::parse_url(url).map_err(|_| "HTTP 200, signed_url is not a ws:// or wss:// URL")?;
        return Ok(url.to_string());
    }
    let token = v.get("token").and_then(Value::as_str).ok_or("HTTP 200, no token")?;
    if token.is_empty() || token.len() > MAX_TOKEN || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("HTTP 200, token is empty, too long or not printable ASCII".into());
    }
    Ok(token.to_string())
}

/// The WebSocket URL and headers to open an `OpenAI` or Gemini session
/// with a token from the session hook instead of the configured key:
/// `OpenAI` — the same URL, `Authorization: Bearer <token>`; Gemini —
/// `gemini_token_url` (the `BidiGenerateContentConstrained` endpoint, which
/// takes ephemeral tokens) with `?access_token=<token>`.
pub fn token_target(kind: Kind, cfg: &Cfg, gemini_token_url: &str, token: &str) -> (String, Vec<(&'static str, String)>) {
    match kind {
        Kind::Gemini => {
            let sep = if gemini_token_url.contains('?') { '&' } else { '?' };
            (format!("{gemini_token_url}{sep}access_token={}", url_enc(token)), vec![])
        }
        Kind::OpenAi => target(kind, &Cfg { key: token.to_string(), ..cfg.clone() }),
        Kind::ElevenLabs => (token.to_string(), vec![]),
    }
}

/// An `ElevenLabs` audio format: µ-law at 8 kHz, or 16-bit PCM at a rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Ulaw,
    Pcm(u32),
}

impl Format {
    /// `ulaw_8000`, `pcm_8000` … `pcm_48000` (the rates the API lists).
    pub fn parse(s: &str) -> Option<Format> {
        if s == "ulaw_8000" {
            return Some(Format::Ulaw);
        }
        let rate = s.strip_prefix("pcm_")?.parse().ok()?;
        [8000, 16000, 22050, 24000, 44100, 48000].contains(&rate).then_some(Format::Pcm(rate))
    }
}

fn url_enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

#[derive(Debug, PartialEq)]
pub enum Action {
    /// Audio for the caller (8 kHz PCM), with the provider's item id.
    Play(Vec<i16>, Option<String>),
    /// The caller started talking over the AI: stop playback.
    Interrupt,
    /// The model asked to end the call (after what it is saying).
    Hangup,
    /// Send this to the provider.
    Send(String),
    /// The model called a declared tool: run it, then `tool_output`.
    Tool(tools::Request),
    /// Ready for audio (Gemini: after `setupComplete`; `ElevenLabs`: after
    /// `conversation_initiation_metadata`).
    Ready,
    /// The session can't go on: hang up now, for this reason.
    End(String),
    Log(String),
}

/// Per-call protocol state.
pub struct Session {
    kind: Kind,
    codec: Codec,
    ready: bool,
    first_message: String,
    up: Option<Resampler>,
    down: Option<(u32, Resampler)>,
    seen_calls: Vec<String>,
    /// Names of the declared tools.
    tools: Vec<String>,
    /// `OpenAI`: a response is being generated (one at a time), and a
    /// `response.create` waits for it to finish.
    responding: bool,
    create_pending: bool,
    /// `ElevenLabs`: the agent's audio formats (from the metadata).
    input: Option<Format>,
    output: Option<Format>,
    /// `ElevenLabs`: audio events up to this id belong to an interrupted
    /// answer.
    interrupted: u64,
    /// `ElevenLabs`: tool calls that want no result back.
    no_reply: Vec<String>,
}

impl Session {
    pub fn new(kind: Kind, codec: Codec) -> Self {
        Session {
            kind,
            codec,
            ready: kind == Kind::OpenAi,
            first_message: String::new(),
            up: (kind == Kind::Gemini).then(|| Resampler::new(8000, 16000)).flatten(),
            down: None,
            seen_calls: Vec::new(),
            tools: Vec::new(),
            responding: false,
            create_pending: false,
            input: None,
            output: None,
            interrupted: 0,
            no_reply: Vec::new(),
        }
    }

    /// Messages to send right after the WebSocket opens.
    pub fn setup(&mut self, cfg: &Cfg, s: &Setup<'_>) -> Vec<String> {
        let voice = if s.voice.is_empty() { cfg.voice.as_str() } else { s.voice };
        self.tools = s.tools.iter().map(|t| t.name.clone()).collect();
        match self.kind {
            Kind::OpenAi => {
                let mut session = json!({
                    "type": "realtime",
                    "model": cfg.model,
                    "instructions": s.prompt,
                    "output_modalities": ["audio"],
                    "audio": {
                        "input": cfg.turns.input(),
                        "output": {"format": {"type": "audio/pcmu"}, "voice": voice},
                    },
                });
                let mut functions = Vec::new();
                if s.end_call_tool {
                    functions
                        .push(json!({"type": "function", "name": END_CALL, "description": END_CALL_HELP, "parameters": {"type": "object", "properties": {}}}));
                }
                functions.extend(s.tools.iter().map(|t| json!({"type": "function", "name": t.name, "description": t.description, "parameters": t.parameters})));
                if !functions.is_empty()
                    && let Some(o) = session.as_object_mut()
                {
                    o.insert("tools".into(), Value::Array(functions));
                    o.insert("tool_choice".into(), json!("auto"));
                }
                let mut v = vec![json!({"type": "session.update", "session": session}).to_string()];
                if !s.first_message.is_empty() {
                    // A system item, not a user turn: after a barge-in with
                    // little or no speech the model would answer a user turn
                    // again and greet a second time.
                    v.push(json!({"type": "conversation.item.create", "item": {"type": "message", "role": "system", "content": [{"type": "input_text", "text": s.first_message}]}}).to_string());
                    v.push(json!({"type": "response.create"}).to_string());
                    self.responding = true;
                }
                v
            }
            Kind::Gemini => {
                let model = if cfg.model.starts_with("models/") { cfg.model.clone() } else { format!("models/{}", cfg.model) };
                let mut setup = json!({
                    "model": model,
                    "generationConfig": {
                        "responseModalities": ["AUDIO"],
                        "speechConfig": {"voiceConfig": {"prebuiltVoiceConfig": {"voiceName": voice}}},
                    },
                    "systemInstruction": {"parts": [{"text": s.prompt}]},
                    "realtimeInputConfig": cfg.turns.gemini.json(),
                });
                let mut functions = Vec::new();
                if s.end_call_tool {
                    functions.push(json!({"name": END_CALL, "description": END_CALL_HELP}));
                }
                // Gemini takes an OpenAPI subset of JSON Schema: passed as given.
                functions.extend(s.tools.iter().map(|t| json!({"name": t.name, "description": t.description, "parameters": t.parameters})));
                if !functions.is_empty()
                    && let Some(o) = setup.as_object_mut()
                {
                    o.insert("tools".into(), json!([{"functionDeclarations": functions}]));
                }
                // The greeting waits for setupComplete.
                self.first_message = s.first_message.to_string();
                vec![json!({"setup": setup}).to_string()]
            }
            Kind::ElevenLabs => {
                // Only what the call sets; the rest is the agent's own
                // configuration (its overrides must be allowed there).
                let mut prompt = json!({"prompt": s.prompt});
                let ids: Vec<&str> = s.tools.iter().map(|t| t.id.as_str()).filter(|i| !i.is_empty()).collect();
                if !ids.is_empty()
                    && let Some(o) = prompt.as_object_mut()
                {
                    o.insert("tool_ids".into(), json!(ids));
                }
                let mut agent = json!({"prompt": prompt});
                if !s.language.is_empty()
                    && let Some(o) = agent.as_object_mut()
                {
                    o.insert("language".into(), json!(s.language));
                }
                let mut over = json!({"agent": agent});
                if !voice.is_empty()
                    && let Some(o) = over.as_object_mut()
                {
                    o.insert("tts".into(), json!({"voice_id": voice}));
                }
                // The greeting waits for conversation_initiation_metadata.
                self.first_message = s.first_message.to_string();
                vec![json!({"type": "conversation_initiation_client_data", "conversation_config_override": over}).to_string()]
            }
        }
    }

    /// One RTP payload from the caller → the message carrying it (None
    /// until the session is ready).
    pub fn audio(&mut self, payload: &[u8]) -> Option<String> {
        if !self.ready || payload.is_empty() {
            return None;
        }
        match self.kind {
            Kind::OpenAi => {
                let ulaw: Vec<u8> = match self.codec {
                    Codec::Pcmu => payload.to_vec(),
                    Codec::Pcma => payload.iter().map(|&b| audio::ulaw_encode(audio::alaw_decode(b))).collect(),
                };
                Some(json!({"type": "input_audio_buffer.append", "audio": base64(&ulaw)}).to_string())
            }
            Kind::Gemini => {
                let pcm: Vec<i16> = payload.iter().map(|&b| self.codec.decode(b)).collect();
                let mut up = Vec::with_capacity(pcm.len().saturating_mul(2));
                self.up.as_mut()?.push(&pcm, &mut up);
                Some(json!({"realtimeInput": {"audio": {"data": base64(&audio::pcm16_to_le(&up)), "mimeType": "audio/pcm;rate=16000"}}}).to_string())
            }
            Kind::ElevenLabs => {
                let bytes = match self.input? {
                    Format::Ulaw => match self.codec {
                        Codec::Pcmu => payload.to_vec(),
                        Codec::Pcma => payload.iter().map(|&b| audio::ulaw_encode(audio::alaw_decode(b))).collect(),
                    },
                    Format::Pcm(_) => {
                        let pcm: Vec<i16> = payload.iter().map(|&b| self.codec.decode(b)).collect();
                        let mut up = Vec::with_capacity(pcm.len().saturating_mul(6));
                        self.up.as_mut()?.push(&pcm, &mut up);
                        audio::pcm16_to_le(&up)
                    }
                };
                Some(json!({"user_audio_chunk": base64(&bytes)}).to_string())
            }
        }
    }

    /// Tell `OpenAI` how much of an interrupted answer the caller heard.
    pub fn truncate(&self, item: &str, heard_ms: u64) -> Option<String> {
        (self.kind == Kind::OpenAi)
            .then(|| json!({"type": "conversation.item.truncate", "item_id": item, "content_index": 0, "audio_end_ms": heard_ms}).to_string())
    }

    pub fn on_message(&mut self, msg: &[u8], out: &mut Vec<Action>) {
        let Ok(v) = serde_json::from_slice::<Value>(msg) else {
            out.push(Action::Log(format!("not JSON: {}", String::from_utf8_lossy(msg.get(..120).unwrap_or(msg)))));
            return;
        };
        match self.kind {
            Kind::OpenAi => self.openai(&v, out),
            Kind::Gemini => self.gemini(&v, out),
            Kind::ElevenLabs => self.elevenlabs(&v, out),
        }
    }

    fn function_call(&mut self, name: &str, id: &str, args: Option<&Value>, out: &mut Vec<Action>) {
        self.function_call_reply(name, id, args, true, out);
    }

    /// `reply`: the provider wants the result (`ElevenLabs` may not).
    fn function_call_reply(&mut self, name: &str, id: &str, args: Option<&Value>, reply: bool, out: &mut Vec<Action>) {
        if self.seen_calls.iter().any(|c| c == id) {
            return;
        }
        self.seen_calls.push(id.to_string());
        if !reply {
            self.no_reply.push(id.to_string());
        }
        if name != END_CALL && self.tools.iter().any(|t| t == name) {
            out.push(Action::Tool(tools::Request { id: id.to_string(), name: name.to_string(), arguments: tools::arguments(args) }));
            return;
        }
        let ok = name == END_CALL;
        let result = if ok { "the call will end after your last words" } else { "unknown function" };
        match self.kind {
            Kind::OpenAi => out.push(Action::Send(
                json!({"type": "conversation.item.create", "item": {"type": "function_call_output", "call_id": id, "output": json!({"result": result}).to_string()}}).to_string(),
            )),
            Kind::Gemini => out.push(Action::Send(json!({"toolResponse": {"functionResponses": [{"id": id, "name": name, "response": {"result": result}}]}}).to_string())),
            Kind::ElevenLabs => {
                if reply {
                    out.push(Action::Send(json!({"type": "client_tool_result", "tool_call_id": id, "result": result, "is_error": !ok}).to_string()));
                }
            }
        }
        if ok {
            out.push(Action::Hangup);
        } else {
            out.push(Action::Log(format!("model called unknown function {name:?}")));
        }
    }

    /// The messages that give the model a tool's result (`Err`: the tool
    /// failed), and make `OpenAI` go on speaking: `response.create` at once,
    /// or after `response.done` if a response is still running (`OpenAI`
    /// refuses a second one).
    pub fn tool_output(&mut self, id: &str, name: &str, result: Result<&Value, ()>) -> Vec<String> {
        let output = tools::output(result);
        match self.kind {
            Kind::OpenAi => {
                let mut v = vec![
                    json!({"type": "conversation.item.create", "item": {"type": "function_call_output", "call_id": id, "output": output.to_string()}})
                        .to_string(),
                ];
                if self.responding {
                    self.create_pending = true;
                } else {
                    self.responding = true;
                    v.push(json!({"type": "response.create"}).to_string());
                }
                v
            }
            Kind::Gemini => vec![json!({"toolResponse": {"functionResponses": [{"id": id, "name": name, "response": output}]}}).to_string()],
            Kind::ElevenLabs => {
                if let Some(i) = self.no_reply.iter().position(|c| c == id) {
                    self.no_reply.swap_remove(i);
                    return Vec::new();
                }
                // The result is a string: the JSON of the result itself, or
                // of the error.
                let (result, is_error) = match result {
                    Ok(v) => (v.to_string(), false),
                    Err(()) => (output.to_string(), true),
                };
                vec![json!({"type": "client_tool_result", "tool_call_id": id, "result": result, "is_error": is_error}).to_string()]
            }
        }
    }

    fn openai(&mut self, v: &Value, out: &mut Vec<Action>) {
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        match s("type").unwrap_or("") {
            "response.output_audio.delta" | "response.audio.delta" => {
                if let Some(b) = s("delta").and_then(base64_decode) {
                    out.push(Action::Play(b.iter().map(|&u| audio::ulaw_decode(u)).collect(), s("item_id").map(str::to_string)));
                }
            }
            "input_audio_buffer.speech_started" => out.push(Action::Interrupt),
            "response.created" => self.responding = true,
            "response.done" => {
                self.responding = std::mem::take(&mut self.create_pending);
                if self.responding {
                    out.push(Action::Send(json!({"type": "response.create"}).to_string()));
                }
            }
            "response.output_item.done" => {
                let item = &v["item"];
                if item["type"] == "function_call" {
                    self.function_call(item["name"].as_str().unwrap_or(""), item["call_id"].as_str().unwrap_or(""), item.get("arguments"), out);
                }
            }
            "response.function_call_arguments.done" => {
                if let (Some(name), Some(id)) = (s("name"), s("call_id")) {
                    self.function_call(name, id, v.get("arguments"), out);
                }
            }
            "error" => {
                let e = &v["error"];
                let msg = e["message"].as_str().unwrap_or("");
                // An interrupted item may already be gone: not worth a log line.
                if e["code"] != "item_truncate_invalid_item_id" {
                    out.push(Action::Log(format!("openai error: {} {msg}", e["code"].as_str().or(e["type"].as_str()).unwrap_or(""))));
                }
            }
            _ => {}
        }
    }

    fn elevenlabs(&mut self, v: &Value, out: &mut Vec<Action>) {
        match v["type"].as_str().unwrap_or("") {
            "conversation_initiation_metadata" => {
                if self.ready {
                    return;
                }
                let m = &v["conversation_initiation_metadata_event"];
                // Absent: the API's default, 16 kHz PCM.
                let fmt = |k: &str| m[k].as_str().unwrap_or("pcm_16000");
                let (Some(input), Some(output)) = (Format::parse(fmt("user_input_audio_format")), Format::parse(fmt("agent_output_audio_format"))) else {
                    out.push(Action::End(format!(
                        "elevenlabs: unsupported audio format (input {:?}, output {:?}; want ulaw_8000 or pcm_*)",
                        fmt("user_input_audio_format").chars().take(32).collect::<String>(),
                        fmt("agent_output_audio_format").chars().take(32).collect::<String>(),
                    )));
                    return;
                };
                if let Format::Pcm(rate) = input {
                    self.up = Resampler::new(8000, rate);
                }
                if let Format::Pcm(rate) = output {
                    self.down = Resampler::new(rate, 8000).map(|r| (rate, r));
                }
                (self.input, self.output) = (Some(input), Some(output));
                self.ready = true;
                out.push(Action::Ready);
                if !self.first_message.is_empty() {
                    let text = std::mem::take(&mut self.first_message);
                    out.push(Action::Send(json!({"type": "user_message", "text": text}).to_string()));
                }
            }
            "audio" => {
                let a = &v["audio_event"];
                // Late chunks of an interrupted answer.
                if a["event_id"].as_u64().is_some_and(|id| id <= self.interrupted) {
                    return;
                }
                let Some(bytes) = a["audio_base_64"].as_str().and_then(base64_decode) else { return };
                let pcm = match self.output {
                    Some(Format::Ulaw) => bytes.iter().map(|&u| audio::ulaw_decode(u)).collect(),
                    Some(Format::Pcm(_)) => {
                        let pcm = audio::pcm16_from_le(&bytes);
                        let mut o = Vec::with_capacity(pcm.len().saturating_add(1));
                        if let Some((_, r)) = self.down.as_mut() {
                            r.push(&pcm, &mut o);
                        }
                        o
                    }
                    None => return,
                };
                out.push(Action::Play(pcm, None));
            }
            "interruption" => {
                if let Some(id) = v.pointer("/interruption_event/event_id").and_then(Value::as_u64) {
                    self.interrupted = self.interrupted.max(id);
                }
                out.push(Action::Interrupt);
            }
            "ping" => {
                if let Some(id) = v.pointer("/ping_event/event_id").and_then(Value::as_u64) {
                    out.push(Action::Send(json!({"type": "pong", "event_id": id}).to_string()));
                }
            }
            "client_tool_call" => {
                let c = &v["client_tool_call"];
                let reply = c["expects_response"].as_bool().unwrap_or(true);
                if let (Some(name), Some(id)) = (c["tool_name"].as_str(), c["tool_call_id"].as_str()) {
                    self.function_call_reply(name, id, c.get("parameters"), reply, out);
                }
            }
            // The agent's own (system or server) tools: only end_call matters.
            "agent_tool_response" => {
                let r = &v["agent_tool_response"];
                if r["tool_name"] == END_CALL && r["is_error"] != true {
                    out.push(Action::Hangup);
                }
            }
            "client_error" => {
                let e = &v["error_event"];
                let name = e["error_name"].as_str().unwrap_or("").chars().take(64).collect::<String>();
                out.push(Action::End(format!("elevenlabs error {} {name}", e["code"].as_i64().unwrap_or(0)).trim_end().to_string()));
            }
            // agent_response, user_transcript, vad_score, …: text stays out of the logs.
            _ => {}
        }
    }

    fn gemini(&mut self, v: &Value, out: &mut Vec<Action>) {
        if v.get("setupComplete").is_some() {
            self.ready = true;
            out.push(Action::Ready);
            if !self.first_message.is_empty() {
                let text = std::mem::take(&mut self.first_message);
                out.push(Action::Send(json!({"clientContent": {"turns": [{"role": "user", "parts": [{"text": text}]}], "turnComplete": true}}).to_string()));
            }
        }
        if let Some(sc) = v.get("serverContent") {
            if sc["interrupted"] == true {
                out.push(Action::Interrupt);
            }
            for p in sc.pointer("/modelTurn/parts").and_then(Value::as_array).into_iter().flatten() {
                let d = &p["inlineData"];
                let (Some(mime), Some(data)) = (d["mimeType"].as_str(), d["data"].as_str()) else { continue };
                if !mime.starts_with("audio/pcm") {
                    continue;
                }
                let rate = mime.split(';').find_map(|p| p.trim().strip_prefix("rate=")).and_then(|r| r.parse().ok()).unwrap_or(24000u32);
                let Some(bytes) = base64_decode(data) else { continue };
                let pcm = audio::pcm16_from_le(&bytes);
                if self.down.as_ref().is_none_or(|(r, _)| *r != rate) {
                    let Some(r) = Resampler::new(rate, 8000) else {
                        out.push(Action::Log(format!("gemini: cannot resample audio at {rate} Hz")));
                        continue;
                    };
                    self.down = Some((rate, r));
                }
                let mut o = Vec::with_capacity((pcm.len() / 3).saturating_add(1));
                if let Some((_, r)) = self.down.as_mut() {
                    r.push(&pcm, &mut o);
                }
                out.push(Action::Play(o, None));
            }
        }
        for c in v.pointer("/toolCall/functionCalls").and_then(Value::as_array).into_iter().flatten() {
            self.function_call(c["name"].as_str().unwrap_or(""), c["id"].as_str().unwrap_or(""), c.get("args"), out);
        }
        if v.get("goAway").is_some() {
            out.push(Action::Log(format!("gemini goAway: {}", v["goAway"])));
        }
        if let Some(e) = v.get("error") {
            out.push(Action::Log(format!("gemini error: {e}")));
        }
    }
}

/// Standard or URL-safe base64, padding optional, whitespace ignored.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "c is inside the matched range, so c - start < 26 and + 26/52 < 64; bits < 8 on entry to each step, so bits + 6 < 14 and bits - 8 runs only when bits >= 8; len / 4 * 3 < len"
)]
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    // `=` is padding: at most two, and nothing but more padding or
    // whitespace after the first.
    let mut padding = 0u8;
    for c in s.bytes() {
        let v = match c {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'=' => {
                padding = padding.saturating_add(1);
                if padding > 2 {
                    return None;
                }
                continue;
            }
            _ if padding > 0 => return None,
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            #[allow(clippy::cast_possible_truncation, reason = "the next decoded byte is the low 8 bits of the accumulator")]
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Cfg {
        Cfg { url: "wss://example/x".into(), model: "m1".into(), key: "k/1".into(), voice: "v0".into(), turns: Turns::default() }
    }

    #[test]
    fn b64() {
        assert_eq!(base64_decode(&base64(b"hello world!?")).unwrap(), b"hello world!?");
        assert_eq!(base64_decode("aGk").unwrap(), b"hi");
        assert_eq!(base64_decode("a-_w").unwrap(), base64_decode("a+/w").unwrap());
        assert!(base64_decode("a*b").is_none());
    }

    #[test]
    fn openai_flow() {
        assert_eq!(target(Kind::OpenAi, &cfg()).0, "wss://example/x?model=m1");
        assert_eq!(target(Kind::OpenAi, &cfg()).1[0].1, "Bearer k/1");
        assert_eq!(target(Kind::Gemini, &cfg()).0, "wss://example/x?key=k%2F1");
        let mut s = Session::new(Kind::OpenAi, Codec::Pcma);
        let m = s.setup(&cfg(), &Setup { prompt: "Be brief.", voice: "", first_message: "Hi", end_call_tool: true, tools: &[], language: "" });
        assert_eq!(m.len(), 3);
        let u: Value = serde_json::from_str(&m[0]).unwrap();
        assert_eq!(u["session"]["instructions"], "Be brief.");
        assert_eq!(u["session"]["audio"]["output"]["voice"], "v0");
        assert_eq!(u["session"]["audio"]["input"]["format"]["type"], "audio/pcmu");
        assert_eq!(u["session"]["tools"][0]["name"], "end_call");
        // A-law from the caller goes up as µ-law.
        let a: Value = serde_json::from_str(&s.audio(&[0xD5, 0xD5]).unwrap()).unwrap();
        assert_eq!(base64_decode(a["audio"].as_str().unwrap()).unwrap(), vec![audio::ulaw_encode(audio::alaw_decode(0xD5)); 2]);
        let mut out = Vec::new();
        s.on_message(br#"{"type":"response.output_audio.delta","item_id":"it1","delta":"//8="}"#, &mut out);
        assert_eq!(out, vec![Action::Play(vec![0, 0], Some("it1".into()))]);
        out.clear();
        s.on_message(br#"{"type":"input_audio_buffer.speech_started"}"#, &mut out);
        s.on_message(br#"{"type":"response.function_call_arguments.done","name":"end_call","call_id":"c1","arguments":"{}"}"#, &mut out);
        s.on_message(br#"{"type":"response.output_item.done","item":{"type":"function_call","name":"end_call","call_id":"c1"}}"#, &mut out);
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(out[0], Action::Interrupt);
        assert!(matches!(&out[1], Action::Send(m) if m.contains("function_call_output") && m.contains("\"c1\"")));
        assert_eq!(out[2], Action::Hangup);
        assert!(s.truncate("it1", 120).unwrap().contains("\"audio_end_ms\":120"));
    }

    #[test]
    fn gemini_flow() {
        let mut s = Session::new(Kind::Gemini, Codec::Pcmu);
        let m = s.setup(&cfg(), &Setup { prompt: "P", voice: "Kore", first_message: "Hello?", end_call_tool: false, tools: &[], language: "" });
        assert_eq!(m.len(), 1);
        let u: Value = serde_json::from_str(&m[0]).unwrap();
        assert_eq!(u["setup"]["model"], "models/m1");
        assert_eq!(u["setup"]["systemInstruction"]["parts"][0]["text"], "P");
        assert_eq!(u["setup"]["generationConfig"]["speechConfig"]["voiceConfig"]["prebuiltVoiceConfig"]["voiceName"], "Kore");
        assert!(u["setup"].get("tools").is_none());
        assert!(s.audio(&[0xFF; 160]).is_none(), "no audio before setupComplete");
        let mut out = Vec::new();
        s.on_message(br#"{"setupComplete":{}}"#, &mut out);
        assert_eq!(out[0], Action::Ready);
        assert!(matches!(&out[1], Action::Send(m) if m.contains("clientContent") && m.contains("Hello?")));
        let a: Value = serde_json::from_str(&s.audio(&[0xFF; 160]).unwrap()).unwrap();
        assert_eq!(a["realtimeInput"]["audio"]["mimeType"], "audio/pcm;rate=16000");
        // 160 samples at 8 kHz -> about 320 at 16 kHz (filter delay aside).
        let n = base64_decode(a["realtimeInput"]["audio"]["data"].as_str().unwrap()).unwrap().len() / 2;
        assert!((280..=320).contains(&n), "{n}");
        out.clear();
        let pcm = base64(&audio::pcm16_to_le(&[1000i16; 480]));
        let msg = format!(r#"{{"serverContent":{{"modelTurn":{{"parts":[{{"inlineData":{{"mimeType":"audio/pcm;rate=24000","data":"{pcm}"}}}}]}}}}}}"#);
        s.on_message(msg.as_bytes(), &mut out);
        assert!(matches!(&out[0], Action::Play(p, None) if (120..=160).contains(&p.len())), "{out:?}");
        out.clear();
        s.on_message(br#"{"serverContent":{"interrupted":true}}"#, &mut out);
        s.on_message(br#"{"toolCall":{"functionCalls":[{"id":"f1","name":"end_call","args":{}}]}}"#, &mut out);
        assert_eq!(out[0], Action::Interrupt);
        assert!(matches!(&out[1], Action::Send(m) if m.contains("toolResponse") && m.contains("\"f1\"")));
        assert_eq!(out[2], Action::Hangup);
    }

    #[test]
    fn gemini_bad_audio_rate() {
        // rate=0 (a resampler that would loop forever) and an odd prime rate
        // (billions of taps) are refused.
        let mut s = Session::new(Kind::Gemini, Codec::Pcmu);
        let pcm = base64(&audio::pcm16_to_le(&[1000i16; 480]));
        for rate in ["0", "4294967291"] {
            let mut out = Vec::new();
            let msg = format!(r#"{{"serverContent":{{"modelTurn":{{"parts":[{{"inlineData":{{"mimeType":"audio/pcm;rate={rate}","data":"{pcm}"}}}}]}}}}}}"#);
            s.on_message(msg.as_bytes(), &mut out);
            assert!(matches!(&out[..], [Action::Log(m)] if m.contains("cannot resample")), "{out:?}");
        }
    }

    fn parse(m: &str) -> Value {
        serde_json::from_str(m).unwrap()
    }

    fn feed(s: &mut Session, msg: &str) -> Vec<Action> {
        let mut out = Vec::new();
        s.on_message(msg.as_bytes(), &mut out);
        out
    }

    #[test]
    fn provider_names() {
        let cases: &[(&str, Option<Kind>)] = &[
            ("openai", Some(Kind::OpenAi)),
            (" OpenAI ", Some(Kind::OpenAi)),
            ("gemini", Some(Kind::Gemini)),
            ("Google", Some(Kind::Gemini)),
            ("ElevenLabs", Some(Kind::ElevenLabs)),
            ("", None),
            ("open-ai", None),
        ];
        for &(s, want) in cases {
            assert_eq!(Kind::parse(s), want, "{s:?}");
        }
        assert_eq!((Kind::OpenAi.name(), Kind::Gemini.name(), Kind::ElevenLabs.name()), ("openai", "gemini", "elevenlabs"));
    }

    #[test]
    fn websocket_targets() {
        // (kind, cfg, URL, headers)
        type Case = (Kind, Cfg, &'static str, Vec<(&'static str, String)>);
        let c =
            |url: &str, model: &str, key: &str| Cfg { url: url.into(), model: model.into(), key: key.into(), voice: String::new(), turns: Turns::default() };
        let cases: Vec<Case> = vec![
            (
                Kind::OpenAi,
                c("wss://h/v1/realtime", "gpt-realtime", "sk"),
                "wss://h/v1/realtime?model=gpt-realtime",
                vec![("Authorization", "Bearer sk".into())],
            ),
            (Kind::OpenAi, c("wss://h/r?a=1", "m 1/x", "sk"), "wss://h/r?a=1&model=m%201%2Fx", vec![("Authorization", "Bearer sk".into())]),
            (Kind::Gemini, c("wss://h/g", "m", "AIza-_.~"), "wss://h/g?key=AIza-_.~", vec![]),
            (Kind::Gemini, c("wss://h/g?alt=x", "m", "k+=&é"), "wss://h/g?alt=x&key=k%2B%3D%26%C3%A9", vec![]),
        ];
        for (kind, cfg, url, headers) in cases {
            assert_eq!(target(kind, &cfg), (url.to_string(), headers), "{kind:?} {cfg:?}");
        }
    }

    #[test]
    fn openai_turn_detection_and_noise_reduction() {
        let input = |t: Turns| {
            let c = Cfg { turns: t, ..cfg() };
            let m = Session::new(Kind::OpenAi, Codec::Pcmu)
                .setup(&c, &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: false, tools: &[], language: "" });
            parse(&m[0])["session"]["audio"]["input"].clone()
        };
        assert_eq!(
            input(Turns::parse("", "", "", None, None, "near_field").unwrap()),
            json!({"format": {"type": "audio/pcmu"}, "turn_detection": {"type": "semantic_vad", "eagerness": "low"}, "noise_reduction": {"type": "near_field"}})
        );
        assert_eq!(Turns::parse("", "", "", None, None, "near_field").unwrap(), Turns::default());
        assert_eq!(
            input(Turns::parse("semantic_vad", "HIGH", "", None, None, "far_field").unwrap()),
            json!({"format": {"type": "audio/pcmu"}, "turn_detection": {"type": "semantic_vad", "eagerness": "high"}, "noise_reduction": {"type": "far_field"}})
        );
        assert_eq!(
            input(Turns::parse("server_vad", "", "", None, None, "").unwrap()),
            json!({
                "format": {"type": "audio/pcmu"},
                "turn_detection": {"type": "server_vad", "threshold": 0.6, "silence_duration_ms": 700, "prefix_padding_ms": 300},
                "noise_reduction": null,
            }),
            "server_vad defaults; noise reduction off is null"
        );
        assert_eq!(
            input(Turns::parse("server_vad", "low", "0.75", Some(900), Some(200), "off").unwrap())["turn_detection"],
            json!({"type": "server_vad", "threshold": 0.75, "silence_duration_ms": 900, "prefix_padding_ms": 200})
        );
        for (vad, eag, th, sil, pre, nr, err) in [
            ("vad", "", "", None, None, "", "openai_vad"),
            ("", "slow", "", None, None, "", "openai_vad_eagerness"),
            ("server_vad", "", "1.5", None, None, "", "openai_vad_threshold"),
            ("server_vad", "", "x", None, None, "", "openai_vad_threshold"),
            ("server_vad", "", "", Some(50), None, "", "openai_vad_silence_ms"),
            ("server_vad", "", "", None, Some(6000), "", "openai_vad_prefix_ms"),
            ("", "", "", None, None, "studio", "openai_noise_reduction"),
        ] {
            let e = Turns::parse(vad, eag, th, sil, pre, nr).unwrap_err();
            assert!(e.contains(err), "{e}");
        }
    }

    #[test]
    fn openai_session_update_is_exact() {
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        let m = s.setup(&cfg(), &Setup { prompt: "P", voice: "alloy", first_message: "", end_call_tool: false, tools: &[], language: "" });
        assert_eq!(m.len(), 1, "no greeting: wait for the caller");
        assert_eq!(
            parse(&m[0]),
            json!({"type": "session.update", "session": {
                "type": "realtime", "model": "m1", "instructions": "P", "output_modalities": ["audio"],
                "audio": {
                    "input": {
                        "format": {"type": "audio/pcmu"},
                        "turn_detection": {"type": "semantic_vad", "eagerness": "low"},
                        "noise_reduction": {"type": "near_field"},
                    },
                    "output": {"format": {"type": "audio/pcmu"}, "voice": "alloy"},
                },
            }})
        );
        let m = s.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "Hi \"there\"", end_call_tool: true, tools: &[], language: "" });
        let u = parse(&m[0]);
        assert_eq!(
            u["session"]["tools"],
            json!([{"type": "function", "name": "end_call", "description": END_CALL_HELP, "parameters": {"type": "object", "properties": {}}}])
        );
        assert_eq!(u["session"]["tool_choice"], "auto");
        assert_eq!(
            parse(&m[1]),
            json!({"type": "conversation.item.create", "item": {"type": "message", "role": "system", "content": [{"type": "input_text", "text": "Hi \"there\""}]}})
        );
        assert_eq!(parse(&m[2]), json!({"type": "response.create"}));
        assert!(!m.iter().any(|x| parse(x)["item"]["role"] == "user"), "the greeting is never a user turn: {m:?}");
    }

    #[test]
    fn gemini_setup_is_exact() {
        let mut s = Session::new(Kind::Gemini, Codec::Pcma);
        let mut c = cfg();
        c.model = "models/gemini-x".into();
        let m = s.setup(&c, &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: true, tools: &[], language: "" });
        assert_eq!(
            parse(&m[0]),
            json!({"setup": {
                "model": "models/gemini-x",
                "generationConfig": {"responseModalities": ["AUDIO"], "speechConfig": {"voiceConfig": {"prebuiltVoiceConfig": {"voiceName": "v0"}}}},
                "systemInstruction": {"parts": [{"text": "P"}]},
                "realtimeInputConfig": {"automaticActivityDetection": {
                    "startOfSpeechSensitivity": "START_SENSITIVITY_LOW",
                    "endOfSpeechSensitivity": "END_SENSITIVITY_LOW",
                    "prefixPaddingMs": 300,
                    "silenceDurationMs": 700,
                }},
                "tools": [{"functionDeclarations": [{"name": "end_call", "description": END_CALL_HELP}]}],
            }})
        );
        c.turns.gemini = GeminiVad::parse("high", "HIGH", Some(100), Some(1500)).unwrap();
        let m = Session::new(Kind::Gemini, Codec::Pcma)
            .setup(&c, &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: false, tools: &[], language: "" });
        assert_eq!(
            parse(&m[0])["setup"]["realtimeInputConfig"],
            json!({"automaticActivityDetection": {
                "startOfSpeechSensitivity": "START_SENSITIVITY_HIGH",
                "endOfSpeechSensitivity": "END_SENSITIVITY_HIGH",
                "prefixPaddingMs": 100,
                "silenceDurationMs": 1500,
            }})
        );
        assert_eq!(GeminiVad::parse("", "", None, None).unwrap(), GeminiVad::default());
        for (st, en, pre, sil, err) in [
            ("medium", "", None, None, "gemini_vad_start_sensitivity"),
            ("", "x", None, None, "gemini_vad_end_sensitivity"),
            ("", "", Some(6000), None, "gemini_vad_prefix_ms"),
            ("", "", None, Some(50), "gemini_vad_silence_ms"),
        ] {
            let e = GeminiVad::parse(st, en, pre, sil).unwrap_err();
            assert!(e.contains(err), "{e}");
        }
        assert_eq!(feed(&mut s, r#"{"setupComplete":{}}"#), [Action::Ready], "no greeting configured");
    }

    #[test]
    fn gemini_greets_once_after_setup_complete() {
        let mut s = Session::new(Kind::Gemini, Codec::Pcmu);
        s.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "Hello", end_call_tool: false, tools: &[], language: "" });
        let out = feed(&mut s, r#"{"setupComplete":{}}"#);
        let Some(Action::Send(m)) = out.get(1) else { panic!("{out:?}") };
        assert_eq!(parse(m), json!({"clientContent": {"turns": [{"role": "user", "parts": [{"text": "Hello"}]}], "turnComplete": true}}));
        assert_eq!(feed(&mut s, r#"{"setupComplete":{}}"#), [Action::Ready], "the greeting is sent once");
    }

    #[test]
    fn caller_audio_messages() {
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        assert_eq!(s.audio(&[]), None, "an empty payload sends nothing");
        assert_eq!(parse(&s.audio(&[0xFF, 0x00, 0x7F]).unwrap()), json!({"type": "input_audio_buffer.append", "audio": "/wB/"}));
        let mut a = Session::new(Kind::OpenAi, Codec::Pcma);
        let up = parse(&a.audio(&[0xD5, 0x55, 0xAA, 0x2A]).unwrap());
        let want: Vec<u8> = [0xD5u8, 0x55, 0xAA, 0x2A].iter().map(|&b| audio::ulaw_encode(audio::alaw_decode(b))).collect();
        assert_eq!(base64_decode(up["audio"].as_str().unwrap()).unwrap(), want);
        let mut g = Session::new(Kind::Gemini, Codec::Pcmu);
        assert_eq!(g.audio(&[0xFF; 160]), None, "Gemini waits for setupComplete");
        feed(&mut g, r#"{"setupComplete":{}}"#);
        assert_eq!(g.audio(&[]), None);
        let m = parse(&g.audio(&[0xFF; 160]).unwrap());
        assert_eq!(m["realtimeInput"]["audio"]["mimeType"], "audio/pcm;rate=16000");
        let pcm = audio::pcm16_from_le(&base64_decode(m["realtimeInput"]["audio"]["data"].as_str().unwrap()).unwrap());
        assert!(pcm.iter().all(|&v| v == 0), "µ-law silence stays silent");
    }

    #[test]
    fn truncate_messages() {
        let s = Session::new(Kind::OpenAi, Codec::Pcmu);
        assert_eq!(
            parse(&s.truncate("item_1", 0).unwrap()),
            json!({"type": "conversation.item.truncate", "item_id": "item_1", "content_index": 0, "audio_end_ms": 0})
        );
        assert_eq!(Session::new(Kind::Gemini, Codec::Pcmu).truncate("x", 5), None);
    }

    #[test]
    fn openai_events() {
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        // (event, actions)
        let cases: Vec<(&str, Vec<Action>)> = vec![
            (r#"{"type":"response.audio.delta","delta":"/38="}"#, vec![Action::Play(vec![0, 0], None)]),
            (r#"{"type":"response.output_audio.delta","item_id":"i","delta":"AIA="}"#, vec![Action::Play(vec![-32124, 32124], Some("i".into()))]),
            (r#"{"type":"response.output_audio.delta","delta":"!!"}"#, vec![]),
            (r#"{"type":"response.output_audio.delta"}"#, vec![]),
            (r#"{"type":"input_audio_buffer.speech_started"}"#, vec![Action::Interrupt]),
            (r#"{"type":"response.output_item.done","item":{"type":"message","name":"end_call","call_id":"m"}}"#, vec![]),
            (r#"{"type":"response.function_call_arguments.done","call_id":"x"}"#, vec![]),
            (
                r#"{"type":"error","error":{"type":"invalid_request_error","code":"bad_thing","message":"nope"}}"#,
                vec![Action::Log("openai error: bad_thing nope".into())],
            ),
            (r#"{"type":"error","error":{"type":"server_error","message":"oops"}}"#, vec![Action::Log("openai error: server_error oops".into())]),
            (r#"{"type":"error","error":{"code":"item_truncate_invalid_item_id","message":"gone"}}"#, vec![]),
            (r#"{"type":"session.created"}"#, vec![]),
            (r#"{"no_type":1}"#, vec![]),
            (r"[1,2]", vec![]),
            ("not json", vec![Action::Log("not JSON: not json".into())]),
        ];
        for (msg, want) in cases {
            assert_eq!(feed(&mut s, msg), want, "{msg}");
        }
        let long = "x".repeat(500);
        assert!(matches!(&feed(&mut s, &long)[..], [Action::Log(l)] if l.len() == "not JSON: ".len() + 120), "logs are cut at 120 bytes");
    }

    #[test]
    fn function_calls_answer_and_hang_up_once() {
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        let out = feed(&mut s, r#"{"type":"response.function_call_arguments.done","name":"lookup","call_id":"c9"}"#);
        let [Action::Send(m), Action::Log(l)] = &out[..] else { panic!("{out:?}") };
        assert_eq!(
            parse(m),
            json!({"type": "conversation.item.create", "item": {"type": "function_call_output", "call_id": "c9", "output": "{\"result\":\"unknown function\"}"}})
        );
        assert_eq!(l, "model called unknown function \"lookup\"");
        assert!(
            feed(&mut s, r#"{"type":"response.function_call_arguments.done","name":"lookup","call_id":"c9"}"#).is_empty(),
            "the same call id is answered once"
        );
        let mut g = Session::new(Kind::Gemini, Codec::Pcmu);
        let out = feed(&mut g, r#"{"toolCall":{"functionCalls":[{"id":"a","name":"end_call"},{"id":"b","name":"other"},{"id":"a","name":"end_call"}]}}"#);
        assert_eq!(out.len(), 4, "{out:?}");
        let Action::Send(m) = &out[0] else { panic!("{out:?}") };
        assert_eq!(
            parse(m),
            json!({"toolResponse": {"functionResponses": [{"id": "a", "name": "end_call", "response": {"result": "the call will end after your last words"}}]}})
        );
        assert_eq!(out[1], Action::Hangup);
        assert!(matches!(&out[2], Action::Send(m) if parse(m)["toolResponse"]["functionResponses"][0]["response"]["result"] == "unknown function"));
        assert!(matches!(&out[3], Action::Log(_)));
    }

    fn company_tools() -> Vec<Tool> {
        tools::parse(
            r#"[{"name":"find_order","description":"Find an order","parameters":{"type":"object","properties":{"n":{"type":"string"}}}},{"name":"ping"}]"#,
        )
        .unwrap()
    }

    #[test]
    fn setup_declares_company_tools() {
        let t = company_tools();
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        let m = s.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: true, tools: &t, language: "" });
        let u = parse(&m[0]);
        assert_eq!(
            u["session"]["tools"],
            json!([
                {"type": "function", "name": "end_call", "description": END_CALL_HELP, "parameters": {"type": "object", "properties": {}}},
                {"type": "function", "name": "find_order", "description": "Find an order", "parameters": {"type": "object", "properties": {"n": {"type": "string"}}}},
                {"type": "function", "name": "ping", "description": "", "parameters": {"type": "object", "properties": {}}},
            ])
        );
        assert_eq!(u["session"]["tool_choice"], "auto");
        // Without end_call the company's tools are still offered.
        let m = s.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: false, tools: &t, language: "" });
        assert_eq!(parse(&m[0])["session"]["tools"].as_array().map(Vec::len), Some(2));

        let mut g = Session::new(Kind::Gemini, Codec::Pcmu);
        let m = g.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: true, tools: &t, language: "" });
        assert_eq!(
            parse(&m[0])["setup"]["tools"],
            json!([{"functionDeclarations": [
                {"name": "end_call", "description": END_CALL_HELP},
                {"name": "find_order", "description": "Find an order", "parameters": {"type": "object", "properties": {"n": {"type": "string"}}}},
                {"name": "ping", "description": "", "parameters": {"type": "object", "properties": {}}},
            ]}])
        );
    }

    #[test]
    fn a_declared_tool_call_becomes_a_request() {
        let t = company_tools();
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        s.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: true, tools: &t, language: "" });
        let want = Action::Tool(tools::Request { id: "c1".into(), name: "find_order".into(), arguments: json!({"n": "A-1"}) });
        assert_eq!(
            feed(&mut s, r#"{"type":"response.function_call_arguments.done","name":"find_order","call_id":"c1","arguments":"{\"n\":\"A-1\"}"}"#),
            [want]
        );
        assert_eq!(
            feed(&mut s, r#"{"type":"response.output_item.done","item":{"type":"function_call","name":"find_order","call_id":"c1","arguments":"{}"}}"#),
            [],
            "the same call id is answered once"
        );
        // From the item when it comes first; unparsable arguments are {}.
        assert_eq!(
            feed(&mut s, r#"{"type":"response.output_item.done","item":{"type":"function_call","name":"ping","call_id":"c2","arguments":"{oops"}}"#),
            [Action::Tool(tools::Request { id: "c2".into(), name: "ping".into(), arguments: json!({}) })]
        );
        // Undeclared stays unknown; end_call still hangs up.
        assert!(matches!(
            &feed(&mut s, r#"{"type":"response.function_call_arguments.done","name":"other","call_id":"c3"}"#)[..],
            [Action::Send(_), Action::Log(_)]
        ));
        assert!(matches!(
            &feed(&mut s, r#"{"type":"response.function_call_arguments.done","name":"end_call","call_id":"c4"}"#)[..],
            [Action::Send(_), Action::Hangup]
        ));

        let mut g = Session::new(Kind::Gemini, Codec::Pcmu);
        g.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "", end_call_tool: true, tools: &t, language: "" });
        assert_eq!(
            feed(&mut g, r#"{"toolCall":{"functionCalls":[{"id":"f1","name":"find_order","args":{"n":"B-2"}},{"id":"f2","name":"ping"}]}}"#),
            [
                Action::Tool(tools::Request { id: "f1".into(), name: "find_order".into(), arguments: json!({"n": "B-2"}) }),
                Action::Tool(tools::Request { id: "f2".into(), name: "ping".into(), arguments: json!({}) }),
            ]
        );
        // Not declared on this call: unknown.
        let mut bare = Session::new(Kind::Gemini, Codec::Pcmu);
        assert!(matches!(&feed(&mut bare, r#"{"toolCall":{"functionCalls":[{"id":"f1","name":"find_order"}]}}"#)[..], [Action::Send(_), Action::Log(_)]));
    }

    #[test]
    fn openai_waits_for_the_running_response() {
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        // The function call arrives inside a response that is still open.
        assert_eq!(feed(&mut s, r#"{"type":"response.created"}"#), []);
        let m = s.tool_output("c1", "t", Ok(&json!(1)));
        assert_eq!(m.len(), 1, "the result only: a response is running");
        let m = s.tool_output("c2", "t", Ok(&json!(2)));
        assert_eq!(m.len(), 1);
        assert_eq!(feed(&mut s, r#"{"type":"response.done"}"#), [Action::Send(json!({"type": "response.create"}).to_string())], "one, for both results");
        // That response is now running: the next result waits for it too.
        assert_eq!(s.tool_output("c3", "t", Ok(&json!(3))).len(), 1);
        assert_eq!(feed(&mut s, r#"{"type":"response.done"}"#).len(), 1);
        assert_eq!(feed(&mut s, r#"{"type":"response.done"}"#), [], "nothing pending");
        assert_eq!(s.tool_output("c4", "t", Ok(&json!(4))).len(), 2, "idle: at once");
        // The greeting's response.create counts as running.
        let mut g = Session::new(Kind::OpenAi, Codec::Pcmu);
        g.setup(&cfg(), &Setup { prompt: "P", voice: "", first_message: "Hi", end_call_tool: true, tools: &[], language: "" });
        assert_eq!(g.tool_output("c1", "t", Err(())).len(), 1);
    }

    #[test]
    fn tool_results_go_back_to_the_model() {
        let mut s = Session::new(Kind::OpenAi, Codec::Pcmu);
        let m = s.tool_output("c1", "find_order", Ok(&json!({"status": "shipped"})));
        assert_eq!(m.len(), 2);
        assert_eq!(
            parse(&m[0]),
            json!({"type": "conversation.item.create", "item": {"type": "function_call_output", "call_id": "c1", "output": "{\"result\":{\"status\":\"shipped\"}}"}})
        );
        assert_eq!(parse(&m[1]), json!({"type": "response.create"}));
        assert_eq!(feed(&mut s, r#"{"type":"response.done"}"#), []);
        let m = s.tool_output("c2", "find_order", Err(()));
        assert_eq!(
            parse(&m[0]),
            json!({"type": "conversation.item.create", "item": {"type": "function_call_output", "call_id": "c2", "output": "{\"error\":\"the tool is unavailable\"}"}})
        );
        assert_eq!(parse(&m[1]), json!({"type": "response.create"}));

        let mut g = Session::new(Kind::Gemini, Codec::Pcmu);
        let m = g.tool_output("f1", "find_order", Ok(&json!([1, 2])));
        assert_eq!(m.len(), 1);
        assert_eq!(parse(&m[0]), json!({"toolResponse": {"functionResponses": [{"id": "f1", "name": "find_order", "response": {"result": [1, 2]}}]}}));
        let m = g.tool_output("f2", "ping", Err(()));
        assert_eq!(
            parse(&m[0]),
            json!({"toolResponse": {"functionResponses": [{"id": "f2", "name": "ping", "response": {"error": "the tool is unavailable"}}]}})
        );
    }

    #[test]
    fn gemini_events() {
        let mut s = Session::new(Kind::Gemini, Codec::Pcmu);
        let part =
            |mime: &str, data: &str| format!(r#"{{"serverContent":{{"modelTurn":{{"parts":[{{"inlineData":{{"mimeType":"{mime}","data":"{data}"}}}}]}}}}}}"#);
        let silence = base64(&audio::pcm16_to_le(&[0i16; 240]));
        assert!(feed(&mut s, &part("audio/mpeg", &silence)).is_empty(), "only PCM is played");
        assert!(feed(&mut s, &part("audio/pcm;rate=24000", "!!")).is_empty(), "bad base64 is skipped");
        assert!(feed(&mut s, r#"{"serverContent":{"modelTurn":{"parts":[{"text":"hi"}]}}}"#).is_empty(), "text parts are ignored");
        // No rate: 24 kHz. 16 kHz audio gets its own resampler.
        for mime in ["audio/pcm", "audio/pcm; rate=16000", "audio/pcm;rate=24000"] {
            let out = feed(&mut s, &part(mime, &silence));
            assert!(matches!(&out[..], [Action::Play(p, None)] if p.iter().all(|&v| v == 0)), "{mime}: {out:?}");
        }
        assert_eq!(feed(&mut s, r#"{"serverContent":{"interrupted":false,"turnComplete":true}}"#), []);
        assert_eq!(feed(&mut s, r#"{"goAway":{"timeLeft":"10s"}}"#), [Action::Log(r#"gemini goAway: {"timeLeft":"10s"}"#.into())]);
        assert_eq!(feed(&mut s, r#"{"error":{"code":400}}"#), [Action::Log(r#"gemini error: {"code":400}"#.into())]);
        assert_eq!(feed(&mut s, "{}"), []);
    }

    fn el_cfg() -> Cfg {
        Cfg { url: "https://api.example.io/".into(), model: "agent_7 x".into(), key: "xi-secret".into(), voice: String::new(), turns: Turns::default() }
    }

    fn el_setup<'a>(voice: &'a str, first: &'a str, tools: &'a [Tool], language: &'a str) -> Setup<'a> {
        Setup { prompt: "Be brief.", voice, first_message: first, end_call_tool: true, tools, language }
    }

    /// An `ElevenLabs` session after the metadata with these formats.
    fn el_ready(input: &str, output: &str, codec: Codec) -> Session {
        let mut s = Session::new(Kind::ElevenLabs, codec);
        s.setup(&el_cfg(), &el_setup("", "", &[], ""));
        let meta = format!(
            r#"{{"type":"conversation_initiation_metadata","conversation_initiation_metadata_event":{{"conversation_id":"c","agent_output_audio_format":"{output}","user_input_audio_format":"{input}"}}}}"#
        );
        assert_eq!(feed(&mut s, &meta), [Action::Ready]);
        s
    }

    #[test]
    fn session_hook_body_and_answer() {
        assert_eq!(session_body(Kind::ElevenLabs, "", "c1@h", "t:42"), r#"{"agent":"","call":"c1@h","context":"t:42","provider":"elevenlabs"}"#);
        assert_eq!(session_body(Kind::ElevenLabs, "agent_7", "a\"b", ""), r#"{"agent":"agent_7","call":"a\"b","context":"","provider":"elevenlabs"}"#);
        assert_eq!(session_body(Kind::OpenAi, "", "c", "t:1"), r#"{"agent":"","call":"c","context":"t:1","provider":"openai"}"#);
        assert_eq!(session_body(Kind::Gemini, "", "c", ""), r#"{"agent":"","call":"c","context":"","provider":"gemini"}"#);
        let ok = br#"{"signed_url":"wss://api.elevenlabs.io/v1/convai/conversation?agent_id=a&conversation_signature=S"}"#;
        assert!(session_answer(Kind::ElevenLabs, 200, ok).unwrap().ends_with("conversation_signature=S"));
        assert_eq!(session_answer(Kind::ElevenLabs, 200, br#"{"signed_url":"ws://127.0.0.1:9/x"}"#).unwrap(), "ws://127.0.0.1:9/x");
        assert_eq!(session_answer(Kind::OpenAi, 200, br#"{"token":"ek_abc123"}"#).unwrap(), "ek_abc123");
        assert_eq!(session_answer(Kind::Gemini, 200, br#"{"token":"auth_tokens/x+y=","expires":1}"#).unwrap(), "auth_tokens/x+y=");
        assert_eq!(session_answer(Kind::OpenAi, 200, &format!(r#"{{"token":"{}"}}"#, "a".repeat(MAX_TOKEN)).into_bytes()).unwrap().len(), MAX_TOKEN);
        let bad_token = "HTTP 200, token is empty, too long or not printable ASCII";
        let long = format!(r#"{{"token":"{}"}}"#, "a".repeat(MAX_TOKEN + 1)).into_bytes();
        let cases: &[(Kind, u16, &[u8], &str)] = &[
            (Kind::ElevenLabs, 500, br#"{"signed_url":"wss://h/x"}"#, "HTTP 500"),
            (Kind::ElevenLabs, 404, b"secret detail", "HTTP 404"),
            (Kind::ElevenLabs, 200, b"oops", "HTTP 200, not JSON"),
            (Kind::ElevenLabs, 200, b"{}", "HTTP 200, no signed_url"),
            (Kind::ElevenLabs, 200, br#"{"signed_url":42}"#, "HTTP 200, no signed_url"),
            (Kind::ElevenLabs, 200, br#"{"token":"ek_x"}"#, "HTTP 200, no signed_url"),
            (Kind::ElevenLabs, 200, br#"{"signed_url":"https://h/x?sig=S"}"#, "HTTP 200, signed_url is not a ws:// or wss:// URL"),
            (Kind::ElevenLabs, 200, br#"{"signed_url":""}"#, "HTTP 200, signed_url is not a ws:// or wss:// URL"),
            (Kind::OpenAi, 401, br#"{"token":"ek_secret"}"#, "HTTP 401"),
            (Kind::OpenAi, 200, b"ek_secret", "HTTP 200, not JSON"),
            (Kind::OpenAi, 200, b"{}", "HTTP 200, no token"),
            (Kind::OpenAi, 200, br#"{"signed_url":"wss://h/x"}"#, "HTTP 200, no token"),
            (Kind::Gemini, 200, br#"{"token":7}"#, "HTTP 200, no token"),
            (Kind::OpenAi, 200, br#"{"token":""}"#, bad_token),
            (Kind::OpenAi, 200, br#"{"token":"ek_secret\r\nX-Evil: 1"}"#, bad_token),
            (Kind::Gemini, 200, br#"{"token":"auth tokens/secret"}"#, bad_token),
            (Kind::Gemini, 200, br#"{"token":"auth_tokens/secret\u00e9"}"#, bad_token),
            (Kind::OpenAi, 200, &long, bad_token),
        ];
        for &(kind, status, body, want) in cases {
            let e = session_answer(kind, status, body).unwrap_err();
            assert_eq!(e, want, "{kind:?} {status} {}", String::from_utf8_lossy(body));
            assert!(!e.contains("sig=S") && !e.contains("secret"), "never the body: {e}");
        }
    }

    #[test]
    fn token_targets() {
        let c = Cfg {
            url: "wss://api.openai.com/v1/realtime".into(),
            model: "gpt-realtime-2.1-mini".into(),
            key: "sk-configured".into(),
            voice: "marin".into(),
            turns: Turns::default(),
        };
        let g = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContentConstrained";
        assert_eq!(
            token_target(Kind::OpenAi, &c, g, "ek_abc"),
            ("wss://api.openai.com/v1/realtime?model=gpt-realtime-2.1-mini".to_string(), vec![("Authorization", "Bearer ek_abc".to_string())]),
            "the same URL as with a key, the token as the bearer"
        );
        let gc = Cfg {
            url: "wss://h/BidiGenerateContent".into(),
            model: "gem".into(),
            key: "AIza-configured".into(),
            voice: String::new(),
            turns: Turns::default(),
        };
        let (url, headers) = token_target(Kind::Gemini, &gc, g, "auth_tokens/a+b/c=");
        assert_eq!(url, format!("{g}?access_token=auth_tokens%2Fa%2Bb%2Fc%3D"));
        assert!(headers.is_empty() && !url.contains("key=") && !url.contains("AIza"), "never the configured key");
        assert_eq!(token_target(Kind::Gemini, &gc, "wss://h/c?alt=1", "t").0, "wss://h/c?alt=1&access_token=t");
    }

    #[test]
    fn elevenlabs_signed_url_request_and_answer() {
        let (u, req) = signed_url_request(&el_cfg()).unwrap();
        assert_eq!((u.host.as_str(), u.port, u.tls), ("api.example.io", 443, true));
        assert_eq!(
            req,
            "GET /v1/convai/conversation/get-signed-url?agent_id=agent_7%20x HTTP/1.1\r\nHost: api.example.io\r\nUser-Agent: ferrosip\r\n\
             Accept: application/json\r\nxi-api-key: xi-secret\r\nConnection: close\r\n\r\n"
        );
        let mut c = el_cfg();
        c.url = "http://127.0.0.1:8099/eu".into();
        assert!(signed_url_request(&c).unwrap().1.starts_with("GET /eu/v1/convai/conversation/get-signed-url?agent_id="));
        c.url = "wss://x".into();
        assert!(signed_url_request(&c).is_err());

        let ok = br#"{"signed_url":"wss://api.example.io/v1/convai/conversation?agent_id=a&conversation_signature=SIG"}"#;
        assert_eq!(signed_url_answer(200, ok).unwrap(), "wss://api.example.io/v1/convai/conversation?agent_id=a&conversation_signature=SIG");
        // (status, body, error)
        let cases: &[(u16, &[u8], &str)] = &[
            (401, br#"{"detail":{"status":"invalid_api_key","message":"Invalid API key"}}"#, "HTTP 401 (invalid_api_key)"),
            (404, b"not json", "HTTP 404"),
            (500, br#"{"detail":{"status":"a b"}}"#, "HTTP 500"),
            (200, b"{}", "no signed_url in the answer"),
            (200, br#"{"signed_url":"https://h/x"}"#, "signed_url is not a ws:// or wss:// URL"),
            (200, b"oops", "no signed_url in the answer"),
        ];
        for &(status, body, want) in cases {
            assert_eq!(signed_url_answer(status, body), Err(want.to_string()), "{status}");
        }
        assert_eq!(target(Kind::ElevenLabs, &Cfg { url: "wss://signed?x=1".into(), ..el_cfg() }), ("wss://signed?x=1".to_string(), vec![]));
    }

    #[test]
    fn elevenlabs_initiation() {
        // Nothing but the prompt: the rest is the agent's own.
        let mut s = Session::new(Kind::ElevenLabs, Codec::Pcmu);
        let m = s.setup(&el_cfg(), &el_setup("", "Hi", &[], ""));
        assert_eq!(m.len(), 1, "the greeting waits for the metadata");
        assert_eq!(
            parse(&m[0]),
            json!({"type": "conversation_initiation_client_data", "conversation_config_override": {"agent": {"prompt": {"prompt": "Be brief."}}}})
        );
        // Voice, language and the tools that carry ids.
        let t = tools::parse(r#"[{"name":"find_order","id":"tool_A1"},{"name":"no_id"},{"name":"book","id":"tool-B2"}]"#).unwrap();
        let m = s.setup(&el_cfg(), &el_setup("voice123", "", &t, "uk"));
        assert_eq!(
            parse(&m[0]),
            json!({"type": "conversation_initiation_client_data", "conversation_config_override": {
                "agent": {"prompt": {"prompt": "Be brief.", "tool_ids": ["tool_A1", "tool-B2"]}, "language": "uk"},
                "tts": {"voice_id": "voice123"},
            }})
        );
        let t = tools::parse(r#"[{"name":"no_id"}]"#).unwrap();
        let m = s.setup(&el_cfg(), &el_setup("", "", &t, ""));
        assert!(parse(&m[0]).pointer("/conversation_config_override/agent/prompt/tool_ids").is_none(), "no ids: no tool_ids");
        // The language is used by ElevenLabs only.
        let mut g = Session::new(Kind::Gemini, Codec::Pcmu);
        assert!(!g.setup(&cfg(), &el_setup("", "", &[], "uk"))[0].contains("uk"));
        let mut o = Session::new(Kind::OpenAi, Codec::Pcmu);
        assert!(!o.setup(&cfg(), &el_setup("", "", &[], "uk"))[0].contains("\"uk\""));
    }

    #[test]
    fn elevenlabs_greets_after_the_metadata() {
        let mut s = Session::new(Kind::ElevenLabs, Codec::Pcmu);
        s.setup(&el_cfg(), &el_setup("", "Greet the caller.", &[], ""));
        assert_eq!(s.audio(&[0xFF; 160]), None, "no audio before the metadata");
        let meta = r#"{"type":"conversation_initiation_metadata","conversation_initiation_metadata_event":{"agent_output_audio_format":"ulaw_8000","user_input_audio_format":"ulaw_8000"}}"#;
        let out = feed(&mut s, meta);
        assert_eq!(out, [Action::Ready, Action::Send(json!({"type": "user_message", "text": "Greet the caller."}).to_string())]);
        assert_eq!(feed(&mut s, meta), [], "once");
        // No greeting configured: the agent waits.
        let mut w = Session::new(Kind::ElevenLabs, Codec::Pcmu);
        w.setup(&el_cfg(), &el_setup("", "", &[], ""));
        assert_eq!(feed(&mut w, meta), [Action::Ready]);
        // No formats in the metadata: the API default, 16 kHz PCM.
        let mut d = Session::new(Kind::ElevenLabs, Codec::Pcmu);
        assert_eq!(feed(&mut d, r#"{"type":"conversation_initiation_metadata","conversation_initiation_metadata_event":{}}"#), [Action::Ready]);
        assert_eq!((d.input, d.output), (Some(Format::Pcm(16000)), Some(Format::Pcm(16000))));
    }

    #[test]
    fn elevenlabs_formats() {
        let cases: &[(&str, Option<Format>)] = &[
            ("ulaw_8000", Some(Format::Ulaw)),
            ("pcm_8000", Some(Format::Pcm(8000))),
            ("pcm_16000", Some(Format::Pcm(16000))),
            ("pcm_22050", Some(Format::Pcm(22050))),
            ("pcm_24000", Some(Format::Pcm(24000))),
            ("pcm_44100", Some(Format::Pcm(44100))),
            ("pcm_48000", Some(Format::Pcm(48000))),
            ("pcm_12345", None),
            ("ulaw_16000", None),
            ("mp3_44100_128", None),
            ("", None),
        ];
        for &(f, want) in cases {
            assert_eq!(Format::parse(f), want, "{f}");
        }
        let mut s = Session::new(Kind::ElevenLabs, Codec::Pcmu);
        let out = feed(
            &mut s,
            r#"{"type":"conversation_initiation_metadata","conversation_initiation_metadata_event":{"agent_output_audio_format":"mp3_44100_128","user_input_audio_format":"ulaw_8000"}}"#,
        );
        assert!(matches!(&out[..], [Action::End(m)] if m.contains("unsupported audio format") && m.contains("mp3_44100_128")), "{out:?}");
        assert_eq!(s.audio(&[0xFF; 160]), None, "not ready");
    }

    #[test]
    fn elevenlabs_ulaw_audio_both_ways() {
        let mut s = el_ready("ulaw_8000", "ulaw_8000", Codec::Pcmu);
        assert_eq!(parse(&s.audio(&[0xFF, 0x00, 0x7F]).unwrap()), json!({"user_audio_chunk": "/wB/"}), "µ-law passes through");
        assert_eq!(s.audio(&[]), None);
        let mut a = el_ready("ulaw_8000", "ulaw_8000", Codec::Pcma);
        let up = parse(&a.audio(&[0xD5, 0x55]).unwrap());
        let want: Vec<u8> = [0xD5u8, 0x55].iter().map(|&b| audio::ulaw_encode(audio::alaw_decode(b))).collect();
        assert_eq!(base64_decode(up["user_audio_chunk"].as_str().unwrap()).unwrap(), want, "A-law goes up as µ-law");
        assert_eq!(feed(&mut s, r#"{"type":"audio","audio_event":{"audio_base_64":"AIA=","event_id":3}}"#), [Action::Play(vec![-32124, 32124], None)]);
        assert_eq!(feed(&mut s, r#"{"type":"audio","audio_event":{"audio_base_64":"!!","event_id":4}}"#), []);
    }

    #[test]
    fn elevenlabs_pcm_audio_both_ways() {
        let mut s = el_ready("pcm_16000", "pcm_16000", Codec::Pcmu);
        let m = parse(&s.audio(&[0xFF; 160]).unwrap());
        let pcm = audio::pcm16_from_le(&base64_decode(m["user_audio_chunk"].as_str().unwrap()).unwrap());
        assert!((280..=320).contains(&pcm.len()), "8 kHz to 16 kHz: {}", pcm.len());
        assert!(pcm.iter().all(|&v| v == 0), "silence stays silent");
        let chunk = base64(&audio::pcm16_to_le(&[1000i16; 320]));
        let out = feed(&mut s, &format!(r#"{{"type":"audio","audio_event":{{"audio_base_64":"{chunk}","event_id":1}}}}"#));
        assert!(matches!(&out[..], [Action::Play(p, None)] if (120..=160).contains(&p.len())), "16 kHz to 8 kHz: {out:?}");
        // 8 kHz PCM: no resampling.
        let mut e = el_ready("pcm_8000", "pcm_8000", Codec::Pcma);
        let m = parse(&e.audio(&[0xD5; 4]).unwrap());
        assert_eq!(audio::pcm16_from_le(&base64_decode(m["user_audio_chunk"].as_str().unwrap()).unwrap()), vec![audio::alaw_decode(0xD5); 4]);
        let chunk = base64(&audio::pcm16_to_le(&[7, -7]));
        assert_eq!(feed(&mut e, &format!(r#"{{"type":"audio","audio_event":{{"audio_base_64":"{chunk}","event_id":1}}}}"#)), [Action::Play(vec![7, -7], None)]);
    }

    #[test]
    fn elevenlabs_interruption_ping_and_ignored_events() {
        let mut s = el_ready("ulaw_8000", "ulaw_8000", Codec::Pcmu);
        let audio = |id: u64| format!(r#"{{"type":"audio","audio_event":{{"audio_base_64":"/w==","event_id":{id}}}}}"#);
        assert_eq!(feed(&mut s, &audio(5)).len(), 1);
        assert_eq!(feed(&mut s, r#"{"type":"interruption","interruption_event":{"event_id":6}}"#), [Action::Interrupt]);
        assert_eq!(feed(&mut s, &audio(6)), [], "late audio of the interrupted answer is dropped");
        assert_eq!(feed(&mut s, &audio(7)).len(), 1, "the next answer plays");
        assert_eq!(feed(&mut s, r#"{"type":"interruption","interruption_event":{"event_id":2}}"#), [Action::Interrupt]);
        assert_eq!(feed(&mut s, &audio(7)).len(), 1, "the mark never moves back");
        assert_eq!(
            feed(&mut s, r#"{"type":"ping","ping_event":{"event_id":42,"ping_ms":120}}"#),
            [Action::Send(json!({"type": "pong", "event_id": 42}).to_string())]
        );
        assert_eq!(feed(&mut s, r#"{"type":"ping","ping_event":{}}"#), []);
        for m in [
            r#"{"type":"agent_response","agent_response_event":{"agent_response":"secret words"}}"#,
            r#"{"type":"user_transcript","user_transcription_event":{"user_transcript":"my card number"}}"#,
            r#"{"type":"vad_score","vad_score_event":{"vad_score":0.9}}"#,
            r#"{"type":"agent_tool_response","agent_tool_response":{"tool_name":"transfer_to_number","is_error":false}}"#,
            r#"{"type":"agent_tool_response","agent_tool_response":{"tool_name":"end_call","is_error":true}}"#,
            r#"{"type":"something_new"}"#,
        ] {
            assert_eq!(feed(&mut s, m), [], "{m}");
        }
        assert_eq!(
            feed(
                &mut s,
                r#"{"type":"agent_tool_response","agent_tool_response":{"tool_name":"end_call","tool_call_id":"t","is_error":false,"status":"success"}}"#
            ),
            [Action::Hangup]
        );
        assert_eq!(
            feed(&mut s, r#"{"type":"client_error","error_event":{"code":1008,"error_name":"policy_violation","message":"x"}}"#),
            [Action::End("elevenlabs error 1008 policy_violation".into())]
        );
        assert_eq!(feed(&mut s, r#"{"type":"client_error"}"#), [Action::End("elevenlabs error 0".into())]);
    }

    #[test]
    fn elevenlabs_tool_calls() {
        let t = tools::parse(r#"[{"name":"find_order","id":"tool_A1"},{"name":"note"}]"#).unwrap();
        let mut s = Session::new(Kind::ElevenLabs, Codec::Pcmu);
        s.setup(&el_cfg(), &el_setup("", "", &t, ""));
        let call = |name: &str, id: &str, expects: bool| {
            format!(
                r#"{{"type":"client_tool_call","client_tool_call":{{"tool_name":"{name}","tool_call_id":"{id}","parameters":{{"n":"A-1"}},"event_id":9,"expects_response":{expects}}}}}"#
            )
        };
        assert_eq!(
            feed(&mut s, &call("find_order", "k1", true)),
            [Action::Tool(tools::Request { id: "k1".into(), name: "find_order".into(), arguments: json!({"n": "A-1"}) })]
        );
        assert_eq!(feed(&mut s, &call("find_order", "k1", true)), [], "each call id once");
        let m = s.tool_output("k1", "find_order", Ok(&json!({"status": "shipped"})));
        assert_eq!(m.len(), 1);
        assert_eq!(parse(&m[0]), json!({"type": "client_tool_result", "tool_call_id": "k1", "result": "{\"status\":\"shipped\"}", "is_error": false}));
        let m = s.tool_output("k2", "find_order", Err(()));
        assert_eq!(
            parse(&m[0]),
            json!({"type": "client_tool_result", "tool_call_id": "k2", "result": "{\"error\":\"the tool is unavailable\"}", "is_error": true})
        );
        // expects_response false: it still runs, but nothing goes back.
        assert_eq!(feed(&mut s, &call("note", "k3", false)).len(), 1);
        assert_eq!(s.tool_output("k3", "note", Ok(&json!(1))), Vec::<String>::new());
        assert_eq!(s.tool_output("k3", "note", Ok(&json!(1))).len(), 1, "only once");
        // Undeclared: an error result; end_call as a client tool hangs up.
        let out = feed(&mut s, &call("other", "k4", true));
        let [Action::Send(m), Action::Log(_)] = &out[..] else { panic!("{out:?}") };
        assert_eq!(parse(m), json!({"type": "client_tool_result", "tool_call_id": "k4", "result": "unknown function", "is_error": true}));
        assert!(matches!(&feed(&mut s, &call("other", "k5", false))[..], [Action::Log(_)]), "no reply wanted");
        let out = feed(&mut s, &call("end_call", "k6", true));
        let [Action::Send(m), Action::Hangup] = &out[..] else { panic!("{out:?}") };
        assert_eq!(parse(m)["is_error"], false);
        assert_eq!(s.truncate("x", 5), None);
    }

    #[test]
    fn base64_decoder_cases() {
        let cases: &[(&str, Option<&[u8]>)] = &[
            ("", Some(b"")),
            ("TQ==", Some(b"M")),
            ("TWE", Some(b"Ma")),
            ("TWFu", Some(b"Man")),
            ("TW Fu\r\n", Some(b"Man")),
            ("-_-_", Some(&[0xfb, 0xff, 0xbf])),
            ("+/+/", Some(&[0xfb, 0xff, 0xbf])),
            ("TW.u", None),
            ("TWFu!", None),
            ("TQ= =", Some(b"M")),
            ("TQ=x", None),
            ("T=Q=", None),
            ("TQ===", None),
        ];
        for &(input, want) in cases {
            assert_eq!(base64_decode(input).as_deref(), want, "base64_decode({input:?})");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base64_decode(&base64(&all)).unwrap(), all);
    }
}
