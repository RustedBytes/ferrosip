//! `ai` — answer SIP calls with a realtime voice AI: `OpenAI` Realtime,
//! Gemini Live or an `ElevenLabs` agent, with the system prompt taken from the call (a header).
//!
//! ```text
//! loadmodule "ai"
//! modparam("ai", "media_ip", "203.0.113.10")      # address for RTP in SDP
//! # keys: OPENAI_API_KEY / GEMINI_API_KEY / ELEVENLABS_API_KEY from the environment, or:
//! # modparam("ai", "openai_key_file", "/run/secrets/openai")
//!
//! request_route {
//!     if (ai_dialog()) exit;                     # ACK/BYE/CANCEL… of AI calls
//!     if (is_method("INVITE") && $rU == "ai") {
//!         ai_answer("openai", "$hdr(X-AI-Prompt)");
//!         exit;
//!     }
//!     …
//! }
//! ```
//!
//! ferrosip is the far end of the call: it answers the INVITE (G.711
//! PCMU/PCMA, 20 ms), runs the RTP itself, and bridges the audio to the
//! provider's WebSocket. The model can end the call (an `end_call`
//! function); either side's hang-up ends both. The SIP dialog runs on the
//! shared UA engine (`sip-ua`, see `ua.rs`). See README.md.

mod audio;
mod call;
mod provider;
mod rtp;
mod sdp;
mod tools;
mod ua;
mod wsc;

use call::{Call, Ev, Hold, Phase, St};
use provider::Kind;
use sip_core::module::DynStr;
use sip_core::schema::{ParamSpec, Ty, UINT, Unit, p};
use sip_core::sig::{FnSig, Param};
use sip_core::sync::lock;
use sip_core::{Arg, Ctx, Module, Outbound, Registry};
use sip_parser::{HdrFlags, HdrKind, Method};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

pub struct Config {
    pub openai: provider::Cfg,
    pub gemini: provider::Cfg,
    /// `url`: the API base; `model`: the agent id.
    pub elevenlabs: provider::Cfg,
    pub media_ip: Option<IpAddr>,
    pub port_min: u16,
    pub port_max: u16,
    pub max_calls: usize,
    pub max_duration: Duration,
    /// A held call (`hold`) not released within this long ends.
    pub hold_timeout: Duration,
    pub rtp_timeout: Duration,
    pub connect_timeout: Duration,
    pub first_message: String,
    pub default_prompt: String,
    pub prompt_max: usize,
    pub end_call_tool: bool,
    pub rtp_latch: bool,
    pub tls: Arc<rustls::ClientConfig>,
    /// Where calls to the company's tools go (None: `tools_url` unset).
    pub tools: Option<Arc<tools::Callback>>,
    /// The session hook: where each call's credential comes from instead
    /// of a configured key (None: neither `session_url` nor
    /// `elevenlabs_session_url` is set). Signed like tool calls; its
    /// timeout is `connect_timeout`.
    pub session: Option<Arc<tools::Callback>>,
    /// The hook serves every provider (`session_url`), not only
    /// `ElevenLabs` (`elevenlabs_session_url`).
    pub session_all: bool,
    /// Gemini with a token from the session hook: the endpoint that takes
    /// ephemeral tokens (`?access_token=` is appended).
    pub gemini_token_url: String,
}

impl Config {
    pub fn provider(&self, kind: Kind) -> &provider::Cfg {
        match kind {
            Kind::OpenAi => &self.openai,
            Kind::Gemini => &self.gemini,
            Kind::ElevenLabs => &self.elevenlabs,
        }
    }

    /// The session hook, if it serves this provider.
    pub fn session_hook(&self, kind: Kind) -> Option<&Arc<tools::Callback>> {
        self.session.as_ref().filter(|_| self.session_all || kind == Kind::ElevenLabs)
    }

    /// The provider has what it needs to open a session (a key; for
    /// `ElevenLabs` an agent too, from the call or `elevenlabs_agent`), or
    /// else the session hook serves it and decides both.
    pub fn configured(&self, kind: Kind, call_agent: bool) -> bool {
        if self.session_hook(kind).is_some() {
            return true;
        }
        let p = self.provider(kind);
        !p.key.is_empty() && (kind != Kind::ElevenLabs || call_agent || !p.model.is_empty())
    }
}

pub struct Inner {
    pub cfg: Config,
    pub net: OnceLock<Arc<dyn Outbound>>,
    /// The SIP side of every AI call (`sip-ua`), set when workers start.
    ua: OnceLock<ua::Ua>,
    calls: Mutex<HashMap<String, Arc<Call>>>,
    /// Calls not yet over (Done ones linger in `calls` for a while).
    pub active: AtomicUsize,
    pub total: AtomicU64,
    pub failed: AtomicU64,
    /// Round-robin RTP port slot (wraps).
    next_slot: AtomicUsize,
    any: AtomicBool,
    recent: Recent,
}

impl Inner {
    /// Run a command on the UA engine.
    pub fn ua_command(&self, cmd: sip_ua::UaCommand) -> Result<(), sip_ua::CommandError> {
        match self.ua.get() {
            Some(u) => u.command(cmd),
            None => Err(sip_ua::CommandError::InvalidState("ai: not started")),
        }
    }

    pub fn remember(&self, summary: serde_json::Value) {
        self.recent.push(summary);
    }
}

/// Summaries of the last finished calls (`ai.recent`, the web UI).
struct Recent {
    cap: usize,
    calls: Mutex<VecDeque<serde_json::Value>>,
}

impl Recent {
    fn new(cap: usize) -> Self {
        Recent { cap, calls: Mutex::new(VecDeque::with_capacity(cap)) }
    }

    fn push(&self, v: serde_json::Value) {
        let mut r = lock(&self.calls);
        if r.len() >= self.cap {
            r.pop_front();
        }
        r.push_back(v);
    }

    /// Newest first.
    fn list(&self) -> Vec<serde_json::Value> {
        lock(&self.calls).iter().rev().cloned().collect()
    }
}

#[derive(Default)]
struct Params(HashMap<String, String>);

#[derive(Default)]
pub struct Ai {
    params: Mutex<Params>,
    inner: OnceLock<Arc<Inner>>,
}

const PARAMS: &[&str] = &[
    "openai_url",
    "openai_vad",
    "openai_vad_eagerness",
    "openai_vad_threshold",
    "openai_vad_silence_ms",
    "openai_vad_prefix_ms",
    "openai_noise_reduction",
    "openai_model",
    "openai_voice",
    "openai_key",
    "openai_key_file",
    "gemini_url",
    "gemini_model",
    "gemini_voice",
    "gemini_key",
    "gemini_key_file",
    "gemini_vad_start_sensitivity",
    "gemini_vad_end_sensitivity",
    "gemini_vad_prefix_ms",
    "gemini_vad_silence_ms",
    "elevenlabs_url",
    "elevenlabs_agent",
    "elevenlabs_key",
    "elevenlabs_key_file",
    "elevenlabs_session_url",
    "session_url",
    "gemini_token_url",
    "media_ip",
    "rtp_port_min",
    "rtp_port_max",
    "max_calls",
    "max_duration",
    "hold_timeout",
    "rtp_timeout",
    "connect_timeout",
    "first_message",
    "default_prompt",
    "prompt_max",
    "end_call_tool",
    "rtp_latch",
    "tls_ca_file",
    "tools_url",
    "tools_secret",
    "tools_secret_file",
    "tools_timeout",
];

impl Module for Ai {
    fn functions(&self) -> Option<Vec<FnSig>> {
        use sip_core::sig::{
            ArgTy::{Bool, Enum, Str},
            Ret, arg, ctx, opt, sig,
        };
        const ANSWER: &[Param] = &[
            arg("provider", Enum(&["openai", "gemini", "elevenlabs"])),
            arg("prompt", Str),
            opt("voice", Str),
            opt("tools", Str),
            opt("context", Str),
            opt("language", Str),
            opt("agent", Str),
            opt("hold", Bool),
        ];
        Some(vec![
            sig(
                "ai_answer",
                "answer",
                ANSWER,
                Ret::Action,
                "Answer the INVITE with a voice AI agent (prompt: instructions; \"b64:…\" for base64; tools: JSON functions answered by tools_url; language: e.g. \"uk\", and agent: an agent id, ElevenLabs only; hold: answer, prepare the greeting and wait for ai.release)",
            )
            .allowed(ctx::REQUEST),
            sig("ai_dialog", "dialog", &[], Ret::Bool, "Handle a request within a call the AI answered (true: handled, it's replied)").allowed(ctx::REQUEST),
        ])
    }

    fn params(&self) -> Option<Vec<ParamSpec>> {
        Some(vec![
            p("openai_key", Ty::Str, "$OPENAI_API_KEY", "OpenAI API key (prefer openai_key_file)"),
            p("openai_key_file", Ty::Str, "", "File with the OpenAI API key"),
            p("openai_model", Ty::Str, "gpt-realtime", "Realtime model"),
            p("openai_voice", Ty::Str, "marin", "Default voice"),
            p("openai_url", Ty::Str, "wss://api.openai.com/v1/realtime", "Endpoint"),
            p(
                "openai_vad",
                Ty::Enum(&[("semantic_vad", "semantic_vad"), ("server_vad", "server_vad")]),
                "semantic_vad",
                "OpenAI turn detection: semantic_vad (the model judges the end of a turn) or server_vad (silence)",
            ),
            p(
                "openai_vad_eagerness",
                Ty::Enum(&[("low", "low"), ("medium", "medium"), ("high", "high"), ("auto", "auto")]),
                "low",
                "semantic_vad: how soon the model takes its turn (low: lets the caller finish)",
            ),
            p("openai_vad_threshold", Ty::Str, "0.6", "server_vad: speech threshold, 0.0..1.0 (higher: less sensitive to noise)"),
            p("openai_vad_silence_ms", Ty::Duration(Unit::Ms), "700", "server_vad: silence that ends the caller's turn (100..10000 ms)"),
            p("openai_vad_prefix_ms", Ty::Duration(Unit::Ms), "300", "server_vad: audio kept before detected speech (at most 5000 ms)"),
            p(
                "openai_noise_reduction",
                Ty::Enum(&[("near_field", "near_field"), ("far_field", "far_field"), ("off", ""), ("", "")]),
                "near_field",
                "OpenAI input noise reduction: near_field (phones, headsets), far_field or off",
            ),
            p("gemini_key", Ty::Str, "$GEMINI_API_KEY", "Gemini API key (prefer gemini_key_file)"),
            p("gemini_key_file", Ty::Str, "", "File with the Gemini API key"),
            p("gemini_model", Ty::Str, "gemini-2.5-flash-native-audio-preview-09-2025", "Live model"),
            p("gemini_voice", Ty::Str, "Puck", "Default voice"),
            p(
                "gemini_vad_start_sensitivity",
                Ty::Enum(&[("low", "low"), ("high", "high")]),
                "low",
                "Gemini activity detection: how readily speech starts a turn (low: noise and breaths don't)",
            ),
            p(
                "gemini_vad_end_sensitivity",
                Ty::Enum(&[("low", "low"), ("high", "high")]),
                "low",
                "Gemini activity detection: how readily a pause ends the turn (low: the caller may pause)",
            ),
            p("gemini_vad_prefix_ms", Ty::Duration(Unit::Ms), "300", "Gemini activity detection: audio kept before detected speech (at most 5000 ms)"),
            p("gemini_vad_silence_ms", Ty::Duration(Unit::Ms), "700", "Gemini activity detection: silence that ends the caller's turn (100..10000 ms)"),
            p("gemini_url", Ty::Str, "wss://generativelanguage.googleapis.com/…/BidiGenerateContent", "Endpoint"),
            p("gemini_token_url", Ty::Str, "wss://generativelanguage.googleapis.com/…/BidiGenerateContentConstrained", "Endpoint for a token from session_url"),
            p("elevenlabs_key", Ty::Str, "$ELEVENLABS_API_KEY", "ElevenLabs API key (prefer elevenlabs_key_file)"),
            p("elevenlabs_key_file", Ty::Str, "", "File with the ElevenLabs API key"),
            p("elevenlabs_agent", Ty::Str, "$ELEVENLABS_AGENT_ID", "ElevenLabs agent id"),
            p("elevenlabs_url", Ty::Str, "https://api.elevenlabs.io", "ElevenLabs API base (signed URLs come from here)"),
            p(
                "elevenlabs_session_url",
                Ty::Str,
                "",
                "http(s) URL that hands out each ElevenLabs conversation's signed URL, signed with tools_secret (ElevenLabs only; session_url serves every provider)",
            ),
            p(
                "session_url",
                Ty::Str,
                "",
                "http(s) URL that hands out each call's credential for every provider (an OpenAI or Gemini token, an ElevenLabs signed URL), signed with tools_secret; the keys are then unused (empty: off)",
            ),
            p("media_ip", Ty::Str, "", "IP in the SDP answer (default: the SIP address)"),
            p("rtp_port_min", Ty::Int { min: 1024, max: 65534 }, "30000", "Lowest RTP port"),
            p("rtp_port_max", Ty::Int { min: 1024, max: 65535 }, "30999", "Highest RTP port"),
            p("max_calls", UINT, "100", "Concurrent AI calls (beyond: 486)"),
            p("max_duration", Ty::Duration(Unit::Sec), "30m", "Longest call (a held call: from its release)"),
            p("hold_timeout", Ty::Duration(Unit::Sec), "120s", "A held call (ai.answer's hold) not released by ai.release within this long ends"),
            p("rtp_timeout", Ty::Duration(Unit::Sec), "30s", "Hang up after this long without RTP from the caller"),
            p("connect_timeout", Ty::Duration(Unit::Ms), "5s", "Time to open the provider session"),
            p(
                "first_message",
                Ty::Str,
                "(Service note, not the caller's words: the call has just connected. Greet the caller once, briefly; never greet again.)",
                "One-time instruction so the AI speaks first (OpenAI: a system item; Gemini, ElevenLabs: a user turn; empty: the AI waits)",
            ),
            p("default_prompt", Ty::Str, "", "Prompt when the call gives none"),
            p("prompt_max", UINT, "16384", "Longest prompt (bytes)"),
            p("end_call_tool", Ty::Bool, "true", "Offer the model an end_call function"),
            p("rtp_latch", Ty::Bool, "true", "Send RTP where the caller's comes from"),
            p("tls_ca_file", Ty::Str, "", "PEM CAs for wss:// and https:// (default: Mozilla roots)"),
            p("tools_url", Ty::Str, "", "http(s) URL that answers the company's tool calls (empty: tools off)"),
            p("tools_secret", Ty::Str, "$FERROSIP_AI_TOOLS_SECRET", "HMAC key for tool requests (prefer tools_secret_file)"),
            p("tools_secret_file", Ty::Str, "", "File with the tools HMAC key"),
            p("tools_timeout", Ty::Duration(Unit::Ms), "8s", "Time for one tool request (at most 30s)"),
        ])
    }

    fn name(&self) -> &'static str {
        "ai"
    }

    fn set_param(&self, name: &str, v: &Arg) -> Result<(), String> {
        if !PARAMS.contains(&name) {
            return Err(format!("ai: unknown parameter {name:?}"));
        }
        let s = match v {
            Arg::Int(_) => v.int()?.to_string(),
            _ => v.str()?.to_string(),
        };
        lock(&self.params).0.insert(name.to_string(), s);
        Ok(())
    }

    fn register(self: Arc<Self>, reg: &mut Registry) -> Result<(), String> {
        let cfg = config(&lock(&self.params).0)?;
        let inner = Arc::new(Inner {
            next_slot: AtomicUsize::new(0),
            cfg,
            net: OnceLock::new(),
            ua: OnceLock::new(),
            calls: Mutex::new(HashMap::new()),
            active: AtomicUsize::new(0),
            total: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            any: AtomicBool::new(false),
            recent: Recent::new(100),
        });
        let _ = self.inner.set(inner.clone());

        let i = inner.clone();
        reg.export(
            "ai",
            "ai_answer",
            |a: &[Arg]| {
                let (provider, prompt, rest) = match a {
                    [p, q, rest @ ..] if rest.len() <= 6 => (p, q, rest),
                    _ => return Err("ai_answer(provider, prompt [, voice [, tools [, context [, language [, agent [, hold]]]]]])".into()),
                };
                let rest = rest.iter().map(Arg::dyn_str).collect::<Result<Vec<_>, _>>()?;
                Ok((provider.dyn_str()?, prompt.dyn_str()?, rest))
            },
            move |ctx: &mut Ctx<'_, '_>, (p, prompt, rest): &(DynStr, DynStr, Vec<DynStr>)| {
                let p = p.eval(ctx).into_owned();
                let prompt = prompt.eval(ctx).into_owned();
                let mut opt = rest.iter().map(|v| v.eval(ctx).into_owned());
                let mut next = || opt.next().unwrap_or_default();
                let (voice, tools, context, language, agent, hold) = (next(), next(), next(), next(), next(), next());
                let hold = truthy(&hold);
                answer(&i, ctx, &p, &prompt, &Extra { voice: &voice, tools: &tools, context: &context, language: &language, agent: &agent, hold })
            },
        );
        let i = inner.clone();
        reg.export("ai", "ai_dialog", |a: &[Arg]| sip_core::want_args(a, 0), move |ctx: &mut Ctx<'_, '_>, (): &()| in_dialog(&i, ctx));
        let i = inner.clone();
        reg.rpc.add("ai.list", "Calls answered by the AI module", move |_| {
            let calls = lock(&i.calls);
            Ok(serde_json::json!(calls.values().filter(|c| c.lock().phase != Phase::Done).map(|c| c.json()).collect::<Vec<_>>()))
        });
        let i = inner.clone();
        reg.rpc.add("ai.recent", "The last 100 finished AI calls, newest first, with why each ended", move |_| Ok(serde_json::json!(i.recent.list())));
        let i = inner.clone();
        reg.rpc.add(
            "ai.release",
            "ai.release <call_id> (or {\"call_id\"}): a held call (hold) plays its prepared greeting and starts the conversation",
            move |p| {
                let id = release_call_id(p);
                if id.is_empty() {
                    return Err("ai.release: call_id is required".into());
                }
                Ok(release(&i, id))
            },
        );
        let i = inner.clone();
        sip_core::stats::gauge("ai", "active_calls", move || i64::try_from(i.active.load(Ordering::Relaxed)).unwrap_or(i64::MAX));
        let i = inner.clone();
        sip_core::stats::gauge("ai", "calls", move || i64::try_from(i.total.load(Ordering::Relaxed)).unwrap_or(i64::MAX));
        // Every series from the start (at 0), so dashboards show zeros, not gaps.
        for kind in [Kind::OpenAi, Kind::Gemini, Kind::ElevenLabs] {
            call::connect_hist(kind);
            for o in call::OUTCOMES {
                call::call_hist(kind, o);
            }
        }
        let i = inner;
        sip_core::stats::gauge("ai", "failed_calls", move || i64::try_from(i.failed.load(Ordering::Relaxed)).unwrap_or(i64::MAX));
        Ok(())
    }

    fn spawn(self: Arc<Self>, net: Arc<dyn Outbound>) -> Result<(), String> {
        let Some(inner) = self.inner.get().cloned() else { return Ok(()) };
        let _ = inner.ua.set(ua::Ua::new(net.clone()));
        if let Some(u) = inner.ua.get() {
            let weak = Arc::downgrade(&inner);
            u.start_dns(move |id, res| {
                if let Some(i) = weak.upgrade()
                    && let Some(u) = i.ua.get()
                {
                    u.resolved(id, res);
                }
            })?;
        }
        let _ = inner.net.set(net);
        // The UA engine's timers (retransmissions, ACK wait, transaction ends).
        let i = inner.clone();
        std::thread::Builder::new()
            .name("ai-ua".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(10));
                    if let Some(u) = i.ua.get() {
                        u.tick();
                    }
                }
            })
            .map_err(|e| format!("cannot start the ai-ua thread: {e}"))?;
        // Forget finished calls once their retransmissions are over.
        std::thread::Builder::new()
            .name("ai-reaper".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let mut calls = lock(&inner.calls);
                    calls.retain(|_, c| c.lock().ended.is_none_or(|t| t.elapsed() < Duration::from_secs(32)));
                    inner.any.store(!calls.is_empty(), Ordering::Relaxed);
                }
            })
            .map_err(|e| format!("cannot start the ai-reaper thread: {e}"))?;
        Ok(())
    }

    /// A reply to a request of ours (the BYE that ends a call): the engine
    /// must see it, or it resends the BYE for 32 s. Our Call-ID and only
    /// our Via (a reply with a second Via is one `tm` relays).
    fn on_reply(&self, ctx: &mut Ctx<'_, '_>) -> bool {
        let Some(i) = self.inner.get() else { return false };
        if !i.any.load(Ordering::Relaxed) || ctx.msg.parse_headers(HdrFlags::VIA | HdrFlags::VIA2 | HdrFlags::CALLID).is_err() {
            return false;
        }
        if ctx.msg.via2.is_some() || !ctx.msg.get(HdrKind::CallId).is_some_and(|c| lock(&i.calls).contains_key(&text(c.body))) {
            return false;
        }
        let Some(u) = i.ua.get() else { return false };
        u.input(ctx.msg.buf, ctx.src, None);
        true
    }

    fn shutdown(&self) {
        let Some(inner) = self.inner.get() else { return };
        for c in lock(&inner.calls).values() {
            c.stopping.store(true, Ordering::Relaxed);
            c.send(Ev::Stop);
        }
        // Give the calls a moment to send their BYEs.
        let start = Instant::now();
        while inner.active.load(Ordering::Relaxed) > 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn config(p: &HashMap<String, String>) -> Result<Config, String> {
    let get = |k: &str| p.get(k).cloned();
    let num = |k: &str, d: u64| -> Result<u64, String> { get(k).map_or(Ok(d), |v| v.trim().parse().map_err(|_| format!("ai: {k} must be a number"))) };
    let key = |name: &str, env: &str| -> Result<String, String> {
        if let Some(path) = get(&format!("{name}_key_file")) {
            return std::fs::read_to_string(&path).map(|s| s.trim().to_string()).map_err(|e| format!("ai: {name}_key_file {path}: {e}"));
        }
        Ok(get(&format!("{name}_key")).or_else(|| std::env::var(env).ok()).unwrap_or_default().trim().to_string())
    };
    let openai = provider::Cfg {
        url: get("openai_url").unwrap_or_else(|| "wss://api.openai.com/v1/realtime".into()),
        model: get("openai_model").unwrap_or_else(|| "gpt-realtime".into()),
        voice: get("openai_voice").unwrap_or_else(|| "marin".into()),
        key: key("openai", "OPENAI_API_KEY")?,
        turns: provider::Turns::parse(
            &get("openai_vad").unwrap_or_default(),
            &get("openai_vad_eagerness").unwrap_or_default(),
            &get("openai_vad_threshold").unwrap_or_default(),
            get("openai_vad_silence_ms").map(|_| num("openai_vad_silence_ms", 0)).transpose()?,
            get("openai_vad_prefix_ms").map(|_| num("openai_vad_prefix_ms", 0)).transpose()?,
            &get("openai_noise_reduction").unwrap_or_else(|| "near_field".into()),
        )?,
    };
    let opt_num = |k: &str| get(k).map(|_| num(k, 0)).transpose();
    let gemini_vad = provider::GeminiVad::parse(
        &get("gemini_vad_start_sensitivity").unwrap_or_default(),
        &get("gemini_vad_end_sensitivity").unwrap_or_default(),
        opt_num("gemini_vad_prefix_ms")?,
        opt_num("gemini_vad_silence_ms")?,
    )?;
    let gemini = provider::Cfg {
        url: get("gemini_url")
            .unwrap_or_else(|| "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent".into()),
        model: get("gemini_model").unwrap_or_else(|| "gemini-2.5-flash-native-audio-preview-09-2025".into()),
        voice: get("gemini_voice").unwrap_or_else(|| "Puck".into()),
        key: key("gemini", "GEMINI_API_KEY")?,
        turns: provider::Turns { gemini: gemini_vad, ..provider::Turns::default() },
    };
    let elevenlabs = provider::Cfg {
        url: get("elevenlabs_url").map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).unwrap_or_else(|| "https://api.elevenlabs.io".into()),
        model: get("elevenlabs_agent").or_else(|| std::env::var("ELEVENLABS_AGENT_ID").ok()).unwrap_or_default().trim().to_string(),
        voice: String::new(),
        key: key("elevenlabs", "ELEVENLABS_API_KEY")?,
        turns: provider::Turns::default(),
    };
    let gemini_token_url = get("gemini_token_url").map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).unwrap_or_else(|| {
        "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContentConstrained".into()
    });
    for c in [&openai.url, &gemini.url, &gemini_token_url] {
        wsc::parse_url(c).map_err(|e| format!("ai: {e}"))?;
    }
    wsc::parse_http_url(&elevenlabs.url).map_err(|e| format!("ai: elevenlabs_url {e}"))?;
    let media_ip = get("media_ip").map(|s| s.trim().parse::<IpAddr>().map_err(|_| format!("ai: media_ip {s:?} is not an IP address"))).transpose()?;
    let (port_min, port_max) = (num("rtp_port_min", 30000)?, num("rtp_port_max", 30999)?);
    let (port_min, port_max) = match (u16::try_from(port_min), u16::try_from(port_max)) {
        (Ok(lo @ 1024..=65534), Ok(hi)) if hi >= lo => (lo, hi),
        _ => return Err("ai: rtp_port_min..rtp_port_max must be a range within 1024..65535".into()),
    };
    // The HMAC key for everything ferrosip asks of the system behind it:
    // tool calls and the session hook. Read only when one is used.
    let secret = |what: &str| -> Result<Vec<u8>, String> {
        let secret = match get("tools_secret_file") {
            Some(path) => std::fs::read_to_string(&path).map_err(|e| format!("ai: tools_secret_file {path}: {e}"))?,
            None => get("tools_secret").or_else(|| std::env::var("FERROSIP_AI_TOOLS_SECRET").ok()).unwrap_or_default(),
        };
        let secret = secret.trim().as_bytes().to_vec();
        if secret.is_empty() {
            return Err(format!("ai: {what} needs tools_secret, tools_secret_file or FERROSIP_AI_TOOLS_SECRET (requests are signed)"));
        }
        Ok(secret)
    };
    let connect_timeout = Duration::from_millis(num("connect_timeout", 5000)?.max(100));
    // session_url serves every provider; elevenlabs_session_url (0.4.8)
    // only ElevenLabs. Both set must agree: one hook answers for both.
    let hook_param = |k: &str| get(k).map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
    let hook = |u: &str, name: &str| -> Result<_, String> { Ok((wsc::parse_http_url(u).map_err(|e| format!("ai: {name} {e}"))?, secret(name)?)) };
    let (session, session_all) = match (hook_param("session_url"), hook_param("elevenlabs_session_url")) {
        (Some(all), Some(el)) if all != el => {
            return Err("ai: session_url and elevenlabs_session_url differ (session_url serves ElevenLabs too: drop elevenlabs_session_url)".into());
        }
        (Some(u), _) => (Some(hook(&u, "session_url")?), true),
        (None, Some(u)) => (Some(hook(&u, "elevenlabs_session_url")?), false),
        (None, None) => (None, false),
    };
    let tools = match get("tools_url").map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) {
        None => None,
        Some(u) => {
            let url = wsc::parse_http_url(&u).map_err(|e| format!("ai: tools_url {e}"))?;
            let secret = secret("tools_url")?;
            let ms = num("tools_timeout", u64::try_from(tools::DEFAULT_TIMEOUT.as_millis()).unwrap_or(8000))?;
            let timeout = Duration::from_millis(ms.max(100));
            if timeout > tools::MAX_TIMEOUT {
                return Err("ai: tools_timeout must be at most 30s".into());
            }
            Some((url, secret, timeout))
        }
    };
    let tls = wsc::tls_config(get("tls_ca_file").as_deref()).map_err(|e| format!("ai: tls_ca_file {e}"))?;
    let first_message = get("first_message")
        .unwrap_or_else(|| "(Service note, not the caller's words: the call has just connected. Greet the caller once, briefly; never greet again.)".into());
    Ok(Config {
        openai,
        gemini,
        elevenlabs,
        media_ip,
        port_min,
        port_max,
        max_calls: usize::try_from(num("max_calls", 100)?).unwrap_or(usize::MAX),
        max_duration: Duration::from_secs(num("max_duration", 1800)?.max(1)),
        hold_timeout: Duration::from_secs(num("hold_timeout", 120)?.max(1)),
        rtp_timeout: Duration::from_secs(num("rtp_timeout", 30)?.max(1)),
        connect_timeout,
        first_message,
        default_prompt: get("default_prompt")
            .unwrap_or_else(|| "You are a helpful voice assistant answering a phone call. Keep your answers short and conversational.".into()),
        prompt_max: usize::try_from(num("prompt_max", 16384)?).unwrap_or(usize::MAX),
        end_call_tool: num("end_call_tool", 1)? != 0,
        rtp_latch: num("rtp_latch", 1)? != 0,
        tls: tls.clone(),
        tools: tools.map(|(url, secret, timeout)| Arc::new(tools::Callback { url, secret, timeout, tls: tls.clone() })),
        session: session.map(|(url, secret)| Arc::new(tools::Callback { url, secret, timeout: connect_timeout, tls })),
        session_all,
        gemini_token_url,
    })
}

/// `<sip:x@y;lr>` / `"Name" <sip:…>;p` / `sip:x;p` → the URI.
pub fn uri_of(v: &str) -> String {
    // The shared name-addr parser: a '<' or '>' in a quoted display name is text.
    String::from_utf8_lossy(sip_parser::uri::name_addr(v.as_bytes()).0).into_owned()
}

/// A call registered by another worker whose INVITE is still being handed
/// to the engine: wait (microseconds in practice) until it has a leg, or
/// is gone because the engine refused the INVITE.
fn settled(inner: &Inner, c: &Call, callid: &str) -> bool {
    for _ in 0..200 {
        if c.leg.get().is_some() {
            return true;
        }
        if !lock(&inner.calls).contains_key(callid) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    c.leg.get().is_some()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim().to_string()
}

fn has_tag(to: &str) -> bool {
    to_tag(to).is_some()
}

/// The `tag` parameter's value in a To/From header (after the URI's `>`,
/// or anywhere for an addr-spec without brackets).
fn to_tag(h: &str) -> Option<&str> {
    let params = h.rsplit_once('>').map_or(h, |(_, p)| p);
    params.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case("tag").then(|| v.trim())
    })
}

fn warn(why: &str) -> Vec<u8> {
    format!("Warning: 399 ferrosip \"{why}\"\r\n").into_bytes()
}

fn bind_rtp(inner: &Inner, v6: bool) -> Option<UdpSocket> {
    // Even ports from lo (RTP convention): lo + 2·slot <= hi, round robin.
    let (lo, hi) = (inner.cfg.port_min, inner.cfg.port_max);
    let slots = NonZeroUsize::MIN.saturating_add(usize::from(hi.checked_sub(lo)? / 2));
    let ip: IpAddr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
    for _ in 0..slots.get() {
        let slot = inner.next_slot.fetch_add(1, Ordering::Relaxed) % slots;
        let Some(port) = u16::try_from(slot).ok().and_then(|k| k.checked_mul(2)).and_then(|o| lo.checked_add(o)) else { continue };
        if let Ok(s) = UdpSocket::bind(SocketAddr::new(ip, port)) {
            let _ = s.set_nonblocking(true);
            return Some(s);
        }
    }
    None
}

/// The tools a call declared, or none (with a warning) when they can't be
/// used: tools off, a bad list, or a context too long.
fn call_tools(enabled: bool, callid: &str, tools: &str, context: &str) -> Vec<tools::Tool> {
    if tools.trim().is_empty() {
        return Vec::new();
    }
    let why = if !enabled {
        "tools_url is not set".to_string()
    } else if context.len() > tools::MAX_CONTEXT {
        format!("context longer than {} bytes", tools::MAX_CONTEXT)
    } else {
        match tools::parse(tools) {
            Ok(t) => return t,
            Err(e) => e,
        }
    };
    sip_core::elog!("ai: call {callid}: tools ignored ({why}); only end_call is offered");
    Vec::new()
}

/// A language code as `ElevenLabs` takes it (`uk`, `en`, `pt-br`, `zh`):
/// letters, digits and `-`, at most 16 bytes.
fn valid_language(l: &str) -> bool {
    (1..=16).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The agent a call asks for: `ElevenLabs` only, a valid id, or "" (the
/// configured `elevenlabs_agent`; a bad id is logged and falls back to it).
fn call_agent(kind: Kind, callid: &str, agent: &str) -> String {
    let agent = agent.trim();
    if kind != Kind::ElevenLabs || agent.is_empty() {
        return String::new();
    }
    if tools::valid_name(agent) {
        return agent.to_string();
    }
    sip_core::elog!("ai: call {callid}: agent ignored (want 1-64 of A-Z a-z 0-9 _ -); using elevenlabs_agent");
    String::new()
}

/// `ai_answer`'s optional arguments.
struct Extra<'a> {
    voice: &'a str,
    tools: &'a str,
    context: &'a str,
    language: &'a str,
    /// `ElevenLabs`: this call's agent ("" = `elevenlabs_agent`).
    agent: &'a str,
    /// Answer and prepare the greeting, but play nothing (and hear
    /// nothing) until `ai.release`.
    hold: bool,
}

/// A Bool argument as it arrives: `1` from `.fsr` (or a variable's value),
/// or a Kamailio-style yes/no.
fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// `ai.release`'s Call-ID: positional (`["<Call-ID>"]`, as `ferroctl`
/// and most clients send it) or named (`{"call_id": …}`). "" if neither.
fn release_call_id(p: &[serde_json::Value]) -> &str {
    match p.first() {
        Some(serde_json::Value::String(s)) => s.trim(),
        Some(serde_json::Value::Object(o)) => o.get("call_id").and_then(serde_json::Value::as_str).unwrap_or_default().trim(),
        _ => "",
    }
}

/// `ai.release`: a held call starts the conversation (its thread notices
/// within a few ms and plays what the provider has already said).
fn release(inner: &Inner, callid: &str) -> serde_json::Value {
    let refused = |why: &str| serde_json::json!({"released": false, "reason": why});
    let Some(c) = lock(&inner.calls).get(callid).cloned() else { return refused("unknown call") };
    let mut st = c.lock();
    if st.phase == Phase::Done {
        return refused("unknown call");
    }
    match st.hold {
        Hold::Off => refused("not held"),
        Hold::Released(..) => refused("already released"),
        Hold::Held => {
            st.hold = Hold::Released(Instant::now(), SystemTime::now());
            serde_json::json!({"released": true})
        }
    }
}

fn answer(inner: &Arc<Inner>, ctx: &mut Ctx<'_, '_>, provider: &str, prompt: &str, extra: &Extra<'_>) -> i32 {
    let Extra { voice, tools, context, language, agent, hold } = *extra;
    if ctx.msg.method() != Some(Method::Invite) || ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
        return -1;
    }
    let (Some(cid), Some(from), Some(to)) = (ctx.msg.get(HdrKind::CallId), ctx.msg.get(HdrKind::From), ctx.msg.get(HdrKind::To)) else { return -1 };
    let (callid, from_hdr, to_hdr) = (text(cid.body), text(from.body), text(to.body));
    if has_tag(&to_hdr) {
        return -1; // re-INVITE: ai_dialog()'s business
    }
    // A retransmission of an INVITE we're already handling: its
    // transaction in the engine answers it again.
    // (Not in the `if let`: the lock would be held through it, and
    // `settled` takes it too.)
    let known = lock(&inner.calls).get(&callid).cloned();
    if let Some(c) = known {
        if settled(inner, &c, &callid)
            && let Some(u) = inner.ua.get()
        {
            u.input(ctx.msg.buf, ctx.src, None);
        }
        return 1;
    }
    let Some(kind) = Kind::parse(provider) else {
        sip_core::elog!("ai: unknown provider {provider:?} (openai, gemini or elevenlabs)");
        let _ = ctx.reply_with(500, "Server Internal Error", &warn("unknown AI provider"));
        return -1;
    };
    let agent = call_agent(kind, &callid, agent);
    if !inner.cfg.configured(kind, !agent.is_empty()) {
        if kind == Kind::ElevenLabs {
            sip_core::elog!(
                "ai: elevenlabs is not configured (set session_url, or elevenlabs_key or elevenlabs_key_file and elevenlabs_agent, or the environment)"
            );
        } else {
            sip_core::elog!("ai: no API key for {} (set session_url, or {}_key, {}_key_file or the environment)", kind.name(), kind.name(), kind.name());
        }
        let _ = ctx.reply_with(503, "Service Unavailable", &warn("AI provider not configured"));
        return -1;
    }
    if inner.active.load(Ordering::Relaxed) >= inner.cfg.max_calls {
        let _ = ctx.reply_with(486, "Busy Here", &warn("too many AI calls"));
        return -1;
    }
    let mut prompt = match prompt.trim().strip_prefix("b64:") {
        Some(b) => {
            if let Some(p) = provider::base64_decode(b) {
                String::from_utf8_lossy(&p).into_owned()
            } else {
                let _ = ctx.reply_with(400, "Bad Request", &warn("prompt is not valid base64"));
                return -1;
            }
        }
        None => prompt.trim().to_string(),
    };
    if prompt.is_empty() {
        prompt.clone_from(&inner.cfg.default_prompt);
    }
    if prompt.len() > inner.cfg.prompt_max {
        let _ = ctx.reply_with(400, "Bad Request", &warn("prompt too long"));
        return -1;
    }
    let tools = call_tools(inner.cfg.tools.is_some(), &callid, tools, context);
    if inner.cfg.session_hook(kind).is_some() && context.len() > tools::MAX_CONTEXT {
        sip_core::elog!("ai: call {callid}: context longer than {} bytes; the session hook gets \"\"", tools::MAX_CONTEXT);
    }
    let language = language.trim();
    let language = if language.is_empty() || kind != Kind::ElevenLabs {
        ""
    } else if valid_language(language) {
        language
    } else {
        sip_core::elog!("ai: call {callid}: language ignored (want a code such as uk or pt-br)");
        ""
    };
    let body = String::from_utf8_lossy(&ctx.body()).into_owned();
    let offer = match sdp::parse_offer(&body) {
        Ok(o) => o,
        Err(e) => {
            let _ = ctx.reply_with(488, "Not Acceptable Here", &warn(&format!("SDP: {e}")));
            return -1;
        }
    };
    let Some(&codec) = offer.codecs.first() else {
        let _ = ctx.reply_with(488, "Not Acceptable Here", &warn("only PCMU and PCMA are supported"));
        return -1;
    };
    if offer.secure {
        let _ = ctx.reply_with(488, "Not Acceptable Here", &warn("SRTP is not supported"));
        return -1;
    }
    let contact = ctx.msg.get(HdrKind::Contact).map_or_default(|h| uri_of(&text(h.body)));
    if contact.is_empty() {
        let _ = ctx.reply_with(400, "Bad Request", &warn("missing Contact"));
        return -1;
    }
    let Some(ua) = inner.ua.get() else {
        let _ = ctx.reply_with(503, "Service Unavailable", &warn("not started"));
        return -1;
    };
    let adv = ctx.advertise(ctx.src.proto);
    let media_ip = inner.cfg.media_ip.unwrap_or_else(|| adv.ip());
    if media_ip.is_unspecified() {
        sip_core::elog!("ai: set modparam(\"ai\", \"media_ip\", …): the SIP address is a wildcard");
    }
    let Some(sock) = bind_rtp(inner, media_ip.is_ipv6()) else {
        let _ = ctx.reply_with(503, "Service Unavailable", &warn("no free RTP port"));
        return -1;
    };
    let local = SocketAddr::new(media_ip, sock.local_addr().map_or(0, |a| a.port()));
    let (tx, rx) = std::sync::mpsc::channel();
    let call = Arc::new(Call {
        leg: OnceLock::new(),
        kind,
        agent,
        from_hdr,
        to_hdr,
        codec,
        local,
        prompt,
        voice: voice.to_string(),
        language: language.to_string(),
        // Sent with tool calls and to the session hook.
        context: if context.len() <= tools::MAX_CONTEXT { context.to_string() } else { String::new() },
        tools,
        session_id: SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        started: Instant::now(),
        created: SystemTime::now(),
        st: Mutex::new(St {
            phase: Phase::Connecting,
            remote: offer.addr,
            ended: None,
            cancelled: false,
            sdp_version: 1,
            reason: String::new(),
            hold: if hold { Hold::Held } else { Hold::Off },
        }),
        tx: Mutex::new(tx),
        rtp_in: AtomicU64::new(0),
        rtp_out: AtomicU64::new(0),
        stopping: AtomicBool::new(false),
        callid: callid.clone(),
    });
    // Known before the engine sees the INVITE, so a CANCEL or a
    // retransmission handled by another worker finds the call at once.
    {
        let mut calls = lock(&inner.calls);
        if calls.contains_key(&callid) {
            // A retransmission, and another worker was faster.
            return 1;
        }
        calls.insert(callid.clone(), call.clone());
        inner.any.store(true, Ordering::Relaxed);
    }
    // The engine takes the INVITE (and sends 100 Trying); if it refuses
    // it (420, 400…) it has answered it already.
    let Some(leg) = ua.input(ctx.msg.buf, ctx.src, Some(&call)) else {
        lock(&inner.calls).remove(&callid);
        return -1;
    };
    inner.active.fetch_add(1, Ordering::Relaxed);
    inner.total.fetch_add(1, Ordering::Relaxed);
    let (i, c) = (inner.clone(), call.clone());
    let spawned = std::thread::Builder::new().name("ai-call".into()).spawn(move || call::run(i, c, rx, sock));
    if spawned.is_err() {
        inner.active.fetch_sub(1, Ordering::Relaxed);
        lock(&inner.calls).remove(&callid);
        let warning = sip_ua::Header::new("Warning", "399 ferrosip \"cannot start the call\"");
        let r = sip_ua::RejectRequest { leg, code: 503, reason: None, headers: vec![warning] };
        let _ = inner.ua_command(sip_ua::UaCommand::Reject(r));
        return -1;
    }
    sip_core::elog!("ai: call {callid} from {} answered by {} ({} {})", call.from_hdr, kind.name(), codec.name(), offer.addr);
    1
}

/// Requests within (or about) a call we answered: the UA engine handles
/// them (ACK, BYE, CANCEL, re-INVITE, retransmissions, OPTIONS/INFO/UPDATE).
/// -1: not ours.
fn in_dialog(inner: &Inner, ctx: &mut Ctx<'_, '_>) -> i32 {
    if !inner.any.load(Ordering::Relaxed) || ctx.msg.parse_headers(HdrFlags::EOH).is_err() {
        return -1;
    }
    let Some(cid) = ctx.msg.get(HdrKind::CallId) else { return -1 };
    let callid = text(cid.body);
    let Some(c) = lock(&inner.calls).get(&callid).cloned() else { return -1 };
    if !settled(inner, &c, &callid) {
        return 1; // the engine refused its INVITE: nothing to match
    }
    let Some(u) = inner.ua.get() else { return -1 };
    u.input(ctx.msg.buf, ctx.src, None);
    1
}

#[cfg(test)]
mod tests {

    #[test]
    fn to_tag_is_the_exact_parameter_value() {
        assert_eq!(to_tag("<sip:a@b>;tag=abc"), Some("abc"));
        assert_eq!(to_tag("\"A;tag=x\" <sip:a@b;tag=uri>;TAG=abc;x=1"), Some("abc"), "the header's, not the URI's");
        assert_eq!(to_tag("sip:a@b;tag=abc"), Some("abc"), "addr-spec without brackets");
        assert_eq!(to_tag("<sip:a@b>"), None);
        // A longer tag that starts with ours is a different tag.
        assert!(!to_tag("<sip:a@b>;tag=abcdef").is_some_and(|t| t.eq_ignore_ascii_case("abc")));
        assert!(has_tag("<sip:a@b>;tag=1") && !has_tag("<sip:a@b>"));
    }

    use super::*;

    #[test]
    fn recent_ring() {
        let r = Recent::new(3);
        for n in 0..5 {
            r.push(serde_json::json!(n));
        }
        assert_eq!(r.list(), vec![serde_json::json!(4), serde_json::json!(3), serde_json::json!(2)]);
    }

    #[test]
    fn helpers() {
        assert_eq!(uri_of("\"A\" <sip:a@h;lr>;x=1"), "sip:a@h;lr");
        assert_eq!(uri_of("sip:a@h;expires=1"), "sip:a@h");
        assert!(has_tag("<sip:b@h>;TAG=1"));
        let mut p = HashMap::new();
        assert!(config(&p).is_ok());
        p.insert("media_ip".into(), "nope".into());
        assert!(config(&p).is_err());
        p.remove("media_ip");
        p.insert("gemini_url".into(), "https://x".into());
        assert!(config(&p).is_err());
        p.remove("gemini_url");
        p.insert("rtp_port_min".into(), "5000".into());
        p.insert("rtp_port_max".into(), "4000".into());
        assert!(config(&p).is_err());
    }

    #[test]
    fn uri_of_cases() {
        let cases: &[(&str, &str)] = &[
            ("<sip:p1;lr>", "sip:p1;lr"),
            ("  <sip:p1;lr>;x  ", "sip:p1;lr"),
            ("\"A, B\" <sips:b@h:5061;transport=tls>", "sips:b@h:5061;transport=tls"),
            ("sip:a@h", "sip:a@h"),
            ("sip:a@h ; p=1", "sip:a@h"),
            ("<>", ""),
            ("", ""),
            ("> <sip:x", "> <sip:x"),
            // A '<' or '>' inside the quoted display name is text.
            ("\"a<b\" <sip:x@h>", "sip:x@h"),
            ("\"a>b\" <sip:x@h>;p=1", "sip:x@h"),
        ];
        for &(v, want) in cases {
            assert_eq!(uri_of(v), want, "uri_of({v:?})");
        }
    }

    #[test]
    fn to_tags_and_warnings() {
        // `tag` is a header parameter (after `>`): one inside the URI is not.
        for (to, tagged) in
            [("<sip:b@h>", false), ("<sip:b@h>;tag=1", true), ("<sip:b@h>;Tag=x", true), ("<sip:b@h;tag=1>", false), ("<sip:b@h>;xtag=1", false)]
        {
            assert_eq!(has_tag(to), tagged, "{to}");
        }
        assert_eq!(warn("busy"), b"Warning: 399 ferrosip \"busy\"\r\n");
        assert_eq!(text(b"  a b \r\n"), "a b");
    }

    #[test]
    fn tools_config() {
        let cfg = |pairs: &[(&str, &str)]| config(&pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        assert!(cfg(&[]).unwrap().tools.is_none(), "off by default");
        assert!(cfg(&[("tools_url", " ")]).unwrap().tools.is_none());
        let c = cfg(&[("tools_url", "https://hv.example/internal/ai/tools"), ("tools_secret", " s3 ")]).unwrap();
        let t = c.tools.unwrap();
        assert_eq!((t.url.host.as_str(), t.url.port, t.url.tls, t.url.path.as_str()), ("hv.example", 443, true, "/internal/ai/tools"));
        assert_eq!((t.secret.as_slice(), t.timeout), (&b"s3"[..], Duration::from_secs(8)));
        let c = cfg(&[("tools_url", "http://127.0.0.1:8080/t"), ("tools_secret", "s"), ("tools_timeout", "30000")]).unwrap();
        assert_eq!(c.tools.unwrap().timeout, Duration::from_secs(30));
        let c = cfg(&[("tools_url", "http://h/"), ("tools_secret", "s"), ("tools_timeout", "1")]).unwrap();
        assert_eq!(c.tools.unwrap().timeout, Duration::from_millis(100), "lower bound");
        let dir = std::env::temp_dir().join(format!("ferrosip-ai-tools-{}", std::process::id()));
        std::fs::write(&dir, "from-file\n").unwrap();
        let c = cfg(&[("tools_url", "http://h/"), ("tools_secret", "ignored"), ("tools_secret_file", dir.to_str().unwrap())]).unwrap();
        assert_eq!(c.tools.unwrap().secret, b"from-file");
        let _ = std::fs::remove_file(&dir);
        for bad in [
            vec![("tools_url", "ftp://h/"), ("tools_secret", "s")],
            vec![("tools_url", "wss://h/"), ("tools_secret", "s")],
            vec![("tools_url", "http://h/"), ("tools_secret", "s"), ("tools_timeout", "30001")],
            vec![("tools_url", "http://h/"), ("tools_secret", "s"), ("tools_timeout", "x")],
            vec![("tools_url", "http://h/"), ("tools_secret_file", "/nonexistent/secret")],
        ] {
            assert!(cfg(&bad).is_err(), "{bad:?}");
        }
        if std::env::var_os("FERROSIP_AI_TOOLS_SECRET").is_none() {
            assert!(cfg(&[("tools_url", "http://h/")]).is_err(), "unsigned requests are refused");
        }
    }

    #[test]
    fn elevenlabs_session_config() {
        let cfg = |pairs: &[(&str, &str)]| config(&pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        assert!(cfg(&[]).unwrap().session.is_none(), "off by default");
        assert!(cfg(&[("elevenlabs_session_url", " ")]).unwrap().session.is_none());
        let c =
            cfg(&[("elevenlabs_session_url", " https://hv.example/internal/ai/elevenlabs "), ("tools_secret", " s3 "), ("connect_timeout", "3000")]).unwrap();
        assert!(c.tools.is_none(), "the session hook doesn't turn tools on");
        let h = c.session.as_ref().unwrap();
        assert_eq!((h.url.host.as_str(), h.url.port, h.url.tls, h.url.path.as_str()), ("hv.example", 443, true, "/internal/ai/elevenlabs"));
        assert_eq!((h.secret.as_slice(), h.timeout), (&b"s3"[..], Duration::from_secs(3)), "tools_secret, connect_timeout");
        // The hook picks the key and the agent: neither is needed here.
        if std::env::var_os("ELEVENLABS_API_KEY").is_none() {
            assert!(c.elevenlabs.key.is_empty());
        }
        assert!(c.configured(Kind::ElevenLabs, false) && c.configured(Kind::ElevenLabs, true));
        // The 0.4.8 parameter serves ElevenLabs only.
        assert!(!c.session_all && c.session_hook(Kind::ElevenLabs).is_some());
        assert!(c.session_hook(Kind::OpenAi).is_none() && c.session_hook(Kind::Gemini).is_none());
        if std::env::var_os("OPENAI_API_KEY").is_none() && std::env::var_os("GEMINI_API_KEY").is_none() {
            assert!(!c.configured(Kind::OpenAi, false) && !c.configured(Kind::Gemini, false), "they still need their keys");
        }
        let both = cfg(&[("elevenlabs_session_url", "http://127.0.0.1:8080/s"), ("tools_url", "http://127.0.0.1:8080/t"), ("tools_secret", "k")]).unwrap();
        assert_eq!(both.session.unwrap().secret, both.tools.unwrap().secret, "one secret for both");
        for bad in [
            vec![("elevenlabs_session_url", "ftp://h/"), ("tools_secret", "s")],
            vec![("elevenlabs_session_url", "wss://h/"), ("tools_secret", "s")],
            vec![("elevenlabs_session_url", "h/path"), ("tools_secret", "s")],
            vec![("elevenlabs_session_url", "http://h/"), ("tools_secret_file", "/nonexistent/secret")],
        ] {
            assert!(cfg(&bad).is_err(), "{bad:?}");
        }
        if std::env::var_os("FERROSIP_AI_TOOLS_SECRET").is_none() {
            let e = cfg(&[("elevenlabs_session_url", "http://h/")]).err().unwrap();
            assert!(e.contains("elevenlabs_session_url needs tools_secret"), "{e}");
        }
    }

    #[test]
    fn session_url_config() {
        let cfg = |pairs: &[(&str, &str)]| config(&pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        let c = cfg(&[("session_url", " https://hv.example/internal/ai/session "), ("tools_secret", "s3"), ("connect_timeout", "4000")]).unwrap();
        let h = c.session.as_ref().unwrap();
        assert_eq!((h.url.host.as_str(), h.url.tls, h.url.path.as_str()), ("hv.example", true, "/internal/ai/session"));
        assert_eq!((h.secret.as_slice(), h.timeout), (&b"s3"[..], Duration::from_secs(4)), "tools_secret, connect_timeout");
        assert!(c.session_all && c.tools.is_none());
        for kind in [Kind::OpenAi, Kind::Gemini, Kind::ElevenLabs] {
            assert!(c.session_hook(kind).is_some(), "{kind:?}");
            assert!(c.configured(kind, false), "{kind:?} needs no key, nor an agent");
        }
        // Configured keys are there but unused while the hook is set.
        let k = cfg(&[("session_url", "http://h/s"), ("tools_secret", "s"), ("openai_key", "sk-x"), ("gemini_key", "g-x")]).unwrap();
        assert!(k.session_hook(Kind::OpenAi).is_some() && k.session_hook(Kind::Gemini).is_some());
        assert_eq!(
            c.gemini_token_url,
            "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContentConstrained",
            "v1beta, the endpoint for ephemeral tokens"
        );
        assert_eq!(cfg(&[("gemini_token_url", " ws://127.0.0.1:9/g ")]).unwrap().gemini_token_url, "ws://127.0.0.1:9/g");
        assert!(cfg(&[("gemini_token_url", "https://h/g")]).is_err(), "a WebSocket URL");
        // Both parameters: the same hook is fine (it serves everyone), two
        // different ones are a startup error.
        let same = cfg(&[("session_url", "http://h/s"), ("elevenlabs_session_url", " http://h/s "), ("tools_secret", "s")]).unwrap();
        assert!(same.session_all && same.session_hook(Kind::OpenAi).is_some());
        let e = cfg(&[("session_url", "http://h/s"), ("elevenlabs_session_url", "http://h/el"), ("tools_secret", "s")]).err().unwrap();
        assert!(e.contains("session_url and elevenlabs_session_url differ"), "{e}");
        // An empty session_url leaves elevenlabs_session_url in charge.
        let el = cfg(&[("session_url", ""), ("elevenlabs_session_url", "http://h/el"), ("tools_secret", "s")]).unwrap();
        assert!(!el.session_all && el.session.unwrap().url.path == "/el");
        for bad in [vec![("session_url", "ftp://h/"), ("tools_secret", "s")], vec![("session_url", "wss://h/"), ("tools_secret", "s")]] {
            assert!(cfg(&bad).is_err(), "{bad:?}");
        }
        if std::env::var_os("FERROSIP_AI_TOOLS_SECRET").is_none() {
            let e = cfg(&[("session_url", "http://h/")]).err().unwrap();
            assert!(e.contains("session_url needs tools_secret"), "{e}");
        }
    }

    #[test]
    fn declared_tools_or_none() {
        let list = r#"[{"name":"find_order"}]"#;
        assert_eq!(call_tools(true, "c", list, "ctx").len(), 1);
        assert_eq!(call_tools(true, "c", list, &"x".repeat(512)).len(), 1);
        assert!(call_tools(true, "c", "", "ctx").is_empty());
        assert!(call_tools(false, "c", list, "ctx").is_empty(), "tools_url unset");
        assert!(call_tools(true, "c", list, &"x".repeat(513)).is_empty(), "context too long");
        assert!(call_tools(true, "c", "[{\"name\":\"end_call\"}]", "").is_empty(), "reserved name");
        assert!(call_tools(true, "c", "{oops", "").is_empty());
    }

    #[test]
    fn elevenlabs_config() {
        let cfg = |pairs: &[(&str, &str)]| config(&pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        let env_set = std::env::var_os("ELEVENLABS_API_KEY").is_some() || std::env::var_os("ELEVENLABS_AGENT_ID").is_some();
        let c = cfg(&[]).unwrap();
        assert_eq!(c.elevenlabs.url, "https://api.elevenlabs.io");
        if !env_set {
            assert!(!c.configured(Kind::ElevenLabs, false), "no key, no agent");
            assert!(!c.configured(Kind::ElevenLabs, true), "an agent in the call, no key");
            let key_only = cfg(&[("elevenlabs_key", "k")]).unwrap();
            assert!(!key_only.configured(Kind::ElevenLabs, false), "a key without an agent");
            assert!(key_only.configured(Kind::ElevenLabs, true), "a key, and the agent from the call");
            assert!(!cfg(&[("elevenlabs_agent", "a")]).unwrap().configured(Kind::ElevenLabs, false), "an agent without a key");
        }
        let c = cfg(&[("elevenlabs_key", " xi "), ("elevenlabs_agent", " agent_1 "), ("elevenlabs_url", "http://127.0.0.1:8099/")]).unwrap();
        assert!(c.configured(Kind::ElevenLabs, false) && c.configured(Kind::ElevenLabs, true));
        let e = c.provider(Kind::ElevenLabs);
        assert_eq!((e.key.as_str(), e.model.as_str(), e.url.as_str(), e.voice.as_str()), ("xi", "agent_1", "http://127.0.0.1:8099/", ""));
        assert_eq!((c.provider(Kind::OpenAi).url.as_str(), c.provider(Kind::Gemini).voice.as_str()), (c.openai.url.as_str(), "Puck"));
        let f = std::env::temp_dir().join(format!("ferrosip-ai-el-{}", std::process::id()));
        std::fs::write(&f, "from-file\n").unwrap();
        let c = cfg(&[("elevenlabs_key", "ignored"), ("elevenlabs_key_file", f.to_str().unwrap())]).unwrap();
        assert_eq!(c.elevenlabs.key, "from-file");
        let _ = std::fs::remove_file(&f);
        for bad in [("elevenlabs_url", "wss://api.elevenlabs.io"), ("elevenlabs_url", "api.elevenlabs.io"), ("elevenlabs_key_file", "/nonexistent/key")] {
            assert!(cfg(&[bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn call_agents() {
        // (kind, agent argument, the agent used)
        let cases: &[(Kind, &str, &str)] = &[
            (Kind::ElevenLabs, "", ""),
            (Kind::ElevenLabs, " agent_01jx-AB ", "agent_01jx-AB"),
            (Kind::ElevenLabs, "a/b", ""),
            (Kind::ElevenLabs, "a b", ""),
            (Kind::OpenAi, "agent_1", ""),
            (Kind::Gemini, "agent_1", ""),
        ];
        for &(kind, arg, want) in cases {
            assert_eq!(call_agent(kind, "c", arg), want, "{kind:?} {arg:?}");
        }
        assert_eq!(call_agent(Kind::ElevenLabs, "c", &"a".repeat(64)), "a".repeat(64));
        assert_eq!(call_agent(Kind::ElevenLabs, "c", &"a".repeat(65)), "", "too long");
    }

    fn inner() -> Inner {
        Inner {
            next_slot: AtomicUsize::new(0),
            cfg: config(&HashMap::new()).unwrap(),
            net: OnceLock::new(),
            ua: OnceLock::new(),
            calls: Mutex::new(HashMap::new()),
            active: AtomicUsize::new(0),
            total: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            any: AtomicBool::new(false),
            recent: Recent::new(10),
        }
    }

    #[test]
    fn release_params() {
        use serde_json::json;
        assert_eq!(release_call_id(&[json!("abc@h")]), "abc@h", "positional, as sent by the application");
        assert_eq!(release_call_id(&[json!(" abc@h "), json!("extra")]), "abc@h");
        assert_eq!(release_call_id(&[json!({"call_id": "abc@h"})]), "abc@h", "named");
        for bad in [vec![], vec![json!(42)], vec![json!({"id": "x"})], vec![json!("")]] {
            assert_eq!(release_call_id(&bad), "", "{bad:?}");
        }
    }

    #[test]
    fn release_states() {
        let i = inner();
        let refused = |why: &str| serde_json::json!({"released": false, "reason": why});
        assert_eq!(release(&i, "nope"), refused("unknown call"));
        let held = Arc::new(call::test_call());
        held.lock().hold = Hold::Held;
        let plain = Arc::new(call::test_call());
        lock(&i.calls).insert("held".into(), held.clone());
        lock(&i.calls).insert("plain".into(), plain);
        assert_eq!(release(&i, "plain"), refused("not held"));
        assert_eq!(release(&i, "held"), serde_json::json!({"released": true}));
        assert!(matches!(held.lock().hold, Hold::Released(..)), "the call thread sees it");
        assert_eq!(release(&i, "held"), refused("already released"));
        let over = Arc::new(call::test_call());
        {
            let mut st = over.lock();
            st.hold = Hold::Held;
            st.phase = Phase::Done;
        }
        lock(&i.calls).insert("over".into(), over);
        assert_eq!(release(&i, "over"), refused("unknown call"), "ended: too late");
    }

    #[test]
    fn hold_argument_and_timeout() {
        for yes in ["1", " true ", "yes", "ON"] {
            assert!(truthy(yes), "{yes}");
        }
        for no in ["", "0", "false", "no", "off", "2"] {
            assert!(!truthy(no), "{no}");
        }
        let cfg = |pairs: &[(&str, &str)]| config(&pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        assert_eq!(cfg(&[]).unwrap().hold_timeout, Duration::from_secs(120));
        assert_eq!(cfg(&[("hold_timeout", "30")]).unwrap().hold_timeout, Duration::from_secs(30));
        assert_eq!(cfg(&[("hold_timeout", "0")]).unwrap().hold_timeout, Duration::from_secs(1), "lower bound");
        assert!(cfg(&[("hold_timeout", "soon")]).is_err());
    }

    #[test]
    fn language_codes() {
        for ok in ["uk", "en", "pt-br", "zh", "es-419"] {
            assert!(valid_language(ok), "{ok}");
        }
        for bad in ["", "u k", "uk;x", "ук", "a-very-long-language"] {
            assert!(!valid_language(bad), "{bad}");
        }
    }

    #[test]
    fn config_defaults_and_bounds() {
        let cfg = |pairs: &[(&str, &str)]| config(&pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect());
        let c = cfg(&[("openai_key", " sk "), ("gemini_key", "g")]).unwrap();
        assert_eq!(
            (c.openai.url.as_str(), c.openai.model.as_str(), c.openai.voice.as_str(), c.openai.key.as_str()),
            ("wss://api.openai.com/v1/realtime", "gpt-realtime", "marin", "sk")
        );
        assert_eq!(c.openai.turns, provider::Turns::default(), "semantic_vad low and near_field by default");
        assert!(c.first_message.contains("never greet again"), "{}", c.first_message);
        assert_eq!(c.gemini.turns.gemini, provider::GeminiVad::default(), "low sensitivities, 300/700 ms by default");
        let g = cfg(&[("gemini_vad_start_sensitivity", "high"), ("gemini_vad_silence_ms", "1200")]).unwrap();
        assert_eq!(g.gemini.turns.gemini, provider::GeminiVad { start_low: false, end_low: true, prefix_ms: 300, silence_ms: 1200 });
        let off = cfg(&[("openai_vad", "server_vad"), ("openai_vad_silence_ms", "900"), ("openai_noise_reduction", "")]).unwrap();
        assert_eq!(off.openai.turns, provider::Turns::parse("server_vad", "", "", Some(900), None, "").unwrap());
        assert_eq!((c.gemini.voice.as_str(), c.gemini.key.as_str()), ("Puck", "g"));
        assert_eq!((c.port_min, c.port_max, c.max_calls, c.prompt_max), (30000, 30999, 100, 16384));
        assert_eq!((c.max_duration, c.rtp_timeout, c.connect_timeout), (Duration::from_mins(30), Duration::from_secs(30), Duration::from_millis(5000)));
        assert!(c.end_call_tool && c.rtp_latch && c.media_ip.is_none());
        let c =
            cfg(&[("max_duration", "0"), ("rtp_timeout", "0"), ("connect_timeout", "5"), ("end_call_tool", "0"), ("rtp_latch", "0"), ("media_ip", " ::1 ")])
                .unwrap();
        assert_eq!(
            (c.max_duration, c.rtp_timeout, c.connect_timeout),
            (Duration::from_secs(1), Duration::from_secs(1), Duration::from_millis(100)),
            "lower bounds"
        );
        assert!(!c.end_call_tool && !c.rtp_latch);
        assert_eq!(c.media_ip, Some("::1".parse().unwrap()));
        // (rtp_port_min, rtp_port_max, accepted)
        for (lo, hi, ok) in [
            ("1024", "1024", true),
            ("1024", "65535", true),
            ("1023", "2000", false),
            ("65535", "65535", false),
            ("2000", "1999", false),
            ("2000", "65536", false),
            ("x", "2000", false),
            ("-1", "2000", false),
        ] {
            assert_eq!(cfg(&[("rtp_port_min", lo), ("rtp_port_max", hi)]).is_ok(), ok, "{lo}..{hi}");
        }
        for (k, v) in [
            ("max_calls", "many"),
            ("openai_url", "wss://"),
            ("openai_url", "wss://h:99999/"),
            ("openai_key_file", "/nonexistent/key"),
            ("openai_vad", "loud"),
            ("openai_vad_eagerness", "slow"),
            ("openai_noise_reduction", "studio"),
            ("gemini_vad_start_sensitivity", "medium"),
            ("gemini_vad_silence_ms", "20"),
        ] {
            assert!(cfg(&[(k, v)]).is_err(), "{k}={v}");
        }
    }
}
