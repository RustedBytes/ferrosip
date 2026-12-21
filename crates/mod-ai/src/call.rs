//! One AI call: its RTP stream and the provider WebSocket, run by one
//! thread per call. The SIP dialog is the shared UA engine's (`ua.rs`):
//! this thread answers, rejects and hangs up through it.

use crate::audio::Codec;
use crate::provider::{self, Action, Kind, Session, Setup};
use crate::tools::{self, Tool};
use crate::wsc::{self, Event};
use crate::{Config, Inner};
use sip_core::sync::lock;
use sip_ua::{AcceptRequest, HangupRequest, Header, RejectRequest, UaCommand, UaLegId};
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// 20 ms of 8 kHz audio.
const FRAME: usize = 160;
const TICK: Duration = Duration::from_millis(20);
/// Most audio we queue for the caller (the provider sends faster than real time).
const MAX_QUEUE: usize = 8000 * 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Opening the provider session (100 Trying sent).
    Connecting,
    /// 200 OK sent, waiting for the ACK.
    Answered,
    Up,
    /// Over; kept a little while so its retransmissions reach the engine.
    Done,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Connecting => "connecting",
            Phase::Answered => "answered",
            Phase::Up => "up",
            Phase::Done => "done",
        }
    }
}

pub enum Ev {
    Ack,
    Bye,
    /// A re-INVITE moved the caller's media.
    Remote(SocketAddr),
    Stop,
    /// The engine ended the dialog (e.g. no ACK for our 200 OK; it sent the BYE).
    Ended(String),
}

pub struct St {
    pub phase: Phase,
    pub remote: SocketAddr,
    pub ended: Option<Instant>,
    pub cancelled: bool,
    pub sdp_version: u64,
    pub reason: String,
}

pub struct Call {
    pub callid: String,
    /// The call's leg in the UA engine (set when the engine takes the INVITE).
    pub leg: OnceLock<UaLegId>,
    pub kind: Kind,
    /// `ElevenLabs`: this call's agent ("" = `elevenlabs_agent`).
    pub agent: String,
    /// The caller's From (with its tag) and our To (without ours).
    pub from_hdr: String,
    pub to_hdr: String,
    pub codec: Codec,
    /// Our RTP address as advertised in SDP.
    pub local: SocketAddr,
    /// The system prompt and voice override this call was answered with.
    pub prompt: String,
    pub voice: String,
    /// The conversation's language code ("" = the provider's default).
    pub language: String,
    /// The company's tools for this call, and the context sent back with
    /// each of their calls (and to the `ElevenLabs` session hook).
    pub tools: Vec<Tool>,
    pub context: String,
    pub session_id: u64,
    pub started: Instant,
    pub created: SystemTime,
    pub st: Mutex<St>,
    pub tx: Mutex<Sender<Ev>>,
    pub rtp_in: AtomicU64,
    pub rtp_out: AtomicU64,
    pub stopping: AtomicBool,
}

impl Call {
    pub fn lock(&self) -> MutexGuard<'_, St> {
        lock(&self.st)
    }

    pub fn send(&self, ev: Ev) {
        let _ = lock(&self.tx).send(ev);
    }

    pub fn sdp(&self, version: u64) -> String {
        crate::sdp::answer(self.local.ip(), self.local.port(), self.codec, self.session_id, version)
    }

    pub fn json(&self) -> serde_json::Value {
        let st = self.lock();
        let mut v = serde_json::json!({
            "call_id": self.callid,
            "provider": self.kind.name(),
            "state": st.phase.name(),
            "from": self.from_hdr,
            "to": self.to_hdr,
            "codec": self.codec.name(),
            "remote_rtp": st.remote.to_string(),
            "local_rtp": self.local.to_string(),
            "duration": self.started.elapsed().as_secs(),
            "started": self.created.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            "rtp_in": self.rtp_in.load(Ordering::Relaxed),
            "rtp_out": self.rtp_out.load(Ordering::Relaxed),
            "prompt": self.prompt,
        });
        if let Some(o) = v.as_object_mut() {
            if !self.voice.is_empty() {
                o.insert("voice".into(), serde_json::json!(self.voice));
            }
            if !self.language.is_empty() {
                o.insert("language".into(), serde_json::json!(self.language));
            }
            if !self.tools.is_empty() {
                o.insert("tools".into(), serde_json::json!(self.tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>()));
            }
        }
        v
    }
}

/// How a call ended, for `ai.recent` and the call-length histogram.
pub const OUTCOMES: [&str; 3] = ["answered", "failed", "cancelled"];

pub fn connect_hist(kind: Kind) -> &'static sip_core::stats::Histogram {
    static CONNECT: &[u64] = &[50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000];
    sip_core::stats::histogram("ai_connect_seconds", "Time to open the provider session (TCP, TLS, WebSocket)", &[("provider", kind.name())], CONNECT)
}

pub fn call_hist(kind: Kind, outcome: &str) -> &'static sip_core::stats::Histogram {
    sip_core::stats::histogram(
        "ai_call_seconds",
        "AI call length, from the INVITE to the end, by provider and outcome",
        &[("provider", kind.name()), ("outcome", outcome)],
        sip_core::stats::buckets::CALL,
    )
}

/// Why a call ended, and whether we still owe the caller a BYE.
enum End {
    CallerBye,
    Bye(String),
    /// The engine ended the dialog itself (and sent what was owed).
    Gone(String),
    /// Never answered (final non-2xx sent): nothing to hang up.
    Failed(&'static str, String),
}

/// Audio queued for the caller, with the provider item it belongs to.
struct Playback {
    samples: VecDeque<i16>,
    segments: VecDeque<(Option<String>, usize)>,
    item: Option<String>,
    item_played: usize,
}

impl Playback {
    fn push(&mut self, pcm: Vec<i16>, item: Option<String>) {
        let n = pcm.len().min(MAX_QUEUE.saturating_sub(self.samples.len()));
        if n == 0 {
            return;
        }
        self.samples.extend(pcm.into_iter().take(n));
        match self.segments.back_mut() {
            // Bounded by MAX_QUEUE.
            Some((i, len)) if *i == item => *len = len.saturating_add(n),
            _ => self.segments.push_back((item, n)),
        }
    }

    /// The next 20 ms (silence-padded) to send.
    fn frame(&mut self, out: &mut [i16; FRAME]) {
        let n = self.samples.len().min(FRAME);
        for (o, s) in out.iter_mut().zip(self.samples.drain(..n).chain(std::iter::repeat(0))) {
            *o = s;
        }
        let mut left = n;
        while left > 0 {
            let Some((item, len)) = self.segments.front_mut() else { break };
            if self.item != *item {
                self.item = item.clone();
                self.item_played = 0;
            }
            // take <= both, so the subtractions are exact.
            let take = left.min(*len);
            *len = len.saturating_sub(take);
            left = left.saturating_sub(take);
            self.item_played = self.item_played.saturating_add(take);
            if *len == 0 {
                self.segments.pop_front();
            }
        }
    }

    fn clear(&mut self) -> Option<(String, u64)> {
        let playing = !self.samples.is_empty();
        self.samples.clear();
        self.segments.clear();
        let heard = self.item.take().filter(|_| playing).map(|i| (i, self.item_played as u64 / 8));
        self.item_played = 0;
        heard
    }
}

pub fn run(inner: Arc<Inner>, call: Arc<Call>, rx: Receiver<Ev>, sock: UdpSocket) {
    let end = session(&inner, &call, &rx, &sock, &call.prompt, &call.voice);
    let (outcome, reason) = match &end {
        End::CallerBye => ("answered", "caller hung up".to_string()),
        End::Bye(r) | End::Gone(r) => ("answered", r.clone()),
        End::Failed(o, r) => (*o, r.clone()),
    };
    {
        let mut st = call.lock();
        st.phase = Phase::Done;
        st.ended = Some(Instant::now());
        st.reason.clone_from(&reason);
    }
    inner.active.fetch_sub(1, Ordering::Relaxed);
    if let End::Bye(_) = end {
        bye(&inner, &call);
    }
    let mut summary = call.json();
    if let Some(o) = summary.as_object_mut() {
        o.insert("state".into(), serde_json::json!("ended"));
        o.insert("outcome".into(), serde_json::json!(outcome));
        o.insert("reason".into(), serde_json::json!(reason));
        o.insert("ended".into(), serde_json::json!(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())));
    }
    inner.remember(summary);
    call_hist(call.kind, outcome).observe(call.started.elapsed());
    sip_core::elog!("ai: call {} ({}) ended after {}s: {reason}", call.callid, call.kind.name(), call.started.elapsed().as_secs());
}

/// Hang up (BYE) through the engine.
fn bye(inner: &Inner, call: &Call) {
    let Some(&leg) = call.leg.get() else { return };
    if let Err(e) = inner.ua_command(UaCommand::Hangup(HangupRequest { leg, reason: None, code: None })) {
        sip_core::elog!("ai: call {}: cannot hang up: {e}", call.callid);
    }
}

/// Final non-2xx for the INVITE, with the reason in a Warning.
fn fail(inner: &Inner, call: &Call, code: u16, reason: &str, why: &str) -> End {
    if let Some(&leg) = call.leg.get() {
        let warning = Header::new("Warning", format!("399 ferrosip \"{}\"", why.replace(['"', '\r', '\n'], " ")));
        let r = RejectRequest { leg, code, reason: Some(reason.to_string()), headers: vec![warning] };
        if inner.ua_command(UaCommand::Reject(r)).is_err() && call.lock().cancelled {
            return fail_487();
        }
    }
    End::Failed("failed", why.to_string())
}

/// `ElevenLabs`: a signed WebSocket URL for the agent (valid for 15
/// minutes to start a conversation). Never logged: it holds a signature.
pub fn elevenlabs_signed_url(pcfg: &provider::Cfg, tls: &Arc<rustls::ClientConfig>, timeout: Duration) -> Result<String, String> {
    let (u, req) = provider::signed_url_request(pcfg)?;
    let (status, body) = tools::post(&u, tls, timeout, req.as_bytes())?;
    provider::signed_url_answer(status, &body)
}

/// The session hook: the system behind ferrosip (which holds the API
/// keys) hands out this call's credential — `ElevenLabs`: the signed URL,
/// `OpenAI` and Gemini: a short-lived token. Neither the credential nor the
/// answer's body is ever logged.
pub fn session_credential(cb: &tools::Callback, kind: Kind, callid: &str, agent: &str, context: &str) -> Result<String, String> {
    let ts = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let body = provider::session_body(kind, agent, callid, context);
    let http = tools::http_request(&cb.url, &cb.secret, ts, &body);
    let (status, body) = tools::post(&cb.url, &cb.tls, cb.timeout, http.as_bytes()).map_err(|e| format!("session hook: {e}"))?;
    provider::session_answer(kind, status, &body).map_err(|e| format!("session hook: {e}"))
}

/// Open the provider's WebSocket within `connect_timeout` (with the
/// session hook, its credential first; `ElevenLabs` without it: the signed
/// URL from `get-signed-url` first). Err: why, and the host to log (never
/// a URL: they carry Gemini's key or token and `ElevenLabs`' signature).
fn open_session(call: &Call, cfg: &Config, pcfg: &provider::Cfg, cancelled: &dyn Fn() -> bool) -> Result<wsc::Client, (String, String)> {
    let started = Instant::now();
    let per_call;
    let pcfg = if call.agent.is_empty() {
        pcfg
    } else {
        per_call = provider::Cfg { model: call.agent.clone(), ..pcfg.clone() };
        &per_call
    };
    let (url, headers) = match (call.kind, cfg.session_hook(call.kind)) {
        (kind, Some(cb)) => {
            // The hook's timeout is connect_timeout: it and the WebSocket share it.
            let cred = session_credential(cb, kind, &call.callid, &call.agent, &call.context).map_err(|e| (e, cb.url.host.clone()))?;
            provider::token_target(kind, pcfg, &cfg.gemini_token_url, &cred)
        }
        (Kind::ElevenLabs, None) => {
            let host = wsc::parse_http_url(&pcfg.url).map_or_default(|u| u.host);
            (elevenlabs_signed_url(pcfg, &cfg.tls, cfg.connect_timeout).map_err(|e| (e, host))?, Vec::new())
        }
        (kind, None) => provider::target(kind, pcfg),
    };
    let left = cfg.connect_timeout.saturating_sub(started.elapsed()).max(Duration::from_millis(100));
    wsc::Client::connect(&url, &headers, &cfg.tls, left, cancelled).map_err(|e| (e, wsc::parse_url(&url).map_or_default(|u| u.host)))
}

fn session(inner: &Inner, call: &Call, rx: &Receiver<Ev>, sock: &UdpSocket, prompt: &str, voice: &str) -> End {
    let cfg: &Config = &inner.cfg;
    let pcfg = cfg.provider(call.kind);
    let cancelled = || call.lock().cancelled || call.stopping.load(Ordering::Relaxed);
    let connecting = Instant::now();
    let mut ws = match open_session(call, cfg, pcfg, &cancelled) {
        Ok(ws) => {
            connect_hist(call.kind).observe(connecting.elapsed());
            ws
        }
        Err(e) if call.lock().cancelled => {
            let _ = e;
            return fail_487();
        }
        Err((e, host)) => {
            sip_core::elog!("ai: call {}: cannot reach {} ({host}): {e}", call.callid, call.kind.name());
            inner.failed.fetch_add(1, Ordering::Relaxed);
            return fail(inner, call, 503, "Service Unavailable", &format!("provider unavailable: {}", e.chars().take(120).collect::<String>()));
        }
    };
    let mut sess = Session::new(call.kind, call.codec);
    for m in sess.setup(
        pcfg,
        &Setup { prompt, voice, first_message: &cfg.first_message, end_call_tool: cfg.end_call_tool, tools: &call.tools, language: &call.language },
    ) {
        if let Err(e) = ws.send_text(&m) {
            return fail(inner, call, 503, "Service Unavailable", &format!("provider session: {e}"));
        }
    }
    // Answer, unless a CANCEL won the race (the engine answered it 487).
    let version = {
        let st = call.lock();
        if st.cancelled {
            return fail_487();
        }
        st.sdp_version
    };
    let Some(&leg) = call.leg.get() else { return End::Failed("failed", "no SIP leg".into()) };
    let accept = AcceptRequest { leg, sdp: Some(call.sdp(version).into_bytes()), headers: Vec::new() };
    if let Err(e) = inner.ua_command(UaCommand::Accept(accept)) {
        if call.lock().cancelled {
            return fail_487();
        }
        return End::Failed("failed", format!("cannot answer: {e}"));
    }
    call.lock().phase = Phase::Answered;
    let answered = Instant::now();
    let mut acked = false;

    let mut seed = [0u8; 10];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed);
    let mut rtp = crate::rtp::Sender::new(seed);
    let mut remote = call.lock().remote;
    let mut latched = false;
    let mut play = Playback { samples: VecDeque::new(), segments: VecDeque::new(), item: None, item_played: 0 };
    let mut hangup_at: Option<Instant> = None;
    let mut last_rtp = Instant::now();
    let mut next_tick = Instant::now();
    let (mut buf, mut pkt, mut events, mut actions) = (vec![0u8; 2048], Vec::with_capacity(200), Vec::new(), Vec::new());
    let mut frame = [0i16; FRAME];
    // Tool calls run on their own threads; results come back here.
    let (tool_tx, tool_rx) = std::sync::mpsc::channel::<tools::Done>();
    let mut tools_running = 0usize;
    // `ElevenLabs` ends a conversation by closing the socket: what is
    // queued for the caller still plays, then BYE.
    let mut ws_open = true;

    loop {
        let now = Instant::now();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                Ev::Ack => {
                    if !acked {
                        acked = true;
                        call.lock().phase = Phase::Up;
                    }
                }
                Ev::Bye => return End::CallerBye,
                Ev::Remote(a) => {
                    remote = a;
                    latched = false;
                }
                Ev::Stop => return End::Bye("shutting down".into()),
                Ev::Ended(why) => return End::Gone(why),
            }
        }
        while let Ok(done) = tool_rx.try_recv() {
            tools_running = tools_running.saturating_sub(1);
            sip_core::elog!("ai: call {}: tool {}: {}", call.callid, done.name, done.log);
            if !ws_open {
                continue;
            }
            for m in sess.tool_output(&done.id, &done.name, done.result.as_ref().map_err(|_| ())) {
                if let Err(e) = ws.send_text(&m) {
                    return End::Bye(format!("AI session: {e}"));
                }
            }
        }
        if now.duration_since(answered) > cfg.max_duration {
            return End::Bye("max_duration reached".into());
        }
        if now.duration_since(last_rtp) > cfg.rtp_timeout {
            return End::Bye("no RTP from the caller".into());
        }

        // Provider → caller (blocks a few ms when idle: the loop's pace).
        events.clear();
        ws.poll(&mut events);
        for e in events.drain(..) {
            match e {
                Event::Closed(why) => {
                    // `ElevenLabs` closes normally once its end_call has run.
                    if call.kind != Kind::ElevenLabs || !(hangup_at.is_some() || why.starts_with("closed (1000)")) {
                        return End::Bye(format!("AI session closed: {why}"));
                    }
                    ws_open = false;
                    hangup_at.get_or_insert(now);
                }
                Event::Message(m) => {
                    actions.clear();
                    sess.on_message(&m, &mut actions);
                    for a in actions.drain(..) {
                        match a {
                            Action::Play(pcm, item) => play.push(pcm, item),
                            Action::Interrupt => {
                                if let Some((item, ms)) = play.clear()
                                    && let Some(t) = sess.truncate(&item, ms)
                                {
                                    let _ = ws.send_text(&t);
                                }
                            }
                            Action::Hangup => {
                                hangup_at.get_or_insert(now);
                            }
                            Action::Send(m) => {
                                if let Err(e) = ws.send_text(&m) {
                                    return End::Bye(format!("AI session: {e}"));
                                }
                            }
                            Action::Tool(req) => {
                                let refused = match &cfg.tools {
                                    None => Some("tools_url is not set"),
                                    Some(_) if tools_running >= tools::MAX_IN_FLIGHT => Some("too many tool calls running"),
                                    Some(cb) => {
                                        if tools::spawn(cb.clone(), call.callid.clone(), call.context.clone(), req.clone(), tool_tx.clone()) {
                                            tools_running = tools_running.saturating_add(1);
                                            None
                                        } else {
                                            Some("cannot start a thread")
                                        }
                                    }
                                };
                                if let Some(why) = refused {
                                    sip_core::elog!("ai: call {}: tool {}: {why}", call.callid, req.name);
                                    if !ws_open {
                                        continue;
                                    }
                                    for m in sess.tool_output(&req.id, &req.name, Err(())) {
                                        if let Err(e) = ws.send_text(&m) {
                                            return End::Bye(format!("AI session: {e}"));
                                        }
                                    }
                                }
                            }
                            Action::Ready => {}
                            Action::End(why) => {
                                sip_core::elog!("ai: call {}: {why}", call.callid);
                                return End::Bye(why);
                            }
                            Action::Log(l) => sip_core::elog!("ai: call {}: {l}", call.callid),
                        }
                    }
                }
            }
        }

        // Caller → provider.
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let Some((pt, _, payload)) = buf.get(..n).and_then(crate::rtp::parse) else { continue };
                    if pt != call.codec.pt() {
                        continue; // telephone-event, comfort noise
                    }
                    // Symmetric RTP: answer where the caller really sends
                    // from (NAT), once per offer.
                    if !latched && cfg.rtp_latch {
                        remote = from;
                        latched = true;
                        call.lock().remote = from;
                    } else if from != remote {
                        continue;
                    }
                    last_rtp = Instant::now();
                    call.rtp_in.fetch_add(1, Ordering::Relaxed);
                    if ws_open
                        && let Some(m) = sess.audio(payload)
                        && let Err(e) = ws.send_text(&m)
                    {
                        return End::Bye(format!("AI session: {e}"));
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                Err(_) => break, // ICMP port unreachable and the like
            }
        }

        // Our RTP, every 20 ms (silence when the AI is quiet: keeps NATs open).
        let now = Instant::now();
        if now.duration_since(next_tick) > TICK.saturating_mul(10) {
            next_tick = now; // stalled: don't burst to catch up
        }
        while now >= next_tick {
            play.frame(&mut frame);
            let payload: Vec<u8> = frame.iter().map(|&s| call.codec.encode(s)).collect();
            rtp.packet(call.codec.pt(), &payload, &mut pkt);
            if sock.send_to(&pkt, remote).is_ok() {
                call.rtp_out.fetch_add(1, Ordering::Relaxed);
            }
            let Some(t) = next_tick.checked_add(TICK) else { break };
            next_tick = t;
        }
        if let Some(at) = hangup_at
            && (play.samples.is_empty() && now.duration_since(at) > Duration::from_millis(600) || now.duration_since(at) > Duration::from_secs(20))
        {
            return End::Bye("the AI ended the call".into());
        }
    }
}

/// The caller cancelled: the engine already answered 200 to the CANCEL
/// and 487 to the INVITE.
fn fail_487() -> End {
    End::Failed("cancelled", "cancelled by the caller".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playback_tracks_items() {
        let mut p = Playback { samples: VecDeque::new(), segments: VecDeque::new(), item: None, item_played: 0 };
        p.push(vec![1; 200], Some("a".into()));
        p.push(vec![2; 200], Some("b".into()));
        let mut f = [0; FRAME];
        p.frame(&mut f);
        p.frame(&mut f);
        assert_eq!(&f[..40], &[1; 40]);
        assert_eq!(&f[40..], &[2; 120]);
        assert_eq!((p.item.as_deref(), p.item_played), (Some("b"), 120));
        p.frame(&mut f);
        assert_eq!(&f[80..], &[0; 80], "padded with silence");
        assert_eq!(p.clear(), None, "nothing left playing");
        p.push(vec![3; 800], Some("c".into()));
        p.frame(&mut f);
        assert_eq!(p.clear(), Some(("c".into(), 20)));
        assert!(p.samples.is_empty());
    }

    fn playback() -> Playback {
        Playback { samples: VecDeque::new(), segments: VecDeque::new(), item: None, item_played: 0 }
    }

    #[test]
    fn playback_queue_is_bounded() {
        let mut p = playback();
        p.push(vec![1; MAX_QUEUE - 10], Some("a".into()));
        p.push(vec![2; 100], Some("b".into()));
        assert_eq!(p.samples.len(), MAX_QUEUE);
        assert_eq!(p.segments, [(Some("a".to_string()), MAX_QUEUE - 10), (Some("b".to_string()), 10)]);
        p.push(vec![3; 5], Some("c".into()));
        assert_eq!(p.segments.len(), 2, "a full queue takes nothing");
        p.push(Vec::new(), Some("d".into()));
        assert_eq!(p.segments.len(), 2, "an empty chunk adds no segment");
    }

    #[test]
    fn playback_merges_chunks_of_one_item_and_counts_heard_ms() {
        let mut p = playback();
        p.push(vec![1; 100], Some("a".into()));
        p.push(vec![1; 100], Some("a".into()));
        p.push(vec![1; 100], None);
        assert_eq!(p.segments, [(Some("a".to_string()), 200), (None, 100)]);
        let mut f = [0; FRAME];
        p.frame(&mut f);
        assert_eq!((p.item.as_deref(), p.item_played), (Some("a"), 160));
        p.frame(&mut f);
        assert_eq!((p.item.as_deref(), p.item_played), (None, 100), "40 of a, then the 100 of the unnamed item");
        assert_eq!(p.clear(), None, "an unnamed item can't be truncated");
        // 8 samples are 1 ms; partial ms round down.
        let mut p = playback();
        p.push(vec![1; 400], Some("x".into()));
        p.frame(&mut f);
        p.frame(&mut f);
        assert_eq!(p.clear(), Some(("x".into(), 40)));
        assert_eq!((p.item.clone(), p.item_played, p.samples.len(), p.segments.len()), (None, 0, 0, 0));
        assert_eq!(p.clear(), None, "a second clear reports nothing");
        // Nothing played yet: the item hasn't started.
        let mut p = playback();
        p.push(vec![1; 10], Some("y".into()));
        assert_eq!(p.clear(), None);
    }

    #[test]
    fn empty_playback_sends_silence() {
        let mut p = playback();
        let mut f = [7; FRAME];
        p.frame(&mut f);
        assert_eq!(f, [0; FRAME]);
        assert_eq!((p.item.clone(), p.item_played), (None, 0));
    }

    #[test]
    fn phases() {
        let names: Vec<&str> = [Phase::Connecting, Phase::Answered, Phase::Up, Phase::Done].iter().map(|p| p.name()).collect();
        assert_eq!(names, ["connecting", "answered", "up", "done"]);
        assert_eq!(FRAME, 160, "20 ms at 8 kHz");
        assert_eq!(OUTCOMES, ["answered", "failed", "cancelled"]);
    }

    fn test_call() -> Call {
        let (tx, _rx) = std::sync::mpsc::channel();
        Call {
            callid: "abc@h".into(),
            leg: OnceLock::new(),
            kind: Kind::OpenAi,
            agent: String::new(),
            from_hdr: "<sip:a@x>;tag=f1".into(),
            to_hdr: "<sip:ai@x>".into(),
            codec: Codec::Pcma,
            local: "192.0.2.1:30000".parse().unwrap(),
            prompt: "P".into(),
            voice: String::new(),
            language: String::new(),
            tools: Vec::new(),
            context: String::new(),
            session_id: 42,
            started: Instant::now(),
            created: SystemTime::UNIX_EPOCH,
            st: Mutex::new(St {
                phase: Phase::Connecting,
                remote: "192.0.2.5:4000".parse().unwrap(),
                ended: None,
                cancelled: false,
                sdp_version: 1,
                reason: String::new(),
            }),
            tx: Mutex::new(tx),
            rtp_in: AtomicU64::new(0),
            rtp_out: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
        }
    }

    /// A one-shot HTTP server: checks the request with `check`, answers `answer`.
    fn http_once(answer: &'static str, check: fn(&str)) -> String {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&b[..n]);
            }
            check(&String::from_utf8_lossy(&buf));
            s.write_all(answer.as_bytes()).unwrap();
        });
        base
    }

    fn el(url: String) -> provider::Cfg {
        provider::Cfg { url, model: "agent_9".into(), key: "xi-key".into(), voice: String::new(), turns: provider::Turns::default() }
    }

    #[test]
    fn elevenlabs_signed_url_over_http() {
        let tls = crate::wsc::tls_config(None).unwrap();
        let body = r#"{"signed_url":"ws://127.0.0.1:9/v1/convai/conversation?agent_id=agent_9&conversation_signature=S"}"#;
        let answer: &'static str =
            Box::leak(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_boxed_str());
        let base = http_once(answer, |req| {
            assert!(req.starts_with("GET /v1/convai/conversation/get-signed-url?agent_id=agent_9 HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("\r\nxi-api-key: xi-key\r\n"), "{req}");
        });
        let url = elevenlabs_signed_url(&el(base), &tls, Duration::from_secs(5)).unwrap();
        assert!(url.ends_with("conversation_signature=S"));
        let base = http_once("HTTP/1.1 401 Unauthorized\r\nContent-Length: 39\r\n\r\n{\"detail\":{\"status\":\"invalid_api_key\"}}", |_| {});
        assert_eq!(elevenlabs_signed_url(&el(base), &tls, Duration::from_secs(5)), Err("HTTP 401 (invalid_api_key)".into()));
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(elevenlabs_signed_url(&el(format!("http://127.0.0.1:{port}")), &tls, Duration::from_secs(1)).is_err(), "nothing listening");
    }

    /// A one-shot HTTP server that reads the whole request (headers and
    /// `Content-Length` body), hands it to `check`, and answers `answer`
    /// ("": never answers).
    fn hook_once(answer: String, check: fn(&str)) -> crate::wsc::Url {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let u = crate::wsc::parse_http_url(&format!("http://{}/internal/ai/elevenlabs", l.local_addr().unwrap())).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 1024];
            loop {
                let text = String::from_utf8_lossy(&buf).into_owned();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text.lines().find_map(|l| l.strip_prefix("Content-Length: ")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                    if buf.len() >= end.saturating_add(4).saturating_add(len) {
                        break;
                    }
                }
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&b[..n]);
            }
            check(&String::from_utf8_lossy(&buf));
            if answer.is_empty() {
                std::thread::sleep(Duration::from_secs(3));
            } else {
                s.write_all(answer.as_bytes()).unwrap();
            }
        });
        u
    }

    fn hook(url: crate::wsc::Url, timeout: Duration) -> tools::Callback {
        tools::Callback { url, secret: b"hook-secret".to_vec(), timeout, tls: crate::wsc::tls_config(None).unwrap() }
    }

    fn json_200(body: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    }

    #[test]
    fn elevenlabs_session_hook_over_http() {
        let u = hook_once(json_200(r#"{"signed_url":"wss://api.elevenlabs.io/v1/convai/conversation?agent_id=a&conversation_signature=S"}"#), |req| {
            assert!(req.starts_with("POST /internal/ai/elevenlabs HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("\r\nContent-Type: application/json\r\n"), "{req}");
            assert!(!req.to_ascii_lowercase().contains("xi-api-key"), "no key from ferrosip");
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert_eq!(body, r#"{"agent":"agent_7","call":"c1@h","context":"t:42","provider":"elevenlabs"}"#);
            let ts: u64 = head.lines().find_map(|l| l.strip_prefix("X-Hv-Timestamp: ")).unwrap().parse().unwrap();
            let sig = head.lines().find_map(|l| l.strip_prefix("X-Hv-Signature: ")).unwrap();
            assert_eq!(sig, tools::sign(b"hook-secret", ts, body), "HMAC-SHA256(secret, ts.body)");
            let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
            assert!(now.abs_diff(ts) < 60);
        });
        let url = session_credential(&hook(u, Duration::from_secs(5)), Kind::ElevenLabs, "c1@h", "agent_7", "t:42").unwrap();
        assert!(url.ends_with("conversation_signature=S"));

        let u = hook_once(json_200(r#"{"signed_url":"ws://127.0.0.1:9/x"}"#), |req| {
            assert!(req.ends_with(r#"{"agent":"","call":"c2","context":"","provider":"elevenlabs"}"#), "{req}");
        });
        assert_eq!(session_credential(&hook(u, Duration::from_secs(5)), Kind::ElevenLabs, "c2", "", "").unwrap(), "ws://127.0.0.1:9/x");
    }

    #[test]
    fn openai_and_gemini_tokens_from_the_session_hook() {
        let u = hook_once(json_200(r#"{"token":"ek_68a1b2c3"}"#), |req| {
            assert!(req.starts_with("POST /internal/ai/elevenlabs HTTP/1.1\r\n"), "{req}");
            assert!(!req.contains("Authorization"), "no key from ferrosip");
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert_eq!(body, r#"{"agent":"","call":"oa@h","context":"t:7","provider":"openai"}"#);
            let ts: u64 = head.lines().find_map(|l| l.strip_prefix("X-Hv-Timestamp: ")).unwrap().parse().unwrap();
            let sig = head.lines().find_map(|l| l.strip_prefix("X-Hv-Signature: ")).unwrap();
            assert_eq!(sig, tools::sign(b"hook-secret", ts, body), "HMAC-SHA256(secret, ts.body)");
        });
        assert_eq!(session_credential(&hook(u, Duration::from_secs(5)), Kind::OpenAi, "oa@h", "", "t:7").unwrap(), "ek_68a1b2c3");

        let u = hook_once(json_200(r#"{"token":"auth_tokens/abc+/="}"#), |req| {
            assert!(req.ends_with(r#"{"agent":"","call":"gm","context":"","provider":"gemini"}"#), "{req}");
        });
        assert_eq!(session_credential(&hook(u, Duration::from_secs(5)), Kind::Gemini, "gm", "", "").unwrap(), "auth_tokens/abc+/=");

        for (answer, want) in [
            (json_200(r#"{"signed_url":"wss://h/x"}"#), "session hook: HTTP 200, no token"),
            (json_200(r#"{"token":""}"#), "session hook: HTTP 200, token is empty, too long or not printable ASCII"),
            ("HTTP/1.1 500 Oops\r\nContent-Length: 16\r\n\r\n{\"token\":\"ek_x\"}".to_string(), "session hook: HTTP 500"),
        ] {
            let u = hook_once(answer, |_| {});
            assert_eq!(session_credential(&hook(u, Duration::from_secs(5)), Kind::OpenAi, "c", "", "").unwrap_err(), want);
        }
    }

    #[test]
    fn elevenlabs_session_hook_failures() {
        let refused = "HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\n\r\n{\"error\":\"secret\"}".to_string();
        let cases: Vec<(String, &str)> = vec![
            (refused, "session hook: HTTP 403"),
            (json_200("not json"), "session hook: HTTP 200, not JSON"),
            (json_200("{}"), "session hook: HTTP 200, no signed_url"),
            (json_200(r#"{"signed_url":"https://h/?conversation_signature=S"}"#), "session hook: HTTP 200, signed_url is not a ws:// or wss:// URL"),
        ];
        for (answer, want) in cases {
            let u = hook_once(answer, |_| {});
            assert_eq!(session_credential(&hook(u, Duration::from_secs(5)), Kind::ElevenLabs, "c", "", "").unwrap_err(), want);
        }
        let started = Instant::now();
        let u = hook_once(String::new(), |_| {});
        let e = session_credential(&hook(u, Duration::from_millis(300)), Kind::OpenAi, "c", "", "").unwrap_err();
        assert_eq!(e, "session hook: timed out");
        assert!(started.elapsed() < Duration::from_secs(2));
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let u = crate::wsc::parse_http_url(&format!("http://127.0.0.1:{port}/s")).unwrap();
        assert!(
            session_credential(&hook(u, Duration::from_secs(1)), Kind::Gemini, "c", "", "").unwrap_err().starts_with("session hook: "),
            "nothing listening"
        );
    }

    #[test]
    fn the_sdp_answer_carries_our_session_and_version() {
        let c = test_call();
        assert!(c.sdp(3).contains("o=ferrosip 42 3 IN IP4 192.0.2.1\r\n"));
    }

    #[test]
    fn call_json_shape() {
        let c = test_call();
        let v = c.json();
        assert_eq!(v["state"], "connecting");
        assert_eq!((v["provider"].as_str(), v["codec"].as_str(), v["started"].as_u64()), (Some("openai"), Some("PCMA"), Some(0)));
        assert_eq!((v["remote_rtp"].as_str(), v["local_rtp"].as_str()), (Some("192.0.2.5:4000"), Some("192.0.2.1:30000")));
        assert!(v.get("voice").is_none(), "no voice override: no field");
        c.lock().phase = Phase::Up;
        assert_eq!(c.json()["state"], "up");
    }
}
