//! TLS configuration (Kamailio's `tls` module, via rustls + ring).
//!
//! * Server: one default certificate plus optional per-SNI certificates
//!   (Kamailio `server_name` in tls.cfg domains); optional client-certificate
//!   verification (`verify_certificate` / `require_certificate`).
//! * Client (outbound): servers are verified against `--tls-ca`, by host name
//!   when the destination was configured by name, else by IP. Our certificate
//!   is presented as a client certificate when we have one (mutual TLS).
//! * Profiles (`--tls-profile FILE`, Kamailio `tls.cfg` syntax):
//!   `[server:IP:PORT]` sections pick the certificate and client-certificate
//!   policy of one listener, `[client:IP:PORT]` sections our certificate, CA
//!   list, verification and `server_name` for one peer; `[server:default]` /
//!   `[client:default]` change the defaults. Keys: `certificate`,
//!   `private_key`, `ca_list`, `verify_certificate`, `require_certificate`,
//!   `server_name`, `crl` (relative paths are relative to the profile file).
//! * OCSP stapling: `ocsp` (a DER OCSP response for the listener's
//!   certificate, refreshed by the operator) is sent to clients that ask.
//!   A response a server staples is checked (`ocsp.rs`): revoked fails the
//!   handshake; one that proves nothing (malformed, out of date, not signed
//!   by the issuer or its responder) is ignored, or fails the handshake
//!   with `require_ocsp`, which also fails a server that staples none.
//! * Revocation: `crl` (PEM, one or more CRLs) is checked for the peer's
//!   certificate, on both sides. A certificate whose issuer has no CRL there
//!   is accepted; an expired CRL fails the handshake, as with OpenSSL.
//! * Session resumption: a session cache (`--tls-session-cache N`, 0 = off)
//!   and stateless tickets (`--tls-tickets`).

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::{ClientCertVerifierBuilder, ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct TlsFiles {
    /// Server certificate chain (PEM) for TLS listeners; also our client cert.
    pub cert: Option<PathBuf>,
    /// Private key (PEM) for `cert`.
    pub key: Option<PathBuf>,
    /// CA bundle (PEM): verifies servers we connect to, and clients when
    /// `verify_client` is set.
    pub ca: Option<PathBuf>,
    /// Require and verify client certificates on TLS/WSS listeners.
    pub verify_client: bool,
    /// Certificate revocation lists (PEM) for the peers' certificates.
    pub crl: Option<PathBuf>,
    /// An OCSP response (DER) for `cert`, stapled in handshakes.
    pub ocsp: Option<PathBuf>,
    /// Servers must staple a valid OCSP response saying their certificate
    /// is good.
    pub require_ocsp: bool,
    /// Extra certificates selected by SNI: (server name, cert, key).
    pub sni: Vec<(String, PathBuf, PathBuf)>,
    /// Per-listener / per-peer profiles (Kamailio tls.cfg syntax).
    pub profile: Option<PathBuf>,
    /// More profiles in the same syntax, given inline (ferrosip.toml's
    /// named `[tls.x]` sections; paths absolute).
    pub profile_text: Option<String>,
    /// Server-side session cache size (None = rustls default, 0 = off).
    pub session_cache: Option<usize>,
    /// Stateless session tickets (RFC 5077 / TLS 1.3 tickets).
    pub tickets: bool,
}

/// One `[server:…]` / `[client:…]` section.
#[derive(Clone, Debug, Default)]
struct Profile {
    certificate: Option<PathBuf>,
    private_key: Option<PathBuf>,
    ca_list: Option<PathBuf>,
    verify: Option<bool>,
    require: Option<bool>,
    crl: Option<PathBuf>,
    ocsp: Option<PathBuf>,
    require_ocsp: Option<bool>,
    server_name: Option<String>,
}

/// (`is_server`, "default" | "IP:PORT", profile)
type Section = (bool, String, Profile);

fn parse_profiles(text: &str, base: &std::path::Path) -> Result<Vec<Section>, String> {
    let mut out: Vec<Section> = Vec::new();
    for (n, raw) in (1usize..).zip(text.lines()) {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bad = |e: &str| format!("tls profile line {n}: {e}: {raw:?}");
        if let Some(h) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let (kind, target) = h.split_once(':').ok_or_else(|| bad("expected [server:...] or [client:...]"))?;
            let server = match kind.trim() {
                "server" => true,
                "client" => false,
                _ => return Err(bad("expected server or client")),
            };
            let target = match target.trim() {
                "default" | "any" => "default".to_string(),
                t => t.parse::<std::net::SocketAddr>().map_err(|_| bad("expected default or IP:PORT"))?.to_string(),
            };
            out.push((server, target, Profile::default()));
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| bad("expected key = value"))?;
        let (k, v) = (k.trim(), v.trim().trim_matches('"'));
        let p = &mut out.last_mut().ok_or_else(|| bad("setting outside a section"))?.2;
        let path = || if std::path::Path::new(v).is_absolute() { PathBuf::from(v) } else { base.join(v) };
        let yes = || matches!(v.to_ascii_lowercase().as_str(), "yes" | "1" | "true" | "on");
        match k {
            "certificate" => p.certificate = Some(path()),
            "private_key" => p.private_key = Some(path()),
            "ca_list" => p.ca_list = Some(path()),
            "verify_certificate" => p.verify = Some(yes()),
            "require_certificate" => p.require = Some(yes()),
            "server_name" => p.server_name = Some(v.to_string()),
            "crl" => p.crl = Some(path()),
            "ocsp" => p.ocsp = Some(path()),
            "require_ocsp" => p.require_ocsp = Some(yes()),
            "method" | "cipher_list" | "verify_depth" | "server_id" | "server_name_mode" | "tls_method" => {}
            _ => return Err(bad("unknown key")),
        }
    }
    Ok(out)
}

/// `verify_certificate = no` towards a peer: accept any server certificate.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The certificate checks of webpki, then the OCSP response the server
/// stapled (see the module's notes).
#[derive(Debug)]
struct StapleChecked {
    inner: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
    required: bool,
}

impl StapleChecked {
    fn issuer(&self, leaf: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> Option<crate::ocsp::Issuer> {
        let name = crate::ocsp::issuer_name(leaf)?;
        intermediates
            .iter()
            .filter_map(|c| crate::ocsp::Issuer::of_cert(c))
            .find(|i| i.subject == name)
            .or_else(|| self.roots.roots.iter().map(|a| crate::ocsp::Issuer::of_anchor(&a.subject, &a.subject_public_key_info)).find(|i| i.subject == name))
    }
}

impl rustls::client::danger::ServerCertVerifier for StapleChecked {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        let verified = rustls::client::danger::ServerCertVerified::assertion;
        let unproven = || {
            if self.required { Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)) } else { Ok(verified()) }
        };
        if ocsp.is_empty() {
            return unproven();
        }
        let Some(issuer) = self.issuer(leaf, intermediates) else { return unproven() };
        match crate::ocsp::check(ocsp, leaf, &issuer, now.as_secs()) {
            Ok(crate::ocsp::Status::Good) => Ok(verified()),
            Ok(crate::ocsp::Status::Revoked) => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)),
            Ok(crate::ocsp::Status::Unknown) | Err(_) => unproven(),
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Clone)]
pub struct TlsConfig {
    pub server: Option<Arc<ServerConfig>>,
    pub client: Option<Arc<ClientConfig>>,
    /// `[server:IP:PORT]` profiles, by local listener address.
    pub server_by_local: HashMap<std::net::SocketAddr, Arc<ServerConfig>>,
    /// `[client:IP:PORT]` profiles: config and the name to verify/send as SNI.
    pub client_by_peer: HashMap<std::net::SocketAddr, (Arc<ClientConfig>, Option<String>)>,
}

impl TlsConfig {
    /// Server config for a connection accepted on `local`.
    pub fn server_for(&self, local: Option<std::net::SocketAddr>) -> Option<Arc<ServerConfig>> {
        local.and_then(|l| self.server_by_local.get(&l).cloned()).or_else(|| self.server.clone())
    }

    /// Client config (and name to verify) for an outbound connection.
    pub fn client_for(&self, peer: &std::net::SocketAddr) -> Option<(Arc<ClientConfig>, Option<String>)> {
        self.client_by_peer.get(peer).cloned().or_else(|| self.client.clone().map(|c| (c, None)))
    }
}

fn roots_of(ca: &PathBuf) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for c in certs(ca)? {
        roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
    }
    Ok(Arc::new(roots))
}

/// Session resumption settings for a server config.
fn resumption(cfg: &mut ServerConfig, f: &TlsFiles) -> Result<(), String> {
    if let Some(n) = f.session_cache {
        cfg.session_storage = if n == 0 { Arc::new(rustls::server::NoServerSessionStorage {}) } else { rustls::server::ServerSessionMemoryCache::new(n) };
    }
    if f.tickets {
        cfg.ticketer = rustls::crypto::ring::Ticketer::new().map_err(|e| format!("tls tickets: {e}"))?;
    }
    Ok(())
}

fn crls_of(p: &PathBuf) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let v = CertificateRevocationListDer::pem_file_iter(p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if v.is_empty() {
        return Err(format!("{}: no CRLs found", p.display()));
    }
    Ok(v)
}

/// A client-certificate verifier for `roots`, with the CRLs in `crl`.
fn client_verifier(roots: Arc<RootCertStore>, crl: Option<&PathBuf>, provider: &Arc<CryptoProvider>) -> Result<ClientCertVerifierBuilder, String> {
    let v = WebPkiClientVerifier::builder_with_provider(roots, provider.clone());
    Ok(match crl {
        Some(c) => v.with_crls(crls_of(c)?).only_check_end_entity_revocation().allow_unknown_revocation_status().enforce_revocation_expiration(),
        None => v,
    })
}

/// A client config builder that verifies servers against `roots`, with the
/// CRLs in `crl`, and checks the OCSP responses they staple.
fn server_verified(
    b: rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>,
    roots: Arc<RootCertStore>,
    crl: Option<&PathBuf>,
    require_ocsp: bool,
    provider: &Arc<CryptoProvider>,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, String> {
    let v = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone());
    let v = match crl {
        Some(c) => v.with_crls(crls_of(c)?).only_check_end_entity_revocation().allow_unknown_revocation_status().enforce_revocation_expiration(),
        None => v,
    };
    let inner = v.build().map_err(|e| format!("server verifier: {e}"))?;
    Ok(b.dangerous().with_custom_certificate_verifier(Arc::new(StapleChecked { inner, roots, required: require_ocsp })))
}

fn certs(p: &PathBuf) -> Result<Vec<CertificateDer<'static>>, String> {
    let v = CertificateDer::pem_file_iter(p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if v.is_empty() {
        return Err(format!("{}: no certificates found", p.display()));
    }
    Ok(v)
}

fn key(p: &PathBuf) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn certified(provider: &CryptoProvider, c: &PathBuf, k: &PathBuf, ocsp: Option<&PathBuf>) -> Result<Arc<CertifiedKey>, String> {
    let signing = provider.key_provider.load_private_key(key(k)?).map_err(|e| format!("{}: {e}", k.display()))?;
    let mut ck = CertifiedKey::new(certs(c)?, signing);
    if let Some(o) = ocsp {
        let der = std::fs::read(o).map_err(|e| format!("{}: {e}", o.display()))?;
        // An OCSPResponse is a DER SEQUENCE.
        if der.first() != Some(&0x30) {
            return Err(format!("{}: not a DER OCSP response", o.display()));
        }
        ck.ocsp = Some(der);
    }
    Ok(Arc::new(ck))
}

/// SNI → certificate, falling back to the default certificate.
#[derive(Debug)]
struct SniResolver {
    by_name: HashMap<String, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        hello.server_name().and_then(|n| self.by_name.get(&n.to_ascii_lowercase())).or(self.default.as_ref()).cloned()
    }
}

/// The *ring* crypto provider, named explicitly so no TLS config depends on
/// which provider features the dependency graph happens to enable.
// rustls 0.23.48 deprecates this constructor to steer users to aws-lc-rs
// (post-quantum key exchange); ferrosip stays on ring, which needs no C
// toolchain beyond what the static musl build already has.
#[must_use]
#[allow(deprecated, reason = "ferrosip stays on the ring provider; rustls deprecates it only to promote aws-lc-rs")]
pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Every file the TLS configuration reads (the profiles' too), to watch for
/// changes: a refreshed CRL or OCSP response, a renewed certificate.
pub fn files(f: &TlsFiles) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = [&f.cert, &f.key, &f.ca, &f.crl, &f.ocsp, &f.profile].into_iter().flatten().cloned().collect();
    for (_, c, k) in &f.sni {
        out.push(c.clone());
        out.push(k.clone());
    }
    let mut sections = Vec::new();
    if let Some(p) = &f.profile
        && let Ok(text) = std::fs::read_to_string(p)
        && let Ok(s) = parse_profiles(&text, p.parent().unwrap_or(std::path::Path::new(".")))
    {
        sections.extend(s);
    }
    if let Some(t) = &f.profile_text
        && let Ok(s) = parse_profiles(t, std::path::Path::new("/"))
    {
        sections.extend(s);
    }
    for (_, _, p) in sections {
        out.extend([p.certificate, p.private_key, p.ca_list, p.crl, p.ocsp].into_iter().flatten());
    }
    out.sort();
    out.dedup();
    out
}

/// What the files look like now (modification time and length of each):
/// a change means a reload.
pub fn stamp(files: &[PathBuf]) -> Vec<Option<(std::time::SystemTime, u64)>> {
    files.iter().map(|p| std::fs::metadata(p).ok().and_then(|m| Some((m.modified().ok()?, m.len())))).collect()
}

pub fn load(f: &TlsFiles, need_server: bool) -> Result<TlsConfig, String> {
    let provider = ring_provider();
    let mut sections = match &f.profile {
        Some(p) => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            parse_profiles(&text, p.parent().unwrap_or(std::path::Path::new(".")))?
        }
        None => Vec::new(),
    };
    if let Some(t) = &f.profile_text {
        sections.extend(parse_profiles(t, std::path::Path::new("/"))?);
    }
    // [server:default] / [client:default] amend the command-line defaults.
    let mut f = f.clone();
    let mut client_default = Profile::default();
    for (server, target, p) in sections.iter().filter(|s| s.1 == "default") {
        let _ = target;
        if *server {
            if p.certificate.is_some() {
                f.cert.clone_from(&p.certificate);
                f.key.clone_from(&p.private_key);
            }
            if p.ca_list.is_some() {
                f.ca.clone_from(&p.ca_list);
            }
            if let Some(v) = p.verify.or(p.require) {
                f.verify_client = v;
            }
            if p.crl.is_some() {
                f.crl.clone_from(&p.crl);
            }
            if p.ocsp.is_some() {
                f.ocsp.clone_from(&p.ocsp);
            }
        } else {
            client_default = p.clone();
        }
    }
    let f = &f;
    let roots = match client_default.ca_list.as_ref().or(f.ca.as_ref()) {
        Some(ca) => Some(roots_of(ca)?),
        None => None,
    };
    let own = match (&f.cert, &f.key) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };

    // Listeners with a [server:IP:PORT] profile of their own don't need
    // the global certificate (start() checks each listener has one).
    let per_listener = sections.iter().any(|s| s.0 && s.1 != "default");
    let server = if (need_server && !per_listener) || own.is_some() || !f.sni.is_empty() {
        if own.is_none() && f.sni.is_empty() {
            return Err("a TLS/WSS listener needs --tls-cert and --tls-key (or --tls-sni)".into());
        }
        let b = ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
        let b = if f.verify_client {
            let roots = roots.clone().ok_or("--tls-verify-client needs --tls-ca")?;
            let v = client_verifier(roots, f.crl.as_ref(), &provider)?.build().map_err(|e| format!("client verifier: {e}"))?;
            b.with_client_cert_verifier(v)
        } else {
            b.with_no_client_auth()
        };
        let mut by_name = HashMap::new();
        for (name, c, k) in &f.sni {
            by_name.insert(name.to_ascii_lowercase(), certified(&provider, c, k, None)?);
        }
        let default = own.map(|(c, k)| certified(&provider, c, k, f.ocsp.as_ref())).transpose()?;
        let mut cfg = b.with_cert_resolver(Arc::new(SniResolver { by_name, default }));
        resumption(&mut cfg, f)?;
        Some(Arc::new(cfg))
    } else {
        None
    };

    // [server:IP:PORT]: a config of its own for that listener.
    let mut server_by_local = HashMap::new();
    for (_, target, p) in sections.iter().filter(|s| s.0 && s.1 != "default") {
        let addr: std::net::SocketAddr = target.parse().map_err(|_| format!("tls profile: bad address {target}"))?;
        let (Some(c), Some(k)) = (p.certificate.as_ref().or(f.cert.as_ref()), p.private_key.as_ref().or(f.key.as_ref())) else {
            return Err(format!("tls profile [server:{target}]: needs certificate and private_key"));
        };
        let b = ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
        let verify = p.verify.unwrap_or(f.verify_client);
        let b = if verify {
            let ca = p.ca_list.as_ref().or(f.ca.as_ref()).ok_or_else(|| format!("tls profile [server:{target}]: verify_certificate needs ca_list"))?;
            let v = client_verifier(roots_of(ca)?, p.crl.as_ref().or(f.crl.as_ref()), &provider)?;
            let v = if p.require.unwrap_or(true) { v } else { v.allow_unauthenticated() };
            b.with_client_cert_verifier(v.build().map_err(|e| format!("client verifier: {e}"))?)
        } else {
            b.with_no_client_auth()
        };
        let mut cfg = b.with_cert_resolver(Arc::new(SniResolver { by_name: HashMap::new(), default: Some(certified(&provider, c, k, p.ocsp.as_ref())?) }));
        resumption(&mut cfg, f)?;
        server_by_local.insert(addr, Arc::new(cfg));
    }

    // [client:IP:PORT]: our certificate, CA and verification for that peer.
    let mut client_by_peer = HashMap::new();
    for (_, target, p) in sections.iter().filter(|s| !s.0 && s.1 != "default") {
        let addr: std::net::SocketAddr = target.parse().map_err(|_| format!("tls profile: bad address {target}"))?;
        let b = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
        let b = if p.verify.or(client_default.verify).unwrap_or(true) {
            let ca = p.ca_list.as_ref().or(client_default.ca_list.as_ref()).or(f.ca.as_ref());
            let roots = ca.map(roots_of).transpose()?.ok_or_else(|| format!("tls profile [client:{target}]: needs ca_list (or verify_certificate = no)"))?;
            let require = p.require_ocsp.or(client_default.require_ocsp).unwrap_or(f.require_ocsp);
            server_verified(b, roots, p.crl.as_ref().or(client_default.crl.as_ref()).or(f.crl.as_ref()), require, &provider)?
        } else {
            b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider.clone())))
        };
        let cert = p.certificate.as_ref().or(client_default.certificate.as_ref()).or(f.cert.as_ref());
        let pkey = p.private_key.as_ref().or(client_default.private_key.as_ref()).or(f.key.as_ref());
        let cfg = match (cert, pkey) {
            (Some(c), Some(k)) => b.with_client_auth_cert(certs(c)?, key(k)?).map_err(|e| format!("client cert: {e}"))?,
            _ => b.with_no_client_auth(),
        };
        client_by_peer.insert(addr, (Arc::new(cfg), p.server_name.clone().or(client_default.server_name.clone())));
    }

    let client = match roots {
        Some(roots) => {
            let b = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
            let b =
                server_verified(b, roots, client_default.crl.as_ref().or(f.crl.as_ref()), client_default.require_ocsp.unwrap_or(f.require_ocsp), &provider)?;
            let own = match (&client_default.certificate, &client_default.private_key) {
                (Some(c), Some(k)) => Some((c, k)),
                _ => own,
            };
            let cfg = match own {
                Some((c, k)) => b.with_client_auth_cert(certs(c)?, key(k)?).map_err(|e| format!("client cert: {e}"))?,
                None => b.with_no_client_auth(),
            };
            Some(Arc::new(cfg))
        }
        None => None,
    };
    Ok(TlsConfig { server, client, server_by_local, client_by_peer })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_files_to_watch_and_their_changes() {
        let dir = std::env::temp_dir().join(format!("sip-tls-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crl = dir.join("peers.crl");
        std::fs::write(&crl, "one").unwrap();
        let f = TlsFiles {
            cert: Some(dir.join("a.pem")),
            crl: Some(crl.clone()),
            profile_text: Some(format!("[client:10.0.0.1:5061]\nca_list = {}\ncrl = {}\n", dir.join("p.ca").display(), crl.display())),
            ..TlsFiles::default()
        };
        let files = files(&f);
        assert_eq!(files, vec![dir.join("a.pem"), dir.join("p.ca"), crl.clone()], "the profiles' files too, once each");
        let before = stamp(&files);
        assert_eq!(before, stamp(&files), "nothing changed");
        std::fs::write(&crl, "a longer one").unwrap();
        assert_ne!(before, stamp(&files), "a rewritten CRL is a change");
        std::fs::remove_dir_all(&dir).ok();
    }

    use super::*;
    use std::net::SocketAddr;
    use std::path::Path;

    #[test]
    fn profile_sections_and_keys() {
        let text = "# comment\n\
[server:default]\n\
certificate = cert.pem\n\
private_key = \"/abs/key.pem\"\n\
verify_certificate = YES\n\
\n\
[ client : 192.0.2.1:5061 ]\n\
server_name = sip.example # trailing comment\n\
require_certificate = off\n\
ca_list = ca/x.pem\n\
method = TLSv1.2+\n\
[client:[2001:db8:0::1]:5061]\n\
verify_certificate = 0\n\
[server:any]\n";
        let s = parse_profiles(text, Path::new("/etc/f")).unwrap();
        let heads: Vec<(bool, &str)> = s.iter().map(|x| (x.0, x.1.as_str())).collect();
        assert_eq!(heads, [(true, "default"), (false, "192.0.2.1:5061"), (false, "[2001:db8::1]:5061"), (true, "default")]);
        let p = &s[0].2;
        assert_eq!(p.certificate.as_deref(), Some(Path::new("/etc/f/cert.pem")), "relative to the profile");
        assert_eq!(p.private_key.as_deref(), Some(Path::new("/abs/key.pem")), "absolute kept, quotes removed");
        assert_eq!((p.verify, p.require), (Some(true), None));
        let p = &s[1].2;
        assert_eq!(p.server_name.as_deref(), Some("sip.example"));
        assert_eq!((p.verify, p.require), (None, Some(false)));
        assert_eq!(p.ca_list.as_deref(), Some(Path::new("/etc/f/ca/x.pem")));
        assert_eq!(s[2].2.verify, Some(false));
    }

    /// Whether a client with `cfg` and a server with `srv` complete a handshake (in memory).
    fn mem_handshake(cli: Arc<ClientConfig>, srv: Arc<ServerConfig>) -> bool {
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let mut c = rustls::ClientConnection::new(cli, name).unwrap();
        let mut s = rustls::ServerConnection::new(srv).unwrap();
        for _ in 0..10 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if s.read_tls(&mut buf.as_slice()).is_err() || s.process_new_packets().is_err() {
                return false;
            }
            buf.clear();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if c.read_tls(&mut buf.as_slice()).is_err() || c.process_new_packets().is_err() {
                return false;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return true;
            }
        }
        false
    }

    #[test]
    fn crls_refuse_revoked_peers_on_both_sides() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/crl");
        let files = |leaf: &str, crl: bool| TlsFiles {
            cert: Some(d.join(format!("{leaf}.pem"))),
            key: Some(d.join(format!("{leaf}.key"))),
            ca: Some(d.join("ca.pem")),
            verify_client: true,
            crl: crl.then(|| d.join("crl.pem")),
            ..TlsFiles::default()
        };
        let pair = |client: &str, server: &str, crl: bool| {
            let (Ok(c), Ok(s)) = (load(&files(client, crl), true), load(&files(server, crl), true)) else { panic!("load") };
            mem_handshake(c.client.unwrap(), s.server.unwrap())
        };
        assert!(pair("ok", "ok", true), "neither revoked");
        assert!(!pair("revoked", "ok", true), "the server refuses a revoked client");
        assert!(!pair("ok", "revoked", true), "the client refuses a revoked server");
        assert!(pair("revoked", "revoked", false), "without the CRL both pass");

        // In a profile, relative to the file.
        let text = "[server:default]\ncrl = crl.pem\n";
        assert_eq!(parse_profiles(text, &d).unwrap()[0].2.crl.as_deref(), Some(d.join("crl.pem").as_path()));
        let bad = TlsFiles { crl: Some(d.join("ca.pem")), ..files("ok", false) };
        assert!(load(&bad, true).err().is_some_and(|e| e.contains("no CRLs found")));
    }

    /// Accepts any server, keeping the OCSP response it stapled.
    #[derive(Debug)]
    struct Stapled(Arc<CryptoProvider>, Arc<std::sync::Mutex<Vec<u8>>>);

    impl rustls::client::danger::ServerCertVerifier for Stapled {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            ocsp: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            *self.1.lock().unwrap() = ocsp.to_vec();
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            NoVerify(self.0.clone()).verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            NoVerify(self.0.clone()).verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            NoVerify(self.0.clone()).supported_verify_schemes()
        }
    }

    /// A handshake with a server stapling `staple` (None: nothing), our
    /// side verifying it against the test CA, with `require_ocsp`.
    fn with_staple(staple: Option<&str>, require: bool) -> bool {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ocsp");
        let server = TlsFiles { cert: Some(d.join("server.pem")), key: Some(d.join("server.key")), ocsp: staple.map(|s| d.join(s)), ..TlsFiles::default() };
        let Ok(srv) = load(&server, true) else { panic!("load the server") };
        let client = TlsFiles { ca: Some(d.join("ca.pem")), require_ocsp: require, ..TlsFiles::default() };
        let Ok(cli) = load(&client, false) else { panic!("load the client") };
        mem_handshake(cli.client.unwrap(), srv.server.unwrap())
    }

    #[test]
    fn a_stapled_ocsp_response_is_checked() {
        // By default only a revocation the response proves fails.
        assert!(with_staple(None, false), "nothing stapled");
        assert!(with_staple(Some("good.ocsp"), false));
        assert!(with_staple(Some("delegated-good.ocsp"), false));
        assert!(!with_staple(Some("revoked.ocsp"), false), "revoked by the CA");
        assert!(!with_staple(Some("delegated-revoked.ocsp"), false), "revoked by the CA's responder");
        assert!(with_staple(Some("forged-revoked.ocsp"), false), "a forged response proves nothing");
        // require_ocsp: only a valid "good" will do.
        assert!(!with_staple(None, true), "nothing stapled");
        assert!(with_staple(Some("good.ocsp"), true));
        assert!(with_staple(Some("delegated-good.ocsp"), true));
        assert!(!with_staple(Some("forged-good.ocsp"), true), "signed by another CA");
        assert!(!with_staple(Some("revoked.ocsp"), true));
        // In a profile, and from the default section's flag.
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ocsp");
        assert_eq!(parse_profiles("[client:default]\nrequire_ocsp = yes\n", &d).unwrap()[0].2.require_ocsp, Some(true));
    }

    #[test]
    fn the_ocsp_response_is_stapled() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/crl");
        let files = TlsFiles { cert: Some(d.join("ok.pem")), key: Some(d.join("ok.key")), ocsp: Some(d.join("ok.ocsp")), ..TlsFiles::default() };
        let Ok(srv) = load(&files, true) else { panic!("load") };
        let p = Arc::new(rustls::crypto::ring::default_provider());
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cli = ClientConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Stapled(p, got.clone())))
            .with_no_client_auth();
        assert!(mem_handshake(Arc::new(cli), srv.server.unwrap()));
        assert_eq!(*got.lock().unwrap(), std::fs::read(d.join("ok.ocsp")).unwrap());

        // In a profile; and a file that isn't DER is refused.
        assert_eq!(parse_profiles("[server:default]\nocsp = ok.ocsp\n", &d).unwrap()[0].2.ocsp.as_deref(), Some(d.join("ok.ocsp").as_path()));
        let bad = TlsFiles { ocsp: Some(d.join("ok.pem")), ..files };
        assert!(load(&bad, true).err().is_some_and(|e| e.contains("not a DER OCSP response")));
    }

    #[test]
    fn profile_errors_name_the_line() {
        let cases: &[(&str, &str)] = &[
            ("certificate = x\n", "line 1: setting outside a section"),
            ("[server]\n", "line 1: expected [server:...] or [client:...]"),
            ("[proxy:default]\n", "line 1: expected server or client"),
            ("[server:host.example:5061]\n", "line 1: expected default or IP:PORT"),
            ("[server:default]\nbogus = 1\n", "line 2: unknown key"),
            ("[server:default]\njust words\n", "line 2: expected key = value"),
        ];
        for (text, want) in cases {
            let e = parse_profiles(text, Path::new("/")).unwrap_err();
            assert!(e.contains(want), "{text:?}: {e}");
        }
    }

    fn dummy_server() -> Arc<ServerConfig> {
        let p = ring_provider();
        let b = ServerConfig::builder_with_provider(p).with_safe_default_protocol_versions().unwrap().with_no_client_auth();
        Arc::new(b.with_cert_resolver(Arc::new(SniResolver { by_name: HashMap::new(), default: None })))
    }

    fn dummy_client() -> Arc<ClientConfig> {
        let p = ring_provider();
        let b = ClientConfig::builder_with_provider(p).with_safe_default_protocol_versions().unwrap();
        Arc::new(b.with_root_certificates(RootCertStore::empty()).with_no_client_auth())
    }

    #[test]
    fn per_listener_and_per_peer_configs_win_over_the_default() {
        let (srv_default, srv_local, cli_default, cli_peer) = (dummy_server(), dummy_server(), dummy_client(), dummy_client());
        let local: SocketAddr = "192.0.2.10:5061".parse().unwrap();
        let peer: SocketAddr = "192.0.2.20:5061".parse().unwrap();
        let cfg = TlsConfig {
            server: Some(srv_default.clone()),
            client: Some(cli_default.clone()),
            server_by_local: HashMap::from([(local, srv_local.clone())]),
            client_by_peer: HashMap::from([(peer, (cli_peer.clone(), Some("sip.example".into())))]),
        };
        assert!(Arc::ptr_eq(&cfg.server_for(Some(local)).unwrap(), &srv_local));
        assert!(Arc::ptr_eq(&cfg.server_for(Some("192.0.2.10:5062".parse().unwrap())).unwrap(), &srv_default), "other port");
        assert!(Arc::ptr_eq(&cfg.server_for(None).unwrap(), &srv_default));
        let (c, name) = cfg.client_for(&peer).unwrap();
        assert!(Arc::ptr_eq(&c, &cli_peer) && name.as_deref() == Some("sip.example"));
        let (c, name) = cfg.client_for(&"192.0.2.21:5061".parse().unwrap()).unwrap();
        assert!(Arc::ptr_eq(&c, &cli_default) && name.is_none());
        let bare = TlsConfig { server: None, client: None, server_by_local: HashMap::new(), client_by_peer: HashMap::new() };
        assert!(bare.server_for(Some(local)).is_none() && bare.client_for(&peer).is_none());
    }

    #[test]
    fn load_checks_without_files() {
        let err = |f: &TlsFiles, need| load(f, need).err().unwrap_or_default();
        assert!(err(&TlsFiles::default(), true).contains("needs --tls-cert"), "a TLS listener needs a certificate");
        let half = TlsFiles { cert: Some("/nonexistent/c.pem".into()), ..TlsFiles::default() };
        assert_eq!(err(&half, false), "--tls-cert and --tls-key go together");
        let p = |t: &str| TlsFiles { profile_text: Some(t.into()), ..TlsFiles::default() };
        assert!(err(&p("[client:192.0.2.1:5061]\n"), false).contains("needs ca_list"), "verification needs a CA");
        assert!(err(&p("[server:192.0.2.1:5061]\n"), false).contains("needs certificate and private_key"));
        // No CA needed when the peer's certificate isn't verified.
        let cfg = load(&p("[client:192.0.2.1:5061]\nverify_certificate = no\nserver_name = sip.example\n"), false).unwrap();
        let (_, name) = cfg.client_for(&"192.0.2.1:5061".parse().unwrap()).unwrap();
        assert_eq!(name.as_deref(), Some("sip.example"));
        assert!(cfg.server.is_none() && cfg.client.is_none());
        // [client:default] settings reach the per-peer profiles.
        let cfg = load(&p("[client:default]\nverify_certificate = no\nserver_name = d.example\n[client:192.0.2.1:5061]\n"), false).unwrap();
        assert_eq!(cfg.client_for(&"192.0.2.1:5061".parse().unwrap()).unwrap().1.as_deref(), Some("d.example"));
        assert!(load(&TlsFiles::default(), false).unwrap().server.is_none(), "nothing configured, nothing needed");
    }

    use test_pki::{etc, handshake, own, pki};

    fn client_conn(cfg: Arc<ClientConfig>, name: &str) -> rustls::Connection {
        let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
        rustls::ClientConnection::new(cfg, name).unwrap().into()
    }

    fn server_conn(cfg: Arc<ServerConfig>) -> rustls::Connection {
        rustls::ServerConnection::new(cfg).unwrap().into()
    }

    /// A client that verifies the server against the test CA but has no certificate.
    fn anonymous_client() -> Arc<ClientConfig> {
        let p = ring_provider();
        let b = ClientConfig::builder_with_provider(p).with_safe_default_protocol_versions().unwrap();
        Arc::new(b.with_root_certificates(roots_of(&etc("ca.pem")).unwrap()).with_no_client_auth())
    }

    fn connects(c: Arc<ClientConfig>, name: &str, s: Arc<ServerConfig>) -> Result<(), rustls::Error> {
        handshake(&mut client_conn(c, name), &mut server_conn(s))
    }

    #[test]
    fn verify_certificate_no_accepts_a_server_certificate_for_another_name() {
        let peer: std::net::SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let f = TlsFiles { profile_text: Some("[client:127.0.0.1:5061]\nverify_certificate = no\n".into()), ..pki() };
        let cfg = load(&f, true).unwrap();
        let server = cfg.server.clone().unwrap();
        let (unverified, _) = cfg.client_for(&peer).unwrap();
        assert!(connects(cfg.client.clone().unwrap(), "localhost", server.clone()).is_ok(), "the default client verifies by name");
        assert!(connects(cfg.client.clone().unwrap(), "wrong.example", server.clone()).is_err(), "and refuses a name the certificate lacks");
        assert!(connects(unverified.clone(), "wrong.example", server).is_ok(), "TLS 1.3");
        // TLS 1.2 checks its signatures through the other verifier method.
        let p = ring_provider();
        let (c, k) = own();
        let tls12 = ServerConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs(&c).unwrap(), key(&k).unwrap())
            .unwrap();
        let mut cli = client_conn(unverified, "wrong.example");
        handshake(&mut cli, &mut server_conn(Arc::new(tls12))).unwrap();
        assert_eq!(cli.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn session_cache_and_tickets_settings() {
        let server = |f: TlsFiles| load(&f, true).unwrap().server.unwrap();
        assert!(!server(TlsFiles { session_cache: Some(0), ..pki() }).session_storage.can_cache(), "0 turns the cache off");
        assert!(server(TlsFiles { session_cache: Some(16), ..pki() }).session_storage.can_cache());
        assert!(!server(pki()).ticketer.enabled(), "no tickets by default");
        assert!(server(TlsFiles { tickets: true, ..pki() }).ticketer.enabled());
    }

    #[test]
    fn unreadable_certificate_files_name_the_file() {
        let dir = std::env::temp_dir().join(format!("sip-transport-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let garbled = dir.join("garbled.pem");
        std::fs::write(&garbled, "-----BEGIN CERTIFICATE-----\n@@@@ not base64 @@@@\n-----END CERTIFICATE-----\n").unwrap();
        let (_, k) = own();
        let cases: &[(PathBuf, &str)] =
            &[(etc("missing.pem"), "missing.pem: "), (garbled.clone(), "garbled.pem: "), (etc("server.key.pem"), "server.key.pem: no certificates found")];
        for (cert, want) in cases {
            let f = TlsFiles { cert: Some(cert.clone()), key: Some(k.clone()), ..TlsFiles::default() };
            let e = load(&f, true).err().unwrap_or_default();
            assert!(e.contains(want), "{}: {e}", cert.display());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn server_default_profile_sets_certificate_ca_and_client_verification() {
        let (c, k) = own();
        let text = format!(
            "[server:default]\ncertificate = {}\nprivate_key = {}\nca_list = {}\nverify_certificate = yes\n",
            c.display(),
            k.display(),
            etc("ca.pem").display()
        );
        let cfg = load(&TlsFiles { profile_text: Some(text), ..TlsFiles::default() }, true).unwrap();
        let server = cfg.server.clone().unwrap();
        let client = cfg.client.clone().unwrap();
        assert!(client.client_auth_cert_resolver.has_certs(), "the server certificate doubles as our client certificate");
        assert!(connects(client, "localhost", server.clone()).is_ok());
        assert!(connects(anonymous_client(), "localhost", server).is_err(), "a client without a certificate is refused");
    }

    #[test]
    fn per_listener_client_verification() {
        let local: std::net::SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let ca = etc("ca.pem");
        let listener = |extra: &str| {
            let text = format!("[server:127.0.0.1:5061]\nverify_certificate = yes\n{extra}");
            load(&TlsFiles { profile_text: Some(text), ..pki() }, false).map(|c| c.server_for(Some(local)).unwrap())
        };
        let optional = listener(&format!("require_certificate = no\nca_list = {}\n", ca.display())).unwrap();
        assert!(connects(anonymous_client(), "localhost", optional).is_ok(), "require_certificate = no");
        let required = listener(&format!("ca_list = {}\n", ca.display())).unwrap();
        assert!(connects(anonymous_client(), "localhost", required).is_err(), "required by default once verified");
        // The command-line CA serves when the profile has none.
        assert!(listener("").is_ok());
        let no_ca = |t: &str| TlsFiles { ca: None, profile_text: Some(t.into()), ..pki() };
        let e = load(&no_ca("[server:127.0.0.1:5061]\nverify_certificate = yes\n"), false).err().unwrap_or_default();
        assert!(e.contains("[server:127.0.0.1:5061]: verify_certificate needs ca_list"), "{e}");
    }

    #[test]
    fn client_default_certificate_is_presented_to_every_server() {
        let (c, k) = own();
        let ca_only = TlsFiles { ca: Some(etc("ca.pem")), ..TlsFiles::default() };
        assert!(!load(&ca_only, false).unwrap().client.unwrap().client_auth_cert_resolver.has_certs(), "no certificate of our own");
        let text = format!("[client:default]\ncertificate = {}\nprivate_key = {}\n", c.display(), k.display());
        let cfg = load(&TlsFiles { profile_text: Some(text), ..ca_only }, false).unwrap();
        assert!(cfg.server.is_none());
        assert!(cfg.client.unwrap().client_auth_cert_resolver.has_certs());
    }
}

/// The test PKI under etc/tls (etc/tls/gen-certs.sh) and an in-memory
/// handshake, for the TLS tests of this crate.
#[cfg(test)]
pub(crate) mod test_pki {
    use super::TlsFiles;
    use std::path::{Path, PathBuf};

    pub(crate) fn etc(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../etc/tls").join(name)
    }

    /// The certificate for 127.0.0.1 / localhost and its key.
    pub(crate) fn own() -> (PathBuf, PathBuf) {
        (etc("server.pem"), etc("server.key.pem"))
    }

    /// Our certificate and key, and the CA that signed it.
    pub(crate) fn pki() -> TlsFiles {
        let (c, k) = own();
        TlsFiles { cert: Some(c), key: Some(k), ca: Some(etc("ca.pem")), ..TlsFiles::default() }
    }

    fn pump(from: &mut rustls::Connection, to: &mut rustls::Connection) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            to.read_tls(&mut rd).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    /// Run the handshake between `c` and `s` in memory, until neither has
    /// anything left to send (session tickets included).
    pub(crate) fn handshake(c: &mut rustls::Connection, s: &mut rustls::Connection) -> Result<(), rustls::Error> {
        for _ in 0..10 {
            pump(c, s)?;
            pump(s, c)?;
            if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
                return Ok(());
            }
        }
        panic!("handshake did not finish");
    }
}
