//! Digest building blocks: algorithms, qop, hex, constant-time compare, parsing credentials.

use super::*;

impl Alg {
    pub(super) fn parse(s: &[u8]) -> Option<Self> {
        if s.eq_ignore_ascii_case(b"MD5") {
            Some(Alg::Md5)
        } else if s.eq_ignore_ascii_case(b"SHA-256") {
            Some(Alg::Sha256)
        } else if s.eq_ignore_ascii_case(b"SHA-512") {
            Some(Alg::Sha512)
        } else if s.eq_ignore_ascii_case(b"SHA-512-256") {
            Some(Alg::Sha512_256)
        } else {
            None
        }
    }
    /// Lower-case hex digest of `parts` joined by ':'.
    pub(super) fn h(self, parts: &[&[u8]]) -> String {
        let mut buf = Vec::with_capacity(128);
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                buf.push(b':');
            }
            buf.extend_from_slice(p);
        }
        match self {
            Alg::Md5 => hex(&Md5::digest(&buf)),
            Alg::Sha256 => hex(digest(&SHA256, &buf).as_ref()),
            Alg::Sha512 => hex(digest(&SHA512, &buf).as_ref()),
            Alg::Sha512_256 => hex(digest(&SHA512_256, &buf).as_ref()),
        }
    }
    /// The algorithm of a stored HA1, by its length (64 hex digits:
    /// SHA-256 or SHA-512-256, 128: SHA-512).
    pub(super) fn of_ha1(h: &str) -> Self {
        match h.len() {
            128 => Alg::Sha512,
            64 => Alg::Sha256,
            _ => Alg::Md5,
        }
    }
    /// Length of the hex digest.
    pub(super) fn hex_len(self) -> usize {
        match self {
            Alg::Md5 => 32,
            Alg::Sha256 | Alg::Sha512_256 => 64,
            Alg::Sha512 => 128,
        }
    }
}

impl DigestAlg {
    pub(super) const MD5: DigestAlg = DigestAlg { hash: Alg::Md5, sess: false };

    pub(super) fn name(self) -> &'static str {
        match (self.hash, self.sess) {
            (Alg::Md5, false) => "MD5",
            (Alg::Md5, true) => "MD5-sess",
            (Alg::Sha256, false) => "SHA-256",
            (Alg::Sha256, true) => "SHA-256-sess",
            (Alg::Sha512, false) => "SHA-512",
            (Alg::Sha512, true) => "SHA-512-sess",
            (Alg::Sha512_256, false) => "SHA-512-256",
            (Alg::Sha512_256, true) => "SHA-512-256-sess",
        }
    }
    pub(super) fn parse(s: &[u8]) -> Option<Self> {
        let (base, sess) = match s.len().checked_sub(5).and_then(|i| s.split_at_checked(i)) {
            Some((base, suffix)) if suffix.eq_ignore_ascii_case(b"-sess") => (base, true),
            _ => (s, false),
        };
        Some(DigestAlg { hash: Alg::parse(base)?, sess })
    }
    /// HA1 from the user's H(user:realm:password).
    pub(super) fn ha1(self, base: String, nonce: &[u8], cnonce: &[u8]) -> String {
        if self.sess { self.hash.h(&[base.as_bytes(), nonce, cnonce]) } else { base }
    }
}

/// `qop` parameter → challenge flag bits (1 auth, 2 auth-int).
pub(super) fn parse_qop(s: &str) -> Result<u32, String> {
    s.split(',').map(str::trim).filter(|q| !q.is_empty()).try_fold(0, |acc, q| match q.to_ascii_lowercase().as_str() {
        "auth" => Ok(acc | 1),
        "auth-int" => Ok(acc | 2),
        _ => Err(format!("auth: unknown qop {q:?} (auth, auth-int)")),
    })
}

pub(super) fn hex(b: &[u8]) -> String {
    sip_core::hex::lower(b)
}

pub(super) fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    // from_str_radix alone would take a sign ("+f").
    if !s.len().is_multiple_of(2) || !s.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect()
}

/// Constant-time comparison (no early exit on the first differing byte).
pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The value of the header at `off..off + len` of `buf` (after its `Name:`).
pub(super) fn header_value(buf: &[u8], off: usize, len: usize) -> &[u8] {
    let header = off.checked_add(len).and_then(|end| buf.get(off..end)).unwrap_or_default();
    header.splitn(2, |&b| b == b':').nth(1).unwrap_or_default()
}

/// The comma-separated `k=v` items of credentials; a comma or a `\"`
/// inside a quoted-string (RFC 2617 quoted-pair) doesn't end it.
pub(super) fn split_params(s: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut rest, mut quoted, mut escaped) = (Vec::new(), s, false, false);
    while let Some(i) = rest.iter().position(|&c| {
        let end = c == b',' && !quoted;
        match c {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            _ => {}
        }
        end
    }) {
        let (item, tail) = rest.split_at(i);
        out.push(trim(item));
        rest = tail.get(1..).unwrap_or_default();
    }
    out.push(trim(rest));
    out
}

pub(super) fn parse_creds(body: &[u8]) -> Option<Creds<'_>> {
    let (scheme, params) = trim(body).split_at_checked(7)?;
    if !scheme.eq_ignore_ascii_case(b"Digest ") {
        return None;
    }
    let mut c = Creds::default();
    for p in split_params(params) {
        let mut kv = p.splitn(2, |&x| x == b'=');
        let (k, v) = (trim(kv.next()?), trim(kv.next()?));
        let v = v.strip_prefix(b"\"").and_then(|v| v.strip_suffix(b"\"")).unwrap_or(v);
        match k.to_ascii_lowercase().as_slice() {
            b"username" => c.username = v,
            b"realm" => c.realm = v,
            b"nonce" => c.nonce = v,
            b"uri" => c.uri = v,
            b"response" => c.response = v,
            b"algorithm" => c.algorithm = Some(v),
            b"cnonce" => c.cnonce = Some(v),
            b"qop" => c.qop = Some(v),
            b"nc" => c.nc = Some(v),
            _ => {}
        }
    }
    (!c.username.is_empty() && !c.nonce.is_empty() && !c.response.is_empty()).then_some(c)
}
