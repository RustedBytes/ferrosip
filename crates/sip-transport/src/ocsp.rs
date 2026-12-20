//! Checking the OCSP response a server staples (RFC 6960, RFC 6066 §8).
//!
//! The response must be signed by the certificate's issuer, or by a
//! responder the issuer certified for it (extended key usage `OCSPSigning`,
//! in date); it must name the certificate (its serial, and the issuer's
//! name and key hashes); and it must be current (`thisUpdate` not in the
//! future, `nextUpdate` not past, with five minutes for clocks; with no
//! `nextUpdate`, a week from `thisUpdate`).
//!
//! A small DER reader of its own: only what an OCSP response and a
//! certificate need, every length checked.

use ring::{digest, signature};

/// What a valid response says of the certificate.
#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

/// Slack for clocks.
const SKEW: u64 = 300;
/// How long a response without `nextUpdate` is taken.
const NO_NEXT_UPDATE: u64 = 7 * 24 * 3600;

/// One DER element: its tag and contents, and the whole of it.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
}

/// The elements of `b`, one after another.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn next(&mut self) -> Result<Tlv<'a>, String> {
        let b = self.0;
        let (&tag, rest) = b.split_first().ok_or("DER: truncated")?;
        if tag & 0x1f == 0x1f {
            return Err("DER: long tags are not used here".into());
        }
        let (&first, rest) = rest.split_first().ok_or("DER: truncated")?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return Err("DER: a bad length".into());
            }
            let (digits, rest) = rest.split_at_checked(n).ok_or("DER: truncated")?;
            let len = digits
                .iter()
                .try_fold(0usize, |a, &d| a.checked_mul(256).and_then(|a| a.checked_add(usize::from(d))))
                .ok_or("DER: a bad length")?;
            (len, rest)
        };
        let (value, after) = rest.split_at_checked(len).ok_or("DER: truncated")?;
        let used = b.len().checked_sub(after.len()).ok_or("DER: truncated")?;
        let raw = b.get(..used).ok_or("DER: truncated")?;
        self.0 = after;
        Ok(Tlv { tag, value, raw })
    }

    fn expect(&mut self, tag: u8, what: &str) -> Result<Tlv<'a>, String> {
        let t = self.next().map_err(|e| format!("{what}: {e}"))?;
        if t.tag != tag {
            return Err(format!("{what}: tag {:#x}, not {tag:#x}", t.tag));
        }
        Ok(t)
    }

    /// The next element if it has `tag`.
    fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, String> {
        match self.0.first() {
            Some(&t) if t == tag => self.next().map(Some),
            _ => Ok(None),
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const ENUMERATED: u8 = 0x0a;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const GENERALIZED_TIME: u8 = 0x18;
const UTC_TIME: u8 = 0x17;

// OIDs (contents).
const BASIC_RESPONSE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// What is needed of a certificate.
struct Cert<'a> {
    /// The whole `tbsCertificate`, the signed part.
    tbs: &'a [u8],
    sig_alg: &'a [u8],
    sig: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: u64,
    not_after: u64,
    spki: Key<'a>,
    ocsp_signing: bool,
}

/// A public key: its algorithm's parameters and the key itself.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    /// The `AlgorithmIdentifier`'s parameters, DER (the curve, for EC keys).
    params: &'a [u8],
    /// The BIT STRING's contents, past the unused-bits byte.
    bits: &'a [u8],
}

fn key(spki: Tlv<'_>) -> Result<Key<'_>, String> {
    let mut r = Reader(spki.value);
    let alg = r.expect(SEQUENCE, "spki algorithm")?;
    let mut a = Reader(alg.value);
    a.expect(OID, "spki algorithm oid")?;
    let params = if a.is_empty() { &[][..] } else { a.next()?.raw };
    let bits = r.expect(BIT_STRING, "spki key")?.value;
    let bits = bits.strip_prefix(&[0]).ok_or("spki key: unused bits")?;
    Ok(Key { params, bits })
}

/// Seconds since 1970 of a UTC date and time (Howard Hinnant's
/// days-from-civil).
#[allow(clippy::arithmetic_side_effects, reason = "the year is 1950 to 9999 and the other fields are checked first: no term overflows")]
fn civil(year: i64, mo: i64, d: i64, h: i64, mi: i64, se: i64) -> i64 {
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + se
}

fn time(t: Tlv<'_>) -> Result<u64, String> {
    let s = std::str::from_utf8(t.value).map_err(|_| "time: not ASCII")?;
    let s = s.strip_suffix('Z').ok_or("time: not UTC")?;
    let s = s.split('.').next().unwrap_or(s);
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("time: not digits".into());
    }
    let num = |f: Option<&str>| f.and_then(|f| f.parse::<i64>().ok()).ok_or_else(|| "time: a field".to_string());
    let (year, rest) = match (t.tag, s.len()) {
        (GENERALIZED_TIME, 14) => (num(s.get(..4))?, s.get(4..)),
        (UTC_TIME, 12) => {
            let y = num(s.get(..2))?;
            (if y >= 50 { y.saturating_add(1900) } else { y.saturating_add(2000) }, s.get(2..))
        }
        _ => return Err("time: not a GeneralizedTime or UTCTime".into()),
    };
    let rest = rest.ok_or("time: truncated")?;
    let (mo, d, h, mi, se) = (num(rest.get(0..2))?, num(rest.get(2..4))?, num(rest.get(4..6))?, num(rest.get(6..8))?, num(rest.get(8..10))?);
    if !(1950..=9999).contains(&year) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return Err("time: out of range".into());
    }
    u64::try_from(civil(year, mo, d, h, mi, se)).map_err(|_| "time: before 1970".into())
}

fn cert(der: &[u8]) -> Result<Cert<'_>, String> {
    let c = Reader(der).expect(SEQUENCE, "certificate")?;
    let mut r = Reader(c.value);
    let tbs = r.expect(SEQUENCE, "tbsCertificate")?;
    let sig_alg = r.expect(SEQUENCE, "signatureAlgorithm")?.value;
    let sig = r.expect(BIT_STRING, "signature")?.value.strip_prefix(&[0]).ok_or("signature: unused bits")?;
    let mut t = Reader(tbs.value);
    t.optional(0xa0)?; // version
    let serial = t.expect(INTEGER, "serialNumber")?.value;
    t.expect(SEQUENCE, "signature")?;
    let issuer = t.expect(SEQUENCE, "issuer")?.raw;
    let validity = t.expect(SEQUENCE, "validity")?;
    let mut v = Reader(validity.value);
    let not_before = time(v.next()?)?;
    let not_after = time(v.next()?)?;
    let subject = t.expect(SEQUENCE, "subject")?.raw;
    let spki = key(t.expect(SEQUENCE, "subjectPublicKeyInfo")?)?;
    let mut ocsp_signing = false;
    while !t.is_empty() {
        let e = t.next()?;
        if e.tag != 0xa3 {
            continue; // unique identifiers
        }
        let exts = Reader(e.value).expect(SEQUENCE, "extensions")?;
        let mut x = Reader(exts.value);
        while !x.is_empty() {
            let ext = x.expect(SEQUENCE, "extension")?;
            let mut f = Reader(ext.value);
            let id = f.expect(OID, "extnID")?.value;
            f.optional(0x01)?; // critical
            let value = f.expect(OCTET_STRING, "extnValue")?.value;
            if id == EXT_KEY_USAGE {
                let usages = Reader(value).expect(SEQUENCE, "extKeyUsage")?;
                let mut u = Reader(usages.value);
                while !u.is_empty() {
                    if u.expect(OID, "keyPurpose")?.value == OCSP_SIGNING {
                        ocsp_signing = true;
                    }
                }
            }
        }
    }
    Ok(Cert { tbs: tbs.raw, sig_alg, sig, serial, issuer, subject, not_before, not_after, spki, ocsp_signing })
}

/// Verifies `sig` over `msg` with `key`, by the `AlgorithmIdentifier` `alg`
/// (its contents).
fn verify(alg: &[u8], key: Key<'_>, msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let oid = Reader(alg).expect(OID, "signature algorithm")?.value;
    let curve = Reader(key.params).optional(OID).ok().flatten().map(|t| t.value);
    let algorithm: &dyn signature::VerificationAlgorithm = match (oid, curve) {
        (o, _) if o == RSA_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        (o, _) if o == RSA_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        (o, _) if o == RSA_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        (o, Some(c)) if o == ECDSA_SHA256 && c == P256 => &signature::ECDSA_P256_SHA256_ASN1,
        (o, Some(c)) if o == ECDSA_SHA256 && c == P384 => &signature::ECDSA_P384_SHA256_ASN1,
        (o, Some(c)) if o == ECDSA_SHA384 && c == P256 => &signature::ECDSA_P256_SHA384_ASN1,
        (o, Some(c)) if o == ECDSA_SHA384 && c == P384 => &signature::ECDSA_P384_SHA384_ASN1,
        (o, _) if o == ED25519 => &signature::ED25519,
        _ => return Err("an unsupported signature algorithm".into()),
    };
    signature::UnparsedPublicKey::new(algorithm, key.bits).verify(msg, sig).map_err(|_| "a bad signature".into())
}

/// The issuer of a certificate: its subject (the whole Name) and key (the
/// whole `SubjectPublicKeyInfo`), DER.
pub struct Issuer {
    pub subject: Vec<u8>,
    pub spki: Vec<u8>,
}

/// `contents` as a DER SEQUENCE.
fn sequence(contents: &[u8]) -> Vec<u8> {
    let n = contents.len();
    let mut out = vec![SEQUENCE];
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | u8::try_from(len.len().saturating_sub(skip)).unwrap_or(0));
        out.extend(len.iter().skip(skip));
    }
    out.extend_from_slice(contents);
    out
}

impl Issuer {
    /// From a CA certificate (DER).
    pub fn of_cert(der: &[u8]) -> Option<Self> {
        let c = cert(der).ok()?;
        let c2 = Reader(der).expect(SEQUENCE, "certificate").ok()?;
        let mut t = Reader(Reader(c2.value).expect(SEQUENCE, "tbs").ok()?.value);
        t.optional(0xa0).ok()?;
        for _ in 0..5 {
            t.next().ok()?; // serial, signature, issuer, validity, subject
        }
        let spki = t.expect(SEQUENCE, "spki").ok()?.raw;
        Some(Self { subject: c.subject.to_vec(), spki: spki.to_vec() })
    }

    /// From a trust anchor, whose subject and key are kept without their
    /// outer SEQUENCE.
    pub fn of_anchor(subject: &[u8], spki: &[u8]) -> Self {
        Self { subject: sequence(subject), spki: sequence(spki) }
    }
}

/// The issuer's Name (DER) of the certificate `der`.
pub fn issuer_name(der: &[u8]) -> Option<&[u8]> {
    cert(der).ok().map(|c| c.issuer)
}

/// What the stapled `response` says of the certificate `leaf` (DER), issued
/// by `issuer`, at `now` (seconds since 1970). An error: the response
/// proves nothing (malformed, not for this certificate, not signed by
/// whom it must be, out of date).
pub fn check(response: &[u8], leaf: &[u8], issuer: &Issuer, now: u64) -> Result<Status, String> {
    let leaf = cert(leaf)?;
    let issuer_key = key(Reader(&issuer.spki).expect(SEQUENCE, "issuer key")?)?;

    let outer = Reader(response).expect(SEQUENCE, "OCSPResponse")?;
    let mut r = Reader(outer.value);
    let status = r.expect(ENUMERATED, "responseStatus")?.value;
    if status != [0] {
        return Err(format!("responseStatus {status:?}: not successful"));
    }
    let bytes = r.expect(0xa0, "responseBytes")?;
    let mut b = Reader(Reader(bytes.value).expect(SEQUENCE, "ResponseBytes")?.value);
    if b.expect(OID, "responseType")?.value != BASIC_RESPONSE {
        return Err("not a basic OCSP response".into());
    }
    let basic = Reader(b.expect(OCTET_STRING, "response")?.value).expect(SEQUENCE, "BasicOCSPResponse")?;
    let mut br = Reader(basic.value);
    let tbs = br.expect(SEQUENCE, "tbsResponseData")?;
    let sig_alg = br.expect(SEQUENCE, "signatureAlgorithm")?.value;
    let sig = br.expect(BIT_STRING, "signature")?.value.strip_prefix(&[0]).ok_or("signature: unused bits")?;

    // Signed by the issuer, or by a responder it certified for OCSP.
    if verify(sig_alg, issuer_key, tbs.raw, sig).is_err() {
        let certs = br.optional(0xa0)?.ok_or("not signed by the issuer, and no responder certificate")?;
        let list = Reader(certs.value).expect(SEQUENCE, "certs")?;
        let mut l = Reader(list.value);
        let mut signed = false;
        while !l.is_empty() && !signed {
            let c = l.expect(SEQUENCE, "responder certificate")?;
            let rc = cert(c.raw)?;
            if rc.issuer == issuer.subject
                && rc.ocsp_signing
                && rc.not_before <= now.saturating_add(SKEW)
                && now <= rc.not_after.saturating_add(SKEW)
                && verify(rc.sig_alg, issuer_key, rc.tbs, rc.sig).is_ok()
                && verify(sig_alg, rc.spki, tbs.raw, sig).is_ok()
            {
                signed = true;
            }
        }
        if !signed {
            return Err("not signed by the issuer or a responder it certified".into());
        }
    }

    // The response for this certificate.
    let mut t = Reader(tbs.value);
    t.optional(0xa0)?; // version
    let responder = t.next()?;
    if responder.tag != 0xa1 && responder.tag != 0xa2 {
        return Err("responderID".into());
    }
    t.expect(GENERALIZED_TIME, "producedAt")?;
    let responses = t.expect(SEQUENCE, "responses")?;
    let mut rs = Reader(responses.value);
    while !rs.is_empty() {
        let single = rs.expect(SEQUENCE, "SingleResponse")?;
        let mut s = Reader(single.value);
        let id = s.expect(SEQUENCE, "certID")?;
        let mut i = Reader(id.value);
        let hash_alg = Reader(i.expect(SEQUENCE, "hashAlgorithm")?.value).expect(OID, "hash")?.value;
        let name_hash = i.expect(OCTET_STRING, "issuerNameHash")?.value;
        let key_hash = i.expect(OCTET_STRING, "issuerKeyHash")?.value;
        let serial = i.expect(INTEGER, "serialNumber")?.value;
        let hash = match hash_alg {
            h if h == SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            h if h == SHA256 => &digest::SHA256,
            _ => continue,
        };
        if serial != leaf.serial
            || leaf.issuer != issuer.subject
            || digest::digest(hash, &issuer.subject).as_ref() != name_hash
            || digest::digest(hash, issuer_key.bits).as_ref() != key_hash
        {
            continue;
        }
        let st = s.next()?;
        let status = match st.tag {
            0x80 => Status::Good,
            0xa1 => Status::Revoked,
            0x82 => Status::Unknown,
            _ => return Err("certStatus".into()),
        };
        let this_update = time(s.expect(GENERALIZED_TIME, "thisUpdate")?)?;
        let next_update = match s.optional(0xa0)? {
            Some(n) => time(Reader(n.value).expect(GENERALIZED_TIME, "nextUpdate")?)?,
            None => this_update.saturating_add(NO_NEXT_UPDATE),
        };
        if this_update > now.saturating_add(SKEW) {
            return Err("thisUpdate in the future".into());
        }
        if now > next_update.saturating_add(SKEW) {
            return Err("out of date (nextUpdate past)".into());
        }
        return Ok(status);
    }
    Err("no response for this certificate".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    fn dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ocsp")
    }
    fn der(name: &str) -> Vec<u8> {
        CertificateDer::from_pem_file(dir().join(name)).unwrap().to_vec()
    }
    fn resp(name: &str) -> Vec<u8> {
        std::fs::read(dir().join(name)).unwrap()
    }
    fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    }

    #[test]
    fn what_a_stapled_response_says() {
        let (ca, leaf) = (der("ca.pem"), der("server.pem"));
        let issuer = Issuer::of_cert(&ca).unwrap();
        assert_eq!(check(&resp("good.ocsp"), &leaf, &issuer, now()), Ok(Status::Good));
        assert_eq!(check(&resp("revoked.ocsp"), &leaf, &issuer, now()), Ok(Status::Revoked));
        assert_eq!(check(&resp("delegated-good.ocsp"), &leaf, &issuer, now()), Ok(Status::Good), "a responder the CA certified");
        assert_eq!(check(&resp("delegated-revoked.ocsp"), &leaf, &issuer, now()), Ok(Status::Revoked));
        for forged in ["forged-good.ocsp", "forged-revoked.ocsp"] {
            assert!(check(&resp(forged), &leaf, &issuer, now()).is_err(), "{forged}: signed by another CA of the same name");
        }
    }

    #[test]
    fn a_response_proves_nothing_out_of_date_or_for_another_certificate() {
        let (ca, leaf) = (der("ca.pem"), der("server.pem"));
        let issuer = Issuer::of_cert(&ca).unwrap();
        let good = resp("good.ocsp");
        assert!(check(&good, &leaf, &issuer, now() + 200 * 365 * 86_400).unwrap_err().contains("out of date"));
        assert!(check(&good, &leaf, &issuer, 0).unwrap_err().contains("future"));
        assert!(check(&good, &ca, &issuer, now()).unwrap_err().contains("no response"), "another certificate");
        for n in [0, 1, 10, good.len() / 2, good.len() - 1] {
            assert!(check(&good[..n], &leaf, &issuer, now()).is_err(), "truncated at {n}");
        }
        // producedAt one second on: the signed data changed.
        let mut changed = good.clone();
        let at = changed.windows(2).position(|w| w == [GENERALIZED_TIME, 15]).unwrap() + 15;
        changed[at] = if changed[at] == b'0' { b'1' } else { b'0' };
        assert!(check(&changed, &leaf, &issuer, now()).unwrap_err().contains("not signed"), "signed data changed");
    }

    #[test]
    fn mutated_responses_never_panic() {
        let (ca, leaf) = (der("ca.pem"), der("server.pem"));
        let issuer = Issuer::of_cert(&ca).unwrap();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for name in ["good.ocsp", "delegated-revoked.ocsp"] {
            let base = resp(name);
            for _ in 0..3000 {
                let mut m = base.clone();
                for _ in 0..=rnd() % 4 {
                    let i = usize::try_from(rnd() % m.len() as u64).unwrap();
                    m[i] = u8::try_from(rnd() % 256).unwrap();
                }
                let _status: Result<Status, String> = check(&m, &leaf, &issuer, now());
            }
        }
    }

    #[test]
    fn times() {
        let t = |tag, s: &str| time(Tlv { tag, value: s.as_bytes(), raw: &[] });
        assert_eq!(t(GENERALIZED_TIME, "19700101000000Z"), Ok(0));
        assert_eq!(t(GENERALIZED_TIME, "20261204000305Z"), Ok(1_796_342_585));
        assert_eq!(t(GENERALIZED_TIME, "20261204000305.123Z"), Ok(1_796_342_585));
        assert_eq!(t(UTC_TIME, "261204000305Z"), Ok(1_796_342_585));
        assert!(t(GENERALIZED_TIME, "20261304000305Z").is_err());
        assert!(t(GENERALIZED_TIME, "2026120400030Z").is_err());
    }
}
