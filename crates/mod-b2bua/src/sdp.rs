//! The one SDP the bridge writes itself: the answer that keeps the first
//! party on hold while the second one rings.

use std::fmt::Write as _;

/// An answer to `offer` that accepts every stream but sends and receives
/// nothing (`a=inactive`, `c=0.0.0.0`): the same m-lines, each with its
/// first format (and that format's `rtpmap`/`fmtp`). A stream that can't be
/// answered that way (SRTP needs keys) is rejected (port 0).
pub fn hold_answer(offer: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(offer);
    let mut out = String::from("v=0\r\no=ferrosip 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n");
    let mut lines = s.lines().map(str::trim).peekable();
    while let Some(l) = lines.next() {
        let Some(m) = l.strip_prefix("m=") else { continue };
        // This m-line's attributes, up to the next one.
        let mut attrs = Vec::new();
        while let Some(a) = lines.next_if(|n| !n.starts_with("m=")) {
            attrs.push(a);
        }
        let mut parts = m.split_ascii_whitespace();
        let media = parts.next().unwrap_or("audio");
        let _port = parts.next();
        let proto = parts.next().unwrap_or("RTP/AVP");
        let fmt = parts.next().unwrap_or("0");
        if !proto.eq_ignore_ascii_case("RTP/AVP") && !proto.eq_ignore_ascii_case("udp") {
            let _ = write!(out, "m={media} 0 {proto} {fmt}\r\n");
            continue;
        }
        let _ = write!(out, "m={media} 9 {proto} {fmt}\r\n");
        for a in attrs {
            let of_fmt = |name: &str| a.strip_prefix(name).and_then(|r| r.split_ascii_whitespace().next()) == Some(fmt);
            if of_fmt("a=rtpmap:") || of_fmt("a=fmtp:") {
                let _ = write!(out, "{a}\r\n");
            }
        }
        out.push_str("a=inactive\r\n");
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_answer_keeps_every_stream_inactive() {
        let offer = b"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 96 0 101\r\na=rtpmap:96 opus/48000/2\r\na=fmtp:96 useinbandfec=1\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n\
m=video 4002 RTP/SAVP 97\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:abc\r\n";
        let a = String::from_utf8(hold_answer(offer)).unwrap();
        assert_eq!(
            a,
            "v=0\r\no=ferrosip 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
m=audio 9 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\na=fmtp:96 useinbandfec=1\r\na=inactive\r\n\
m=video 0 RTP/SAVP 97\r\n"
        );
        assert!(sip_ua::sdp::is_valid(a.as_bytes()));
    }
}
