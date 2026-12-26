//! The wire helpers every report shares: the trip key, URL checks, HMAC-SHA256 signatures, uuid4 ids, JS dates and the
//! UTF-16 string caps (the wire contract of console/console.js).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use xdefend::JsValue;

/// The live-defense key is HMAC-SHA256(trip key, this); every event, pull, trap and answer is signed with it.
pub const DEFEND_KEY_CONTEXT: &str = "dh-defend-v1";
/// Carries `t=<unix seconds>,v1=<hex HMAC-SHA256(key, "<t>.<body>")>` on events, pulls, traps and answers.
pub const SIGNATURE_HEADER: &str = "x-xtarwall-defend-signature";
/// The decoy-touch signature header (signed with the raw trip key).
pub const DECOY_SIGNATURE_HEADER: &str = "x-xtarwall-signature";
/// An answer signed further than this from now is refused.
pub const TOLERANCE_SECONDS: f64 = 300.0;
/// An answer body larger than this (declared or actual) is refused, never read past it.
pub const MAX_ANSWER: usize = 1_000_000;

pub(crate) const IP_MAX: usize = 64;
pub(crate) const COUNTRY_MAX: usize = 8;
pub(crate) const USER_AGENT_MAX: usize = 512;
pub(crate) const METHOD_MAX: usize = 16;
pub(crate) const PATH_MAX: usize = 512;

pub(crate) type Clock = Option<std::sync::Arc<dyn Fn() -> f64 + Send + Sync>>;
pub(crate) type ErrFn = Option<std::sync::Arc<dyn Fn(&str) + Send + Sync>>;

pub(crate) fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn wall_ms() -> f64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs_f64() * 1000.0,
        Err(_) => 0.0,
    }
}

/// A number option: the default when missing or not finite, else clamped to lo..hi.
pub(crate) fn clamp(v: Option<f64>, d: f64, lo: f64, hi: f64) -> f64 {
    match v {
        Some(x) if x.is_finite() => x.max(lo).min(hi),
        _ => d,
    }
}

/// The trip key: base64url or base64 (padding optional, surrounding white space ignored); None when it does not decode.
pub(crate) fn decode_key(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// https only, except plain http to this machine's loopback names (localhost, 127.0.0.1, [::1]); no user-info, query or
/// fragment. Returns the URL without its trailing '/'.
pub(crate) fn check_url(raw: &str, who: &str, field: &str) -> Result<String, String> {
    let bad = || format!("{}: {} must be https://<your console>", who, field);
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    let (scheme, rest) = raw.split_once("://").ok_or_else(bad)?;
    let scheme = scheme.to_ascii_lowercase();
    let auth = &rest[..rest.find('/').unwrap_or(rest.len())];
    if auth.contains('@') {
        return Err(format!("{}: {} must not carry a user name or password (user@host)", who, field));
    }
    if raw.contains('?') || raw.contains('#') {
        return Err(format!("{}: {} must not carry a query or fragment", who, field));
    }
    let (host, port) = if let Some(r) = auth.strip_prefix('[') {
        let end = r.find(']').ok_or_else(bad)?;
        (&auth[..end + 2], &r[end + 1..])
    } else {
        match auth.find(':') {
            Some(i) => (&auth[..i], &auth[i..]),
            None => (auth, ""),
        }
    };
    if host.is_empty() || host == "[]" {
        return Err(bad());
    }
    if !port.is_empty() && (!port.starts_with(':') || port.len() > 6 || !port[1..].bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad());
    }
    let h = host.to_ascii_lowercase();
    let base = format!("{}://{}", scheme, rest).trim_end_matches('/').to_string();
    match scheme.as_str() {
        "https" => Ok(base),
        "http" if h == "localhost" || h == "127.0.0.1" || h == "[::1]" => Ok(base),
        _ => Err(format!("{}: {} must be https:// (plain http:// is allowed only for localhost, 127.0.0.1 or [::1] in development); got {}://{}", who, field, scheme, host)),
    }
}

pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Constant-time check of a hex HMAC-SHA256(key, parts) against `want_hex` (64 lower-case hex digits).
pub(crate) fn hmac_verify(key: &[u8], parts: &[&[u8]], want_hex: &str) -> bool {
    let want = match unhex(want_hex) {
        Some(w) if w.len() == 32 => w,
        _ => return false,
    };
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.verify_slice(&want).is_ok()
}

pub(crate) fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    b.chunks(2).map(|p| Some(v(p[0])? << 4 | v(p[1])?)).collect()
}

/// The signature header value for body at unix second t.
pub(crate) fn sign(key: &[u8], t: i64, body: &[u8]) -> String {
    format!("t={},v1={}", t, hex(&hmac_sha256(key, &[t.to_string().as_bytes(), b".", body])))
}

/// Parses `^t=(\d{1,12}),v1=([0-9a-f]{64})$`.
pub(crate) fn parse_sig(v: &str) -> Option<(i64, &str)> {
    let rest = v.strip_prefix("t=")?;
    let (t, mac) = rest.split_once(",v1=")?;
    if t.is_empty() || t.len() > 12 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if mac.len() != 64 || !mac.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some((t.parse().ok()?, mac))
}

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("the system random source");
    b
}

pub(crate) fn uuid4() -> String {
    let mut b = random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

pub(crate) fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b.iter().enumerate().all(|(i, &c)| if [8, 13, 18, 23].contains(&i) { c == b'-' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) })
}

/// JS Date.prototype.toISOString: YYYY-MM-DDTHH:MM:SS.sssZ.
pub(crate) fn iso(msec: f64) -> String {
    let ms = if msec.is_finite() { msec.floor() as i64 } else { 0 };
    let (secs, milli) = (ms.div_euclid(1000), ms.rem_euclid(1000));
    let (days, sod) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // days to civil (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, d, sod / 3600, sod % 3600 / 60, sod % 60, milli)
}

/// s cut to n UTF-16 code units at most (JS slice), never splitting a character.
pub(crate) fn cut(s: &str, n: usize) -> String {
    let mut u = 0;
    for (i, c) in s.char_indices() {
        let w = c.len_utf16();
        if u + w > n {
            return s[..i].to_string();
        }
        u += w;
    }
    s.to_string()
}

pub(crate) fn retryable(status: u16) -> bool {
    status == 0 || status == 429 || status >= 500
}

/// A JSON object in the given key order.
pub(crate) fn obj(fields: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

pub(crate) fn s(v: &str) -> JsValue {
    JsValue::Str(v.to_string())
}

/// The minimal source a report carries: an empty ip / user agent / method, a missing or empty country and a missing or
/// zero ASN are left out (JS undefined); an empty path is left out only when `path_optional` (a rule-only slam).
pub(crate) fn source(ip: &str, asn: Option<u32>, country: Option<&str>, user_agent: &str, method: &str, path: &str, path_optional: bool) -> JsValue {
    let mut f: Vec<(&str, JsValue)> = Vec::new();
    let ip = cut(ip, IP_MAX);
    if !ip.is_empty() {
        f.push(("ip", JsValue::Str(ip)));
    }
    if let Some(a) = asn.filter(|a| *a > 0) {
        f.push(("asn", JsValue::Num(a as f64)));
    }
    if let Some(c) = country.map(|c| cut(c, COUNTRY_MAX)).filter(|c| !c.is_empty()) {
        f.push(("country", JsValue::Str(c)));
    }
    let ua = cut(user_agent, USER_AGENT_MAX);
    if !ua.is_empty() {
        f.push(("userAgent", JsValue::Str(ua)));
    }
    let m = cut(method, METHOD_MAX);
    if !m.is_empty() {
        f.push(("method", JsValue::Str(m)));
    }
    let p = cut(path, PATH_MAX);
    if !(path_optional && p.is_empty()) {
        f.push(("path", JsValue::Str(p)));
    }
    obj(f)
}

pub(crate) fn header<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_is_js_to_iso_string() {
        assert_eq!(iso(0.0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(1766750400123.9), "2025-12-26T12:00:00.123Z");
        assert_eq!(iso(951782400000.0), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso(-1.0), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn cut_counts_utf16_units() {
        assert_eq!(cut("ab😀c", 3), "ab");
        assert_eq!(cut("ab😀c", 4), "ab😀");
        assert_eq!(cut("abc", 8), "abc");
    }

    #[test]
    fn keys_decode_base64url_and_base64() {
        assert_eq!(decode_key("AAEC_-8"), Some(vec![0, 1, 2, 255, 239]));
        assert_eq!(decode_key(" AAEC/+8= "), Some(vec![0, 1, 2, 255, 239]));
        assert_eq!(decode_key("A"), None);
        assert_eq!(decode_key("AA*A"), None);
    }

    #[test]
    fn urls_are_https_or_loopback_http() {
        assert_eq!(check_url("https://c.example/", "r", "u").unwrap(), "https://c.example");
        assert!(check_url("http://127.0.0.1:8080", "r", "u").is_ok());
        assert!(check_url("http://[::1]:1/x", "r", "u").is_ok());
        assert!(check_url("http://localhost", "r", "u").is_ok());
        for bad in ["http://c.example", "https://u:p@c.example", "https://c.example/?a", "https://c.example/#f", "ftp://c.example", "https://", "https://c.example x", "c.example", "https://h:abc"] {
            assert!(check_url(bad, "r", "u").is_err(), "{}", bad);
        }
    }

    #[test]
    fn signatures_parse_and_verify() {
        let k = [7u8; 32];
        let h = sign(&k, 1700000000, b"{}");
        let (t, mac) = parse_sig(&h).unwrap();
        assert_eq!(t, 1700000000);
        assert!(hmac_verify(&k, &[b"1700000000", b".", b"{}"], mac));
        assert!(!hmac_verify(&k, &[b"1700000000", b".", b"{ }"], mac));
        assert!(parse_sig("t=1,v1=ABC").is_none());
        assert!(parse_sig(&format!("t=1234567890123,v1={}", "a".repeat(64))).is_none());
        assert!(is_uuid(&uuid4()));
        assert_eq!(&uuid4()[14..15], "4");
    }
}
