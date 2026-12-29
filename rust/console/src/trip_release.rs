//! W13U-x6: TripBuffer releases (the send an engine TripBuffer plugs into), as console/console.js makeTripRelease.
//!
//! POST <console>/api/defend/trip-release with the org id (lower case) in x-xtarwall-defend-org, equal to body.orgId,
//! the signature over the exact body bytes and the body {v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action,
//! sourceKeySha256, source:{ip, asn, country}}, rows} and nothing else. A 429 is retried up to 3 times after its
//! retryAfterSeconds; a 401 means the trip key was rotated (re-pull it). `ConsoleReporter::trip_release` returns the
//! release id only when the console recorded it and an error on every other outcome, so the buffer keeps its rows.

use crate::transport::{Reply, Transport};
use crate::wire::*;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use xdefend::JsValue;

/// the org id header the console reads before a trip-release body
pub const DEFEND_ORG_HEADER: &str = "x-xtarwall-defend-org";
const MAX_BYTES: usize = 3_700_000; // below the console's release body cap (3.8 MB answers 413)
const RETRIES: u32 = 3;
const MAX_SAFE: i64 = (1 << 53) - 1;
/// W13U-x6F (AUTO-SEC W13UX6 2): releases outstanding (queued or in flight) per reporter, by count and body bytes
const MAX_OUTSTANDING: usize = 8;
const MAX_OUTSTANDING_BYTES: usize = 8_000_000;
const ROW_MAX: usize = 10_000; // the console's per-release row cap

/// the one-in-flight gate (taken with a deadline) and the outstanding (count, bytes)
#[derive(Default)]
pub(crate) struct Gate {
    busy: Mutex<bool>,
    cv: Condvar,
    out: Mutex<(usize, usize)>,
}

/// the trip's network source; `None` is sent as null
#[derive(Clone, Debug, Default)]
pub struct TripReleaseSource {
    pub ip: String,
    pub asn: Option<i64>,
    pub country: Option<String>,
}

/// the sealed trip that released the buffer
#[derive(Clone, Debug, Default)]
pub struct TripReleaseTrip {
    pub seq: i64,
    /// defend.incident_opened or decoy.tripped
    pub action: String,
    pub source_key_sha256: String,
    pub source: TripReleaseSource,
}

/// What `ConsoleReporter::trip_release` returns once the console recorded a release (W13U-x6G).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TripReleaseSent {
    /// the console's release id
    pub release_id: String,
    /// malformed rows left out of the release (each dropped alone)
    pub dropped: usize,
}

/// one TripBuffer release (what an engine TripBuffer hands its send)
#[derive(Clone, Debug, Default)]
pub struct TripRelease {
    pub org_id: String,
    pub buffer_id: String,
    pub trip: TripReleaseTrip,
    pub rows: Vec<JsValue>,
}

pub(crate) struct Parts<'a> {
    pub on: bool,
    pub org: &'a str,
    pub key: &'a [u8],
    pub url: &'a str,
    pub transport: &'a Arc<dyn Transport>,
    pub timeout: Duration,
    pub now_ms: &'a dyn Fn() -> f64,
    pub sleep: Option<&'a Arc<dyn Fn(Duration) + Send + Sync>>,
    pub gate: &'a Gate,
    pub deadline: Duration,
}

fn refused(why: &str) -> String {
    format!(
        "console reporter: trip release refused before sending: {}",
        why
    )
}

fn cap_of(k: &str) -> usize {
    match k {
        "at" => 40,
        "ip" => 64,
        "method" => 16,
        "path" => 512,
        "userAgent" => 300,
        _ => 128, // user
    }
}

/// console/console.js pathOnly: absolute form resolved, query and fragment cut, each raw segment cut at its first raw or
/// encoded ';' before decoding, decoded, any decoded ';' cut too, printable ASCII only ("/" if empty)
pub(crate) fn path_only(raw: &str) -> String {
    let mut s: String = if raw.is_empty() {
        "/".into()
    } else {
        raw.into()
    };
    let l = s.to_ascii_lowercase();
    if let Some(rest) = l
        .strip_prefix("http://")
        .or_else(|| l.strip_prefix("https://"))
    {
        let start = s.len() - rest.len();
        s = match s[start..].find(['/', '?', '#']) {
            Some(i) if s.as_bytes()[start + i] == b'/' => s[start + i..].to_string(),
            _ => "/".into(),
        };
    }
    if let Some(i) = s.find(['?', '#']) {
        s.truncate(i);
    }
    // cut a raw segment at its first ';' or %3b (any number of %25 in between), before decoding
    let cut_raw = |g: &str| -> String {
        let b = g.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b';' {
                return g[..i].to_string();
            }
            if b[i] == b'%' {
                let mut j = i + 1;
                while j + 1 < b.len() && b[j] == b'2' && b[j + 1] == b'5' {
                    j += 2;
                }
                if j + 1 < b.len() && b[j] == b'3' && (b[j + 1] | 0x20) == b'b' {
                    return g[..i].to_string();
                }
            }
            i += 1;
        }
        g.to_string()
    };
    let s: Vec<String> = s.split('/').map(cut_raw).collect();
    let s = s.join("/");
    let b = s.as_bytes();
    let mut dec = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // W13U-x6H (AUTO-SEC W13UX6 6): from the bytes, two ASCII hex digits only (a str slice after '%' could split a
        // multi-byte character and panic; from_str_radix took "+5")
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            let h = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            dec.push((h(b[i + 1]) << 4) | h(b[i + 2]));
            i += 3;
            continue;
        }
        dec.push(b[i]);
        i += 1;
    }
    let dec = String::from_utf8_lossy(&dec).into_owned();
    let cut: Vec<&str> = dec
        .split('/')
        .map(|g| g.split(';').next().unwrap_or(""))
        .collect();
    let p = cut.join("/");
    let p = if p.starts_with('/') { p } else { "/".into() };
    let out: String = p.chars().filter(|c| ('!'..='~').contains(c)).collect();
    if out.is_empty() {
        "/".into()
    } else {
        out
    }
}

/// W13U-x6F/x6G (AUTO-SEC W13UX6 3-5): one buffered row through an explicit allow-list (anything else is dropped),
/// sessionSha 64 lower-case hex, absent nullable fields null. The attacker-controlled strings (method, path, userAgent,
/// user) are cut to their caps by code point, never refused; the path first gets touchPath's req.path handling (cut from
/// its first ';', then path_only). A row still malformed after that (not an object, a bad at/ip/sessionSha/status/bytes/
/// provenance, a string field of the wrong type) is None: the caller drops it alone and counts it, so one hostile request
/// never blocks the release.
fn row(x: &JsValue) -> Option<JsValue> {
    if !matches!(x, JsValue::Obj(_)) {
        return None;
    }
    let field = |k: &str| x.get(k).filter(|v| !matches!(v, JsValue::Null));
    let cut = |v: &str, n: usize| -> String { v.chars().take(n).collect() };
    let required = |k: &str| match field(k) {
        Some(JsValue::Str(v)) if !v.is_empty() && v.chars().count() <= cap_of(k) => Some(s(v)),
        _ => None,
    };
    let text = |k: &str| match field(k) {
        None => Some(JsValue::Null),
        Some(JsValue::Str(v)) => Some(s(&cut(v, cap_of(k)))),
        Some(_) => None,
    };
    let whole = |k: &str, hi: f64| match field(k) {
        None => Some(JsValue::Null),
        Some(JsValue::Num(n)) if n.fract() == 0.0 && *n >= 0.0 && *n <= hi => {
            Some(JsValue::Num(*n))
        }
        Some(_) => None,
    };
    let path = match field("path") {
        None => JsValue::Null,
        Some(JsValue::Str(v)) => s(&cut(
            &path_only(v.split(';').next().unwrap_or("")),
            cap_of("path"),
        )),
        Some(_) => return None,
    };
    let sha = match field("sessionSha") {
        None => JsValue::Null,
        Some(JsValue::Str(v))
            if v.len() == 64
                && v.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) =>
        {
            s(v)
        }
        Some(_) => return None,
    };
    let prov = match field("provenance") {
        None => "trip_buffer",
        Some(JsValue::Str(v)) if v == "trip_buffer" || v == "customer_logs" => v.as_str(),
        Some(_) => return None,
    };
    Some(obj(vec![
        ("at", required("at")?),
        ("ip", required("ip")?),
        ("method", text("method")?),
        ("path", path),
        ("status", whole("status", 999.0)?),
        ("bytes", whole("bytes", 1e15)?),
        ("userAgent", text("userAgent")?),
        ("user", text("user")?),
        ("sessionSha", sha),
        ("provenance", s(prov)),
    ]))
}

/// (body, dropped): the release body and how many malformed rows were dropped (W13U-x6G); Err on a bad release shape.
fn body(org: &str, r: &TripRelease) -> Result<(String, usize), String> {
    if r.org_id.to_lowercase() != org {
        return Err(refused("orgId is not this reporter's organization"));
    }
    if !is_uuid(&r.buffer_id) {
        return Err(refused("bufferId must be a lower-case uuid"));
    }
    let t = &r.trip;
    if t.seq < 1 || t.seq > MAX_SAFE {
        return Err(refused("trip.seq must be a whole number of at least 1"));
    }
    if t.action != "defend.incident_opened" && t.action != "decoy.tripped" {
        return Err(refused(
            "trip.action must be defend.incident_opened or decoy.tripped",
        ));
    }
    if t.source_key_sha256.len() != 64
        || !t
            .source_key_sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(refused("trip.sourceKeySha256 must be 64 hex characters"));
    }
    if t.source.ip.is_empty() {
        return Err(refused("trip.source.ip must be an address"));
    }
    if t.source
        .asn
        .is_some_and(|a| !(-MAX_SAFE..=MAX_SAFE).contains(&a))
    {
        return Err(refused("trip.source.asn must be a whole number or null"));
    }
    if r.rows.len() > ROW_MAX {
        return Err(refused(&format!("at most {} rows per release", ROW_MAX)));
    }
    let rows: Vec<JsValue> = r.rows.iter().filter_map(row).collect();
    let dropped = r.rows.len() - rows.len(); // W13U-x6G: malformed rows, dropped alone
    let src = obj(vec![
        ("ip", s(&t.source.ip)),
        (
            "asn",
            t.source
                .asn
                .map_or(JsValue::Null, |a| JsValue::Num(a as f64)),
        ),
        (
            "country",
            t.source.country.as_deref().map_or(JsValue::Null, s),
        ),
    ]);
    let trip = obj(vec![
        ("seq", JsValue::Num(t.seq as f64)),
        ("action", s(&t.action)),
        ("sourceKeySha256", s(&t.source_key_sha256)),
        ("source", src),
    ]);
    let b = obj(vec![
        ("v", JsValue::Num(1.0)),
        ("orgId", s(org)),
        ("kind", s("trip_release")),
        ("bufferId", s(&r.buffer_id)),
        ("trip", trip),
        ("rows", JsValue::Arr(rows)),
    ])
    .stringify();
    if b.len() > MAX_BYTES {
        return Err(refused(&format!(
            "too big ({} bytes, at most {})",
            b.len(),
            MAX_BYTES
        )));
    }
    Ok((b, dropped))
}

/// seconds to wait after a 429: the answer's retryAfterSeconds, else Retry-After, else 1 (1 to 60)
fn retry_after(r: &Reply) -> f64 {
    let from_body = r
        .body
        .as_deref()
        .filter(|b| b.len() <= 64_000)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(JsValue::parse)
        .and_then(|j| j.get("retryAfterSeconds").and_then(|v| v.as_f64()));
    let s = from_body
        .filter(|v| v.is_finite())
        .or_else(|| {
            header(&r.headers, "retry-after")
                .first()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite())
        })
        .unwrap_or(1.0);
    s.clamp(1.0, 60.0)
}

/// a signed recorded answer of ours for the buffer we sent (W13U-x6F, AUTO-SEC W13UX6 1): its non-empty release id
fn recorded(p: &Parts, r: &Reply, buffer_id: &str) -> Option<String> {
    let hs = header(&r.headers, SIGNATURE_HEADER);
    let b = r.body.as_deref()?;
    if hs.len() != 1 || b.len() > MAX_ANSWER {
        return None;
    }
    let (t, mac) = parse_sig(hs[0])?;
    if ((p.now_ms)() / 1000.0 - t as f64).abs() > TOLERANCE_SECONDS
        || !hmac_verify(p.key, &[t.to_string().as_bytes(), b".", b], mac)
    {
        return None;
    }
    let j = JsValue::parse(std::str::from_utf8(b).ok()?)?;
    if j.get("orgId").and_then(|v| v.as_str()) != Some(p.org)
        || j.get("status").and_then(|v| v.as_str()) != Some("recorded")
    {
        return None;
    }
    if j.get("bufferId").and_then(|v| v.as_str()) != Some(buffer_id) {
        return None;
    }
    j.get("releaseId")
        .and_then(|v| v.as_str())
        .filter(|id| !id.is_empty())
        .map(String::from)
}

/// W13U-x6F: `send` returns by a wall-clock deadline counted from the call (`ConsoleOptions::trip_release_deadline`,
/// default 120 s): the queue wait, each attempt with its body read (on its own thread, so a transport that never returns
/// cannot hold it) and every 429 backoff; at most 8 releases and 8,000,000 body bytes outstanding per reporter.
/// It returns the release id and how many malformed rows were dropped (W13U-x6G).
pub(crate) fn send(p: &Parts, rel: &TripRelease) -> Result<TripReleaseSent, String> {
    if !p.on {
        return Err("console reporter: trip release is off (set ConsoleOptions::trip_release to send TripBuffer releases)".into());
    }
    let (b, dropped) = body(p.org, rel)?;
    send_body(p, rel, b).map(|release_id| TripReleaseSent {
        release_id,
        dropped,
    })
}

fn send_body(p: &Parts, rel: &TripRelease, b: String) -> Result<String, String> {
    {
        let mut o = lock(&p.gate.out);
        if o.0 + 1 > MAX_OUTSTANDING || o.1 + b.len() > MAX_OUTSTANDING_BYTES {
            return Err(format!("console reporter: trip release not sent: too many releases outstanding (at most {} and {} bytes)", MAX_OUTSTANDING, MAX_OUTSTANDING_BYTES));
        }
        o.0 += 1;
        o.1 += b.len();
    }
    struct Release<'a>(&'a Gate, usize);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            let mut o = lock(&self.0.out);
            o.0 -= 1;
            o.1 -= self.1;
        }
    }
    let _out = Release(p.gate, b.len());
    let deadline = Instant::now() + p.deadline;
    let late = || {
        format!(
            "console reporter: trip release not recorded: no answer by the deadline ({} ms)",
            p.deadline.as_millis()
        )
    };
    // the one-in-flight gate is taken by wall clock: a release ahead of us never holds it past our deadline
    {
        let mut busy = lock(&p.gate.busy);
        while *busy {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(late());
            }
            busy = p
                .gate
                .cv
                .wait_timeout(busy, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *busy = true;
    }
    struct Held<'a>(&'a Gate);
    impl Drop for Held<'_> {
        fn drop(&mut self) {
            *lock(&self.0.busy) = false;
            self.0.cv.notify_one();
        }
    }
    let _held = Held(p.gate);
    let bytes = Arc::new(b.into_bytes());
    let mut i = 0;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(late());
        }
        let t = ((p.now_ms)() / 1000.0).floor() as i64;
        let sig = sign(p.key, t, &bytes);
        let (tx, rx) = std::sync::mpsc::channel();
        let (tr, url, org, body, timeout) = (
            p.transport.clone(),
            p.url.to_string(),
            p.org.to_string(),
            bytes.clone(),
            p.timeout.min(left),
        );
        std::thread::spawn(move || {
            let headers = [
                ("content-type", "application/json"),
                (DEFEND_ORG_HEADER, org.as_str()),
                (SIGNATURE_HEADER, sig.as_str()),
            ];
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tr.post(&url, &headers, &body, timeout)
            }));
            let _ = tx.send(r);
        });
        let r = match rx.recv_timeout(left) {
            Err(_) => return Err(late()),
            Ok(Ok(Ok(r))) => r,
            Ok(Ok(Err(e))) => return Err(format!("console reporter: trip release not sent (console unreachable: {})", e)),
            Ok(Err(_)) => return Err("console reporter: trip release not sent (console unreachable: the transport panicked)".into()),
        };
        match r.status {
            200 => return recorded(p, &r, &rel.buffer_id).ok_or_else(|| "console reporter: trip release answer did not verify (not counted as recorded)".to_string()),
            429 if i < RETRIES => {
                i += 1;
                let d = Duration::from_secs_f64(retry_after(&r));
                if Instant::now() + d >= deadline {
                    return Err(late());
                }
                let (tx, rx) = std::sync::mpsc::channel::<()>();
                let f = p.sleep.cloned();
                std::thread::spawn(move || {
                    match f {
                        Some(f) => f(d),
                        None => std::thread::sleep(d),
                    }
                    let _ = tx.send(());
                });
                if rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_err() {
                    return Err(late());
                }
            }
            401 => return Err("console reporter: trip release refused (status 401): the trip key was rotated or is wrong; re-pull the trip key from the console".into()),
            s => return Err(format!("console reporter: trip release not recorded (status {})", s)),
        }
    }
}

#[cfg(test)]
mod x6h_tests {
    use super::path_only;

    /// W13U-x6H (AUTO-SEC W13UX6 6): a '%' before a multi-byte character never slices a str mid-character (it panicked),
    /// and only two ASCII hex digits decode ("%+5" is not %05)
    #[test]
    fn x6h_item6_percent_before_multibyte_or_sign_is_literal() {
        for (i, o) in [
            ("/%\u{20ac}", "/%"),
            ("/%a\u{20ac}", "/%a"),
            ("/%\u{1F600}", "/%"),
            ("/%+5", "/%+5"),
            ("/%-5", "/%-5"),
            ("/%5", "/%5"),
            ("/%41", "/A"),
        ] {
            assert_eq!(path_only(i), o, "{:?}", i);
        }
    }
}
