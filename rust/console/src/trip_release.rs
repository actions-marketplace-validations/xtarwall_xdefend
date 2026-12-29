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

/// W13U-x6K (AUTO-SEC W13UX6 10): a share whose post never returns is reclaimed after the deadline + the timeout + this
const HOLD_GRACE: Duration = Duration::from_secs(5); // as JS and Python (W13U-x6J)

/// the one-in-flight gate (taken with a deadline) and the outstanding shares (W13U-x6K: shared with the post threads)
#[derive(Default)]
pub(crate) struct Gate {
    busy: Mutex<bool>,
    cv: Condvar,
    out: Arc<Mutex<Out>>,
    #[cfg(test)]
    skew: Mutex<Duration>,
}

/// W13U-x6K (AUTO-SEC W13UX6 7 + 10): one release's share of the outstanding caps, held by the caller and by every post
/// thread that still has its body or connection
struct Share {
    id: u64,
    bytes: usize,
    start: Instant,
    holders: usize,
}

/// releases outstanding (queued or in flight) by count and body bytes, and the shares that hold them
#[derive(Default)]
struct Out {
    count: usize,
    bytes: usize,
    next: u64,
    shares: Vec<Share>,
}

impl Out {
    /// drops share `id` once; a reclaimed share is gone, so a late holder changes nothing (never below zero)
    fn free(&mut self, id: u64) {
        if let Some(i) = self.shares.iter().position(|s| s.id == id) {
            let s = self.shares.swap_remove(i);
            self.count -= 1;
            self.bytes -= s.bytes;
        }
    }
}

impl Gate {
    #[cfg(not(test))]
    fn now(&self) -> Instant {
        Instant::now()
    }
    #[cfg(test)]
    fn now(&self) -> Instant {
        Instant::now() + *lock(&self.skew)
    }

    /// reclaims (lazily, here) the shares held longer than `stale`, then takes one for `bytes`, or errors past either cap
    fn take(&self, bytes: usize, stale: Duration) -> Result<Slot, String> {
        let now = self.now();
        let mut o = lock(&self.out);
        let dead: Vec<u64> = o
            .shares
            .iter()
            .filter(|s| now.saturating_duration_since(s.start) > stale)
            .map(|s| s.id)
            .collect();
        for id in dead {
            o.free(id);
        }
        if o.count + 1 > MAX_OUTSTANDING || o.bytes + bytes > MAX_OUTSTANDING_BYTES {
            return Err(format!("console reporter: trip release not sent: too many releases outstanding (at most {} and {} bytes)", MAX_OUTSTANDING, MAX_OUTSTANDING_BYTES));
        }
        o.next += 1;
        let id = o.next;
        o.shares.push(Share {
            id,
            bytes,
            start: now,
            holders: 1,
        });
        o.count += 1;
        o.bytes += bytes;
        Ok(Slot {
            out: self.out.clone(),
            id,
        })
    }
}

/// one holder of a share (the caller, or a post thread it is moved into); dropping it lets go, once
struct Slot {
    out: Arc<Mutex<Out>>,
    id: u64,
}

impl Slot {
    /// another holder of the same share
    fn another(&self) -> Slot {
        if let Some(s) = lock(&self.out).shares.iter_mut().find(|s| s.id == self.id) {
            s.holders += 1;
        }
        Slot {
            out: self.out.clone(),
            id: self.id,
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut o = lock(&self.out);
        let last = match o.shares.iter_mut().find(|s| s.id == self.id) {
            Some(s) => {
                s.holders -= 1;
                s.holders == 0
            }
            None => false,
        };
        if last {
            o.free(self.id);
        }
    }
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
    /// W13U-x6K: kept rows whose path lost a later segment to the ';' / '?' / '#' cut after its one decode
    pub path_cut: usize,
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

/// console/console.js tripRowPath (W13U-x6K, AUTO-SEC W13UX6 8-9): absolute form resolved, query and fragment cut,
/// decoded ONCE, printable ASCII only (W13U-x6L: stripped BEFORE the cut), then cut at the first ';', '?', '#' or '%' left
/// (a still-encoded character after one decode is never needed in a reported path; "/" if empty). A raw request-target and its decoded form give the same path, and no matrix
/// parameter, query or fragment (an encoded one included) reaches the body. The bool: the cut dropped a later segment
/// (counted as path_cut).
pub(crate) fn trip_row_path(raw: &str) -> (String, bool) {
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
    let b = s.as_bytes();
    let mut dec: Vec<u8> = Vec::with_capacity(b.len());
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
    // W13U-x6L (AUTO-SEC W13UX6 11): order fixed: every byte outside '!'..'~' stripped right after the one decode, THEN
    // the cut at the first ';', '?', '#' or still-left '%' (a still-encoded character after one decode is never needed in
    // a reported path); nothing is removed after the cut, so the cut sees exactly what is sent
    dec.retain(|c| (b'!'..=b'~').contains(c));
    let at = dec
        .iter()
        .position(|c| matches!(c, b';' | b'?' | b'#' | b'%'));
    let cut = at.is_some_and(|i| dec[i..].contains(&b'/'));
    if let Some(i) = at {
        dec.truncate(i);
    }
    // printable ASCII only now: always valid UTF-8
    let p = String::from_utf8(dec).unwrap_or_default();
    (if p.starts_with('/') { p } else { "/".into() }, cut)
}

/// W13U-x6F/x6G (AUTO-SEC W13UX6 3-5): one buffered row through an explicit allow-list (anything else is dropped),
/// sessionSha 64 lower-case hex, absent nullable fields null. The attacker-controlled strings (method, path, userAgent,
/// user) are cut to their caps by code point, never refused; the path first goes through trip_row_path (decoded once,
/// then cut; the bool: its cut dropped a later segment, W13U-x6K). A row still malformed after that (not an object, a bad at/ip/sessionSha/status/bytes/
/// provenance, a string field of the wrong type) is None: the caller drops it alone and counts it, so one hostile request
/// never blocks the release.
fn row(x: &JsValue) -> Option<(JsValue, bool)> {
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
    let mut path_cut = false;
    let path = match field("path") {
        None => JsValue::Null,
        Some(JsValue::Str(v)) => {
            let (p, c) = trip_row_path(v);
            path_cut = c;
            s(&cut(&p, cap_of("path")))
        }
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
    let o = obj(vec![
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
    ]);
    Some((o, path_cut))
}

/// (body, dropped, path_cut): the release body, how many malformed rows were dropped (W13U-x6G) and how many kept rows
/// had their path cut before a later segment (W13U-x6K); Err on a bad release shape.
fn body(org: &str, r: &TripRelease) -> Result<(String, usize, usize), String> {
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
    let mut rows = Vec::with_capacity(r.rows.len());
    let mut path_cut = 0;
    for (v, c) in r.rows.iter().filter_map(row) {
        rows.push(v);
        path_cut += usize::from(c);
    }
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
    Ok((b, dropped, path_cut))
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
    let (b, dropped, path_cut) = body(p.org, rel)?;
    send_body(p, rel, b).map(|release_id| TripReleaseSent {
        release_id,
        dropped,
        path_cut,
    })
}

fn send_body(p: &Parts, rel: &TripRelease, b: String) -> Result<String, String> {
    // W13U-x6K: the caller's hold on its share; each post thread gets its own (see Slot)
    let slot = p.gate.take(b.len(), p.deadline + p.timeout + HOLD_GRACE)?;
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
        let post_slot = slot.another(); // taken before the thread starts: the share drops only when post returns
        let spawned = std::thread::Builder::new().spawn(move || {
            let _slot = post_slot;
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
        if let Err(e) = spawned {
            return Err(format!(
                "console reporter: trip release not sent (could not start its thread: {})",
                e
            ));
        }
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
                let spawned = std::thread::Builder::new().spawn(move || {
                    match f {
                        Some(f) => f(d),
                        None => std::thread::sleep(d),
                    }
                    let _ = tx.send(());
                });
                if let Err(e) = spawned {
                    return Err(format!(
                        "console reporter: trip release not sent (could not start its thread: {})",
                        e
                    ));
                }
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
    fn path_only(raw: &str) -> String {
        super::trip_row_path(raw).0
    }

    /// W13U-x6H (AUTO-SEC W13UX6 6): a '%' before a multi-byte character never slices a str mid-character (it panicked),
    /// and only two ASCII hex digits decode ("%+5" is not %05)
    #[test]
    fn x6h_item6_percent_before_multibyte_or_sign_is_literal() {
        for (i, o) in [
            // W13U-x6L (AUTO-SEC W13UX6 11): a '%' still left after the one decode cuts the trip path
            // (was "/%", "/%a", "/%", "/%+5", "/%-5", "/%5"); no panic either way
            ("/%\u{20ac}", "/"),
            ("/%a\u{20ac}", "/"),
            ("/%\u{1F600}", "/"),
            ("/%+5", "/"),
            ("/%-5", "/"),
            ("/%5", "/"),
            ("/%41", "/A"),
        ] {
            assert_eq!(path_only(i), o, "{:?}", i);
        }
    }
}

#[cfg(test)]
mod x6k_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    const ORG: &str = "0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e";
    const BUF: &str = "1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d";
    const KEY: &[u8] = &[7u8; 32];
    const DEADLINE: Duration = Duration::from_millis(300);

    fn wall_ms() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs_f64()
            * 1000.0
    }

    /// the first `hang` posts never return until `open()`; later ones are recorded
    struct Hang {
        hang: usize,
        n: AtomicUsize,
        open: Mutex<bool>,
        cv: Condvar,
        sent: Mutex<Vec<Vec<u8>>>,
    }
    impl Hang {
        fn new(hang: usize) -> Arc<Hang> {
            Arc::new(Hang {
                hang,
                n: AtomicUsize::new(0),
                open: Mutex::new(false),
                cv: Condvar::new(),
                sent: Mutex::new(vec![]),
            })
        }
        fn open(&self) {
            *lock(&self.open) = true;
            self.cv.notify_all();
        }
    }
    impl Transport for Hang {
        fn post(
            &self,
            _url: &str,
            _h: &[(&str, &str)],
            body: &[u8],
            _t: Duration,
        ) -> Result<Reply, String> {
            if self.n.fetch_add(1, Ordering::SeqCst) < self.hang {
                let mut o = lock(&self.open);
                while !*o {
                    o = self.cv.wait(o).unwrap_or_else(|e| e.into_inner());
                }
                return Err("late".into());
            }
            lock(&self.sent).push(body.to_vec());
            let j = format!(
                r#"{{"orgId":"{}","status":"recorded","releaseId":"r-1","bufferId":"{}"}}"#,
                ORG, BUF
            );
            let t = (wall_ms() / 1000.0).floor() as i64;
            Ok(Reply {
                status: 200,
                headers: vec![(SIGNATURE_HEADER.to_string(), sign(KEY, t, j.as_bytes()))],
                body: Some(j.into_bytes()),
            })
        }
    }

    fn rel(paths: &[&str]) -> TripRelease {
        let rows = paths
            .iter()
            .map(|p| {
                obj(vec![
                    ("at", s("2026-12-29T08:00:00.000Z")),
                    ("ip", s("203.0.113.7")),
                    ("path", s(p)),
                ])
            })
            .collect();
        TripRelease {
            org_id: ORG.into(),
            buffer_id: BUF.into(),
            trip: TripReleaseTrip {
                seq: 7,
                action: "defend.incident_opened".into(),
                source_key_sha256: "a".repeat(64),
                source: TripReleaseSource {
                    ip: "203.0.113.7".into(),
                    asn: None,
                    country: None,
                },
            },
            rows,
        }
    }

    fn go(
        gate: &Gate,
        tr: &Arc<dyn Transport>,
        r: &TripRelease,
    ) -> Result<TripReleaseSent, String> {
        let p = Parts {
            on: true,
            org: ORG,
            key: KEY,
            url: "https://console.example/api/defend/trip-release",
            transport: tr,
            timeout: Duration::from_secs(15),
            now_ms: &wall_ms,
            sleep: None,
            gate,
            deadline: DEADLINE,
        };
        send(&p, r)
    }

    fn out(g: &Gate) -> (usize, usize, usize) {
        let o = lock(&g.out);
        (o.count, o.bytes, o.shares.len())
    }

    fn eight_hung(g: &Gate, tr: &Arc<dyn Transport>) {
        for i in 1..=8 {
            let t0 = Instant::now();
            let e = go(g, tr, &rel(&["/admin"])).unwrap_err();
            assert!(e.contains("deadline"), "call {}: {}", i, e);
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "call {} took {:?}",
                i,
                t0.elapsed()
            );
        }
    }

    fn refused_at_once(g: &Gate, tr: &Arc<dyn Transport>, why: &str) {
        let t0 = Instant::now();
        let e = go(g, tr, &rel(&["/admin"])).unwrap_err();
        assert!(e.contains("outstanding"), "{}: {}", why, e);
        assert!(
            t0.elapsed() < Duration::from_millis(150),
            "{}: took {:?}",
            why,
            t0.elapsed()
        );
    }

    fn wait_empty(g: &Gate) {
        let end = Instant::now() + Duration::from_secs(3);
        while out(g) != (0, 0, 0) {
            assert!(Instant::now() < end, "outstanding {:?}", out(g));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// item 7: an abandoned post keeps its share (count and bytes) until post returns, so late posts cannot pass the caps
    #[test]
    fn x6k_item7_abandoned_post_keeps_its_slot_until_it_returns() {
        let h = Hang::new(8);
        let tr: Arc<dyn Transport> = h.clone();
        let g = Gate::default();
        eight_hung(&g, &tr);
        refused_at_once(&g, &tr, "9th");
        h.open();
        wait_empty(&g);
        assert_eq!(go(&g, &tr, &rel(&["/admin"])).unwrap().release_id, "r-1");
    }

    /// item 10: a post that never returns is reclaimed (lazily, at the next release) after deadline + timeout + 5 s; its
    /// late return never takes the counts below zero
    #[test]
    fn x6k_item10_never_returning_post_reclaimed_after_the_bound() {
        let h = Hang::new(8);
        let tr: Arc<dyn Transport> = h.clone();
        let g = Gate::default();
        eight_hung(&g, &tr);
        refused_at_once(&g, &tr, "9th");
        *lock(&g.skew) = Duration::from_secs(12); // short of 300 ms + 15 s + 5 s for every share (8 calls take ~2.4 s)
        refused_at_once(&g, &tr, "before the bound");
        *lock(&g.skew) = DEADLINE + Duration::from_secs(20) + Duration::from_millis(100);
        assert_eq!(go(&g, &tr, &rel(&["/admin"])).unwrap().release_id, "r-1");
        wait_empty(&g); // the post thread lets go of its share just after it answers
        h.open(); // the 8 posts return late, after their reclaim
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(out(&g), (0, 0, 0));
        assert_eq!(go(&g, &tr, &rel(&["/admin"])).unwrap().release_id, "r-1");
    }

    /// items 8 and 9: row.path decoded once, then cut at the first ';', '?' or '#' left (raw, encoded or nested); a raw
    /// request-target and its decoded form agree; path_cut counts the rows whose cut dropped a later segment
    #[test]
    fn x6k_item8_item9_row_path_decoded_once_then_cut() {
        for (i, want, cut) in [
            ("/a;x=1/b", "/a", true),
            ("/a%3Bx/b", "/a", true),
            ("/a%3bx/b", "/a", true),
            ("/a%2Fb;c", "/a/b", false),
            ("/a%253Bsecret/S3CR3T", "/a", true),
            ("/a%25253Bx/S3CR3T", "/a", true),
            ("/a%3Ftoken=S3CR3T", "/a", false),
            ("/a%253Ftoken=S3CR3T", "/a", false),
            ("/a%23token=S3CR3T", "/a", false),
            ("/a%2523token=S3CR3T", "/a", false),
            ("/a%3Ftoken=x/S3CR3T", "/a", true),
            ("https://h.example/a%3Bx/b?q=1", "/a", true),
            ("/admin", "/admin", false),
            ("", "/", false),
            ("/%41", "/A", false),
        ] {
            assert_eq!(trip_row_path(i), (want.to_string(), cut), "{:?}", i);
        }
        for (raw, dec) in [
            ("/a;x=1/b", "/a;x=1/b"),
            ("/a%3Bx/b", "/a;x/b"),
            ("/a%2Fb;c", "/a/b;c"),
            ("/a%3Ftoken=S3CR3T", "/a?token=S3CR3T"),
            ("/a%23token=S3CR3T", "/a#token=S3CR3T"),
        ] {
            assert_eq!(
                trip_row_path(raw).0,
                trip_row_path(dec).0,
                "{:?} vs {:?}",
                raw,
                dec
            );
        }
        let h = Hang::new(0);
        let tr: Arc<dyn Transport> = h.clone();
        let g = Gate::default();
        let sent = go(
            &g,
            &tr,
            &rel(&[
                "/a;x=1/b",
                "/a%3Bx/b",
                "/a%2Fb;c",
                "/a%253Bx/S3CR3T",
                "/a%3Ftoken=S3CR3T",
                "/a%253Ftoken=S3CR3T",
                "/a%23token=S3CR3T",
            ]),
        )
        .unwrap();
        assert_eq!(
            (sent.release_id.as_str(), sent.dropped, sent.path_cut),
            ("r-1", 0, 3)
        );
        let b = String::from_utf8(lock(&h.sent)[0].clone()).unwrap();
        assert!(
            !b.contains("S3CR3T") && !b.to_lowercase().contains("%3b"),
            "{}",
            b
        );
        let rows = JsValue::parse(&b).unwrap();
        let paths: Vec<&str> = match rows.get("rows") {
            Some(JsValue::Arr(a)) => a
                .iter()
                .map(|r| r.get("path").and_then(|v| v.as_str()).unwrap())
                .collect(),
            _ => panic!("no rows"),
        };
        assert_eq!(paths, ["/a", "/a", "/a/b", "/a", "/a", "/a", "/a"]);
    }

    /// W13U-x6L (AUTO-SEC W13UX6 item 11): the same table in console.js, Python, Go and Rust: a hidden byte (NUL, LF,
    /// space, a control, non-ASCII) between '%' and the hex digits is stripped BEFORE the cut, and any '%' left after the
    /// one decode cuts the path; the secret never reaches the body
    #[test]
    fn x6l_item11_path_stripped_before_the_cut_then_cut_at_any_remaining_percent() {
        let table = [
            ("/a%25%003Btoken=S3CR3T/x", true),
            ("/a%25%0A3Ftoken=S3CR3T", false),
            ("/a%\u{20ac}3Btoken=S3CR3T", false),
            ("/a%25%003F", false),
            ("/a%25%0A3B", false),
            ("/a%253%2546", false),
            ("/a%25%003Bx/S3CR3T", true),
            ("/a%25%203Ftoken=S3CR3T", false),
            ("/a%25%013Ftoken=S3CR3T", false),
            ("/a%25%C3%A93ftoken=x", false),
        ];
        for (i, cut) in table {
            assert_eq!(trip_row_path(i), ("/a".to_string(), cut), "{:?}", i);
        }
        let h = Hang::new(0);
        let tr: Arc<dyn Transport> = h.clone();
        let g = Gate::default();
        let paths: Vec<&str> = table.iter().map(|(p, _)| *p).collect();
        let sent = go(&g, &tr, &rel(&paths)).unwrap();
        assert_eq!(
            (sent.release_id.as_str(), sent.dropped, sent.path_cut),
            ("r-1", 0, 2)
        );
        let b = String::from_utf8(lock(&h.sent)[0].clone()).unwrap();
        assert!(!b.contains("S3CR3T"), "{}", b);
        let rows = JsValue::parse(&b).unwrap();
        match rows.get("rows") {
            Some(JsValue::Arr(a)) => assert!(
                a.len() == table.len()
                    && a.iter()
                        .all(|r| r.get("path").and_then(|v| v.as_str()) == Some("/a")),
                "{}",
                b
            ),
            _ => panic!("no rows"),
        }
    }
}
