//! W13U-x6: TripBuffer releases (the send an engine TripBuffer plugs into), as console/console.js makeTripRelease.
//!
//! POST <console>/api/defend/trip-release with the org id (lower case) in x-xtarwall-defend-org, equal to body.orgId,
//! the signature over the exact body bytes and the body {v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action,
//! sourceKeySha256, source:{ip, asn, country}}, rows} and nothing else. A 429 is retried up to 3 times after its
//! retryAfterSeconds; a 401 means the trip key was rotated (re-pull it). `ConsoleReporter::trip_release` returns the
//! release id only when the console recorded it and an error on every other outcome, so the buffer keeps its rows.

use crate::transport::{Reply, Transport};
use crate::wire::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xdefend::JsValue;

/// the org id header the console reads before a trip-release body
pub const DEFEND_ORG_HEADER: &str = "x-xtarwall-defend-org";
const MAX_BYTES: usize = 3_700_000; // below the console's release body cap (3.8 MB answers 413)
const RETRIES: u32 = 3;
const MAX_SAFE: i64 = (1 << 53) - 1;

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
    pub transport: &'a dyn Transport,
    pub timeout: Duration,
    pub now_ms: &'a dyn Fn() -> f64,
    pub sleep: Option<&'a Arc<dyn Fn(Duration) + Send + Sync>>,
    pub lock: &'a Mutex<()>,
}

fn refused(why: &str) -> String {
    format!("console reporter: trip release refused before sending: {}", why)
}

fn body(org: &str, r: &TripRelease) -> Result<String, String> {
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
        return Err(refused("trip.action must be defend.incident_opened or decoy.tripped"));
    }
    if t.source_key_sha256.len() != 64 || !t.source_key_sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err(refused("trip.sourceKeySha256 must be 64 hex characters"));
    }
    if t.source.ip.is_empty() {
        return Err(refused("trip.source.ip must be an address"));
    }
    if t.source.asn.is_some_and(|a| !(-MAX_SAFE..=MAX_SAFE).contains(&a)) {
        return Err(refused("trip.source.asn must be a whole number or null"));
    }
    let src = obj(vec![
        ("ip", s(&t.source.ip)),
        ("asn", t.source.asn.map_or(JsValue::Null, |a| JsValue::Num(a as f64))),
        ("country", t.source.country.as_deref().map_or(JsValue::Null, s)),
    ]);
    let trip = obj(vec![("seq", JsValue::Num(t.seq as f64)), ("action", s(&t.action)), ("sourceKeySha256", s(&t.source_key_sha256)), ("source", src)]);
    let b = obj(vec![("v", JsValue::Num(1.0)), ("orgId", s(org)), ("kind", s("trip_release")), ("bufferId", s(&r.buffer_id)), ("trip", trip), ("rows", JsValue::Arr(r.rows.clone()))])
        .stringify();
    if b.len() > MAX_BYTES {
        return Err(refused(&format!("too big ({} bytes, at most {})", b.len(), MAX_BYTES)));
    }
    Ok(b)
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
        .or_else(|| header(&r.headers, "retry-after").first().and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite()))
        .unwrap_or(1.0);
    s.clamp(1.0, 60.0)
}

/// a signed recorded answer of ours: its release id
fn recorded(p: &Parts, r: &Reply) -> Option<String> {
    let hs = header(&r.headers, SIGNATURE_HEADER);
    let b = r.body.as_deref()?;
    if hs.len() != 1 || b.len() > MAX_ANSWER {
        return None;
    }
    let (t, mac) = parse_sig(hs[0])?;
    if ((p.now_ms)() / 1000.0 - t as f64).abs() > TOLERANCE_SECONDS || !hmac_verify(p.key, &[t.to_string().as_bytes(), b".", b], mac) {
        return None;
    }
    let j = JsValue::parse(std::str::from_utf8(b).ok()?)?;
    if j.get("orgId").and_then(|v| v.as_str()) != Some(p.org) || j.get("status").and_then(|v| v.as_str()) != Some("recorded") {
        return None;
    }
    j.get("releaseId").and_then(|v| v.as_str()).map(String::from)
}

pub(crate) fn send(p: &Parts, rel: &TripRelease) -> Result<String, String> {
    if !p.on {
        return Err("console reporter: trip release is off (set ConsoleOptions::trip_release to send TripBuffer releases)".into());
    }
    let b = body(p.org, rel)?;
    let _one = lock(p.lock); // one release in flight per reporter
    let mut i = 0;
    loop {
        let t = ((p.now_ms)() / 1000.0).floor() as i64;
        let sig = sign(p.key, t, b.as_bytes());
        let headers = [("content-type", "application/json"), (DEFEND_ORG_HEADER, p.org), (SIGNATURE_HEADER, sig.as_str())];
        let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.transport.post(p.url, &headers, b.as_bytes(), p.timeout))) {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(format!("console reporter: trip release not sent (console unreachable: {})", e)),
            Err(_) => return Err("console reporter: trip release not sent (console unreachable: the transport panicked)".into()),
        };
        match r.status {
            200 => return recorded(p, &r).ok_or_else(|| "console reporter: trip release answer did not verify (not counted as recorded)".to_string()),
            429 if i < RETRIES => {
                i += 1;
                let d = Duration::from_secs_f64(retry_after(&r));
                match p.sleep {
                    Some(f) => f(d),
                    None => std::thread::sleep(d),
                }
            }
            401 => return Err("console reporter: trip release refused (status 401): the trip key was rotated or is wrong; re-pull the trip key from the console".into()),
            s => return Err(format!("console reporter: trip release not recorded (status {})", s)),
        }
    }
}
