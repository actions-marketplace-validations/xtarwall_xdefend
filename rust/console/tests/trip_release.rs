//! W13U-x6: the reporter's trip-release sender (the send an engine TripBuffer plugs into), against a fake console (an
//! in-process transport that checks every signature). Mirrors console/test/trip-release.test.js.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use xdefend::JsValue;
use xdefend_console::*;

const ORG: &str = "0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e";
const BUF: &str = "1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d";

fn trip_raw() -> Vec<u8> {
    (0u8..32).collect()
}
fn trip_key() -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let b = trip_raw();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..(c.len() + 1) {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}
fn hmac(key: &[u8], parts: &[&[u8]]) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().iter().map(|b| format!("{:02x}", b)).collect()
}
fn key() -> Vec<u8> {
    let h = hmac(&trip_raw(), &[DEFEND_KEY_CONTEXT.as_bytes()]);
    (0..32).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()).collect()
}
fn now_s() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}
fn signed(body: &str) -> (String, String) {
    let t = now_s();
    (SIGNATURE_HEADER.to_string(), format!("t={},v1={}", t, hmac(&key(), &[t.to_string().as_bytes(), b".", body.as_bytes()])))
}

#[derive(Clone)]
struct Hit {
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ok: bool,
}
struct Fake {
    hits: Mutex<Vec<Hit>>,
    answers: Mutex<Vec<(u16, String)>>,
}
impl Fake {
    fn new(answers: Vec<(u16, &str)>) -> Arc<Fake> {
        Arc::new(Fake { hits: Mutex::new(vec![]), answers: Mutex::new(answers.into_iter().map(|(s, j)| (s, j.to_string())).collect()) })
    }
    fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }
}
const RECORDED: &str = r#"{"orgId":"0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e","status":"recorded","releaseId":"r-1"}"#;
impl Transport for Fake {
    fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8], _timeout: Duration) -> Result<Reply, String> {
        let sig = headers.iter().find(|(k, _)| *k == SIGNATURE_HEADER).map(|(_, v)| v.to_string()).unwrap_or_default();
        let ok = sig.strip_prefix("t=").and_then(|r| r.split_once(",v1=")).is_some_and(|(t, mac)| hmac(&key(), &[t.as_bytes(), b".", body]) == mac);
        self.hits.lock().unwrap().push(Hit { url: url.into(), headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), body: body.to_vec(), ok });
        let mut a = self.answers.lock().unwrap();
        let (status, j) = if a.len() > 1 { a.remove(0) } else { a[0].clone() };
        Ok(Reply { status, headers: vec![signed(&j)], body: Some(j.into_bytes()) })
    }
}

fn release() -> TripRelease {
    TripRelease {
        org_id: ORG.into(),
        buffer_id: BUF.into(),
        trip: TripReleaseTrip {
            seq: 7,
            action: "defend.incident_opened".into(),
            source_key_sha256: "a".repeat(64),
            source: TripReleaseSource { ip: "203.0.113.7".into(), asn: Some(64500), country: Some("NL".into()) },
        },
        rows: vec![JsValue::parse(r#"{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","path":"/admin","provenance":"trip_buffer"}"#).unwrap()],
    }
}

fn make(f: &Arc<Fake>, on: bool, waits: Option<Arc<Mutex<Vec<Duration>>>>) -> ConsoleReporter {
    ConsoleReporter::new(ConsoleOptions {
        console_url: "https://console.example".into(),
        org_id: ORG.into(),
        trip_key: trip_key(),
        pull_seconds: Some(0.0),
        transport: Some(f.clone()),
        trip_release: on,
        sleep: Some(Arc::new(move |d| {
            if let Some(w) = &waits {
                w.lock().unwrap().push(d);
            }
        })),
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn off_by_default_errors_and_sends_nothing() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let e = make(&f, false, None).trip_release(&release()).unwrap_err();
    assert!(e.contains("trip release is off"), "{}", e);
    assert!(f.hits().is_empty());
}

#[test]
fn wire_is_exact() {
    let f = Fake::new(vec![(200, RECORDED)]);
    assert_eq!(make(&f, true, None).trip_release(&release()).unwrap(), "r-1");
    let h = f.hits();
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].url, "https://console.example/api/defend/trip-release");
    assert!(h[0].ok);
    let hv = |n: &str| h[0].headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
    assert_eq!(hv("x-xtarwall-defend-org").as_deref(), Some(ORG));
    assert_eq!(hv("content-type").as_deref(), Some("application/json"));
    let want = format!(
        r#"{{"v":1,"orgId":"{}","kind":"trip_release","bufferId":"{}","trip":{{"seq":7,"action":"defend.incident_opened","sourceKeySha256":"{}","source":{{"ip":"203.0.113.7","asn":64500,"country":"NL"}}}},"rows":[{{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","path":"/admin","provenance":"trip_buffer"}}]}}"#,
        ORG,
        BUF,
        "a".repeat(64)
    );
    assert_eq!(String::from_utf8(h[0].body.clone()).unwrap(), want);
    // upper-case org id is sent lower-case; null asn / country
    let g = Fake::new(vec![(200, RECORDED)]);
    let mut r = release();
    r.org_id = ORG.to_uppercase();
    r.trip.source.asn = None;
    r.trip.source.country = None;
    make(&g, true, None).trip_release(&r).unwrap();
    let b = String::from_utf8(g.hits()[0].body.clone()).unwrap();
    assert!(b.contains(&format!(r#""orgId":"{}""#, ORG)) && b.contains(r#""source":{"ip":"203.0.113.7","asn":null,"country":null}"#), "{}", b);
}

#[test]
fn bad_shape_refused_before_sending() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let rep = make(&f, true, None);
    type Mutation = Box<dyn Fn(&mut TripRelease)>;
    let muts: Vec<Mutation> = vec![
        Box::new(|x| x.org_id = "00000000-0000-4000-8000-000000000000".into()),
        Box::new(|x| x.buffer_id = "nope".into()),
        Box::new(|x| x.trip.seq = 0),
        Box::new(|x| x.trip.seq = 1 << 53),
        Box::new(|x| x.trip.action = "defend.other".into()),
        Box::new(|x| x.trip.source_key_sha256 = "zz".into()),
        Box::new(|x| x.trip.source.ip = String::new()),
        Box::new(|x| x.rows = vec![JsValue::Str("x".repeat(3_800_000))]),
    ];
    for (i, m) in muts.iter().enumerate() {
        let mut r = release();
        m(&mut r);
        let e = rep.trip_release(&r).unwrap_err();
        assert!(e.contains("refused before sending"), "{}: {}", i, e);
    }
    assert!(f.hits().is_empty());
}

#[test]
fn retries_429_after_retry_after_seconds() {
    let f = Fake::new(vec![(429, r#"{"status":"busy","retryAfterSeconds":60}"#), (200, RECORDED)]);
    let w = Arc::new(Mutex::new(vec![]));
    assert_eq!(make(&f, true, Some(w.clone())).trip_release(&release()).unwrap(), "r-1");
    assert_eq!(*w.lock().unwrap(), vec![Duration::from_secs(60)]);
    let h = f.hits();
    assert!(h.len() == 2 && h[0].ok && h[1].ok && h[0].body == h[1].body);
    let g = Fake::new(vec![(429, r#"{"retryAfterSeconds":1}"#)]);
    let e = make(&g, true, None).trip_release(&release()).unwrap_err();
    assert!(e.contains("status 429") && g.hits().len() == 4, "{}", e);
}

#[test]
fn failures_error_never_ok() {
    let f = Fake::new(vec![(401, r#"{"error":"x"}"#)]);
    let e = make(&f, true, None).trip_release(&release()).unwrap_err();
    assert!(e.contains("re-pull the trip key") && f.hits().len() == 1, "{}", e);
    for s in [400u16, 404, 413, 503] {
        let g = Fake::new(vec![(s, r#"{"error":"x"}"#)]);
        let e = make(&g, true, None).trip_release(&release()).unwrap_err();
        assert!(e.contains(&format!("status {}", s)) && g.hits().len() == 1, "{}", e);
    }
    struct Forged;
    impl Transport for Forged {
        fn post(&self, _: &str, _: &[(&str, &str)], _: &[u8], _: Duration) -> Result<Reply, String> {
            Ok(Reply { status: 200, headers: vec![(SIGNATURE_HEADER.into(), format!("t={},v1={}", now_s(), "0".repeat(64)))], body: Some(RECORDED.as_bytes().to_vec()) })
        }
    }
    struct Down;
    impl Transport for Down {
        fn post(&self, _: &str, _: &[(&str, &str)], _: &[u8], _: Duration) -> Result<Reply, String> {
            Err("down".into())
        }
    }
    for (t, want) in [(Arc::new(Forged) as Arc<dyn Transport>, "did not verify"), (Arc::new(Down) as Arc<dyn Transport>, "unreachable")] {
        let rep = ConsoleReporter::new(ConsoleOptions { console_url: "https://console.example".into(), org_id: ORG.into(), trip_key: trip_key(), pull_seconds: Some(0.0), transport: Some(t), trip_release: true, ..Default::default() }).unwrap();
        let e = rep.trip_release(&release()).unwrap_err();
        assert!(e.contains(want), "{}", e);
    }
}
