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
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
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
    m.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}
fn key() -> Vec<u8> {
    let h = hmac(&trip_raw(), &[DEFEND_KEY_CONTEXT.as_bytes()]);
    (0..32)
        .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
fn now_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn signed(body: &str) -> (String, String) {
    let t = now_s();
    (
        SIGNATURE_HEADER.to_string(),
        format!(
            "t={},v1={}",
            t,
            hmac(&key(), &[t.to_string().as_bytes(), b".", body.as_bytes()])
        ),
    )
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
        Arc::new(Fake {
            hits: Mutex::new(vec![]),
            answers: Mutex::new(
                answers
                    .into_iter()
                    .map(|(s, j)| (s, j.to_string()))
                    .collect(),
            ),
        })
    }
    fn hits(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }
}
const RECORDED: &str = r#"{"orgId":"0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e","status":"recorded","releaseId":"r-1","bufferId":"1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d"}"#;
impl Transport for Fake {
    fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        _timeout: Duration,
    ) -> Result<Reply, String> {
        let sig = headers
            .iter()
            .find(|(k, _)| *k == SIGNATURE_HEADER)
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        let ok = sig
            .strip_prefix("t=")
            .and_then(|r| r.split_once(",v1="))
            .is_some_and(|(t, mac)| hmac(&key(), &[t.as_bytes(), b".", body]) == mac);
        self.hits.lock().unwrap().push(Hit {
            url: url.into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_vec(),
            ok,
        });
        let mut a = self.answers.lock().unwrap();
        let (status, j) = if a.len() > 1 {
            a.remove(0)
        } else {
            a[0].clone()
        };
        Ok(Reply {
            status,
            headers: vec![signed(&j)],
            body: Some(j.into_bytes()),
        })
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
    assert_eq!(
        make(&f, true, None)
            .trip_release(&release())
            .unwrap()
            .release_id,
        "r-1"
    );
    let h = f.hits();
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].url, "https://console.example/api/defend/trip-release");
    assert!(h[0].ok);
    let hv = |n: &str| {
        h[0].headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(hv("x-xtarwall-defend-org").as_deref(), Some(ORG));
    assert_eq!(hv("content-type").as_deref(), Some("application/json"));
    let want = format!(
        r#"{{"v":1,"orgId":"{}","kind":"trip_release","bufferId":"{}","trip":{{"seq":7,"action":"defend.incident_opened","sourceKeySha256":"{}","source":{{"ip":"203.0.113.7","asn":64500,"country":"NL"}}}},"rows":[{{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","method":null,"path":"/admin","status":null,"bytes":null,"userAgent":null,"user":null,"sessionSha":null,"provenance":"trip_buffer"}}]}}"#,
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
    assert!(
        b.contains(&format!(r#""orgId":"{}""#, ORG))
            && b.contains(r#""source":{"ip":"203.0.113.7","asn":null,"country":null}"#),
        "{}",
        b
    );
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
        // too big (W13U-x6G: a non-object row is now dropped alone, so size it with valid rows)
        Box::new(|x| {
            let ua = format!("\"{}\"", "u".repeat(300));
            let row = JsValue::parse(&x6g_row("userAgent", &ua)).unwrap();
            let mut big = row.clone();
            if let JsValue::Obj(p) = &mut big {
                p.retain(|(k, _)| k != "path");
                p.push(("path".into(), JsValue::Str(format!("/{}", "p".repeat(511)))));
            }
            x.rows = vec![big; 10000];
        }),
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
    let f = Fake::new(vec![
        (429, r#"{"status":"busy","retryAfterSeconds":60}"#),
        (200, RECORDED),
    ]);
    let w = Arc::new(Mutex::new(vec![]));
    assert_eq!(
        make(&f, true, Some(w.clone()))
            .trip_release(&release())
            .unwrap()
            .release_id,
        "r-1"
    );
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
    assert!(
        e.contains("re-pull the trip key") && f.hits().len() == 1,
        "{}",
        e
    );
    for s in [400u16, 404, 413, 503] {
        let g = Fake::new(vec![(s, r#"{"error":"x"}"#)]);
        let e = make(&g, true, None).trip_release(&release()).unwrap_err();
        assert!(
            e.contains(&format!("status {}", s)) && g.hits().len() == 1,
            "{}",
            e
        );
    }
    struct Forged;
    impl Transport for Forged {
        fn post(
            &self,
            _: &str,
            _: &[(&str, &str)],
            _: &[u8],
            _: Duration,
        ) -> Result<Reply, String> {
            Ok(Reply {
                status: 200,
                headers: vec![(
                    SIGNATURE_HEADER.into(),
                    format!("t={},v1={}", now_s(), "0".repeat(64)),
                )],
                body: Some(RECORDED.as_bytes().to_vec()),
            })
        }
    }
    struct Down;
    impl Transport for Down {
        fn post(
            &self,
            _: &str,
            _: &[(&str, &str)],
            _: &[u8],
            _: Duration,
        ) -> Result<Reply, String> {
            Err("down".into())
        }
    }
    for (t, want) in [
        (Arc::new(Forged) as Arc<dyn Transport>, "did not verify"),
        (Arc::new(Down) as Arc<dyn Transport>, "unreachable"),
    ] {
        let rep = ConsoleReporter::new(ConsoleOptions {
            console_url: "https://console.example".into(),
            org_id: ORG.into(),
            trip_key: trip_key(),
            pull_seconds: Some(0.0),
            transport: Some(t),
            trip_release: true,
            ..Default::default()
        })
        .unwrap();
        let e = rep.trip_release(&release()).unwrap_err();
        assert!(e.contains(want), "{}", e);
    }
}

// ---- W13U-x6F (AUTO-SEC W13UX6 items 1-3) ---------------------------------------------------------------------------

const OTHER_BUF: &str = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f";

fn answer(buf: Option<&str>, id: &str) -> String {
    let b = buf.map_or(String::new(), |b| format!(r#","bufferId":"{}""#, b));
    format!(
        r#"{{"orgId":"{}","status":"recorded","releaseId":"{}"{}}}"#,
        ORG, id, b
    )
}

#[test]
fn x6f_answer_must_name_the_sent_buffer() {
    let (a1, a2, a3, a4) = (
        answer(Some(OTHER_BUF), "r-1"),
        answer(None, "r-1"),
        answer(Some(BUF), ""),
        answer(Some(BUF), "r-1"),
    );
    let f = Fake::new(vec![
        (200, a1.as_str()),
        (200, a2.as_str()),
        (200, a3.as_str()),
        (200, a4.as_str()),
    ]);
    let r = make(&f, true, None);
    for i in 0..3 {
        let e = r.trip_release(&release()).unwrap_err();
        assert!(e.contains("did not verify"), "{}: {}", i, e);
    }
    assert_eq!(r.trip_release(&release()).unwrap().release_id, "r-1");
}

/// the first `hang` posts never come back in time (3 s); later ones reach `ok`
struct Hung {
    hang: usize,
    n: Mutex<usize>,
    ok: Arc<Fake>,
}
impl Transport for Hung {
    fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        t: Duration,
    ) -> Result<Reply, String> {
        let k = {
            let mut n = self.n.lock().unwrap();
            *n += 1;
            *n
        };
        if k <= self.hang {
            std::thread::sleep(Duration::from_secs(3));
            return Err("late".into());
        }
        self.ok.post(url, headers, body, t)
    }
}

fn make_deadline(
    t: Arc<dyn Transport>,
    ms: u64,
    sleep: Arc<dyn Fn(Duration) + Send + Sync>,
) -> ConsoleReporter {
    ConsoleReporter::new(ConsoleOptions {
        console_url: "https://console.example".into(),
        org_id: ORG.into(),
        trip_key: trip_key(),
        pull_seconds: Some(0.0),
        transport: Some(t),
        trip_release: true,
        trip_release_deadline: Some(Duration::from_millis(ms)),
        sleep: Some(sleep),
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn x6f_hung_request_or_backoff_rejects_by_the_deadline() {
    let ok = Fake::new(vec![(200, RECORDED)]);
    let r = make_deadline(
        Arc::new(Hung {
            hang: 1,
            n: Mutex::new(0),
            ok,
        }),
        300,
        Arc::new(|_| {}),
    );
    let t0 = std::time::Instant::now();
    let e = r.trip_release(&release()).unwrap_err();
    assert!(e.contains("deadline"), "{}", e);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    assert_eq!(
        r.trip_release(&release()).unwrap().release_id,
        "r-1",
        "the next release is still sent"
    );
    // a backoff that never returns
    let f = Fake::new(vec![(429, r#"{"retryAfterSeconds":1}"#), (200, RECORDED)]);
    let r = make_deadline(
        f,
        300,
        Arc::new(|_| std::thread::sleep(Duration::from_secs(3))),
    );
    let t0 = std::time::Instant::now();
    let e = r.trip_release(&release()).unwrap_err();
    assert!(
        e.contains("deadline") && t0.elapsed() < Duration::from_secs(2),
        "{} {:?}",
        e,
        t0.elapsed()
    );
    // a 429 asking for longer than the time left gives up at once
    let waits = Arc::new(Mutex::new(Vec::new()));
    let w = waits.clone();
    let r = make_deadline(
        Fake::new(vec![(429, r#"{"retryAfterSeconds":60}"#)]),
        300,
        Arc::new(move |d| w.lock().unwrap().push(d)),
    );
    assert!(r.trip_release(&release()).unwrap_err().contains("deadline"));
    assert!(waits.lock().unwrap().is_empty());
}

fn big(n: usize) -> Vec<JsValue> {
    (0..n)
        .map(|i| JsValue::parse(&format!(r#"{{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","path":"/p{}","userAgent":"{}"}}"#, i, "u".repeat(300))).unwrap())
        .collect()
}

#[test]
fn x6f_outstanding_capped_by_count_and_bytes() {
    let ok = Fake::new(vec![(200, RECORDED)]);
    let r = make_deadline(
        Arc::new(Hung {
            hang: usize::MAX,
            n: Mutex::new(0),
            ok,
        }),
        600,
        Arc::new(|_| {}),
    );
    let held = |n: usize, rows: Option<Vec<JsValue>>, extra: &TripRelease| {
        std::thread::scope(|s| {
            for _ in 0..n {
                let rows = rows.clone();
                let r = &r;
                s.spawn(move || {
                    let mut rel = release();
                    if let Some(x) = rows {
                        rel.rows = x;
                    }
                    let e = r.trip_release(&rel).unwrap_err();
                    assert!(e.contains("deadline"), "{}", e);
                });
            }
            std::thread::sleep(Duration::from_millis(100));
            let e = r.trip_release(extra).unwrap_err();
            assert!(e.contains("outstanding"), "{}", e);
        });
    };
    held(8, None, &release());
    let b = big(7000);
    let mut rel = release();
    rel.rows = b.clone();
    held(2, Some(b), &rel);
    rel.rows = big(10000);
    assert!(r.trip_release(&rel).unwrap_err().contains("too big"));
}

#[test]
fn x6f_rows_through_the_allow_list() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let mut rel = release();
    let sha = "b".repeat(64);
    rel.rows = vec![JsValue::parse(&format!(
        r#"{{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","path":"/a;jsessionid=S3CR3T/b?token=x","cookie":"sid=1","sessionSha":"{}","status":200,"bytes":12}}"#,
        sha
    ))
    .unwrap()];
    make(&f, true, None).trip_release(&rel).unwrap();
    let body = String::from_utf8(f.hits()[0].body.clone()).unwrap();
    let want = format!(
        r#""rows":[{{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","method":null,"path":"/a","status":200,"bytes":12,"userAgent":null,"user":null,"sessionSha":"{}","provenance":"trip_buffer"}}]}}"#,
        sha
    );
    assert!(body.ends_with(&want), "{}", body);
}

fn x6g_row(k: &str, v: &str) -> String {
    let mut f = vec![
        ("at", "\"2026-12-29T08:00:00.000Z\"".to_string()),
        ("ip", "\"203.0.113.7\"".into()),
        ("method", "\"GET\"".into()),
        ("path", "\"/admin\"".into()),
        ("provenance", "\"trip_buffer\"".into()),
    ];
    f.retain(|(n, _)| *n != k);
    f.push((k, v.to_string()));
    let kv: Vec<String> = f.iter().map(|(n, v)| format!("\"{}\":{}", n, v)).collect();
    format!("{{{}}}", kv.join(","))
}

fn x6g_sent_rows(f: &Arc<Fake>) -> Vec<JsValue> {
    let h = f.hits();
    assert_eq!(h.len(), 1);
    let b = JsValue::parse(&String::from_utf8(h[0].body.clone()).unwrap()).unwrap();
    b.get("rows").unwrap().as_array().unwrap().clone()
}

fn x6g_str(r: &JsValue, k: &str) -> String {
    r.get(k)
        .and_then(|v| v.as_str())
        .unwrap_or("<none>")
        .to_string()
}

#[test]
fn x6g_over_long_strings_cut_by_code_point_and_sent() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let mut rel = release();
    let a = format!(
        r#"{{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","userAgent":"{}","user":"{}","method":"{}","path":"/{}"}}"#,
        "\u{1F600}".repeat(301),
        "u".repeat(129),
        "G".repeat(17),
        "p".repeat(600)
    );
    rel.rows = vec![
        JsValue::parse(&a).unwrap(),
        JsValue::parse(&x6g_row(
            "userAgent",
            &format!("\"{}\"", "u".repeat(5_000_000)),
        ))
        .unwrap(),
    ];
    let out = make(&f, true, None).trip_release(&rel).unwrap();
    assert_eq!((out.release_id.as_str(), out.dropped), ("r-1", 0));
    let rows = x6g_sent_rows(&f);
    assert_eq!(x6g_str(&rows[0], "userAgent"), "\u{1F600}".repeat(300));
    assert_eq!(x6g_str(&rows[0], "user"), "u".repeat(128));
    assert_eq!(x6g_str(&rows[0], "method"), "G".repeat(16));
    assert_eq!(x6g_str(&rows[0], "path"), format!("/{}", "p".repeat(511)));
    assert_eq!(x6g_str(&rows[1], "userAgent"), "u".repeat(300));
}

#[test]
fn x6g_malformed_row_dropped_alone_and_counted() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let q = |s: String| format!("\"{}\"", s);
    let row = x6g_row("user", "null");
    let bads = vec![
        "\"x\"".to_string(),
        "null".into(),
        "7".into(),
        format!("[{}]", row),
        x6g_row("sessionSha", "\"abc\""),
        x6g_row("sessionSha", &q("A".repeat(64))),
        x6g_row("status", "\"200\""),
        x6g_row("status", "1000"),
        x6g_row("status", "true"),
        x6g_row("bytes", "-1"),
        x6g_row("bytes", "1.5"),
        x6g_row("user", "5"),
        x6g_row("userAgent", "{}"),
        x6g_row("method", "1"),
        x6g_row("path", "7"),
        x6g_row("at", "1"),
        x6g_row("at", "\"\""),
        x6g_row("at", &q("1".repeat(41))),
        x6g_row("ip", "\"\""),
        x6g_row("ip", &q("1".repeat(65))),
        x6g_row("provenance", "\"evil\""),
    ];
    let mut rel = release();
    rel.rows = vec![JsValue::parse(&row).unwrap()];
    rel.rows
        .extend(bads.iter().map(|b| JsValue::parse(b).unwrap()));
    rel.rows.push(JsValue::parse(&row).unwrap());
    let out = make(&f, true, None).trip_release(&rel).unwrap();
    assert_eq!((out.release_id.as_str(), out.dropped), ("r-1", bads.len()));
    let rows = x6g_sent_rows(&f);
    assert_eq!(rows.len(), 2);
    assert_eq!(x6g_str(&rows[0], "path"), "/admin");
    assert_eq!(x6g_str(&rows[1], "method"), "GET");
}

#[test]
fn x6g_too_many_rows_still_refused_before_sending() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let mut rel = release();
    rel.rows = vec![JsValue::parse(&x6g_row("user", "null")).unwrap(); 10001];
    assert!(make(&f, true, None)
        .trip_release(&rel)
        .unwrap_err()
        .contains("refused before sending"));
    assert!(f.hits().is_empty());
}

#[test]
fn x6g_path_cut_from_the_first_semicolon_like_touch_path() {
    let f = Fake::new(vec![(200, RECORDED)]);
    let paths = [
        "/a;jsessionid=S3CR3T/b",
        "/a;token=x%2FS3CR3T/.env",
        "/a;token=x/S3CR3T/.env",
        "/a%3Btoken=x%2FS3CR3T/.env",
        "/api/v1;v=S3CR3T?q=S3CR3T",
    ];
    let mut rel = release();
    rel.rows = paths
        .iter()
        .map(|p| JsValue::parse(&x6g_row("path", &format!("\"{}\"", p))).unwrap())
        .collect();
    make(&f, true, None).trip_release(&rel).unwrap();
    let got: Vec<String> = x6g_sent_rows(&f)
        .iter()
        .map(|r| x6g_str(r, "path"))
        .collect();
    // W13U-x6K: decoded once, then cut (was /a/.env), as JS and Python
    assert_eq!(got, vec!["/a", "/a", "/a", "/a", "/api/v1"]);
    assert!(!String::from_utf8(f.hits()[0].body.clone())
        .unwrap()
        .contains("S3CR3T"));
}
