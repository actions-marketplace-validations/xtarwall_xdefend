//! The console reporter against a fake transport (no socket): signed events, pulls and trap events with the exact wire
//! shape, verified answers applied to a real guard (and every refusal), per-field watermarks with one early re-pull,
//! coalescing with the two-tier share, retries that keep the event id, the reserved pull slot, the FIFO hand-off and
//! drops told once a second off the request thread.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use xdefend::{Info, JsValue, Mode, Options, ReportInfo, Reporter, TrapInfo, XDefend};
use xdefend_console::*;

const ORG: &str = "0b7c6a52-1f2e-4d3c-9b8a-7f6e5d4c3b2a";
const SLAM: &str = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
// 32 bytes 0..31, base64url unpadded
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn trip_bytes() -> Vec<u8> {
    (0u8..32).collect()
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn defend_key() -> Vec<u8> {
    mac(&trip_bytes(), &[DEFEND_KEY_CONTEXT.as_bytes()])
}

fn now_s() -> i64 {
    (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() / 1000) as i64
}

/// A signed answer the way the console signs it.
fn answer(t: i64, body: &str) -> Reply {
    let sig = format!("t={},v1={}", t, hex(&mac(&defend_key(), &[t.to_string().as_bytes(), b".", body.as_bytes()])));
    Reply { status: 200, headers: vec![(SIGNATURE_HEADER.into(), sig)], body: Some(body.as_bytes().to_vec()) }
}

#[derive(Clone, Debug)]
struct Sent {
    url: String,
    sig: String,
    body: String,
}

impl Sent {
    fn json(&self) -> JsValue {
        JsValue::parse(&self.body).unwrap()
    }
    fn get(&self, k: &str) -> Option<String> {
        self.json().get(k).map(|v| match v {
            JsValue::Str(s) => s.clone(),
            other => other.stringify(),
        })
    }
}

type Answer = Box<dyn Fn(&Sent, usize) -> Result<Reply, String> + Send + Sync>;

/// Records every POST and answers with `f(sent, n)` (n = how many POSTs to that URL came before). `gate`: while closed,
/// event POSTs wait (to fill the slots); `let_through(n)` lets exactly n of them past a closed gate (open, gated POSTs).
struct Fake {
    sent: Mutex<Vec<Sent>>,
    f: Answer,
    gate: Arc<(Mutex<(bool, usize)>, Condvar)>,
    active: AtomicUsize,
    peak: AtomicUsize,
}

impl Fake {
    fn new(f: impl Fn(&Sent, usize) -> Result<Reply, String> + Send + Sync + 'static) -> Arc<Fake> {
        Arc::new(Fake { sent: Mutex::new(Vec::new()), f: Box::new(f), gate: Arc::new((Mutex::new((true, 0)), Condvar::new())), active: AtomicUsize::new(0), peak: AtomicUsize::new(0) })
    }
    fn ok() -> Arc<Fake> {
        Fake::new(|_, _| Ok(Reply { status: 200, ..Default::default() }))
    }
    fn to(&self, path: &str) -> Vec<Sent> {
        self.sent.lock().unwrap().iter().filter(|s| s.url.ends_with(path)).cloned().collect()
    }
    fn close(&self) {
        self.gate.0.lock().unwrap().0 = false;
    }
    fn open(&self) {
        self.gate.0.lock().unwrap().0 = true;
        self.gate.1.notify_all();
    }
    /// Lets exactly n gated POSTs (waiting now or arriving later) past the closed gate, one permit each.
    fn let_through(&self, n: usize) {
        self.gate.0.lock().unwrap().1 += n;
        self.gate.1.notify_all();
    }
    fn wait_for(&self, path: &str, n: usize) -> Vec<Sent> {
        let end = Instant::now() + Duration::from_secs(10);
        while self.to(path).len() < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.to(path)
    }
}

impl Transport for Fake {
    fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8], _timeout: Duration) -> Result<Reply, String> {
        let sig = headers.iter().find(|(k, _)| *k == SIGNATURE_HEADER || *k == DECOY_SIGNATURE_HEADER).map(|(_, v)| v.to_string()).unwrap_or_default();
        assert_eq!(headers.iter().find(|(k, _)| *k == "content-type").map(|(_, v)| *v), Some("application/json"));
        let s = Sent { url: url.into(), sig, body: String::from_utf8(body.to_vec()).unwrap() };
        let n = {
            let mut v = self.sent.lock().unwrap();
            let n = v.iter().filter(|x| x.url == url).count();
            v.push(s.clone());
            n
        };
        if url.ends_with("/event") || url.ends_with("/trap") {
            let a = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(a, Ordering::SeqCst);
            let (m, cv) = &*self.gate;
            let mut g = m.lock().unwrap();
            while !g.0 {
                if g.1 > 0 {
                    g.1 -= 1;
                    break;
                }
                g = cv.wait(g).unwrap();
            }
            drop(g);
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
        (self.f)(&s, n)
    }
}

fn opts(t: &Arc<Fake>) -> ConsoleOptions {
    ConsoleOptions { console_url: "https://console.example/".into(), org_id: ORG.into(), trip_key: KEY.into(), transport: Some(t.clone()), retry_delay_scale: Some(0.001), ..Default::default() }
}

type Errors = Arc<Mutex<Vec<(String, String)>>>;
type OnError = Arc<dyn Fn(&str) + Send + Sync>;

fn errors() -> (Errors, OnError) {
    let e: Errors = Arc::new(Mutex::new(Vec::new()));
    let e2 = e.clone();
    let f: OnError = Arc::new(move |m: &str| {
        e2.lock().unwrap().push((m.to_string(), std::thread::current().name().unwrap_or("").to_string()));
    });
    (e, f)
}

fn info(ip: &str) -> ReportInfo {
    ReportInfo { ip: ip.into(), asn: Some(64500), country: Some("DE".into()), user_agent: "probe/1".into(), method: "GET".into(), path: "/.env".into() }
}

fn verify(s: &Sent, key: &[u8]) {
    let (t, v1) = s.sig.strip_prefix("t=").unwrap().split_once(",v1=").unwrap();
    assert_eq!(v1, hex(&mac(key, &[t.as_bytes(), b".", s.body.as_bytes()])), "signature over the exact body");
    assert!((t.parse::<i64>().unwrap() - now_s()).abs() <= 2);
}

#[test]
fn options_are_checked() {
    let t = Fake::ok();
    assert!(ConsoleReporter::new(opts(&t)).is_ok());
    for (f, want) in [
        (ConsoleOptions { console_url: "http://console.example".into(), ..opts(&t) }, "https://"),
        (ConsoleOptions { console_url: "https://u:p@console.example".into(), ..opts(&t) }, "user name"),
        (ConsoleOptions { org_id: "nope".into(), ..opts(&t) }, "UUID"),
        (ConsoleOptions { trip_key: "AAEC".into(), ..opts(&t) }, "32 bytes"),
    ] {
        let e = ConsoleReporter::new(f).err().unwrap();
        assert!(e.contains(want), "{}", e);
    }
    assert!(ConsoleReporter::new(ConsoleOptions { console_url: "http://127.0.0.1:9".into(), ..opts(&t) }).is_ok());
}

#[test]
fn an_event_is_signed_and_minimal_and_repeats_ride_along_as_a_count() {
    let t = Fake::ok();
    let rep = ConsoleReporter::new(ConsoleOptions { coalesce_ms: Some(150.0), ..opts(&t) }).unwrap();
    rep.event("probe.secret-file", "observed", info("198.51.100.7"));
    let s = t.wait_for("/api/defend/event", 1);
    assert_eq!(s[0].url, "https://console.example/api/defend/event");
    verify(&s[0], &defend_key());
    let j = s[0].json();
    let keys: Vec<&str> = j.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["v", "orgId", "eventId", "ruleId", "action", "count", "observedAt", "source"]);
    assert_eq!(j.get("source").unwrap().stringify(), r#"{"ip":"198.51.100.7","asn":64500,"country":"DE","userAgent":"probe/1","method":"GET","path":"/.env"}"#);
    assert_eq!((s[0].get("v").unwrap(), s[0].get("count").unwrap(), s[0].get("orgId").unwrap()), ("1".into(), "1".into(), ORG.to_string()));
    let at = s[0].get("observedAt").unwrap();
    assert!(at.len() == 24 && at.ends_with('Z') && at.as_bytes()[10] == b'T', "{}", at);
    // the same rule, action and source key (one IPv6 /64) within the window: one more event with the count
    rep.event("probe.secret-file", "observed", info("198.51.100.7"));
    rep.event("probe.secret-file", "observed", info("198.51.100.7"));
    rep.event("probe.secret-file", "blocked", ReportInfo { ip: String::new(), asn: Some(0), country: Some(String::new()), user_agent: String::new(), method: String::new(), path: "/x".into() });
    assert!(rep.drain(Duration::from_secs(5)));
    let s = t.to("/event");
    assert_eq!(s.len(), 3, "{:?}", s);
    assert_eq!(s.iter().filter(|x| x.get("action").as_deref() == Some("observed")).map(|x| x.get("count").unwrap()).collect::<Vec<_>>(), ["1", "2"]);
    let b = s.iter().find(|x| x.get("action").as_deref() == Some("blocked")).unwrap();
    assert_eq!(b.json().get("source").unwrap().stringify(), r#"{"path":"/x"}"#, "empty fields and ASN 0 are left out");
    let ids: std::collections::HashSet<_> = s.iter().map(|x| x.get("eventId").unwrap()).collect();
    assert_eq!(ids.len(), 3);
}

#[test]
fn source_fields_are_cut_to_their_caps_in_utf16_units() {
    let t = Fake::ok();
    let rep = ConsoleReporter::new(opts(&t)).unwrap();
    let long = "😀".repeat(300);
    rep.event(
        "probe.secret-file",
        "observed",
        ReportInfo { ip: "x".repeat(80), asn: None, country: Some("ABCDEFGHIJ".into()), user_agent: long.clone(), method: "M".repeat(20), path: format!("/{}", long) },
    );
    let s = t.wait_for("/event", 1);
    let src = s[0].json();
    let src = src.get("source").unwrap();
    let len16 = |k: &str| src.get(k).unwrap().as_str().unwrap().encode_utf16().count();
    assert_eq!((len16("ip"), len16("country"), len16("userAgent"), len16("method"), len16("path")), (64, 8, 512, 16, 511));
}

#[test]
fn a_retryable_failure_is_resent_with_the_same_event_id_then_dropped() {
    let t = Fake::new(|s, n| if s.url.ends_with("/event") && n < 2 { Ok(Reply { status: 503, ..Default::default() }) } else { Ok(Reply { status: 200, ..Default::default() }) });
    let (errs, on) = errors();
    let rep = ConsoleReporter::new(ConsoleOptions { on_error: Some(on), coalesce_ms: Some(0.0), ..opts(&t) }).unwrap();
    rep.event("probe.secret-file", "observed", info("203.0.113.9"));
    assert!(rep.drain(Duration::from_secs(5)));
    let s = t.to("/event");
    assert_eq!(s.len(), 3);
    assert!(s.iter().all(|x| x.get("eventId") == s[0].get("eventId") && x.get("count").as_deref() == Some("1") && x.get("observedAt") == s[0].get("observedAt")));
    assert!(errs.lock().unwrap().is_empty(), "{:?}", errs.lock().unwrap());
    // unreachable four times: 1 + 3 retries, then dropped with on_error
    let t = Fake::new(|_, _| Err("connection refused".into()));
    let (errs, on) = errors();
    let rep = ConsoleReporter::new(ConsoleOptions { on_error: Some(on), coalesce_ms: Some(0.0), ..opts(&t) }).unwrap();
    rep.event("probe.secret-file", "observed", info("203.0.113.9"));
    assert!(rep.drain(Duration::from_secs(10)));
    assert_eq!(t.to("/event").len(), 4);
    assert!(errs.lock().unwrap().iter().any(|(m, _)| m.contains("event not accepted (status 0); 1 dropped")), "{:?}", errs.lock().unwrap());
    // a 400 is an answer: not retried, told once
    let t = Fake::new(|_, _| Ok(Reply { status: 400, ..Default::default() }));
    let (errs, on) = errors();
    let rep = ConsoleReporter::new(ConsoleOptions { on_error: Some(on), coalesce_ms: Some(0.0), ..opts(&t) }).unwrap();
    rep.event("probe.secret-file", "observed", info("203.0.113.9"));
    assert!(rep.drain(Duration::from_secs(5)));
    assert_eq!(t.to("/event").len(), 1);
    assert!(errs.lock().unwrap().iter().any(|(m, _)| m.contains("event refused (status 400)")));
}

fn guard(rep: ConsoleReporter, slam: bool) -> XDefend {
    XDefend::new(Options { reporter: Some(Arc::new(rep)), hints: false, trap: Some(xdefend::Trap { slam, ..Default::default() }), ..Default::default() })
}

fn get(path: &str) -> Info {
    Info { method: "GET".into(), url: path.into(), ip: "192.0.2.10".into(), ..Default::default() }
}

#[test]
fn a_verified_pull_answer_reaches_the_guard_and_every_bad_answer_is_refused() {
    let reply = Arc::new(Mutex::new(Reply::default()));
    let r2 = reply.clone();
    let t = Fake::new(move |_, _| Ok(r2.lock().unwrap().clone()));
    let g = guard(ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(0.0), ..opts(&t) }).unwrap(), true);
    // pull_seconds 0: no pull at all, as JS
    g.pull();
    assert!(g.drain(Duration::from_secs(2)));
    assert!(t.to("/pull").is_empty());

    let rep = ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(30.0), coalesce_ms: Some(0.0), ..opts(&t) }).unwrap();
    let g = guard(rep, true);
    let ok = format!(r#"{{"orgId":"{}","mode":"block","slam":[{{"id":"{}","path":"/admin","method":"GET","seconds":600}}],"extra":1}}"#, ORG, SLAM);
    let cases: Vec<(&str, Reply)> = vec![
        ("another org", answer(now_s(), &format!(r#"{{"orgId":"{}","mode":"block"}}"#, SLAM))),
        ("outside the window", answer(now_s() - 400, &ok)),
        ("bad signature", Reply { headers: vec![(SIGNATURE_HEADER.into(), format!("t={},v1={}", now_s(), "0".repeat(64)))], ..answer(now_s(), &ok) }),
        ("two signature headers", {
            let mut a = answer(now_s(), &ok);
            a.headers.push(a.headers[0].clone());
            a
        }),
        ("declared over 1 MB", {
            let mut a = answer(now_s(), &ok);
            a.headers.push(("Content-Length".into(), "1000001".into()));
            a
        }),
        ("not JSON", answer(now_s(), "{orgId")),
        ("a 500", Reply { status: 500, ..answer(now_s(), &ok) }),
    ];
    for (why, r) in cases {
        *reply.lock().unwrap() = r;
        g.pull();
        assert!(g.drain(Duration::from_secs(5)));
        assert_eq!(g.mode(), Mode::Observe, "{} must not apply", why);
    }
    *reply.lock().unwrap() = answer(now_s(), &ok);
    g.pull();
    assert!(g.drain(Duration::from_secs(5)));
    assert_eq!(g.mode(), Mode::Block);
    assert_eq!(g.slam().slams.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(), ["/admin"]);
    let p = t.to("/pull");
    assert_eq!(p.last().unwrap().body, format!(r#"{{"v":1,"orgId":"{}","kind":"pull"}}"#, ORG));
    verify(p.last().unwrap(), &defend_key());
    // an event's 200 may carry an answer too
    *reply.lock().unwrap() = answer(now_s() + 1, &format!(r#"{{"orgId":"{}","mode":"observe"}}"#, ORG));
    g.decide(&get("/.env"));
    assert!(g.drain(Duration::from_secs(5)));
    assert_eq!(g.mode(), Mode::Observe);
}

#[test]
fn an_older_field_never_rolls_the_guard_back_and_a_stale_pull_asks_for_one_early_repull() {
    let t = Fake::ok();
    let rep = ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(30.0), ..opts(&t) }).unwrap();
    let rep = Arc::new(rep);
    let g = XDefend::new(Options { reporter: Some(rep.clone()), hints: false, ..Default::default() });
    let a = |t: i64, b: &str| {
        let r = answer(t, &format!(r#"{{"orgId":"{}",{}}}"#, ORG, b));
        rep.apply_answer(&r.headers, r.body.as_deref().unwrap())
    };
    let n = now_s();
    assert!(a(n, r#""mode":"block""#));
    assert_eq!(g.mode(), Mode::Block);
    // older mode dropped, its block list (never carried before) applies
    assert!(a(n - 5, r#""mode":"observe","block":["198.51.100.20"]"#));
    assert_eq!(g.mode(), Mode::Block);
    assert!(g.is_blocked("198.51.100.20"));
    assert!(!a(n - 6, r#""mode":"observe""#), "every carried field older: not applied");
    assert!(a(n, r#""mode":"observe""#), "the same signed second re-applies");
    assert_eq!(g.mode(), Mode::Observe);
    assert!(a(n, r#""v":2"#), "an answer carrying no field verifies (nothing to apply)");

    // a stale pull answer: the next pull is due in 1 s (once per cycle), not in 30 s
    let stale = answer(n - 10, &format!(r#"{{"orgId":"{}","mode":"block"}}"#, ORG));
    let t2 = Fake::new(move |_, _| Ok(stale.clone()));
    let rep2 = Arc::new(ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(30.0), ..opts(&t2) }).unwrap());
    let g2 = XDefend::new(Options { reporter: Some(rep2.clone()), hints: false, ..Default::default() });
    let fresh = answer(n, &format!(r#"{{"orgId":"{}","mode":"observe"}}"#, ORG));
    assert!(rep2.apply_answer(&fresh.headers, fresh.body.as_deref().unwrap()));
    g2.decide(&get("/")); // tick: the first pull
    let _ = t2.wait_for("/pull", 1);
    assert!(g2.drain(Duration::from_secs(2)));
    std::thread::sleep(Duration::from_millis(1100));
    g2.decide(&get("/")); // the early re-pull
    assert_eq!(t2.wait_for("/pull", 2).len(), 2);
    assert!(g2.drain(Duration::from_secs(2)));
    std::thread::sleep(Duration::from_millis(1100));
    g2.decide(&get("/"));
    assert!(g2.drain(Duration::from_secs(2)));
    assert_eq!(t2.to("/pull").len(), 2, "never chained: the early re-pull's own stale answer asks for none");
    assert_eq!(g2.mode(), Mode::Observe);
}

#[test]
fn from_a_cold_pool_the_pull_does_not_wait_behind_a_stalled_event() {
    // review PR96 LOW 1: an event POST then the pull, back to back on a fresh reporter, must not share one thread
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { max_in_flight: 3, coalesce_ms: Some(0.0), pull_seconds: Some(30.0), ..opts(&t) }).unwrap());
    t.close();
    rep.event("probe.secret-file", "observed", info("198.51.100.7"));
    rep.pull();
    let t0 = std::time::Instant::now();
    assert_eq!(t.wait_for("/pull", 1).len(), 1, "the pull reached the transport while the event was stalled");
    assert!(t0.elapsed() < Duration::from_millis(1000), "pull waited {:?}", t0.elapsed());
    t.open();
    assert!(rep.drain(Duration::from_secs(5)));
}

#[test]
fn the_pull_keeps_its_own_slot_and_waiting_work_gets_slots_in_order() {
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { max_in_flight: 3, coalesce_ms: Some(0.0), pull_seconds: Some(30.0), ..opts(&t) }).unwrap());
    t.close();
    for i in 0..6 {
        rep.event("probe.secret-file", "observed", info(&format!("198.51.{}.1", i)));
        // each first send runs on a background thread: let it take its place in the FIFO before the next one
        std::thread::sleep(Duration::from_millis(30));
    }
    let _ = t.wait_for("/event", 2);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(t.to("/event").len(), 2, "events take max_in_flight - 1 slots");
    rep.pull();
    assert_eq!(t.wait_for("/pull", 1).len(), 1, "the pull never waits behind events");
    // the slots are handed off in FIFO order, but a thread can be preempted between taking its slot and reaching the
    // transport, so with the gate wide open the next waiting entry could overtake it (CI flake, W13B-2). Let the two
    // stalled POSTs end only: their slots go to the next two in the FIFO, which then wait at the closed gate, so the
    // last two cannot hold a slot (or reach the transport) before both are recorded
    t.let_through(2);
    assert_eq!(t.wait_for("/event", 4).len(), 4, "the two freed slots went to the next two waiting entries");
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(t.to("/event").len(), 4, "nothing else holds a slot while those two are stalled");
    t.open();
    assert!(rep.drain(Duration::from_secs(5)));
    let order: Vec<String> = t.to("/event").iter().map(|s| s.json().get("source").unwrap().get("ip").unwrap().as_str().unwrap().to_string()).collect();
    assert_eq!(order.len(), 6);
    // two slots hand off at once, so the two of each pair race to the transport; the pairs come in FIFO order
    let pair = |a: usize| {
        let mut p = order[a..a + 2].to_vec();
        p.sort();
        p
    };
    assert_eq!((pair(2), pair(4)), (vec!["198.51.2.1".to_string(), "198.51.3.1".into()], vec!["198.51.4.1".to_string(), "198.51.5.1".into()]), "FIFO hand-off");
    assert!(t.peak.load(Ordering::SeqCst) <= 2);

    // one event slot (max_in_flight 2): the waiting entries are sent strictly in FIFO order
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { max_in_flight: 2, coalesce_ms: Some(0.0), pull_seconds: Some(30.0), ..opts(&t) }).unwrap());
    t.close();
    for i in 0..5 {
        rep.event("probe.secret-file", "observed", info(&format!("198.51.{}.1", i)));
        std::thread::sleep(Duration::from_millis(30));
    }
    t.open();
    assert!(rep.drain(Duration::from_secs(5)));
    let order: Vec<String> = t.to("/event").iter().map(|s| s.json().get("source").unwrap().get("ip").unwrap().as_str().unwrap().to_string()).collect();
    assert_eq!(order, ["198.51.0.1", "198.51.1.1", "198.51.2.1", "198.51.3.1", "198.51.4.1"]);
    assert_eq!(t.peak.load(Ordering::SeqCst), 1);

    // max_in_flight 1: the pull takes the shared slot or the head of the FIFO
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { max_in_flight: 1, coalesce_ms: Some(0.0), pull_seconds: Some(30.0), ..opts(&t) }).unwrap());
    t.close();
    for i in 0..3 {
        rep.event("probe.secret-file", "observed", info(&format!("198.51.{}.1", i)));
        std::thread::sleep(Duration::from_millis(30));
    }
    let _ = t.wait_for("/event", 1);
    std::thread::sleep(Duration::from_millis(30));
    rep.pull();
    std::thread::sleep(Duration::from_millis(30));
    t.open();
    assert!(rep.drain(Duration::from_secs(5)));
    let urls: Vec<String> = t.sent.lock().unwrap().iter().map(|s| s.url.rsplit('/').next().unwrap().to_string()).collect();
    assert_eq!(urls, ["event", "pull", "event", "event"]);
}

#[test]
fn caps_drop_once_a_second_off_the_request_thread() {
    let t = Fake::ok();
    let (errs, on) = errors();
    let rep = ConsoleReporter::new(ConsoleOptions { on_error: Some(on), coalesce_ms: Some(60000.0), ..opts(&t) }).unwrap();
    // 312 sources (IPv6 /64s) from one /48, the 313th and 314th dropped
    for i in 0..314 {
        rep.event("probe.secret-file", "observed", info(&format!("2001:db8:1:{:x}::1", i)));
    }
    // distinct /24s of one /16: 500 then the share of the wide network
    for i in 0..520 {
        rep.event("probe.path-traversal", "observed", info(&format!("10.9.{}.{}", i / 250, i % 250 + 1)));
    }
    // non-IP sources: one bucket "-" (one key: one entry)
    rep.event("probe.secret-file", "observed", info("not-an-ip"));
    assert!(errs.lock().unwrap().is_empty(), "never on the request path");
    let end = Instant::now() + Duration::from_secs(5);
    while errs.lock().unwrap().len() < 2 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(100));
    let e = errs.lock().unwrap().clone();
    assert!(e.iter().all(|(_, th)| th == "xdefend-console"), "{:?}", e);
    let msgs: Vec<&str> = e.iter().map(|(m, _)| m.as_str()).collect();
    assert!(msgs.iter().any(|m| m.contains("too many sources waiting from one network") && m.contains("; 2 events dropped")), "{:?}", msgs);
    assert!(msgs.iter().any(|m| m.contains("from one wide network") && m.contains("; 20 events dropped")), "{:?}", msgs);
    assert_eq!(msgs.len(), 2);
}

#[test]
fn a_trap_event_is_signed_with_an_explicit_null_ref_and_retried_with_the_same_id() {
    let t = Fake::new(|s, n| if s.url.ends_with("/trap") && n == 0 { Ok(Reply { status: 429, ..Default::default() }) } else { Ok(Reply { status: 200, ..Default::default() }) });
    let rep = ConsoleReporter::new(opts(&t)).unwrap();
    rep.trap("rule_slammed", TrapInfo { ref_id: Some("not-a-uuid".into()), count: 0, ..Default::default() });
    rep.trap("slam_blocked", TrapInfo { ip: "192.0.2.1".into(), method: "GET".into(), path: "/admin".into(), ref_id: Some(SLAM.into()), count: 1_000_000, ..Default::default() });
    rep.trap("other", TrapInfo::default());
    assert!(rep.drain(Duration::from_secs(5)));
    let s = t.to("/api/defend/trap");
    assert_eq!(s.len(), 3);
    verify(&s[0], &defend_key());
    let first = s.iter().find(|x| x.get("kind").as_deref() == Some("rule_slammed")).unwrap();
    let keys: Vec<String> = first.json().as_object().unwrap().iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(keys, ["v", "orgId", "eventId", "kind", "ref", "count", "observedAt", "source"]);
    assert_eq!((first.get("ref").unwrap(), first.get("count").unwrap(), first.json().get("source").unwrap().stringify()), ("null".into(), "1".into(), "{}".into()));
    let b: Vec<&Sent> = s.iter().filter(|x| x.get("kind").as_deref() == Some("slam_blocked")).collect();
    assert_eq!((b[0].get("ref").unwrap(), b[0].get("count").unwrap()), (SLAM.to_string(), "100000".to_string()));
    let ids: std::collections::HashSet<_> = s.iter().map(|x| x.get("eventId").unwrap()).collect();
    assert_eq!(ids.len(), 2, "the retry keeps its event id");
}

#[test]
fn a_reporter_attaches_to_one_guard_only_and_a_guard_reports_its_matches() {
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { coalesce_ms: Some(0.0), ..opts(&t) }).unwrap());
    let g = XDefend::new(Options { reporter: Some(rep.clone()), hints: false, ..Default::default() });
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| XDefend::new(Options { reporter: Some(rep.clone()), ..Default::default() })));
    assert!(r.is_err(), "a second guard is refused");
    g.decide(&Info { method: "GET".into(), url: "/.env;jsessionid=S3CR3T?token=x".into(), ip: "192.0.2.5".into(), ..Default::default() });
    let s = t.wait_for("/event", 1);
    assert_eq!(s[0].get("ruleId").as_deref(), Some("probe.secret-file"));
    assert_eq!(s[0].json().get("source").unwrap().get("path").unwrap().as_str(), Some("/.env"), "no query, no ;params");
    assert!(g.drain(Duration::from_secs(5)));
}

#[test]
fn a_reporter_re_attaches_once_its_guard_is_dropped() {
    // W11B item 23: a config reload drops the old guard and builds a new one with the same reporter
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { coalesce_ms: Some(0.0), ..opts(&t) }).unwrap());
    let g = XDefend::new(Options { reporter: Some(rep.clone()), hints: false, ..Default::default() });
    drop(g);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| XDefend::new(Options { reporter: Some(rep.clone()), hints: false, ..Default::default() })));
    let g2 = r.expect("the old guard is gone: the reporter attaches to the new one");
    let r3 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| XDefend::new(Options { reporter: Some(rep.clone()), ..Default::default() })));
    assert!(r3.is_err(), "while the new guard lives a third is still refused");
    g2.decide(&Info { method: "GET".into(), url: "/.env".into(), ip: "192.0.2.6".into(), ..Default::default() });
    let s = t.wait_for("/event", 1);
    assert_eq!(s[0].get("ruleId").as_deref(), Some("probe.secret-file"), "the new guard reports through it");
    assert!(g2.drain(Duration::from_secs(5)));
}

#[test]
fn a_re_attached_reporter_pulls_at_once_and_restores_mode_blocks_and_slams() {
    // AUTO-SEC-W11B 2: re-attached within pull_seconds, the new guard must not run without the console's policy for up
    // to a full pull interval: its first tick pulls, and mode, blocks and slams come back
    let body = format!(
        r#"{{"orgId":"{}","mode":"block","block":["198.51.100.7"],"blockSeconds":600,"slam":[{{"id":"{}","path":"/admin","method":"GET","seconds":600}}]}}"#,
        ORG, SLAM
    );
    let t = Fake::new(move |s, _| if s.url.ends_with("/pull") { Ok(answer(now_s(), &body)) } else { Ok(Reply { status: 200, ..Default::default() }) });
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(30.0), ..opts(&t) }).unwrap());
    let mk = || XDefend::new(Options { reporter: Some(rep.clone()), hints: false, trap: Some(xdefend::Trap { slam: true, ..Default::default() }), ..Default::default() });
    let g = mk();
    g.decide(&get("/"));
    assert!(g.drain(Duration::from_secs(5)));
    assert_eq!(t.to("/pull").len(), 1);
    assert_eq!(g.mode(), Mode::Block);
    drop(g);
    let g2 = mk();
    assert_eq!(g2.mode(), Mode::Observe, "a new guard starts without the console's policy");
    g2.decide(&get("/"));
    assert!(g2.drain(Duration::from_secs(5)));
    assert_eq!(t.to("/pull").len(), 2, "the re-attached guard's first tick pulls at once");
    assert_eq!(g2.mode(), Mode::Block);
    assert_eq!(g2.slam().slams.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(), ["/admin"]);
    let blocked = g2.decide(&Info { method: "GET".into(), url: "/".into(), ip: "198.51.100.7".into(), ..Default::default() });
    assert!(blocked.respond.is_some(), "the console's block list is back");
    assert!(g2.drain(Duration::from_secs(5)));
}

#[test]
fn an_answer_that_reached_no_guard_is_not_the_next_guards_floor() {
    // AUTO-SEC-W11B 2: an answer applied while no live guard holds the sink must not record its signed time
    let t = Fake::ok();
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(0.0), ..opts(&t) }).unwrap());
    let a = |t: i64, b: &str| {
        let r = answer(t, &format!(r#"{{"orgId":"{}",{}}}"#, ORG, b));
        rep.apply_answer(&r.headers, r.body.as_deref().unwrap())
    };
    let g = XDefend::new(Options { reporter: Some(rep.clone()), hints: false, ..Default::default() });
    drop(g);
    let n = now_s();
    assert!(!a(n + 2, r#""mode":"observe""#), "no live guard: nothing is applied");
    let g2 = XDefend::new(Options { reporter: Some(rep.clone()), hints: false, ..Default::default() });
    assert!(a(n, r#""mode":"block""#), "the dead-sink answer set no floor");
    assert_eq!(g2.mode(), Mode::Block);
}

#[test]
fn a_pull_answer_carries_rising_and_a_pull_without_it_clears_the_rules() {
    // W13U-x5: the reporter forwards a verified answer's rising list; a verified PULL answer without it = no rules
    let reply = Arc::new(Mutex::new(Reply::default()));
    let r2 = reply.clone();
    let t = Fake::new(move |_, _| Ok(r2.lock().unwrap().clone()));
    let g = guard(ConsoleReporter::new(ConsoleOptions { pull_seconds: Some(30.0), coalesce_ms: Some(0.0), ..opts(&t) }).unwrap(), true);
    let with = format!(r#"{{"orgId":"{}","rising":[{{"id":"g2.v1.sqli-tautology","match":["sqli.tautology"],"action":"block"}}]}}"#, ORG);
    *reply.lock().unwrap() = answer(now_s(), &with);
    g.pull();
    assert!(g.drain(Duration::from_secs(5)));
    assert_eq!(g.rising().iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["g2.v1.sqli-tautology"]);
    std::thread::sleep(Duration::from_millis(1100)); // a later signed second (never older than the answer that carried rising)
    *reply.lock().unwrap() = answer(now_s(), &format!(r#"{{"orgId":"{}","mode":"observe"}}"#, ORG));
    g.pull();
    assert!(g.drain(Duration::from_secs(5)));
    assert!(g.rising().is_empty(), "a pull answer without rising must clear the rules");
}
