//! The decoy-touch reporter against a fake transport: the signed body (raw trip key, path without query or ;params),
//! coalescing per (decoy, source key), the outstanding caps with the quiet slots, the uncoalesced rate buckets, retries
//! with the same trip id, and drops told once a second off the calling thread.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use xdefend::JsValue;
use xdefend_console::*;

const ORG: &str = "0b7c6a52-1f2e-4d3c-9b8a-7f6e5d4c3b2a";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

struct Fake {
    sent: Mutex<Vec<(String, String)>>, // (signature, body)
    status: Mutex<Vec<u16>>,            // statuses to answer in turn (then 200)
    gate: (Mutex<bool>, Condvar),
}

impl Fake {
    fn new(statuses: &[u16]) -> Arc<Fake> {
        Arc::new(Fake { sent: Mutex::new(Vec::new()), status: Mutex::new(statuses.to_vec()), gate: (Mutex::new(true), Condvar::new()) })
    }
    fn bodies(&self) -> Vec<JsValue> {
        self.sent.lock().unwrap().iter().map(|(_, b)| JsValue::parse(b).unwrap()).collect()
    }
    fn set_gate(&self, open: bool) {
        *self.gate.0.lock().unwrap() = open;
        self.gate.1.notify_all();
    }
}

impl Transport for Fake {
    fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8], _: Duration) -> Result<Reply, String> {
        assert_eq!(url, "https://decoys.example/report");
        let sig = headers.iter().find(|(k, _)| *k == DECOY_SIGNATURE_HEADER).unwrap().1.to_string();
        self.sent.lock().unwrap().push((sig, String::from_utf8(body.to_vec()).unwrap()));
        let mut open = self.gate.0.lock().unwrap();
        while !*open {
            open = self.gate.1.wait(open).unwrap();
        }
        drop(open);
        let mut st = self.status.lock().unwrap();
        let s = if st.is_empty() { 200 } else { st.remove(0) };
        Ok(Reply { status: s, ..Default::default() })
    }
}

fn rep(t: &Arc<Fake>, coalesce: f64, errs: &Arc<Mutex<Vec<String>>>) -> DecoyReporter {
    let e = errs.clone();
    DecoyReporter::new(DecoyOptions {
        report_url: "https://decoys.example/report".into(),
        org_id: ORG.into(),
        trip_key: KEY.into(),
        coalesce_ms: Some(coalesce),
        transport: Some(t.clone()),
        retry_delay_scale: Some(0.001),
        on_error: Some(Arc::new(move |m: &str| e.lock().unwrap().push(format!("{}@{}", m, std::thread::current().name().unwrap_or(""))))),
        ..Default::default()
    })
    .unwrap()
}

fn touch(ip: &str) -> DecoyTouch {
    DecoyTouch { ip: ip.into(), method: "GET".into(), url: "/wp-admin;jsessionid=x%2FS3CR3T/setup.php?step=1".into(), user_agent: "scanner/2".into(), ..Default::default() }
}

#[test]
fn a_touch_is_signed_with_the_raw_trip_key_and_carries_only_the_minimal_source() {
    let t = Fake::new(&[]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 5000.0, &errs);
    r.trip("decoy-1", &DecoyTouch { asn: Some(64500), country: Some("NL".into()), ..touch("198.51.100.4") });
    assert!(r.drain(Duration::from_secs(5)));
    let sent = t.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    let (sig, body) = &sent[0];
    let (ts, v1) = sig.strip_prefix("t=").unwrap().split_once(",v1=").unwrap();
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&(0u8..32).collect::<Vec<u8>>()).unwrap();
    m.update(format!("{}.{}", ts, body).as_bytes());
    assert_eq!(v1, m.finalize().into_bytes().iter().map(|x| format!("{:02x}", x)).collect::<String>());
    let j = JsValue::parse(body).unwrap();
    let keys: Vec<&str> = j.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["v", "orgId", "decoyId", "tripId", "observedAt", "source"]);
    assert_eq!(j.get("decoyId").unwrap().as_str(), Some("decoy-1"));
    assert_eq!(j.get("source").unwrap().stringify(), r#"{"ip":"198.51.100.4","asn":64500,"country":"NL","userAgent":"scanner/2","method":"GET","path":"/wp-admin/setup.php"}"#);
    // a caller-given decoded path without url: everything from its first ';' is cut
    let t2 = Fake::new(&[]);
    let r2 = rep(&t2, 0.0, &errs);
    r2.trip("d", &DecoyTouch { path: "/a;x=/b/../S3CR3T".into(), ..Default::default() });
    assert!(r2.drain(Duration::from_secs(5)));
    assert_eq!(t2.bodies()[0].get("source").unwrap().stringify(), r#"{"path":"/a"}"#);
    // from the guard's own Info
    let info = xdefend::Info { method: "POST".into(), url: "/.git/config?x=1".into(), ip: "192.0.2.8".into(), headers: vec![("user-agent".into(), "ua/1".into())], ..Default::default() };
    assert_eq!(DecoyTouch::from_info(&info), DecoyTouch { ip: "192.0.2.8".into(), user_agent: "ua/1".into(), method: "POST".into(), url: "/.git/config?x=1".into(), ..Default::default() });
    assert!(errs.lock().unwrap().is_empty());
}

#[test]
fn options_are_checked() {
    let t = Fake::new(&[]);
    let base = DecoyOptions { report_url: "https://decoys.example/report".into(), org_id: ORG.into(), trip_key: KEY.into(), transport: Some(t.clone()), ..Default::default() };
    assert!(DecoyReporter::new(base.clone()).is_ok());
    assert!(DecoyReporter::new(DecoyOptions { report_url: "http://decoys.example/r".into(), ..base.clone() }).is_err());
    assert!(DecoyReporter::new(DecoyOptions { org_id: "x".into(), ..base.clone() }).is_err());
    assert!(DecoyReporter::new(DecoyOptions { trip_key: "AAAA".into(), ..base }).is_err());
}

#[test]
fn repeats_inside_the_window_are_coalesced_per_decoy_and_source_key() {
    let t = Fake::new(&[]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 60000.0, &errs);
    for _ in 0..3 {
        r.trip("d1", &touch("2001:db8::1"));
        r.trip("d1", &touch("2001:db8::2")); // the same /64: the same source key
        r.trip("d2", &touch("2001:db8::1"));
        r.trip("d1", &touch("not-an-ip")); // never coalesced
        assert!(r.drain(Duration::from_secs(5)));
    }
    let ids: Vec<String> = t.bodies().iter().map(|b| b.get("decoyId").unwrap().as_str().unwrap().to_string()).collect();
    assert_eq!(ids.iter().filter(|d| *d == "d1").count(), 1 + 3);
    assert_eq!(ids.iter().filter(|d| *d == "d2").count(), 1);
    // coalesce 0: every touch
    let t = Fake::new(&[]);
    let r = rep(&t, 0.0, &errs);
    for _ in 0..3 {
        r.trip("d1", &touch("198.51.100.1"));
        assert!(r.drain(Duration::from_secs(5)));
    }
    assert_eq!(t.bodies().len(), 3);
}

#[test]
fn a_retry_keeps_the_trip_id_and_an_unanswered_report_frees_its_window() {
    let t = Fake::new(&[503, 429]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 60000.0, &errs);
    r.trip("d1", &touch("198.51.100.1"));
    assert!(r.drain(Duration::from_secs(5)));
    let b = t.bodies();
    assert_eq!(b.len(), 3);
    assert!(b.iter().all(|x| x.get("tripId") == b[0].get("tripId")));
    assert!(errs.lock().unwrap().is_empty());
    // never answered (5 x 503): dropped with on_error, and the window is freed so the next touch is sent
    let t = Fake::new(&[503, 503, 503, 503, 503]);
    let r = rep(&t, 60000.0, &errs);
    r.trip("d1", &touch("198.51.100.1"));
    assert!(r.drain(Duration::from_secs(5)));
    assert_eq!(t.bodies().len(), 5);
    assert!(errs.lock().unwrap().iter().any(|e| e.contains("report not accepted (status 503)")));
    r.trip("d1", &touch("198.51.100.1"));
    assert!(r.drain(Duration::from_secs(5)));
    assert_eq!(t.bodies().len(), 6);
}

#[test]
fn outstanding_caps_keep_the_last_slots_for_a_quiet_network_and_drops_are_told_once_a_second() {
    let t = Fake::new(&[]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 0.0, &errs);
    t.set_gate(false);
    // 16 from one /24, then that network is full
    for i in 0..20 {
        r.trip("d", &touch(&format!("198.51.100.{}", i + 1)));
    }
    // 25 from one /16 (over two /24s), then that wide network is full
    for i in 0..30 {
        r.trip("d", &touch(&format!("10.1.{}.{}", i % 2, i + 1)));
    }
    // fill up to 240 (256 - 16 quiet slots) with networks of 10 each (each its own /16)
    let mut n = 16 + 25;
    let mut net = 0;
    while n < 240 {
        for h in 0..10.min(240 - n) {
            r.trip("d", &touch(&format!("100.{}.0.{}", 64 + net, h + 1)));
            n += 1;
        }
        net += 1;
    }
    // a network with one open cannot take a quiet slot; a quiet network can
    r.trip("d", &touch("100.64.0.99"));
    for i in 0..16 {
        r.trip("d", &touch(&format!("203.0.{}.1", i)));
    }
    r.trip("d", &touch("203.0.200.1")); // 257th: over the total
    assert!(errs.lock().unwrap().is_empty(), "never from trip()");
    std::thread::sleep(Duration::from_millis(1300));
    let e = errs.lock().unwrap().clone();
    assert!(e.iter().all(|m| m.ends_with("@xdefend-console")), "{:?}", e);
    assert!(e.iter().any(|m| m.contains("too many reports outstanding from one network; 4 dropped")), "{:?}", e);
    assert!(e.iter().any(|m| m.contains("too many reports outstanding from one wide network; 5 dropped")), "{:?}", e);
    assert!(e.iter().any(|m| m.contains("too many reports outstanding; 2 dropped")), "{:?}", e);
    t.set_gate(true);
    assert!(r.drain(Duration::from_secs(10)));
    assert_eq!(t.bodies().len(), 256);
}

#[test]
fn past_a_full_window_share_touches_go_out_uncoalesced_but_rate_bounded() {
    let t = Fake::new(&[]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 60000.0, &errs);
    // 312 windows from one IPv6 /48 (in steps of 10, so the 16-outstanding share never binds)
    for i in 0..312 {
        r.trip("d", &touch(&format!("2001:db8:7:{:x}::1", i)));
        if i % 10 == 9 {
            assert!(r.drain(Duration::from_secs(5)));
        }
    }
    assert!(r.drain(Duration::from_secs(5)));
    assert_eq!(t.bodies().len(), 312);
    // new sources of that /48: no window left, sent uncoalesced, at most the burst of 4, then dropped
    for i in 0..10 {
        r.trip("d", &touch(&format!("2001:db8:7:{:x}::1", 1000 + i)));
    }
    assert!(r.drain(Duration::from_secs(5)));
    assert_eq!(t.bodies().len(), 312 + 4);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(errs.lock().unwrap().iter().any(|m| m.contains("too many uncoalesced reports from one network; 6 dropped")), "{:?}", errs.lock().unwrap());
    // another network still gets its windowed touch
    r.trip("d", &touch("198.51.100.1"));
    assert!(r.drain(Duration::from_secs(5)));
    assert_eq!(t.bodies().len(), 312 + 5);
}

fn conformance(name: &str) -> JsValue {
    let p = format!("{}/../../conformance/{}", env!("CARGO_MANIFEST_DIR"), name);
    JsValue::parse(&std::fs::read_to_string(&p).expect("the conformance file is in the repo")).unwrap()
}

fn num(v: &JsValue, k: &str) -> usize {
    v.get(k).and_then(|x| x.as_f64()).unwrap() as usize
}

// conformance/decoy-uncoalesced-cases.json (JS: console/test/console-queue.test.js, Python:
// test_w11b3_decoy_paced_wide_network_quiet_limit): a paced wide network (a touch every 110 ms, each from a fresh /24 or
// /48) stays quiet but takes at most ~1 quiet-reserve touch a second (W11B-3, item 54)
#[test]
fn w11b3_decoy_uncoalesced_vectors_replay() {
    let du = conformance("decoy-uncoalesced-cases.json");
    let coalesce = du.get("defaults").unwrap().get("coalesceMs").unwrap().as_f64().unwrap();
    for c in du.get("cases").unwrap().as_array().unwrap() {
        let id = c.get("id").unwrap().as_str().unwrap();
        let t = Fake::new(&[]);
        let clock = Arc::new(Mutex::new(1_000_000.0f64));
        let ck = clock.clone();
        let r = DecoyReporter::new(DecoyOptions {
            report_url: "https://decoys.example/report".into(),
            org_id: ORG.into(),
            trip_key: KEY.into(),
            coalesce_ms: Some(coalesce),
            transport: Some(t.clone()),
            now: Some(Arc::new(move || *ck.lock().unwrap())),
            ..Default::default()
        })
        .unwrap();
        let send = |ip: &str| r.trip("d", &DecoyTouch { ip: ip.into(), url: "/x".into(), ..Default::default() });
        // the window table filled: 10 /16s x two /24s x 250 sources (each /16 at its 500 share, 5,000 in all)
        let mut n = 0;
        for w in 0..10 {
            for v in 0..2 {
                for i in 0..250 {
                    send(&format!("10.{}.{}.{}", w, v, i));
                    n += 1;
                    if n % 10 == 0 {
                        assert!(r.settle(Duration::from_secs(10)));
                    }
                }
            }
        }
        assert!(r.settle(Duration::from_secs(10)));
        assert_eq!(t.bodies().len(), 5000, "{}: every table touch sent", id);
        let mut k = 0usize;
        let mut flood = |m: usize| {
            for _ in 0..m {
                send(&format!("10.{}.{}.1", k % 10, 2 + k / 10));
                k += 1;
            }
            assert!(r.settle(Duration::from_secs(10)));
        };
        flood(num(c, "setupFlood"));
        let mut sent = Vec::new();
        for i in 0..num(c, "touches") {
            *clock.lock().unwrap() += c.get("everyMs").unwrap().as_f64().unwrap();
            flood(num(c, "perStepFlood"));
            let ip = c.get("attacker").unwrap().as_str().unwrap().replace("{i}", &i.to_string()).replace("{x}", &format!("{:x}", i));
            let before = t.bodies().len();
            send(&ip);
            assert!(r.settle(Duration::from_secs(10)));
            let b = t.bodies();
            if b.len() > before {
                assert_eq!(b.len(), before + 1);
                assert_eq!(b[before].get("source").unwrap().get("ip").unwrap().as_str(), Some(ip.as_str()));
                sent.push(i);
            }
        }
        let want: Vec<usize> = c.get("sent").unwrap().as_array().unwrap().iter().map(|x| x.as_f64().unwrap() as usize).collect();
        assert_eq!(sent, want, "{}", id);
    }
}

// the wide (/16 | /32) bucket is checked first: 10/s (burst 20) per wide network, whatever /24s or /48s the touches come from
#[test]
fn w11b3_decoy_uncoalesced_wide_bucket_bounds_rotating_networks() {
    let t = Fake::new(&[]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 60000.0, &errs);
    for i in 0..500 {
        // 2 /48s x 250 sources (each its own /64): the /32's 500 share full
        r.trip("d", &touch(&format!("2001:db8:{:x}:{:x}::1", i / 250, i % 250)));
        if i % 10 == 9 {
            assert!(r.settle(Duration::from_secs(10)));
        }
    }
    assert!(r.settle(Duration::from_secs(10)));
    assert_eq!(t.bodies().len(), 500);
    // 40 fresh /48s of that /32, at one instant: a burst of 20 (the per-/48 burst of 4 never binds: one touch each)
    for i in 0..40 {
        r.trip("d", &touch(&format!("2001:db8:{:x}::2", 100 + i)));
    }
    assert!(r.drain(Duration::from_secs(10)));
    assert_eq!(t.bodies().len(), 520);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(errs.lock().unwrap().iter().any(|m| m.contains("too many uncoalesced reports from one wide network; 20 dropped")), "{:?}", errs.lock().unwrap());
}

// conformance/decoy-presented-cases.json meta[]: the trip body's `request` object exactly (console.js requestMeta), or no
// request key at all
#[test]
fn w12a_decoy_presented_meta_vectors_replay() {
    let dp = conformance("decoy-presented-cases.json");
    let errs = Arc::new(Mutex::new(Vec::new()));
    for c in dp.get("meta").unwrap().as_array().unwrap() {
        let id = c.get("id").unwrap().as_str().unwrap();
        let h = c.get("headers").unwrap();
        let st = |v: Option<&JsValue>| v.and_then(|x| x.as_str()).map(String::from);
        let t = Fake::new(&[]);
        let r = rep(&t, 0.0, &errs);
        r.trip(
            "d",
            &DecoyTouch {
                ip: "203.0.113.9".into(),
                url: "/x".into(),
                fetch_site: st(h.get("sec-fetch-site")),
                fetch_mode: st(h.get("sec-fetch-mode")),
                presented_header: st(c.get("presentedHeader")),
                presented_scheme: st(c.get("presentedScheme")),
                ..Default::default()
            },
        );
        assert!(r.drain(Duration::from_secs(5)));
        let b = t.bodies();
        let keys: Vec<String> = b[0].as_object().unwrap().iter().map(|(k, _)| k.clone()).collect();
        match c.get("request") {
            Some(JsValue::Null) | None => assert!(b[0].get("request").is_none(), "{}: {:?}", id, keys),
            Some(want) => {
                assert_eq!(b[0].get("request").unwrap().stringify(), want.stringify(), "{}", id);
                assert_eq!(keys.last().map(String::as_str), Some("request"), "{}: request after source", id);
            }
        }
    }
}

// a canary hit in the guard forwards the header + scheme that presented it to the reporter (client.js presented(info, hit))
#[test]
fn w12a_a_canary_hit_forwards_presented_header_and_scheme() {
    let g = xdefend::DecoyGuard::new(xdefend::DecoyOptions {
        routes: vec![xdefend::DecoyRoute { decoy_id: "r".into(), path: "/admin-old".into() }],
        canaries: vec![
            xdefend::Canary { decoy_id: "dp-a".into(), sha256: xdefend::canary_sha256("ck_dp_alpha_conformance_7Qx"), location: None },
            xdefend::Canary { decoy_id: "dp-b".into(), sha256: xdefend::canary_sha256("ck_dp_bravo_conformance_7Qx"), location: None },
        ],
        credential_headers: Some(vec!["cookie".into(), "X-Api-Key".into()]),
        ..Default::default()
    });
    let info = xdefend::Info {
        method: "GET".into(),
        url: "/app".into(),
        ip: "198.51.100.7".into(),
        headers: vec![("cookie".into(), "ck_dp_alpha_conformance_7Qx".into()), ("x-api-key".into(), "ck_dp_bravo_conformance_7Qx".into()), ("sec-fetch-site".into(), " Cross-Site".into())],
        ..Default::default()
    };
    let hit = g.inspect(&info).unwrap();
    assert_eq!((hit.decoy_id.as_str(), hit.header.as_deref(), hit.scheme), ("dp-b", Some("x-api-key"), Some("plain")));
    let touch = DecoyTouch::from_hit(&info, &hit);
    assert_eq!((touch.presented_header.as_deref(), touch.presented_scheme.as_deref(), touch.fetch_site.as_deref()), (Some("x-api-key"), Some("plain"), Some(" Cross-Site")));
    let t = Fake::new(&[]);
    let errs = Arc::new(Mutex::new(Vec::new()));
    let r = rep(&t, 0.0, &errs);
    r.trip(&hit.decoy_id, &touch);
    // a route hit carries no presented fields (and here no Fetch-Metadata: no request key)
    let route = xdefend::Info { method: "GET".into(), url: "/admin-old".into(), ip: "198.51.100.8".into(), ..Default::default() };
    let rh = g.inspect(&route).unwrap();
    assert_eq!((rh.kind, rh.header.as_deref(), rh.scheme), ("route", None, None));
    r.trip(&rh.decoy_id, &DecoyTouch::from_hit(&route, &rh));
    assert!(r.drain(Duration::from_secs(5)));
    let b = t.bodies();
    let canary = b.iter().find(|x| x.get("decoyId").unwrap().as_str() == Some("dp-b")).unwrap();
    assert_eq!(canary.get("request").unwrap().stringify(), r#"{"fetchSite":"cross-site","presentedHeader":"x-api-key","presentedScheme":"plain"}"#);
    let routed = b.iter().find(|x| x.get("decoyId").unwrap().as_str() == Some("r")).unwrap();
    assert!(routed.get("request").is_none());
}
