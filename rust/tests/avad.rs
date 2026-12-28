//! AVAD 0.2 (open agent-defence spec) level 1 in the Rust port: conformance/avad-cases.json (generated from avad.js)
//! replayed whole, and the spec's section 8 L1 buyer test through the real guard.
use std::sync::{Arc, Mutex};
use xdefend::__internals::json_parse;

use xdefend::*;

type IdFn = Arc<dyn Fn(&Info) -> Option<AvadIdentity> + Send + Sync>;

fn cases() -> JsValue {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/avad-cases.json");
    json_parse(&std::fs::read_to_string(p).expect("conformance/avad-cases.json is in the repo")).unwrap()
}
fn st(v: Option<&JsValue>) -> Option<String> {
    v.and_then(|x| x.as_str()).map(String::from)
}
fn ident(v: Option<&JsValue>) -> Option<AvadIdentity> {
    let v = v?;
    v.as_object()?; // a typed Event cannot hold a non-object identity: absent, which the mapper drops just the same
    Some(AvadIdentity { kind: st(v.get("kind")).unwrap_or_default(), hash: st(v.get("hash")).unwrap_or_default(), hash_key_id: st(v.get("hash_key_id")).unwrap_or_default() })
}
/// a vector's JSON event as a typed Event (a non-integer or negative asn, which a u32 cannot hold, = absent)
fn event_of(e: &JsValue) -> Event {
    {
        let mut ev = Event::new(st(e.get("type")).unwrap_or_default(), st(e.get("action")).unwrap_or_default());
        ev.rule_id = st(e.get("ruleId"));
        ev.ref_id = st(e.get("ref"));
        ev.method = st(e.get("method")).unwrap_or_default();
        ev.path = st(e.get("path")).unwrap_or_default();
        ev.ip = st(e.get("ip"));
        ev.asn = e.get("asn").and_then(|a| a.as_f64()).filter(|a| *a >= 0.0 && a.fract() == 0.0).map(|a| a as u32);
        ev.country = st(e.get("country"));
        ev.user_agent = st(e.get("userAgent"));
        ev.timestamp = e.get("timestamp").and_then(|t| t.as_f64()).unwrap_or(f64::NAN);
        ev.reason = st(e.get("reason"));
        ev.decoy_kind = st(e.get("decoyKind"));
        ev.decoy_location = st(e.get("decoyLocation"));
        ev.report_path = st(e.get("reportPath"));
        ev.identity = ident(e.get("identity"));
        ev
    }
}
fn opts_of(o: Option<&JsValue>) -> AvadOptions {
    AvadOptions { id: o.and_then(|o| st(o.get("id"))), identity: o.and_then(|o| ident(o.get("identity"))) }
}

#[test]
fn avad_vectors_replay() {
    let c = cases();
    assert_eq!(c.get("spec").and_then(|s| s.as_str()), Some(AVAD_SPEC));
    let events = c.get("events").unwrap().as_object().unwrap();
    assert!(events.len() >= 20);
    for (name, v) in events {
        let got = to_avad(&event_of(v.get("ev").unwrap()), &opts_of(v.get("opts")));
        assert_eq!(got.to_json(), v.get("avad").unwrap().to_json(), "{}", name);
    }
    for v in c.get("inert").unwrap().as_array().unwrap() {
        let cap = v.get("cap").unwrap().as_f64().unwrap() as usize;
        assert_eq!(avad_inert(v.get("input").unwrap().as_str().unwrap(), cap), v.get("out").unwrap().as_str().unwrap());
    }
    let i = c.get("identity").unwrap();
    let g = |k: &str| i.get(k).unwrap().as_str().unwrap().to_string();
    let got = avad_identity(&g("kind"), &g("value"), &g("secret"), &g("keyId")).unwrap();
    assert_eq!(Some(got), ident(i.get("out")));
    let r = c.get("randomId").unwrap();
    let (a, b) = (to_avad(&event_of(r.get("ev").unwrap()), &opts_of(r.get("opts"))), to_avad(&event_of(r.get("ev").unwrap()), &opts_of(r.get("opts"))));
    let (a, b) = (a.get("id").unwrap().as_str().unwrap().to_string(), b.get("id").unwrap().as_str().unwrap().to_string());
    assert_ne!(a, b);
    let re = regex::Regex::new(r.get("idPattern").unwrap().as_str().unwrap()).unwrap();
    assert!(re.is_match(&a), "{}", a);
}

#[test]
fn avad_l1_buyer_test_two_events_keyed_hash_no_secret() {
    const CANARY: &str = "sk_live_CANARYSECRET123456";
    const SECRET: &str = "org-hmac-secret";
    const SESSION: &str = "sess_ALICE_RAW_TOKEN";
    let decoys = DecoyGuard::new(DecoyOptions {
        routes: vec![DecoyRoute { decoy_id: "d-route".into(), path: "/admin/backup.zip".into() }],
        canaries: vec![Canary { decoy_id: "d-canary".into(), sha256: canary_sha256(CANARY), ..Default::default() }],
        ..Default::default()
    });
    let evs: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = evs.clone();
    let g = XDefend::new(Options {
        decoys: Some(Arc::new(decoys)),
        now: Some(Arc::new(|| 1766800000000.0)),
        on_event: Some(Arc::new(move |e: &Event| sink.lock().unwrap().push(e.clone()))),
        event_identity: Some(Arc::new(|i: &Info| {
            let s = i.headers.iter().find(|(k, _)| k == "x-session").map(|(_, v)| v.clone())?;
            avad_identity("session", &s, SECRET, "k2026-12").ok()
        })),
        ..Default::default()
    });
    let h = |extra: Option<(&str, String)>| {
        let mut v = vec![("user-agent".to_string(), "agent/1".to_string()), ("x-session".into(), SESSION.into()), ("cookie".into(), "sid=COOKIESECRET".into())];
        if let Some((k, x)) = extra {
            v.push((k.into(), x));
        }
        v
    };
    let d1 = g.decide(&Info { method: "GET".into(), url: "/admin/backup.zip?token=QSSECRET".into(), headers: h(None), ip: "203.0.113.50".into(), ..Default::default() });
    let d2 = g.decide(&Info { method: "POST".into(), url: "/api/charge".into(), headers: h(Some(("authorization", format!("Bearer {}", CANARY)))), ip: "203.0.113.51".into(), ..Default::default() });
    assert_eq!(d1.respond.map(|r| r.status), Some(404));
    assert_eq!(d2.respond.map(|r| r.status), Some(401));
    let evs = evs.lock().unwrap();
    assert_eq!(evs.len(), 2);
    let want = hash_identity(SECRET, SESSION).unwrap();
    for (e, (sig, kind, id)) in evs.iter().zip([("decoy.route_touched", "route", "d-route"), ("decoy.canary_used", "canary", "d-canary")]) {
        let a = to_avad(e, &AvadOptions::default());
        let wire = a.to_json();
        assert_eq!(a.get("signal").unwrap().as_str(), Some(sig));
        assert_eq!(a.get("class").unwrap().as_str(), Some("near_certain"));
        assert_eq!(a.get("time").unwrap().as_str(), Some("2025-12-27T01:46:40.000Z"));
        assert!(wire.contains(&format!("\"decoy\":{{\"kind\":\"{}\",\"id\":\"{}\"}}", kind, id)), "{}", wire);
        assert!(wire.contains(&format!("\"identity\":{{\"kind\":\"session\",\"hash\":\"{}\",\"hash_key_id\":\"k2026-12\"}}", want)), "{}", wire);
        for s in [CANARY, SECRET, SESSION, "QSSECRET", "COOKIESECRET", "token=", "sid="] {
            assert!(!wire.contains(s), "{} in {}", s, wire);
        }
    }
}

/// REVIEW-XD-PR100 MEDIUM: ';jsessionid=', '%3Btoken=' and ';token=x%2F...' in the raw target never reach the AVAD wire.
#[test]
fn avad_path_parameters_never_exported() {
    let evs: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = evs.clone();
    let g = XDefend::new(Options { on_event: Some(Arc::new(move |e: &Event| sink.lock().unwrap().push(e.clone()))), on_error: Some(Arc::new(|_m: &str| {})), ..Default::default() });
    let urls = ["/x/../etc/passwd;jsessionid=SECRET4", "/x/../etc/passwd%3Btoken=SECRET2", "/a;token=x%2FSECRET3/../../etc/passwd"];
    for u in urls {
        g.decide(&Info { method: "GET".into(), url: u.into(), headers: vec![("user-agent".into(), "agent/1".into())], ip: "203.0.113.70".into(), ..Default::default() });
    }
    let got = evs.lock().unwrap().clone();
    assert!(got.len() >= urls.len(), "{} events", got.len());
    for e in &got {
        assert!(e.report_path.is_some(), "{:?}", e);
        let wire = to_avad(e, &AvadOptions::default()).to_json();
        for s in ["SECRET", ";", "jsessionid", "token="] {
            assert!(!wire.contains(s), "{} in {}", s, wire);
        }
    }
    let plain: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
    let sink2 = plain.clone();
    let g2 = XDefend::new(Options { on_event: Some(Arc::new(move |e: &Event| sink2.lock().unwrap().push(e.clone()))), ..Default::default() });
    g2.decide(&Info { method: "GET".into(), url: "/x/../etc/passwd?q=1".into(), ip: "203.0.113.80".into(), ..Default::default() });
    let p = plain.lock().unwrap();
    assert!(!p.is_empty() && p[0].report_path.is_none(), "{:?}", *p);
}

#[test]
fn avad_event_identity_bad_shapes_dropped() {
    let run = |f: Option<IdFn>| {
        let evs: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
        let errs: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
        let (sink, e2) = (evs.clone(), errs.clone());
        let decoys = DecoyGuard::new(DecoyOptions { routes: vec![DecoyRoute { decoy_id: "d".into(), path: "/old".into() }], ..Default::default() });
        let g = XDefend::new(Options { decoys: Some(Arc::new(decoys)), event_identity: f, on_event: Some(Arc::new(move |e: &Event| sink.lock().unwrap().push(e.clone()))), on_error: Some(Arc::new(move |_m: &str| *e2.lock().unwrap() += 1)), ..Default::default() });
        assert_eq!(g.decide(&Info { method: "GET".into(), url: "/old".into(), ip: "203.0.113.60".into(), ..Default::default() }).respond.map(|r| r.status), Some(404));
        let e = evs.lock().unwrap()[0].clone();
        let n = *errs.lock().unwrap();
        (e, n)
    };
    let (e, _) = run(None);
    assert!(e.identity.is_none());
    assert_eq!(e.decoy_kind.as_deref(), Some("route"));
    let bads: Vec<IdFn> = vec![
        Arc::new(|_: &Info| Some(AvadIdentity { kind: "user".into(), hash: "alice@example.com".into(), hash_key_id: "k".into() })),
        Arc::new(|_: &Info| Some(AvadIdentity { kind: "user".into(), hash: "A".repeat(64), hash_key_id: "k".into() })),
        Arc::new(|_: &Info| Some(AvadIdentity { kind: "user".into(), hash: "a".repeat(64), hash_key_id: String::new() })),
        Arc::new(|_: &Info| -> Option<AvadIdentity> { panic!("boom") }),
    ];
    for b in bads {
        let (e, n) = run(Some(b));
        assert!(e.identity.is_none());
        assert_eq!(n, 1);
    }
    let (e, n) = run(Some(Arc::new(|_: &Info| None)));
    assert!(e.identity.is_none() && n == 0);
}
