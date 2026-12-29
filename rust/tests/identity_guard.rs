//! The shared identity list through the real guard (cross-guard deny via a console order, quarantine in local block
//! mode with its own hook, response events only after a contain hook succeeded) plus the AVAD responses in
//! conformance/avad-l2-l3-cases.json and the response feed golden (python/tests/fixtures/response_feed_golden.json).
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use xdefend::__internals::json_parse;
use xdefend::*;

fn load(rel: &str) -> JsValue {
    let p = format!("{}/../{}", env!("CARGO_MANIFEST_DIR"), rel);
    json_parse(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{} is in the repo", rel))).unwrap()
}
fn st(v: Option<&JsValue>) -> Option<String> {
    v.and_then(|x| x.as_str()).map(String::from)
}
/// a vector's JSON event as a typed Event (None when it cannot be one: a non-string action)
fn event_of(e: &JsValue) -> Option<Event> {
    let action = e.get("action")?.as_str()?;
    let mut ev = Event::new(st(e.get("type")).unwrap_or_default(), action);
    ev.rule_id = st(e.get("ruleId"));
    ev.ref_id = st(e.get("ref"));
    ev.method = st(e.get("method")).unwrap_or_default();
    ev.path = st(e.get("path")).unwrap_or_default();
    ev.ip = st(e.get("ip"));
    ev.asn = e.get("asn").and_then(|a| a.as_f64()).filter(|a| *a >= 0.0 && a.fract() == 0.0).map(|a| a as u32);
    ev.country = st(e.get("country"));
    ev.user_agent = st(e.get("userAgent"));
    ev.timestamp = e.get("timestamp").and_then(|t| t.as_f64()).unwrap_or(f64::NAN);
    ev.expires = e.get("expires").and_then(|t| t.as_f64());
    if let Some(i) = e.get("identity").filter(|i| i.as_object().is_some()) {
        ev.identity = Some(AvadIdentity { kind: st(i.get("kind")).unwrap_or_default(), hash: st(i.get("hash")).unwrap_or_default(), hash_key_id: st(i.get("hash_key_id")).unwrap_or_default() });
    }
    Some(ev)
}

#[test]
fn avad_responses_replay() {
    let c = load("conformance/avad-l2-l3-cases.json");
    let rs = c.get("responses").unwrap().as_array().unwrap();
    assert!(rs.len() >= 5);
    for r in rs {
        let ev = event_of(r.get("event").unwrap()).unwrap();
        let opts = AvadOptions { id: r.get("opts").and_then(|o| st(o.get("id"))), identity: None };
        assert_eq!(to_avad(&ev, &opts).to_json(), r.get("avad").unwrap().to_json(), "{}", st(r.get("id")).unwrap());
        avad_mark(&st(r.get("id")).unwrap());
    }
}

/// Records a shared vector this port replayed with the recorded answer, for scripts/avad-port.mjs (the AVAD L2/L3
/// runner): one id per line in $XDEFEND_AVAD_REPORT. Unset (every normal run): nothing is written.
fn avad_mark(id: &str) {
    if let Some(p) = std::env::var_os("XDEFEND_AVAD_REPORT") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).expect("XDEFEND_AVAD_REPORT opens");
        f.write_all(format!("{}\n", id).as_bytes()).expect("XDEFEND_AVAD_REPORT written");
    }
}

// The one golden case a typed Event cannot hold (action null) is skipped: the guard never builds a response event
// without an action, and Event::action is a String.
#[test]
fn response_feed_golden() {
    let g = load("python/tests/fixtures/response_feed_golden.json");
    let (mut ran, mut skipped) = (0, 0);
    for case in g.as_array().unwrap() {
        let ev = match event_of(case.get("ev").unwrap()) {
            Some(ev) => ev,
            None => {
                skipped += 1;
                continue;
            }
        };
        let o = FeedOptions::default();
        assert_eq!(feed_severity(&ev), case.get("severity").unwrap().as_str().unwrap(), "{:?}", ev);
        assert_eq!(describe_feed_event(&ev), case.get("message").unwrap().as_str().unwrap());
        assert_eq!(to_ocsf(&ev, &o).to_json(), case.get("ocsf").unwrap().to_json(), "ocsf {:?}", ev);
        assert_eq!(to_ecs(&ev, &o).to_json(), case.get("ecs").unwrap().to_json(), "ecs {:?}", ev);
        assert_eq!(to_siem_event(&ev, &o).to_json(), case.get("siem").unwrap().to_json(), "siem {:?}", ev);
        ran += 1;
    }
    assert!(ran >= 10 && skipped <= 1, "ran {} skipped {}", ran, skipped);
}

const CANARY: &str = "sk_live_canary_value_1";
const KEY: &str = "test-order-key-not-a-secret-0001";
const T0: f64 = 1_767_000_000_000.0;
const SESSION: &str = "sess_ALICE_RAW";

fn token(raw: &str) -> String {
    hash_identity("org-hmac-secret", raw).unwrap()
}

fn decoys() -> Arc<DecoyGuard> {
    Arc::new(DecoyGuard::new(DecoyOptions {
        routes: vec![DecoyRoute { decoy_id: "r1".into(), path: "/admin-old".into() }],
        canaries: vec![Canary { decoy_id: "c1".into(), sha256: canary_sha256(CANARY), ..Default::default() }],
        records: vec![HoneyRecord { decoy_id: "h1".into(), reference: "row-77".into() }],
        ..Default::default()
    }))
}

fn list() -> Arc<IdentityList> {
    Arc::new(IdentityList::new(IdentityListOptions { org_id: Some("org-test-1".into()), order_key: Some(KEY.into()), now: Some(Arc::new(|| T0)), ..Default::default() }).unwrap())
}

/// the request's session cookie, keyed
fn session_of(i: &Info) -> Option<String> {
    i.header_values("cookie").first().and_then(|c| c.strip_prefix("sid=")).map(token)
}

#[derive(Default, Clone)]
struct Seen {
    events: Arc<Mutex<Vec<Event>>>,
    errors: Arc<Mutex<Vec<String>>>,
}
impl Seen {
    fn opts(&self, mode: Mode, l: &Arc<IdentityList>) -> Options {
        let (e, r) = (self.events.clone(), self.errors.clone());
        Options {
            mode,
            decoys: Some(decoys()),
            now: Some(Arc::new(|| T0)),
            identity_list: Some(l.clone()),
            identity_of: Some(Arc::new(|i: &Info| Ok(session_of(i).into_iter().collect()))),
            on_event: Some(Arc::new(move |ev: &Event| e.lock().unwrap().push(ev.clone()))),
            on_error: Some(Arc::new(move |m: &str| r.lock().unwrap().push(m.to_string()))),
            ..Default::default()
        }
    }
    fn quarantining(&self, mode: Mode, l: &Arc<IdentityList>) -> Options {
        Options {
            quarantine: Some(Quarantine { seconds: Some(120.0) }),
            quarantine_identity: Some(Arc::new(|i: &Info| session_of(i).map(|h| AvadIdentity { kind: "session".into(), hash: h, hash_key_id: "k1".into() }))),
            ..self.opts(mode, l)
        }
    }
    fn responses(&self) -> Vec<Event> {
        self.events.lock().unwrap().iter().filter(|e| e.kind == "response").cloned().collect()
    }
    fn err(&self, part: &str) -> bool {
        self.errors.lock().unwrap().iter().any(|e| e.contains(part))
    }
}

fn req(target: &str, headers: &[(&str, &str)]) -> Info {
    Info { method: "GET".into(), url: target.into(), ip: "203.0.113.9".into(), headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() }
}

/// your own page's script (same-origin fetch) with the session cookie
fn own_script(target: &str) -> Info {
    req(target, &[("cookie", &format!("sid={}", SESSION)), ("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")])
}

#[test]
fn off_by_default_and_refuses_half_a_config() {
    let g = XDefend::new(Options { mode: Mode::Block, decoys: Some(decoys()), ..Default::default() });
    assert!(g.decide(&own_script("/admin-old")).respond.is_some()); // the decoy still answers; nothing else happens
    let l = list();
    for bad in [
        Options { quarantine: Some(Quarantine::default()), identity_list: Some(l.clone()), ..Default::default() },
        Options { quarantine: Some(Quarantine::default()), quarantine_identity: Some(Arc::new(|_: &Info| None)), ..Default::default() },
    ] {
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| XDefend::new(bad))).is_err());
    }
    // configured in observe mode: told, never on (a console that flips the mode to block does not switch it on)
    let s = Seen::default();
    let g = XDefend::new(s.quarantining(Mode::Observe, &l));
    assert!(s.err("quarantine is configured but off"));
    g.decide(&own_script("/admin-old"));
    assert_eq!(l.size(), 0);
    assert!(s.responses().is_empty());
}

#[test]
fn console_order_denies_on_every_guard_and_release_lifts_it() {
    let l = list();
    let (s1, s2) = (Seen::default(), Seen::default());
    let (g1, g2) = (XDefend::new(s1.opts(Mode::Block, &l)), XDefend::new(s2.opts(Mode::Observe, &l)));
    let me = own_script("/api/me");
    assert!(g1.decide(&me).respond.is_none());
    let tok = token(SESSION);
    let body = format!("{{\"orgId\":\"org-test-1\",\"issuedAt\":1767000000,\"identities\":[{{\"token\":\"{}\",\"ttlSeconds\":600}}]}}", tok);
    let h = format!("t=1767000000,v1={}", hash_identity(KEY, &format!("1767000000.{}", body)).unwrap());
    assert!(l.apply_signed_order(&body, &h).ok);
    let d = g1.decide(&me);
    assert_eq!((d.respond.map(|r| r.status), d.rule.as_deref()), (Some(403), Some("identity.denied")));
    assert!(g2.decide(&me).respond.is_none()); // observe mode: recorded
    assert_eq!(s2.events.lock().unwrap().iter().filter(|e| e.kind == "identity_denied" && e.action == "observed").count(), 1);
    assert!(l.remove(&tok));
    assert!(g1.decide(&me).respond.is_none());
}

#[test]
fn quarantine_in_local_block_mode_lists_the_verified_session_once_checked() {
    let l = list();
    let s = Seen::default();
    let g1 = XDefend::new(s.quarantining(Mode::Block, &l));
    let g2 = XDefend::new(Seen::default().opts(Mode::Block, &l));
    // a plain top-level navigation with a cookie fails the browser checks evict uses: nothing listed
    g1.decide(&req("/admin-old", &[("cookie", &format!("sid={}", SESSION)), ("sec-fetch-site", "none"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")]));
    assert_eq!(l.size(), 0);
    // your own page's script touching the decoy route: listed for 120 s, a response event names it
    let other_ip = |mut i: Info| {
        i.ip = "198.51.100.7".into();
        i
    };
    assert_eq!(g1.decide(&other_ip(own_script("/admin-old"))).respond.map(|r| r.status), Some(404));
    let tok = token(SESSION);
    assert!(l.has(&tok));
    assert_eq!(l.expires_at(&tok), Some(T0 + 120_000.0));
    let r = s.responses();
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].action.as_str(), r[0].expires, r[0].identity.as_ref().map(|i| i.hash.clone())), ("identity_quarantine", Some(T0 + 120_000.0), Some(tok.clone())));
    let a = to_avad(&r[0], &AvadOptions::default());
    assert_eq!((a.get("class").and_then(|c| c.as_str()), a.get("signal").and_then(|c| c.as_str())), (Some("response"), Some("response.identity_quarantine")));
    // the other guard (same list) now refuses that session from a fresh IP
    let d = g2.decide(&req("/api/me", &[("cookie", &format!("sid={}", SESSION))]));
    assert_eq!(d.rule.as_deref(), Some("identity.denied"));
    // a honey read in block mode quarantines too; a malformed hook answer is told and lists nothing
    let s3 = Seen::default();
    let l3 = list();
    let g3 = XDefend::new(s3.quarantining(Mode::Block, &l3));
    assert!(g3.honey_read("row-77", &own_script("/rows")).is_some());
    assert!(l3.has(&tok));
    let s4 = Seen::default();
    let l4 = list();
    let g4 = XDefend::new(Options {
        quarantine_identity: Some(Arc::new(|_: &Info| Some(AvadIdentity { kind: "session".into(), hash: "raw-id".into(), hash_key_id: "k1".into() }))),
        ..s4.quarantining(Mode::Block, &l4)
    });
    g4.decide(&own_script("/admin-old"));
    assert_eq!(l4.size(), 0);
    assert!(s4.err("quarantine_identity must return"));
}

#[test]
fn response_event_only_after_the_hook_succeeded() {
    for fail in [false, true] {
        let l = list();
        let s = Seen::default();
        let trap = Trap {
            on_rotate: Some(Arc::new(move |_: &str, _: &ContainContext| if fail { Err("rotate failed".into()) } else { Ok(()) })),
            keys: HashMap::from([("c1".to_string(), "stripe-live".to_string())]),
            ..Default::default()
        };
        let g = XDefend::new(Options { contain: true, trap: Some(trap), ..s.opts(Mode::Block, &l) });
        g.decide(&req("/v1/charges", &[("authorization", &format!("Bearer {}", CANARY))]));
        assert!(g.drain_contain(5000));
        let r = s.responses();
        if fail {
            assert!(r.is_empty(), "a failed hook took no action, yet {} response events", r.len());
        } else {
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].action, "key_rotate");
            assert_eq!(r[0].timestamp, T0);
            assert_eq!(to_avad(&r[0], &AvadOptions::default()).get("signal").and_then(|x| x.as_str()), Some("response.key_rotate"));
            assert_eq!(feed_severity(&r[0]), "high");
        }
    }
}

/// AUTO-SEC-W13M 22: a response event names only the verified identity the action used (quarantine:
/// quarantine_identity's keyed hash); the telemetry event_identity (it may hash a client-sent, unverified id) never
/// fills it. Other events keep event_identity.
#[test]
fn response_events_carry_only_the_verified_identity() {
    let l = list();
    let s = Seen::default();
    let telemetry = token("telemetry");
    let t2 = telemetry.clone();
    let trap = Trap { on_rotate: Some(Arc::new(|_: &str, _: &ContainContext| Ok(()))), keys: HashMap::from([("c1".to_string(), "stripe-live".to_string())]), ..Default::default() };
    let g = XDefend::new(Options {
        contain: true,
        trap: Some(trap),
        event_identity: Some(Arc::new(move |_: &Info| Some(AvadIdentity { kind: "user".into(), hash: t2.clone(), hash_key_id: "k1".into() }))),
        ..s.quarantining(Mode::Block, &l)
    });
    g.decide(&req("/v1/charges", &[("authorization", &format!("Bearer {}", CANARY))]));
    let mut q = own_script("/admin-old");
    q.ip = "198.51.100.8".into(); // a fresh address: the canary's address is already held by contain
    g.decide(&q);
    assert!(g.drain_contain(5000));
    let all = s.events.lock().unwrap().clone();
    let mut seen = std::collections::BTreeSet::new();
    for e in &all {
        seen.insert(format!("{}/{}", e.kind, e.action));
        let h = e.identity.as_ref().map(|i| i.hash.clone());
        match (e.kind.as_str(), e.action.as_str()) {
            ("response", "identity_quarantine") => assert_eq!(h, Some(token(SESSION)), "quarantine names its own verified hash"),
            ("response", a) => assert_eq!(h, None, "{} response event carries an identity the action did not use", a),
            (k, a) => assert_eq!(h, Some(telemetry.clone()), "{}/{} event lost its event_identity", k, a),
        }
    }
    assert!(seen.contains("response/key_rotate") && seen.contains("response/identity_quarantine") && seen.len() >= 3, "events seen {:?}", seen);
}
