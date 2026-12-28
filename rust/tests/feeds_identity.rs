//! The feeds sink (on_event + OCSF / ECS / SIEM formatters) and the identity deny-list, checked against the JavaScript
//! core: python/tests/fixtures/feeds_golden.json (written by running feeds.js) and its HMAC vector.
mod common;

use std::sync::{Arc, Mutex};
use xdefend::__internals::{json_parse, json_stringify};
use xdefend::{
    describe_feed_event, feed_severity, hash_identity, to_ecs, to_ocsf, to_siem_event, Event, FeedOptions, IdentityError, IdentityKey, Info, JsValue, Mode, Options, Product, XDefend, IDENTITY_SCAN_CAP,
};

fn opt_str(v: Option<&JsValue>) -> Option<String> {
    match v {
        Some(JsValue::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn event_of(e: &JsValue) -> Event {
    {
        let mut ev = Event::new(opt_str(e.get("type")).unwrap(), opt_str(e.get("action")).unwrap());
        ev.rule_id = opt_str(e.get("ruleId"));
        ev.ref_id = opt_str(e.get("ref"));
        ev.method = opt_str(e.get("method")).unwrap_or_default();
        ev.path = opt_str(e.get("path")).unwrap_or_default();
        ev.ip = opt_str(e.get("ip"));
        ev.asn = e.get("asn").and_then(|a| a.as_f64()).map(|a| a as u32);
        ev.country = opt_str(e.get("country"));
        ev.user_agent = opt_str(e.get("userAgent"));
        ev.timestamp = e.get("timestamp").and_then(|t| t.as_f64()).unwrap_or(f64::NAN);
        ev.reason = opt_str(e.get("reason"));
        ev
    }
}

fn opts_of(o: Option<&JsValue>) -> FeedOptions {
    let o = match o {
        Some(o) => o,
        None => return FeedOptions::default(),
    };
    FeedOptions {
        product: o.get("product").map(|p| Product { name: opt_str(p.get("name")), vendor: opt_str(p.get("vendor")), url: opt_str(p.get("url")), version: opt_str(p.get("version")) }),
        product_version: opt_str(o.get("productVersion")),
        repo_id: opt_str(o.get("repoId")),
    }
}

#[test]
fn formatters_match_the_js_golden_byte_for_byte() {
    let text = common::repo_file("python/tests/fixtures/feeds_golden.json").expect("the golden fixture must be present");
    let doc = json_parse(&text).expect("golden parses");
    let cols: Vec<String> = doc.get("columns").unwrap().as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    assert_eq!(cols, xdefend::SIEM_COLUMNS.to_vec());
    let cases = doc.get("cases").unwrap().as_object().unwrap();
    assert_eq!(cases.len(), 11, "every golden case is checked");
    for edge in ["empty-ruleid", "empty-ref", "empty-ip", "asn-zero"] {
        assert!(cases.iter().any(|(k, _)| k == edge), "golden carries the {} edge case", edge);
    }
    for (name, c) in cases {
        let ev = event_of(c.get("ev").unwrap());
        let o = opts_of(c.get("opts"));
        assert_eq!(feed_severity(&ev), c.get("severity").unwrap().as_str().unwrap(), "{} severity", name);
        assert_eq!(describe_feed_event(&ev), c.get("describe").unwrap().as_str().unwrap(), "{} describe", name);
        assert_eq!(to_ocsf(&ev, &o).to_json(), json_stringify(c.get("ocsf").unwrap()), "{} ocsf", name);
        assert_eq!(to_ecs(&ev, &o).to_json(), json_stringify(c.get("ecs").unwrap()), "{} ecs", name);
        let siem = to_siem_event(&ev, &o);
        assert_eq!(siem.to_json(), json_stringify(c.get("siem").unwrap()), "{} siem", name);
        let keys: Vec<&str> = siem.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, xdefend::SIEM_COLUMNS.to_vec());
    }
}

/// the response_tripwire golden (scripts/gen-feeds-golden.mjs writes it from feeds.js): every row but the JS Worker's
/// scan_timeout gets feeds.js's own sentence and severity, every not_scannable reason included
#[test]
fn tripwire_rows_match_the_feeds_js_golden() {
    let text = common::repo_file("python/tests/fixtures/tripwire_feed_golden.json").expect("the tripwire golden must be present");
    let rows = json_parse(&text).expect("golden parses");
    let mut seen: Vec<String> = Vec::new();
    for (i, r) in rows.as_array().unwrap().iter().enumerate() {
        let ev = event_of(r.get("ev").unwrap());
        if ev.reason.as_deref() == Some("scan_timeout") {
            continue;
        }
        assert_eq!(describe_feed_event(&ev), r.get("message").unwrap().as_str().unwrap(), "row {}", i);
        assert_eq!(feed_severity(&ev), r.get("severity").unwrap().as_str().unwrap(), "row {}", i);
        if ev.action == "not_scannable" {
            if let Some(x) = &ev.reason {
                seen.push(x.clone());
            }
        }
    }
    for want in ["charset", "partial", "encoding", "offload", "upgrade", "unscanned", "async", "file", "stream", "buffer"] {
        assert!(seen.iter().any(|x| x == want), "the golden has a not_scannable {} row", want);
    }
}

#[test]
fn hash_identity_matches_the_js_hmac_vector() {
    let text = common::repo_file("python/tests/fixtures/feeds_golden.json").expect("the golden fixture must be present");
    let doc = json_parse(&text).unwrap();
    let h = doc.get("hmac").unwrap();
    let (secret, value, token) = (h.get("secret").unwrap().as_str().unwrap(), h.get("value").unwrap().as_str().unwrap(), h.get("token").unwrap().as_str().unwrap());
    assert_eq!(hash_identity(secret, value).unwrap(), token);
    assert_eq!(IdentityKey::new(secret).unwrap().hash(value).unwrap(), token);
    // RFC 4231 test case 2 ("Jefe"), and a key longer than the 64-byte block (hashed first, case 6)
    assert_eq!(hash_identity("Jefe", "what do ya want for nothing?").unwrap(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    let long = "k".repeat(131);
    assert_eq!(hash_identity(&long, "x").unwrap(), "5e7df641fef282dee7244c5dd15b5bd8cf84ca3483ca5685fc31cef5dd361622"); // Python hmac
    assert_ne!(hash_identity(&long, "x").unwrap(), hash_identity(&"k".repeat(130), "x").unwrap());
}

#[test]
fn the_secret_never_shows_in_debug_errors_or_panics() {
    let secret = "s3cr3t-key-DO-NOT-LEAK";
    let key = IdentityKey::new(secret).unwrap();
    let dbg = format!("{:?} {:#?}", key, key);
    assert!(!dbg.contains(secret) && dbg.contains("redacted"), "{}", dbg);
    let e = key.hash("").unwrap_err();
    assert_eq!(e, IdentityError::EmptyValue);
    assert!(!format!("{} {:?}", e, e).contains(secret));
    assert_eq!(hash_identity("", "alice").unwrap_err(), IdentityError::EmptySecret);
    assert!(!format!("{}", hash_identity("", "alice").unwrap_err()).contains("alice"));
}

type IdOf = Arc<dyn Fn(&Info) -> Result<Vec<String>, String> + Send + Sync>;
type Events = Arc<Mutex<Vec<Event>>>;
type Errors = Arc<Mutex<Vec<String>>>;

fn guard(mode: Mode, deny: Vec<String>, id_of: Option<IdOf>) -> (XDefend, Events, Errors) {
    let ev: Events = Arc::default();
    let er: Errors = Arc::default();
    let (e2, r2) = (ev.clone(), er.clone());
    let g = XDefend::new(Options {
        mode,
        hints: false,
        deny_list: deny,
        identity_of: id_of,
        on_event: Some(Arc::new(move |e: &Event| e2.lock().unwrap().push(e.clone()))),
        on_error: Some(Arc::new(move |m: &str| r2.lock().unwrap().push(m.to_string()))),
        ..Default::default()
    });
    (g, ev, er)
}

fn get(url: &str) -> Info {
    Info { method: "get".into(), url: url.into(), ..Default::default() }
}

#[test]
fn identity_scan_cap_is_1024_examined_values_silent_not_fail_closed() {
    assert_eq!(IDENTITY_SCAN_CAP, 1024);
    for (pad, caught) in [(1023usize, true), (1024usize, false)] {
        let mut tokens = vec![String::new(); pad];
        tokens.push("tok-bad".into());
        let (g, ev, er) = guard(Mode::Block, vec!["tok-bad".into()], Some(Arc::new(move |_: &Info| Ok(tokens.clone()))));
        let d = g.decide(&get("/home"));
        assert_eq!(d.rule.as_deref() == Some("identity.denied"), caught, "pad {}", pad);
        assert_eq!(d.respond.is_some(), caught, "pad {}: over the cap the request passes (Rules #12)", pad);
        assert_eq!(ev.lock().unwrap().len(), usize::from(caught));
        assert!(er.lock().unwrap().is_empty(), "the cap is silent");
    }
}

#[test]
fn identity_of_err_or_panic_fails_open_and_tells_on_error_without_the_value() {
    let err: IdOf = Arc::new(|_| Err("db down for tok-bad".into()));
    let pan: IdOf = Arc::new(|_| panic!("boom tok-bad"));
    for f in [err, pan] {
        let (g, ev, er) = guard(Mode::Block, vec!["tok-bad".into()], Some(f));
        let d = g.decide(&get("/home"));
        assert_eq!(d, xdefend::Decision::default(), "fail open");
        assert!(ev.lock().unwrap().is_empty());
        let errs = er.lock().unwrap().clone();
        assert_eq!(errs.len(), 1);
        assert!(!errs[0].contains("tok-bad"));
        // the ordinary checks still run after an identity error
        assert_eq!(g.decide(&get("/.env")).respond.map(|r| r.status), Some(403));
    }
}

#[test]
fn default_off_and_a_bad_deny_list_fails_loud() {
    let calls = Arc::new(Mutex::new(0));
    let c2 = calls.clone();
    // identity_of without a deny-list: off, never called
    let (g, ev, _) = guard(Mode::Block, Vec::new(), Some(Arc::new(move |_: &Info| {
        *c2.lock().unwrap() += 1;
        Ok(vec!["x".into()])
    })));
    assert_eq!(g.decide(&get("/home")), xdefend::Decision::default());
    assert_eq!(*calls.lock().unwrap(), 0);
    assert!(ev.lock().unwrap().is_empty());
    // no on_event, no deny-list: the same answers as before
    let plain = XDefend::new(Options { mode: Mode::Block, hints: false, ..Default::default() });
    assert_eq!(plain.decide(&get("/.env")).rule.as_deref(), Some(g.decide(&get("/.env")).rule.as_deref().unwrap()));
    let r = std::panic::catch_unwind(|| XDefend::new(Options { deny_list: vec![String::new()], hints: false, ..Default::default() }));
    assert!(r.is_err(), "a non-empty deny-list with no valid token panics at new");
}

#[test]
fn identity_deny_block_and_observe_emit_locally_once() {
    let id_of: IdOf =
        Arc::new(|i: &Info| Ok(i.header_values("x-api-key").into_iter().filter(|v| !v.is_empty()).map(|v| hash_identity("k", v).unwrap()).collect()));
    let bad = hash_identity("k", "revoked").unwrap();
    let mut info = get("/.env?q=1");
    info.headers = vec![("x-api-key".into(), "".into()), ("x-api-key".into(), "revoked".into()), ("user-agent".into(), "ua/1".into())];
    info.ip = "203.0.113.7".into();
    info.asn = Some(64500);
    info.country = Some("US".into());
    let (g, ev, _) = guard(Mode::Block, vec![bad.clone()], Some(id_of.clone()));
    let d = g.decide(&info);
    assert_eq!((d.rule.as_deref(), d.respond.map(|r| r.status)), (Some("identity.denied"), Some(403)));
    let evs = ev.lock().unwrap().clone();
    assert_eq!(evs.len(), 1, "one request = one event");
    let e = &evs[0];
    assert_eq!((e.kind.as_str(), e.action.as_str(), e.method.as_str(), e.path.as_str()), ("identity_denied", "blocked", "GET", "/.env"));
    assert_eq!((e.rule_id.clone(), e.ip.as_deref(), e.asn, e.country.as_deref(), e.user_agent.as_deref()), (None, Some("203.0.113.7"), Some(64500), Some("US"), Some("ua/1")));
    assert!(!format!("{:?}", e).contains("revoked") && !format!("{:?}", e).contains(&bad), "no token, raw or hashed, in the event");
    // observe: recorded, then the ordinary rules still run (as guard.js)
    let (g, ev, _) = guard(Mode::Observe, vec![bad], Some(id_of));
    let d = g.decide(&info);
    assert!(d.respond.is_none() && d.rule.is_some(), "observe: not blocked, the rule still matched");
    let kinds: Vec<(String, String)> = ev.lock().unwrap().iter().map(|e| (e.kind.clone(), e.action.clone())).collect();
    assert_eq!(kinds, vec![("identity_denied".into(), "observed".into()), ("rule_match".into(), "observed".into())]);
}

#[test]
fn a_panicking_on_event_never_turns_a_block_into_a_pass() {
    let g = XDefend::new(Options {
        mode: Mode::Block,
        hints: false,
        deny_list: vec!["t".into()],
        identity_of: Some(Arc::new(|_: &Info| Ok(vec!["t".into()]))),
        on_event: Some(Arc::new(|_: &Event| panic!("sink down"))),
        on_error: Some(Arc::new(|_: &str| {})),
        ..Default::default()
    });
    assert_eq!(g.decide(&get("/home")).respond.map(|r| r.status), Some(403));
    let g2 = XDefend::new(Options { mode: Mode::Block, hints: false, on_event: Some(Arc::new(|_: &Event| panic!("sink down"))), ..Default::default() });
    assert_eq!(g2.decide(&get("/.env")).respond.map(|r| r.status), Some(403));
}

#[test]
fn event_strings_stay_valid_after_the_512_cut_and_every_formatter_serialises() {
    let (g, ev, _) = guard(Mode::Observe, Vec::new(), None);
    let mut info = get("/.env/\u{e9}\u{1F600}");
    info.headers = vec![("user-agent".into(), format!("{}\u{1F600}tail", "a".repeat(511)))];
    g.decide(&info);
    let evs = ev.lock().unwrap().clone();
    assert_eq!(evs.len(), 1);
    let e = &evs[0];
    let ua = e.user_agent.clone().unwrap();
    assert!(ua.starts_with(&"a".repeat(511)) && ua.chars().count() == 512, "cut at 512 UTF-16 units, at a character");
    assert!(e.path.chars().all(|c| ('!'..='~').contains(&c)));
    for out in [to_ocsf(e, &FeedOptions::default()), to_ecs(e, &FeedOptions::default()), to_siem_event(e, &FeedOptions::default())] {
        let text = out.to_json();
        assert!(json_parse(&text).is_some(), "{}", text);
    }
}

#[test]
fn the_crate_has_no_network_code_so_an_identity_deny_stays_local() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap();
        for bad in ["TcpStream", "UdpSocket", "TcpListener", "ToSocketAddrs", "reqwest", "hyper::client"] {
            assert!(!text.contains(bad), "{} uses {}", p.display(), bad);
        }
    }
}

#[test]
fn header_values_keeps_every_value_capped_at_1024() {
    let pairs: Vec<(String, String)> = (0..1500).map(|n| ("x-api-key".to_string(), n.to_string())).collect();
    let raw = Info { raw_headers: pairs.clone(), ..Default::default() };
    let v = raw.header_values("X-Api-Key");
    assert_eq!((v.len(), v[0], v[1023]), (xdefend::HEADER_VALUES_CAP, "0", "1023"));
    assert_eq!(xdefend::HEADER_VALUES_CAP, 1024);
    let joined_only = Info { headers: pairs, ..Default::default() };
    assert_eq!(joined_only.header_values("x-api-key").len(), 1024, "falls back to headers when raw_headers is empty");
}

#[test]
fn an_identity_deny_never_counts_for_rate_limiting_or_blocks_the_ip() {
    let (g, _, _) = guard(Mode::Block, vec!["t".into()], Some(Arc::new(|i: &Info| Ok(if i.url == "/home" { Vec::new() } else { vec!["t".to_string()] }))));
    for _ in 0..50 {
        let d = g.decide(&Info { method: "GET".into(), url: "/acct".into(), ip: "203.0.113.7".into(), ..Default::default() });
        assert_eq!(d.rule.as_deref(), Some("identity.denied"));
    }
    assert!(!g.is_blocked("203.0.113.7") && !g.is_held("203.0.113.7"));
    let d = g.decide(&Info { method: "GET".into(), url: "/home".into(), ip: "203.0.113.7".into(), ..Default::default() });
    assert_eq!(d.respond, None, "no 403 and no 429 for the same source afterwards");
}

#[test]
fn a_panicking_sink_is_reported_to_on_error() {
    let er: Errors = Arc::default();
    let r2 = er.clone();
    let g = XDefend::new(Options {
        hints: false,
        on_event: Some(Arc::new(|_: &Event| panic!("sink down"))),
        on_error: Some(Arc::new(move |m: &str| r2.lock().unwrap().push(m.to_string()))),
        ..Default::default()
    });
    assert!(g.decide(&get("/.env")).rule.is_some());
    assert_eq!(er.lock().unwrap().clone(), vec!["xdefend: on_event: panic".to_string()]);
}
