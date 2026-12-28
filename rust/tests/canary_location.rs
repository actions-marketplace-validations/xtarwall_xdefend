//! Canary locations (docs/CANARY-LOCATIONS.md): conformance/canary-location-cases.json (generated from client.js,
//! guard.js and avad.js) replayed whole through the real decoy guard and guard, plus the mint helper's rules.
use std::sync::{Arc, Mutex};
use xdefend::__internals::json_parse;
use xdefend::*;

/// the capabilities this port advertises for this file; a file requiring one it does not is not replayed
const CAPS: &[&str] = &["canaryLocation"];

fn cases() -> JsValue {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/canary-location-cases.json");
    json_parse(&std::fs::read_to_string(p).expect("conformance/canary-location-cases.json is in the repo")).unwrap()
}
fn st(v: Option<&JsValue>) -> Option<String> {
    v.and_then(|x| x.as_str()).map(String::from)
}
/// keys sorted at every level, so event and AVAD comparisons are order-insensitive
fn norm(v: &JsValue) -> JsValue {
    match v {
        JsValue::Obj(o) => {
            let mut o: Vec<(String, JsValue)> = o.iter().map(|(k, x)| (k.clone(), norm(x))).collect();
            o.sort_by(|a, b| a.0.cmp(&b.0));
            JsValue::Obj(o)
        }
        JsValue::Arr(a) => JsValue::Arr(a.iter().map(norm).collect()),
        x => x.clone(),
    }
}
fn same(a: &JsValue, b: &JsValue) -> bool {
    norm(a).to_json() == norm(b).to_json()
}
/// a vector canary as the typed config. A location that is not a string or null (the number-location case) cannot
/// even decode into `Option<String>`: Err = refused, exactly as a refused config (never skipped).
fn canary_of(v: &JsValue) -> Result<Canary, String> {
    let location = match v.get("location") {
        None | Some(JsValue::Null) => None,
        Some(JsValue::Str(s)) => Some(s.clone()),
        Some(other) => return Err(format!("location {} does not decode into Option<String>", other.to_json())),
    };
    Ok(Canary { decoy_id: st(v.get("decoyId")).unwrap(), sha256: st(v.get("sha256")).unwrap(), location })
}
fn decoy_opts(c: &JsValue) -> Result<DecoyOptions, String> {
    let canaries = c.get("canaries").unwrap().as_array().unwrap().iter().map(canary_of).collect::<Result<Vec<_>, _>>()?;
    let routes = c.get("routes").and_then(|r| r.as_array()).map_or(Vec::new(), |r| {
        r.iter().map(|x| DecoyRoute { decoy_id: st(x.get("decoyId")).unwrap(), path: st(x.get("path")).unwrap() }).collect()
    });
    Ok(DecoyOptions { canaries, routes, ..Default::default() })
}
/// an Event in the JavaScript event's JSON naming (None = absent; ruleId stays null as in guard.js)
fn event_json(e: &Event) -> JsValue {
    let s = |x: &str| JsValue::Str(x.to_string());
    let mut o = vec![
        ("type".to_string(), s(&e.kind)),
        ("action".into(), s(&e.action)),
        ("ruleId".into(), e.rule_id.as_deref().map_or(JsValue::Null, s)),
        ("method".into(), s(&e.method)),
        ("path".into(), s(&e.path)),
        ("timestamp".into(), JsValue::Num(e.timestamp)),
    ];
    let opt = |o: &mut Vec<(String, JsValue)>, k: &str, v: &Option<String>| {
        if let Some(v) = v {
            o.push((k.to_string(), JsValue::Str(v.clone())));
        }
    };
    opt(&mut o, "ref", &e.ref_id);
    opt(&mut o, "decoyKind", &e.decoy_kind);
    opt(&mut o, "ip", &e.ip);
    opt(&mut o, "userAgent", &e.user_agent);
    opt(&mut o, "country", &e.country);
    opt(&mut o, "reason", &e.reason);
    opt(&mut o, "reportPath", &e.report_path);
    opt(&mut o, "decoyLocation", &e.decoy_location);
    if let Some(a) = e.asn {
        o.push(("asn".into(), JsValue::Num(a as f64)));
    }
    JsValue::Obj(o)
}
fn hit_json(h: &DecoyHit) -> JsValue {
    let mut o = vec![("decoyId".to_string(), JsValue::Str(h.decoy_id.clone())), ("kind".into(), JsValue::Str(h.kind.into()))];
    if h.basic {
        o.push(("basic".into(), JsValue::Bool(true)));
    }
    if let Some(l) = h.location {
        o.push(("location".into(), JsValue::Str(l.into())));
    }
    JsValue::Obj(o)
}
fn info_of(r: &JsValue) -> Info {
    let headers = r.get("headers").and_then(|h| h.as_object()).map_or(Vec::new(), |h| h.iter().map(|(k, v)| (k.to_lowercase(), v.as_str().unwrap().to_string())).collect());
    Info { method: st(r.get("method")).unwrap(), url: st(r.get("url")).unwrap(), headers, ip: st(r.get("ip")).unwrap_or_default(), ..Default::default() }
}
fn is_null(v: Option<&JsValue>) -> bool {
    matches!(v, None | Some(JsValue::Null))
}

#[test]
fn canary_location_vectors_replay() {
    let c = cases();
    let req: Vec<&str> = c.get("requires").unwrap().as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert!(req.iter().all(|r| CAPS.contains(r)), "this port must advertise {:?}", req);
    // the three copies of the list (decoy guard, AVAD mapper, vectors) agree
    let locs: Vec<&str> = c.get("locations").unwrap().as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert_eq!(locs, CANARY_LOCATIONS.to_vec());
    assert_eq!(locs, AVAD_PLACEMENTS.to_vec());

    let config = c.get("config").unwrap().as_array().unwrap();
    assert!(config.len() >= 10);
    for k in config {
        let id = st(k.get("id")).unwrap();
        let refused = matches!(k.get("refused"), Some(JsValue::Bool(true)));
        let built = decoy_opts(k).and_then(DecoyGuard::try_new);
        assert_eq!(built.is_err(), refused, "config {}: {:?}", id, built.err());
        if let Err(e) = built {
            // a decode failure (number-location) or the guard's own error; the guard's names the allowed values or the clash
            assert!(e.contains("does not decode") || e.contains("env_file, client_bundle") || e.contains("two different locations"), "{}: {}", id, e);
        }
    }

    let hits = c.get("hits").unwrap().as_array().unwrap();
    assert!(hits.len() >= 14);
    for h in hits {
        let id = st(h.get("id")).unwrap();
        let info = info_of(h.get("request").unwrap());
        let d = Arc::new(DecoyGuard::try_new(decoy_opts(h).unwrap()).unwrap());
        // inspect on a fresh decoy guard
        let got = d.inspect(&info);
        match h.get("inspect") {
            Some(JsValue::Null) | None => assert!(got.is_none(), "{}: {:?}", id, got),
            Some(want) => assert!(same(&hit_json(got.as_ref().unwrap()), want), "{}: inspect {:?}", id, got),
        }
        // the real guard, block mode, hints off, a fixed clock
        let evs: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = evs.clone();
        let g = XDefend::new(Options {
            mode: Mode::Block,
            hints: false,
            decoys: Some(Arc::new(DecoyGuard::try_new(decoy_opts(h).unwrap()).unwrap())),
            now: Some(Arc::new(|| 1766800000000.0)),
            on_event: Some(Arc::new(move |e: &Event| sink.lock().unwrap().push(e.clone()))),
            ..Default::default()
        });
        let dec = g.decide(&info);
        match h.get("respond") {
            Some(JsValue::Null) | None => assert!(dec.respond.is_none(), "{}: respond", id),
            Some(want) => {
                let r = dec.respond.as_ref().unwrap_or_else(|| panic!("{}: no respond", id));
                assert_eq!(r.status as f64, want.get("status").unwrap().as_f64().unwrap(), "{}", id);
                assert_eq!(r.text, st(want.get("text")).unwrap(), "{}", id);
            }
        }
        let evs = evs.lock().unwrap();
        let decoy_evs: Vec<&Event> = evs.iter().filter(|e| e.kind == "decoy_hit").collect();
        if is_null(h.get("event")) {
            assert!(decoy_evs.is_empty(), "{}: {:?}", id, decoy_evs);
            assert!(is_null(h.get("avad")), "{}", id);
            continue;
        }
        assert_eq!(decoy_evs.len(), 1, "{}", id);
        let ev = decoy_evs[0];
        assert!(same(&event_json(ev), h.get("event").unwrap()), "{}: event {}", id, event_json(ev).to_json());
        let want = h.get("avad").unwrap();
        let got = to_avad(ev, &AvadOptions { id: st(want.get("id")), identity: None });
        assert!(same(&got, want), "{}: avad {}", id, got.to_json());
    }

    let mapper = c.get("mapper").unwrap().as_object().unwrap();
    assert!(mapper.len() >= 6);
    for (name, v) in mapper {
        let e = v.get("ev").unwrap();
        // a typed Event cannot hold a non-string decoyLocation (the non-string case): absent, dropped just the same
        let ev = {
            let mut ev = Event::new(st(e.get("type")).unwrap_or_default(), st(e.get("action")).unwrap_or_default());
            ev.rule_id = st(e.get("ruleId"));
            ev.ref_id = st(e.get("ref"));
            ev.method = st(e.get("method")).unwrap_or_default();
            ev.path = st(e.get("path")).unwrap_or_default();
            ev.ip = st(e.get("ip"));
            ev.timestamp = e.get("timestamp").and_then(|t| t.as_f64()).unwrap_or(f64::NAN);
            ev.decoy_kind = st(e.get("decoyKind"));
            ev.decoy_location = st(e.get("decoyLocation"));
            ev
        };
        let got = to_avad(&ev, &AvadOptions { id: v.get("opts").and_then(|o| st(o.get("id"))), identity: None });
        assert!(same(&got, v.get("avad").unwrap()), "{}: {}", name, got.to_json());
    }
}

#[cfg(feature = "mint")]
fn mo(prefix: &str) -> MintOptions {
    MintOptions { prefix: Some(prefix.into()), ..Default::default() }
}
#[cfg(feature = "mint")]
fn mint_err(locs: &[&str], o: &MintOptions) -> String {
    match mint_canaries(locs, o) {
        Ok(_) => panic!("refused"),
        Err(e) => e,
    }
}

#[cfg(feature = "mint")]
#[test]
fn mint_canaries_rules() {
    let m = mint_canaries(&["env_file", "client_bundle", "log_line"], &MintOptions { prefix: Some("acme_svc_".into()), id_prefix: Some("acme-".into()), ..Default::default() }).unwrap();
    assert_eq!(m.plant.len(), 3);
    assert_eq!(m.canaries.len(), 3);
    for (p, c) in m.plant.iter().zip(&m.canaries) {
        assert_eq!(p.decoy_id, format!("acme-{}", p.location));
        assert_eq!(c.decoy_id, p.decoy_id);
        assert_eq!(c.location.as_deref(), Some(p.location.as_str()));
        assert_eq!(c.sha256, canary_sha256(&p.value));
        assert!(p.value.starts_with("acme_svc_"));
        let tail = &p.value["acme_svc_".len()..];
        assert_eq!(tail.len(), 32);
        assert!(tail.bytes().all(|b| b.is_ascii_alphanumeric()), "{}", tail);
    }
    assert_ne!(m.plant[0].value, m.plant[1].value);
    // defaults: idPrefix canary-, length 32; bounds 16..128
    assert_eq!(mint_canaries(&["db_row"], &mo("intk_")).unwrap().canaries[0].decoy_id, "canary-db_row");
    for (len, ok) in [(15, false), (16, true), (128, true), (129, false), (0, false)] {
        let r = mint_canaries(&["db_row"], &MintOptions { prefix: Some("intk_".into()), length: Some(len), ..Default::default() });
        assert_eq!(r.is_ok(), ok, "length {}", len);
        if let Ok(m) = r {
            assert_eq!(m.plant[0].value.len(), "intk_".len() + len);
        } else {
            assert!(r.err().unwrap().contains("length"));
        }
    }
    // the minted canaries build a guard whose hit names the location
    let d = DecoyGuard::try_new(DecoyOptions { canaries: m.canaries.clone(), ..Default::default() }).unwrap();
    let hit = d.inspect(&Info { method: "GET".into(), url: "/".into(), headers: vec![("authorization".into(), format!("Bearer {}", m.plant[2].value))], ip: "198.51.100.9".into(), ..Default::default() }).unwrap();
    assert_eq!(hit.location, Some("log_line"));

    // refusals, with the JS phrases
    assert!(mint_err(&[], &mo("acme_")).contains("non-empty"));
    assert!(mint_err(&["desktop"], &mo("acme_")).contains("not one of"));
    assert!(mint_err(&["ENV_FILE"], &mo("acme_")).contains("not one of"));
    assert!(mint_err(&["env_file", "env_file"], &mo("acme_")).contains("listed twice"));
    assert!(mint_err(&["env_file"], &MintOptions::default()).contains("prefix is required"));
    for bad in ["", "a", "1abc", "_abc", "abc\nsk_live_", "abc\n", "abc def", "abcdefghijklmnopq", "ab.c", "ab\u{e9}c"] {
        assert!(mint_err(&["env_file"], &mo(bad)).contains("prefix is required"), "{:?}", bad);
    }
    for vendor in ["sk_live_x", "SK_LIVE_x", "AKIAxyz", "ghp_abc", "xoxb-1", "sk-ant-x", "sk-x", "hf_abc", "AIzaSy"] {
        assert!(mint_err(&["env_file"], &mo(vendor)).contains("real vendor key"), "{:?}", vendor);
    }
    assert!(mint_canaries(&["env_file"], &mo("ab")).is_ok());
    assert!(mint_canaries(&["env_file"], &mo("abcdefghijklmnop")).is_ok());
}

#[test]
fn no_location_and_no_injection() {
    const V: &str = "ck_live_unit_canary_value_1";
    let mk = |loc: Option<&str>| DecoyGuard::try_new(DecoyOptions {
        routes: vec![DecoyRoute { decoy_id: "r".into(), path: "/old".into() }],
        canaries: vec![Canary { decoy_id: "c".into(), sha256: canary_sha256(V), location: loc.map(String::from) }],
        ..Default::default()
    });
    // the same sha256 with the same location twice is fine; none vs env_file is refused
    let dup = |a: Option<&str>, b: Option<&str>| DecoyGuard::try_new(DecoyOptions {
        canaries: vec![Canary { decoy_id: "a".into(), sha256: canary_sha256(V), location: a.map(String::from) }, Canary { decoy_id: "b".into(), sha256: canary_sha256(V).to_uppercase(), location: b.map(String::from) }],
        ..Default::default()
    });
    assert!(dup(Some("env_file"), Some("env_file")).is_ok());
    assert!(dup(None, Some("env_file")).is_err());
    assert!(dup(Some("db_row"), Some("env_file")).is_err());
    for bad in ["", "ENV_FILE", "desktop", "env_file\u{202e}", " env_file"] {
        let e = mk(Some(bad)).err().expect("refused");
        assert!(e.contains("env_file, client_bundle, html_comment"), "{}", e);
    }
    assert!(std::panic::catch_unwind(|| DecoyGuard::new(DecoyOptions { canaries: vec![Canary { decoy_id: "c".into(), sha256: canary_sha256(V), location: Some("x".into()) }], ..Default::default() })).is_err());

    let run = |d: DecoyGuard, url: &str| {
        let evs: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = evs.clone();
        let g = XDefend::new(Options { mode: Mode::Block, hints: false, decoys: Some(Arc::new(d)), now: Some(Arc::new(|| 1.0)), on_event: Some(Arc::new(move |e: &Event| sink.lock().unwrap().push(e.clone()))), ..Default::default() });
        g.decide(&Info { method: "GET".into(), url: url.into(), headers: vec![("authorization".into(), format!("Bearer {}", V))], ip: "198.51.100.8".into(), ..Default::default() });
        let e = evs.lock().unwrap()[0].clone();
        e
    };
    // no location: no location key anywhere (hit, event, AVAD)
    let e = run(mk(None).unwrap(), "/");
    assert_eq!(e.decoy_location, None);
    let a = to_avad(&e, &AvadOptions::default()).to_json();
    assert!(!a.contains("placement") && !a.contains("ocation"), "{}", a);
    // a decoy route is never located, even with a located canary in the same request
    let e = run(mk(Some("env_file")).unwrap(), "/old");
    assert_eq!((e.decoy_kind.as_deref(), e.decoy_location.as_deref()), (Some("route"), None));
    assert!(!to_avad(&e, &AvadOptions::default()).to_json().contains("placement"));
    let e = run(mk(Some("env_file")).unwrap(), "/");
    assert_eq!(e.decoy_location.as_deref(), Some("env_file"));
    // Rust has no custom decoys object: a hit's location is a `&'static str` taken from the decoy guard's own list, and
    // the guard checks it against the list again. Free text can still reach to_avad through a hand-built Event: dropped.
    for bad in ["env_file\u{202e}", "ENV_FILE", "", "desktop\"}"] {
        let ev = { let mut ev = e.clone(); ev.decoy_location = Some(bad.into()); ev };
        assert!(!to_avad(&ev, &AvadOptions::default()).to_json().contains("placement"), "{:?}", bad);
    }
    let ev = { let mut ev = e.clone(); ev.decoy_kind = Some("honey".into()); ev };
    assert!(!to_avad(&ev, &AvadOptions::default()).to_json().contains("placement"));
}

// W12A: conformance/decoy-presented-cases.json guard[]: a canary hit names the header that presented it (ASCII lower-case)
// and its scheme, and the hit is the strongest match (a header a browser cannot send, then Basic, then a cookie or a
// CORS-safelisted header; a tie keeps the first in credential_headers order). The canary-location replay above compares
// inspect() without header / scheme (its vectors predate them); these vectors pin them.
#[test]
fn w12a_decoy_presented_guard_vectors_replay() {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/decoy-presented-cases.json");
    let dp = json_parse(&std::fs::read_to_string(p).expect("conformance/decoy-presented-cases.json is in the repo")).unwrap();
    let canaries: Vec<Canary> = dp.get("defaults").unwrap().get("canaries").unwrap().as_array().unwrap().iter().map(|c| Canary { decoy_id: st(c.get("decoyId")).unwrap(), sha256: st(c.get("sha256")).unwrap(), location: None }).collect();
    let guard = dp.get("guard").unwrap().as_array().unwrap();
    assert!(guard.len() >= 10);
    for c in guard {
        let id = st(c.get("id")).unwrap();
        let cred = c.get("credentialHeaders").map(|v| v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>());
        let d = DecoyGuard::new(DecoyOptions { canaries: canaries.clone(), credential_headers: cred, ..Default::default() });
        let headers = c.get("headers").unwrap().as_object().unwrap().iter().map(|(k, v)| (k.to_lowercase(), v.as_str().unwrap().to_string())).collect();
        let got = d.inspect(&Info { method: "GET".into(), url: "/app".into(), headers, ip: "203.0.113.9".into(), ..Default::default() });
        match c.get("hit") {
            Some(JsValue::Null) | None => assert!(got.is_none(), "{}: {:?}", id, got),
            Some(want) => {
                let g = got.unwrap_or_else(|| panic!("{}: no hit", id));
                assert_eq!(g.kind, "canary", "{}", id);
                assert_eq!(
                    (g.decoy_id.as_str(), g.header.as_deref(), g.scheme),
                    (st(want.get("decoyId")).unwrap().as_str(), st(want.get("header")).as_deref(), st(want.get("scheme")).as_deref()),
                    "{}",
                    id
                );
                assert_eq!(g.basic, g.scheme == Some("basic"), "{}: basic only for a Basic credential", id);
            }
        }
    }
}
