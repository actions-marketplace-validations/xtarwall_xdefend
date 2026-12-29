//! The shared identity list in the Rust port: conformance/avad-l2-l3-cases.json (generated from identity-list.js)
//! replayed whole (tokens, sequences, signed orders; compared as JSON text, key order included), plus the 07:16
//! decision (a local catch never evicts a live console order) until the shared vector lands.
use std::sync::{Arc, Mutex};
use xdefend::__internals::json_parse;
use xdefend::*;

fn cases() -> JsValue {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/avad-l2-l3-cases.json");
    json_parse(&std::fs::read_to_string(p).expect("conformance/avad-l2-l3-cases.json is in the repo")).unwrap()
}

fn obj(v: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Obj(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn replay(start: f64, c: &JsValue) {
    let id = c.get("id").and_then(|i| i.as_str()).unwrap();
    let o = c.get("options").unwrap();
    let clock = Arc::new(Mutex::new(start));
    let ck = clock.clone();
    let st = |k: &str| o.get(k).and_then(|v| v.as_str()).map(String::from);
    let l = IdentityList::new(IdentityListOptions {
        max_entries: o.get("maxEntries").and_then(|v| v.as_f64()),
        max_ttl_seconds: o.get("maxTtlSeconds").and_then(|v| v.as_f64()),
        default_ttl_seconds: o.get("defaultTtlSeconds").and_then(|v| v.as_f64()),
        org_id: st("orgId"),
        order_key: st("orderKey"),
        origin_id: st("originId"),
        now: Some(Arc::new(move || *ck.lock().unwrap())),
    })
    .unwrap();
    for (i, s) in c.get("steps").unwrap().as_array().unwrap().iter().enumerate() {
        *clock.lock().unwrap() = start + s.get("at").unwrap().as_f64().unwrap();
        let op = s.get("op").unwrap().as_str().unwrap();
        let args = s.get("args").and_then(|a| a.as_array());
        let arg = |n: usize| args.and_then(|a| a.get(n)).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let got: JsValue = match op {
            // a ttl that is not a number (a string, a bool, null) gets the default
            "add" => JsValue::Bool(match args.and_then(|a| a.get(1)).and_then(|v| v.as_f64()) {
                Some(n) => l.add_for(&arg(0), n),
                None => l.add(&arg(0)),
            }),
            "has" => JsValue::Bool(l.has(&arg(0))),
            "remove" => JsValue::Bool(l.remove(&arg(0))),
            "size" => JsValue::Num(l.size() as f64),
            "snapshot" => l.snapshot(),
            "expiresAt" => l.expires_at(&arg(0)).map_or(JsValue::Null, JsValue::Num),
            "load" | "loadJson" => {
                let text = if op == "load" { args.unwrap()[0].to_json() } else { s.get("json").unwrap().as_str().unwrap().to_string() };
                match l.load(&text) {
                    Ok(n) => JsValue::Num(n as f64),
                    Err(_) => JsValue::Str("throws".into()),
                }
            }
            "order" => {
                let r = l.apply_signed_order(s.get("body").unwrap().as_str().unwrap(), s.get("header").unwrap().as_str().unwrap());
                if r.ok {
                    obj(vec![("ok", JsValue::Bool(true)), ("applied", JsValue::Num(r.applied as f64))])
                } else {
                    obj(vec![("ok", JsValue::Bool(false)), ("reason", JsValue::Str(r.reason.unwrap().into()))])
                }
            }
            other => panic!("{}: unknown op {}", id, other),
        };
        assert_eq!(got.to_json(), s.get("expect").unwrap().to_json(), "{} step {} ({})", id, i, op);
    }
    avad_mark(id);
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

#[test]
fn identity_tokens_replay() {
    let c = cases();
    let toks = c.get("tokens").unwrap().as_array().unwrap();
    assert!(toks.len() >= 12);
    for t in toks {
        let tok = t.get("token").and_then(|v| v.as_str());
        let want = t.get("accepted") == Some(&JsValue::Bool(true));
        assert_eq!(tok.is_some_and(is_identity_token), want, "{:?}", t.get("token").map(|v| v.to_json()));
    }
}

#[test]
fn identity_sequences_replay() {
    let c = cases();
    let start = c.get("startMs").unwrap().as_f64().unwrap();
    let seqs = c.get("sequences").unwrap().as_array().unwrap();
    assert!(seqs.len() >= 20, "only {} sequences", seqs.len());
    for s in seqs {
        replay(start, s);
    }
}

#[test]
fn identity_orders_replay() {
    let c = cases();
    let start = c.get("startMs").unwrap().as_f64().unwrap();
    let ords = c.get("orders").unwrap().as_array().unwrap();
    assert!(ords.len() >= 20, "only {} orders", ords.len());
    for s in ords {
        replay(start, s);
    }
}

#[test]
fn json_parse_is_json_parse() {
    // the traps the list relies on: NaN / Infinity literals and trailing data are bad JSON; the last duplicate wins
    for bad in ["NaN", "Infinity", "-Infinity", "{} x", "{\"a\":NaN}"] {
        assert!(JsValue::parse(bad).is_none(), "{}", bad);
    }
    assert_eq!(JsValue::parse("{\"a\":1,\"a\":2}").unwrap().get("a"), Some(&JsValue::Num(2.0)));
    assert_eq!(JsValue::parse("1e400").unwrap().as_f64(), Some(f64::INFINITY));
}

const T: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const U: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const V: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const KEY: &str = "test-order-key-not-a-secret-0001";
const START: f64 = 1_767_000_000_000.0;

fn signed(tokens: &[&str], issued: u64) -> (String, String) {
    let ids: Vec<String> = tokens.iter().map(|t| format!("{{\"token\":\"{}\",\"ttlSeconds\":600}}", t)).collect();
    let body = format!("{{\"orgId\":\"org-test-1\",\"issuedAt\":{},\"identities\":[{}]}}", issued, ids.join(","));
    // HMAC-SHA-256 via the public helper (hash_identity = HMAC(secret, value), hex)
    let mac = hash_identity(KEY, &format!("{}.{}", issued, body)).unwrap();
    (body, format!("t={},v1={}", issued, mac))
}

fn capped_list() -> IdentityList {
    IdentityList::new(IdentityListOptions {
        max_entries: Some(2.0),
        max_ttl_seconds: Some(3600.0),
        org_id: Some("org-test-1".into()),
        order_key: Some(KEY.into()),
        origin_id: Some("list-under-test".into()),
        now: Some(Arc::new(|| START)),
        ..Default::default()
    })
    .unwrap()
}

// 07:16 decision (AUTO-SEC-W13M 15), also the shared vector "seq-local-full-keeps-orders": a local catch evicts
// only a local catch, never a live console order; with only console orders left, the new local catch is refused.
#[test]
fn local_full_keeps_orders() {
    let l = capped_list();
    let (b, h) = signed(&[T], 1_767_000_000);
    assert!(l.apply_signed_order(&b, &h).ok);
    assert!(l.add_for(U, 10.0)); // room
    assert!(l.add_for(V, 3000.0)); // full: evicts U (local, soonest), never T (the console's)
    assert!(l.has(T) && !l.has(U) && l.has(V));
    assert_eq!(l.size(), 2);

    let l = capped_list();
    let (b, h) = signed(&[T, U], 1_767_000_000);
    assert_eq!(l.apply_signed_order(&b, &h).applied, 2);
    assert!(!l.add_for(V, 10.0)); // full of console orders: refused
    assert!(!l.add(V));
    assert!(l.has(T) && l.has(U) && !l.has(V));
}

#[test]
fn bad_options_refused_and_random_origin() {
    assert!(IdentityList::new(IdentityListOptions { order_key: Some("short".into()), ..Default::default() }).is_err());
    assert!(IdentityList::new(IdentityListOptions { origin_id: Some("bad origin".into()), ..Default::default() }).is_err());
    let (a, b) = (IdentityList::new(IdentityListOptions::default()).unwrap(), IdentityList::new(IdentityListOptions::default()).unwrap());
    assert_ne!(a.origin(), b.origin());
    assert!(a.origin().starts_with("o-") && a.origin().len() == 18);
    let r = a.apply_signed_order("{}", "t=1,v1=x");
    assert_eq!(r.reason, Some("not_configured"));
}

#[test]
fn shared_between_threads() {
    let l = Arc::new(IdentityList::new(IdentityListOptions::default()).unwrap());
    let hs: Vec<_> = (0..4)
        .map(|i| {
            let l = l.clone();
            std::thread::spawn(move || {
                for n in 0..200u32 {
                    let tok = format!("{:064x}", i * 1000 + n);
                    assert!(l.add(&tok) && l.has(&tok));
                    if n % 2 == 0 {
                        assert!(l.remove(&tok));
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(l.size(), 400);
    let snap = l.snapshot().to_json();
    assert!(l.load(&snap).is_err(), "its own snapshot again is not newer than the generation it made");
}

// `applied` counts the distinct tokens of an order that are on the list, not the rows it carried (AUTO-SEC-W13M 18).
#[test]
fn order_applied_counts_tokens_on_the_list() {
    let l = capped_list();
    let (b, h) = signed(&[T, T], 1_767_000_000);
    let r = l.apply_signed_order(&b, &h);
    assert!(r.ok);
    assert_eq!((r.applied, l.size()), (1, 1));
}
