//! W13U-x5: the `rising` field of the console's signed pull, against the shared vectors (conformance/rising-cases.json).
//! An observe rule tags a match (one more event, rule id = the rising id); a block rule also blocks, even in observe
//! mode, never with allow_block false; anything malformed = no rules.

use std::sync::{Arc, Mutex};
use std::time::Duration;
use xdefend::__internals::{json_parse, json_stringify};
use xdefend::*;

#[derive(Default)]
struct Fake {
    sink: Mutex<Option<Sink>>,
    events: Mutex<Vec<String>>,
}

impl Reporter for Fake {
    fn attach(&self, sink: Sink) -> Result<(), String> {
        *self.sink.lock().unwrap() = Some(sink);
        Ok(())
    }
    fn event(&self, rule_id: &str, action: &str, _info: ReportInfo) {
        self.events.lock().unwrap().push(format!("{}|{}", rule_id, action));
    }
    fn tick(&self) {}
    fn pull(&self) {}
    fn drain(&self, _: Duration) -> bool {
        true
    }
    fn trap(&self, _kind: &str, _info: TrapInfo) {}
}

impl Fake {
    fn apply(&self, j: &str) {
        let v = json_parse(j).expect("answer json");
        self.sink.lock().unwrap().as_ref().expect("attached").apply(&v);
    }
}

fn cases() -> JsValue {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("conformance/rising-cases.json");
    json_parse(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn strs(v: Option<&JsValue>) -> Vec<String> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default()
}

#[test]
fn limits_match_the_vectors() {
    let c = cases();
    let l = c.get("limits").unwrap();
    assert_eq!(l.get("maxRules"), Some(&JsValue::Num(RISING_MAX as f64)));
    assert_eq!(l.get("maxTagsPerRequest"), Some(&JsValue::Num(RISING_TAGS_MAX as f64)));
    assert_eq!(l.get("maxIdLength"), Some(&JsValue::Num(64.0)));
    assert!(rising_id_ok("g2.v1.a") && rising_id_ok("g2.v1.sqli-tautology"));
    assert!(!rising_id_ok("g2.v1.-a") && !rising_id_ok("g2.v1.a-") && !rising_id_ok("g2.v1.") && !rising_id_ok("g2.v1.A"));
    assert!(!rising_id_ok(&format!("g2.v1.{}", "a".repeat(59))) && rising_id_ok(&format!("g2.v1.{}", "a".repeat(58))));
}

#[test]
fn parse_vectors() {
    let c = cases();
    let ps = c.get("parse").and_then(|x| x.as_array()).unwrap();
    assert!(ps.len() >= 10);
    for p in ps {
        let name = p.get("name").and_then(|x| x.as_str()).unwrap();
        let got = parse_rising(p.get("input").unwrap());
        let want: Vec<RisingRule> = p.get("expect").and_then(|x| x.as_array()).unwrap().iter()
            .map(|e| RisingRule { id: e.get("id").and_then(|x| x.as_str()).unwrap().into(), r#match: strs(e.get("match")),
                action: e.get("action").and_then(|x| x.as_str()).unwrap().into() })
            .collect();
        assert_eq!(got, want, "{}", name);
    }
}

#[test]
fn decide_vectors() {
    let c = cases();
    let def = c.get("defaults").unwrap();
    let ip = def.get("ip").and_then(|x| x.as_str()).unwrap().to_string();
    let ua = def.get("userAgent").and_then(|x| x.as_str()).unwrap().to_string();
    let ds = c.get("decide").and_then(|x| x.as_array()).unwrap();
    assert!(ds.len() >= 8);
    for d in ds {
        let name = d.get("name").and_then(|x| x.as_str()).unwrap();
        let o = d.get("options");
        let mode = if o.and_then(|x| x.get("mode")).and_then(|x| x.as_str()) == Some("block") { Mode::Block } else { Mode::Observe };
        let allow = !matches!(o.and_then(|x| x.get("allowBlock")), Some(JsValue::Bool(false)));
        let rep = Arc::new(Fake::default());
        let local: Arc<Mutex<Vec<String>>> = Arc::default();
        let l2 = local.clone();
        let g = XDefend::new(Options {
            reporter: Some(rep.clone() as Arc<dyn Reporter>), hints: false, rate_limit: RateLimit::Off, mode, allow_block: allow,
            on_event: Some(Arc::new(move |e: &Event| l2.lock().unwrap().push(format!("{}|{}|{}", e.kind, e.rule_id.clone().unwrap_or_default(), e.action)))),
            ..Default::default()
        });
        let dis = d.get("disable").map(|x| format!(",\"disable\":{}", json_stringify(x))).unwrap_or_default();
        rep.apply(&format!("{{\"rising\":{}{}}}", json_stringify(d.get("rising").unwrap()), dis));
        let rq = d.get("request").unwrap();
        let info = Info { method: rq.get("method").and_then(|x| x.as_str()).unwrap().into(), url: rq.get("url").and_then(|x| x.as_str()).unwrap().into(),
            ip: ip.clone(), headers: vec![("user-agent".into(), ua.clone())], ..Default::default() };
        let dec = g.decide(&info);
        let ex = d.get("expect").unwrap();
        let status = dec.respond.as_ref().map_or(200, |r| r.status);
        let want_rule = ex.get("rule").and_then(|x| x.as_str()).map(String::from);
        assert_eq!((status as f64, dec.rule.clone()), (ex.get("status").and_then(|x| x.as_f64()).unwrap(), want_rule.clone()), "{}", name);
        let mut want: Vec<String> = Vec::new();
        if let Some(rule) = &want_rule {
            let a = ex.get("action").and_then(|x| x.as_str()).unwrap();
            want.push(format!("{}|{}", rule, a));
            for t in strs(ex.get("tags")) {
                want.push(format!("{}|{}", t, a));
            }
        }
        assert_eq!(*rep.events.lock().unwrap(), want, "{} (reporter)", name);
        let want_local: Vec<String> = want.iter().map(|w| { let (id, a) = w.rsplit_once('|').unwrap(); format!("rule_match|{}|{}", id, a) }).collect();
        assert_eq!(*local.lock().unwrap(), want_local, "{} (on_event)", name);
    }
}

#[test]
fn replaced_cleared_and_bounded() {
    let rep = Arc::new(Fake::default());
    let g = XDefend::new(Options { reporter: Some(rep.clone() as Arc<dyn Reporter>), hints: false, ..Default::default() });
    let rule = r#"{"id":"g2.v1.x","match":["sqli.tautology"],"action":"block"}"#;
    rep.apply(&format!("{{\"rising\":[{}]}}", rule));
    assert_eq!(g.rising().len(), 1);
    rep.apply(r#"{"mode":"block","rising":"nope"}"#); // not a list = no rules (never the old list); mode still applies
    assert!(g.rising().is_empty());
    assert_eq!(g.mode(), Mode::Block);
    rep.apply(&format!("{{\"rising\":[{}]}}", rule));
    rep.apply(r#"{"mode":"observe"}"#); // an answer without the field keeps the list
    assert_eq!(g.rising().len(), 1);
    let many: Vec<String> = (0..RISING_MAX + 10).map(|i| format!(r#"{{"id":"g2.v1.r{}","match":["sqli.tautology"]}}"#, i)).collect();
    rep.apply(&format!("{{\"rising\":[{}]}}", many.join(",")));
    assert_eq!(g.rising().len(), RISING_MAX);
}

#[test]
fn duplicate_keys_keep_the_last_as_json_parse_does() {
    // W13U-x5F (REVIEW-XD-PR136 LOW 3): a signed answer with repeated rising / id / match / action keys decides as
    // JavaScript, Python and Go read it (the last duplicate wins)
    let j = json_parse(r#"{"rising":[{"id":"g2.v1.old","match":["sqli.tautology"]}],"rising":[{"id":"g2.v1.a","id":"g2.v1.b","match":["nope"],"match":["xss.script-tag"],"action":"block","action":"observe"}]}"#).unwrap();
    let r = parse_rising(j.get("rising").unwrap());
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].id.as_str(), r[0].r#match.clone(), r[0].action.as_str()), ("g2.v1.b", vec!["xss.script-tag".to_string()], "observe"));
}
