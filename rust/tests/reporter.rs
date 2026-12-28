//! The console side of the core (XD037, ported from the Go and JVM ports): the reporter hand-off, verified answers
//! (mode, console toggles, blocks, slam), slam decisions (conformance/slam-cases.json replayed whole), trap events,
//! reported paths, the observe-mode body refusals under a slammed body rule, and that the core has no network code.
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xdefend::__internals::{json_parse, json_stringify, report_path, uninspectable_body};
use xdefend::*;

const SLAM_ID: &str = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

/// Records what the guard hands it; the test applies answers through the captured sink (the signature checks are the
/// console crate's job and are tested there).
#[derive(Default)]
struct Fake {
    sink: Mutex<Option<Sink>>,
    events: Mutex<Vec<(String, String, ReportInfo)>>,
    traps: Mutex<Vec<(String, TrapInfo)>>,
    ticks: Mutex<usize>,
    panic: bool,
}

impl Reporter for Fake {
    fn attach(&self, sink: Sink) -> Result<(), String> {
        let mut s = self.sink.lock().unwrap();
        if s.is_some() {
            return Err("already attached".into());
        }
        *s = Some(sink);
        Ok(())
    }
    fn event(&self, rule_id: &str, action: &str, info: ReportInfo) {
        if self.panic {
            panic!("reporter down");
        }
        self.events.lock().unwrap().push((rule_id.into(), action.into(), info));
    }
    fn tick(&self) {
        *self.ticks.lock().unwrap() += 1;
    }
    fn pull(&self) {}
    fn drain(&self, _: Duration) -> bool {
        true
    }
    fn trap(&self, kind: &str, info: TrapInfo) {
        self.traps.lock().unwrap().push((kind.into(), info));
    }
}

impl Fake {
    fn apply(&self, j: &str) {
        let v = json_parse(j).expect("answer json");
        self.sink.lock().unwrap().as_ref().expect("attached").apply(&v);
    }
    fn evs(&self) -> Vec<String> {
        self.events.lock().unwrap().iter().map(|(r, a, _)| format!("{}|{}", r, a)).collect()
    }
    fn kinds(&self) -> Vec<String> {
        self.traps.lock().unwrap().iter().map(|(k, _)| k.clone()).collect()
    }
    fn last_trap(&self) -> TrapInfo {
        self.traps.lock().unwrap().last().unwrap().1.clone()
    }
}

fn opts(rep: &Arc<Fake>) -> Options {
    Options { reporter: Some(rep.clone() as Arc<dyn Reporter>), hints: false, rate_limit: RateLimit::Off, ..Default::default() }
}

fn slam_trap() -> Option<Trap> {
    Some(Trap { slam: true, ..Default::default() })
}

fn get(url: &str) -> Info {
    Info { method: "GET".into(), url: url.into(), ip: "203.0.113.9".into(), headers: vec![("user-agent".into(), "t/1".into())], ..Default::default() }
}

fn status(d: &Decision) -> u16 {
    d.respond.as_ref().map_or(200, |r| r.status)
}

fn repo_file(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
}

/// request.bodyShape: "deep" = {a: {a: ... {amount: -5}}} nested 20000 levels. "cycle" ({amount: 5, self: <itself>})
/// cannot be held by an owned JsValue (nor sent by any Rust adapter): it is replayed as the same kind of body, one
/// JSON.stringify cannot write (too deep), and must give the same answers.
fn body_of_shape(shape: &str) -> Body {
    let mut o = JsValue::Obj(vec![("amount".into(), JsValue::Num(if shape == "cycle" { 5.0 } else { -5.0 }))]);
    for _ in 0..20000 {
        o = JsValue::Obj(vec![("a".into(), o)]);
    }
    Body::Value(o)
}

#[test]
fn slam_conformance() {
    let c = json_parse(&repo_file("conformance/slam-cases.json")).unwrap();
    let sp = c.get("slamPath").and_then(|x| x.as_array()).unwrap();
    let ds = c.get("decisions").and_then(|x| x.as_array()).unwrap();
    assert!(sp.len() >= 50 && ds.len() >= 30, "slam-cases.json too small");
    let mut bad = Vec::new();
    for x in sp {
        let input = x.get("input").and_then(|v| v.as_str()).unwrap();
        let cs = matches!(x.get("caseSensitive"), Some(JsValue::Bool(true)));
        let want = x.get("expect").and_then(|v| v.as_str()).map(String::from);
        let got = slam_path(input, cs);
        if got != want {
            bad.push(format!("slam_path({:?}, {}) = {:?}, want {:?}", input, cs, got, want));
        }
    }
    for d in ds {
        let id = d.get("id").and_then(|v| v.as_str()).unwrap();
        let o = d.get("options").unwrap();
        let flag = |k: &str| matches!(o.get(k), Some(JsValue::Bool(true)));
        let rep = Arc::new(Fake::default());
        let trap = Trap { slam: !matches!(o.get("slam"), Some(JsValue::Bool(false))), case_sensitive_paths: flag("caseSensitivePaths"), ..Default::default() };
        let g = XDefend::new(Options { trap: Some(trap), allow_block: !matches!(o.get("allowBlock"), Some(JsValue::Bool(false))), strict_uploads: flag("strictUploads"), fail_closed_unknown_length: flag("failClosedUnknownLength"), ..opts(&rep) });
        let slams = json_stringify(d.get("slams").unwrap());
        rep.apply(&format!("{{\"slam\":{}}}", slams));
        let rq = d.get("request").unwrap();
        let mut info = Info {
            method: rq.get("method").and_then(|v| v.as_str()).unwrap().into(),
            url: rq.get("url").and_then(|v| v.as_str()).unwrap().into(),
            headers: vec![("user-agent".into(), "slam-conformance/1".into())],
            ip: "203.0.113.9".into(),
            ..Default::default()
        };
        // request.headers: added to the request's headers (W11D-2 / W11D-3 ul-* vectors)
        if let Some(JsValue::Obj(hs)) = rq.get("headers") {
            for (k, v) in hs {
                if let JsValue::Str(s) = v {
                    info.headers.push((k.clone(), s.clone()));
                }
            }
        }
        match rq.get("body") {
            Some(JsValue::Str(s)) => info.body = Body::Text(s.clone()), // raw text
            Some(v) => info.body = Body::Json(json_stringify(v)),       // a body the app parsed, JS key order kept
            None => {}
        }
        if let Some(shape) = rq.get("bodyShape").and_then(|v| v.as_str()) {
            info.body = body_of_shape(shape);
        }
        let unscanned = matches!(rq.get("unscanned"), Some(JsValue::Bool(true)));
        if unscanned {
            // a body the adapter could not read: the views marked uninspectable (body.too-large / encoding / unscanned
            // are the adapter's own answers, tested below through Inspection)
            info.body = uninspectable_body();
        }
        let dec = g.decide(&info);
        let ex = d.get("expect").unwrap();
        let want_status = ex.get("status").and_then(|v| v.as_f64()).unwrap() as u16;
        let mut want_rule = ex.get("rule").and_then(|v| v.as_str()).map(String::from);
        if unscanned && want_rule.as_deref() == Some("body.unscanned") && dec.rule.as_deref() == Some("body.uninspectable") {
            want_rule = Some("body.uninspectable".into()); // the same refusal under the core's marker
        }
        if status(&dec) != want_status || dec.rule != want_rule {
            bad.push(format!("{}: got {} {:?}, want {} {:?}", id, status(&dec), dec.rule, want_status, want_rule));
        }
    }
    assert!(bad.is_empty(), "{} slam cases differ:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn console_answer_mode_toggles_blocks() {
    let rep = Arc::new(Fake::default());
    let g = XDefend::new(opts(&rep));
    assert!(!g.local() && g.mode() == Mode::Observe);
    assert_eq!(g.decide(&get("/.env")).rule.as_deref(), Some("probe.secret-file"));
    assert_eq!(status(&g.decide(&get("/.env"))), 200);
    rep.apply(r#"{"mode":"block","disable":["money.negative-amount","probe.secret-file",3],"block":["198.51.100.7",5,"nope"],"blockSeconds":60}"#);
    assert_eq!(g.mode(), Mode::Block);
    assert_eq!(g.console_disabled(), vec!["money.negative-amount".to_string()], "only console toggles switch off");
    assert_eq!(status(&g.decide(&get("/.env"))), 403);
    assert!(g.is_blocked("198.51.100.7"));
    assert_ne!(g.decide(&get("/pay?amount=-5")).rule.as_deref(), Some("money.negative-amount"));
    rep.apply(r#"{"mode":"weird"}"#);
    assert_eq!(g.mode(), Mode::Block, "an unknown mode is ignored");
    rep.apply(r#"{"mode":"observe","disable":[]}"#);
    assert_eq!(g.mode(), Mode::Observe);
    assert!(g.console_disabled().is_empty());
    // allow_block false: observe whatever the console says
    let rep2 = Arc::new(Fake::default());
    let g2 = XDefend::new(Options { allow_block: false, ..opts(&rep2) });
    rep2.apply(r#"{"mode":"block"}"#);
    assert_eq!(g2.mode(), Mode::Observe);
    assert!(*rep.ticks.lock().unwrap() > 0, "tick on every decide");
    assert!(g.drain(Duration::from_millis(10)));
}

#[test]
fn console_block_seconds_bounds() {
    let now = Arc::new(Mutex::new(1e12));
    let n2 = now.clone();
    let rep = Arc::new(Fake::default());
    let g = XDefend::new(Options { mode: Mode::Block, now: Some(Arc::new(move || *n2.lock().unwrap())), ..opts(&rep) });
    rep.apply(r#"{"block":["198.51.100.1"],"blockSeconds":999999}"#);
    *now.lock().unwrap() += 86400.0 * 1000.0 - 1.0;
    assert!(g.is_blocked("198.51.100.1"), "blocked for up to a day");
    *now.lock().unwrap() += 2.0;
    assert!(!g.is_blocked("198.51.100.1"), "never longer than a day");
    let big: Vec<String> = (0..1500).map(|i| format!("\"10.0.{}.{}\"", i / 250, i % 250 + 1)).collect();
    rep.apply(&format!("{{\"block\":[{}]}}", big.join(",")));
    assert_eq!(g.sources().blocked, 1000, "at most 1,000 blocks per answer");
}

#[test]
fn slam_trap_events_and_forced_rule() {
    let rep = Arc::new(Fake::default());
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let s2 = seen.clone();
    let g = XDefend::new(Options {
        trap: slam_trap(),
        on_event: Some(Arc::new(move |e: &Event| s2.lock().unwrap().push(format!("{}|{}|{}", e.kind, e.action, e.ref_id.clone().unwrap_or_default())))),
        ..opts(&rep)
    });
    let two = format!(
        r#"{{"slam":[{{"id":"{}","seconds":60,"path":"/admin","method":"HEAD"}},{{"id":"7a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d","seconds":"60","ruleId":"probe.secret-file","method":"GET"}}]}}"#,
        SLAM_ID
    );
    rep.apply(&two);
    assert_eq!(rep.kinds(), vec!["rule_slammed", "rule_slammed"], "rule_slammed once per slam");
    let st = g.slam();
    assert!(st.on && st.slams.len() == 2 && st.slams[0].method == "GET", "{:?}", st);
    rep.apply(&two);
    assert_eq!(rep.kinds().len(), 2, "a re-applied slam is not reported again");
    for _ in 0..3 {
        let d = g.decide(&get("/Admin/"));
        assert!(status(&d) == 403 && d.rule.is_none(), "slammed path: {:?}", d);
    }
    assert_eq!(rep.kinds().len(), 3, "slam_blocked once a minute per source");
    let tr = rep.last_trap();
    assert_eq!((tr.ref_id.as_deref(), tr.path.as_str(), tr.method.as_str(), tr.ip.as_str(), tr.count, tr.user_agent.as_str()), (Some(SLAM_ID), "/Admin/", "GET", "203.0.113.9", 1, "t/1"));
    assert_eq!(status(&g.decide(&Info { method: "POST".into(), url: "/admin".into(), ip: "203.0.113.9".into(), ..Default::default() })), 200, "other method passes");
    assert_eq!(status(&g.decide(&get("/admin/users"))), 200, "paths below pass");
    let d = g.decide(&get("/.env"));
    assert!(status(&d) == 403 && d.rule.as_deref() == Some("probe.secret-file"), "forced rule: {:?}", d);
    assert_eq!(rep.evs().last().unwrap(), "probe.secret-file|blocked");
    assert!(!g.is_blocked("203.0.113.9") && !g.is_held("203.0.113.9"), "a forced slam 403 never blocks or counts the source");
    assert_eq!(seen.lock().unwrap()[0], format!("slam_blocked|blocked|{}", SLAM_ID));
    rep.apply(r#"{"slam":[]}"#);
    assert_eq!(status(&g.decide(&get("/admin"))), 200, "[] clears");
    rep.apply(&format!(r#"{{"slam":[{{"id":"{}","seconds":60,"path":"/admin","method":"GET"}}]}}"#, SLAM_ID));
    rep.apply(r#"{"slam":"x","mode":"block"}"#);
    assert!(status(&g.decide(&get("/admin"))) == 403 && g.mode() == Mode::Block, "a non-list slam leaves the list alone");
}

#[test]
fn slam_expires_and_is_off_by_default() {
    let now = Arc::new(Mutex::new(1e12));
    let n2 = now.clone();
    let rep = Arc::new(Fake::default());
    let g = XDefend::new(Options { trap: slam_trap(), now: Some(Arc::new(move || *n2.lock().unwrap())), ..opts(&rep) });
    let one = format!(r#"{{"slam":[{{"id":"{}","seconds":2,"path":"/admin","method":"GET"}}]}}"#, SLAM_ID);
    rep.apply(&one);
    assert_eq!(status(&g.decide(&get("/admin"))), 403);
    *now.lock().unwrap() += 2001.0;
    assert_eq!(status(&g.decide(&get("/admin"))), 200, "slam expired");
    for (trap, allow) in [(None, true), (slam_trap(), false)] {
        let rep = Arc::new(Fake::default());
        let g = XDefend::new(Options { trap, allow_block: allow, ..opts(&rep) });
        rep.apply(&one);
        assert!(status(&g.decide(&get("/admin"))) == 200 && g.slam().slams.is_empty(), "slam must be off");
    }
    // a slam-only Trap is not a contain hook: no "configured but off" warning
    let errs: Arc<Mutex<Vec<String>>> = Arc::default();
    let e2 = errs.clone();
    let _g = XDefend::new(Options { trap: slam_trap(), on_error: Some(Arc::new(move |m: &str| e2.lock().unwrap().push(m.into()))), ..opts(&Arc::new(Fake::default())) });
    assert!(errs.lock().unwrap().is_empty(), "{:?}", errs.lock().unwrap());
}

#[test]
fn identity_deny_never_reported_and_attach_once_and_panics_fail_open() {
    let rep = Arc::new(Fake::default());
    let tok = "opaque-token-1".to_string();
    let t2 = tok.clone();
    let g = XDefend::new(Options { mode: Mode::Block, identity_of: Some(Arc::new(move |_: &Info| Ok(vec![t2.clone()]))), deny_list: vec![tok], ..opts(&rep) });
    let d = g.decide(&get("/"));
    assert_eq!(d.rule.as_deref(), Some("identity.denied"));
    assert!(rep.evs().is_empty(), "an identity deny stays local (G2)");
    let r = std::panic::catch_unwind(|| XDefend::new(opts(&rep)));
    assert!(r.is_err(), "a reporter attached twice panics at new");
    let bad = Arc::new(Fake { panic: true, ..Default::default() });
    let errs: Arc<Mutex<Vec<String>>> = Arc::default();
    let e2 = errs.clone();
    let g = XDefend::new(Options { mode: Mode::Block, on_error: Some(Arc::new(move |m: &str| e2.lock().unwrap().push(m.into()))), ..opts(&bad) });
    assert_eq!(status(&g.decide(&get("/.env"))), 403, "a panicking reporter never changes the answer");
    assert!(errs.lock().unwrap().iter().any(|m| m.contains("reporter")));
}

#[test]
fn reported_paths_drop_params() {
    for u in ["/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/a%3btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env?x=1", "https://h.example/a;jsessionid=S3CR3T/.env#f"] {
        assert_eq!(report_path(u), "/a/.env", "{}", u);
    }
    assert_eq!(report_path(""), "/");
    assert_eq!(report_path("/caf%C3%A9/x"), "/caf/x");
    let rep = Arc::new(Fake::default());
    let local: Arc<Mutex<Vec<String>>> = Arc::default();
    let l2 = local.clone();
    let g = XDefend::new(Options { trap: slam_trap(), on_event: Some(Arc::new(move |e: &Event| l2.lock().unwrap().push(e.path.clone()))), ..opts(&rep) });
    for (i, u) in ["/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env?x=1"].iter().enumerate() {
        g.decide(&Info { method: "GET".into(), url: u.to_string(), ip: format!("203.0.113.5{}", i), ..Default::default() });
    }
    let infos: Vec<ReportInfo> = rep.events.lock().unwrap().iter().map(|x| x.2.clone()).collect();
    assert!(!infos.is_empty());
    assert!(infos.iter().all(|i| i.path == "/a/.env"), "{:?}", infos);
    assert!(local.lock().unwrap().iter().any(|p| p.contains("S3CR3T")), "on_event keeps the decoded request path");
    rep.apply(&format!(r#"{{"slam":[{{"id":"{}","seconds":60,"path":"/admin","method":"GET"}}]}}"#, SLAM_ID));
    g.decide(&Info { method: "GET".into(), url: "/admin;s=S3CR3T%2Fx".into(), ip: "203.0.113.60".into(), ..Default::default() });
    assert_eq!(rep.last_trap().path, "/admin");
}

#[test]
fn trap_source_drops_told_once_a_second() {
    let now = Arc::new(Mutex::new(1e12));
    let n2 = now.clone();
    let rep = Arc::new(Fake::default());
    let errs: Arc<Mutex<Vec<String>>> = Arc::default();
    let e2 = errs.clone();
    let g = XDefend::new(Options { trap: slam_trap(), now: Some(Arc::new(move || *n2.lock().unwrap())), on_error: Some(Arc::new(move |m: &str| e2.lock().unwrap().push(m.into()))), ..opts(&rep) });
    rep.apply(&format!(r#"{{"slam":[{{"id":"{}","seconds":3600,"path":"/admin","method":"GET"}}]}}"#, SLAM_ID));
    for i in 0..5500u32 {
        let ip = format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256);
        g.decide(&Info { method: "GET".into(), url: "/admin".into(), ip, ..Default::default() });
    }
    let n = |e: &Vec<String>| e.iter().filter(|m| m.contains("trap events dropped")).count();
    assert_eq!(n(&errs.lock().unwrap()), 1, "told once in the same second");
    *now.lock().unwrap() += 1000.0;
    g.decide(&Info { method: "GET".into(), url: "/admin".into(), ip: "192.0.2.1".into(), ..Default::default() });
    let all = errs.lock().unwrap().clone();
    assert_eq!(n(&all), 2);
    // 501: the rule_slammed event at apply holds one of the 5,000 slots
    assert!(all.last().unwrap().contains("; 501 trap events dropped"), "{:?}", all.last());
}

/// W11C item 18: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam.
#[test]
fn trap_source_cap_never_drops_rule_slammed() {
    let rep = Arc::new(Fake::default());
    let g = XDefend::new(Options { trap: slam_trap(), now: Some(Arc::new(|| 1e12)), on_error: Some(Arc::new(|_: &str| {})), ..opts(&rep) });
    let one = format!(r#"{{"id":"{}","seconds":3600,"path":"/admin","method":"GET"}}"#, SLAM_ID);
    rep.apply(&format!(r#"{{"slam":[{}]}}"#, one));
    for i in 0..5010u32 {
        let ip = format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256);
        g.decide(&Info { method: "GET".into(), url: "/admin".into(), ip, ..Default::default() });
    }
    let blocked = || rep.kinds().iter().filter(|k| *k == "slam_blocked").count();
    assert_eq!(blocked(), 4999, "the table is full: the first rule_slammed holds one slot");
    let id2 = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
    rep.apply(&format!(r#"{{"slam":[{},{{"id":"{}","seconds":3600,"path":"/export","method":"GET"}}]}}"#, one, id2));
    let refs: Vec<String> = rep.traps.lock().unwrap().iter().filter(|(k, _)| k == "rule_slammed").filter_map(|(_, i)| i.ref_id.clone()).collect();
    assert_eq!(refs, vec![SLAM_ID.to_string(), id2.to_string()], "the new slam's notice is sent");
    let d = g.decide(&Info { method: "GET".into(), url: "/admin".into(), ip: "10.200.0.1".into(), ..Default::default() });
    assert_eq!(status(&d), 403, "blocking is unaffected");
    assert_eq!(blocked(), 4999, "a new attacker source is still capped");
}

fn post(g: &Arc<XDefend>, ct: &str, body: &[u8], extra: &[(&str, &str)], ended: bool, read_error: bool) -> (Option<u16>, Option<String>) {
    let mut headers = vec![("content-type".to_string(), ct.as_bytes().to_vec())];
    for (k, v) in extra {
        headers.push((k.to_string(), v.as_bytes().to_vec()));
    }
    if !extra.iter().any(|(k, _)| *k == "content-length") {
        headers.push(("content-length".into(), body.len().to_string().into_bytes()));
    }
    let head = RequestHead { method: "POST".into(), target: "/pay".into(), headers, peer: "203.0.113.9".into(), ip: None, has_body: true };
    let mut ins = Inspection::new(g.clone(), head, None);
    for c in body.chunks(4096) {
        if !ins.feed(c) {
            break;
        }
    }
    let (d, rep) = ins.finish(ended, read_error);
    (d.respond.map(|r| r.status), rep.rule)
}

fn slammed(rep: &Arc<Fake>, extra: Options) -> Arc<XDefend> {
    let g = Arc::new(XDefend::new(Options { trap: slam_trap(), ..extra }));
    rep.apply(&format!(r#"{{"slam":[{{"id":"{}","seconds":60,"ruleId":"money.negative-amount","method":"POST"}}]}}"#, SLAM_ID));
    g
}

#[test]
fn observe_mode_body_refusals_under_a_slammed_body_rule() {
    // an opaque binary plain body: unread under the slam (403), passes without it
    let opaque: Vec<u8> = vec![0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8, 0xc0, 0xc1];
    let rep = Arc::new(Fake::default());
    let g = slammed(&rep, opts(&rep));
    assert_eq!(post(&g, "application/octet-stream", &opaque, &[], true, false).0, Some(403), "opaque body under the slam");
    assert_eq!(post(&g, "application/json", br#"{"amount":-5}"#, &[], true, false), (Some(403), Some("money.negative-amount".into())), "forced rule");
    assert_eq!(post(&g, "application/json", br#"{"amount":5}"#, &[], true, false).0, None, "a readable body passes");
    // a well-formed multipart (exact Content-Length, an epilogue) passes under the slam; a negative amount in it is forced
    let mp = b"--XB\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n5\r\n--XB--\r\n".to_vec();
    assert_eq!(post(&g, "multipart/form-data; boundary=XB", &mp, &[], true, false).0, None, "well-formed multipart");
    let neg = b"--XB\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n-5\r\n--XB--\r\n".to_vec();
    assert_eq!(post(&g, "multipart/form-data; boundary=XB", &neg, &[], true, false).0, Some(403), "forced rule on a part");
    // a read error, and a body shorter than its Content-Length
    assert_eq!(post(&g, "application/json", br#"{"amount":5}"#, &[], false, true).0, Some(403), "read error");
    assert_eq!(post(&g, "application/json", br#"{"amount":5}"#, &[("content-length", "99")], true, false).0, Some(403), "short body");
    // a body past max_read with body.too-large switched off: still unread for the slam
    let big = format!(r#"{{"note":"{}","amount":5}}"#, "a".repeat(200_000));
    let rep2 = Arc::new(Fake::default());
    let g2 = slammed(&rep2, Options { disable: vec!["body.too-large".into()], ..opts(&rep2) });
    assert_eq!(post(&g2, "application/json", big.as_bytes(), &[], true, false).0, Some(403), "too-large off: unread");
    let rep3 = Arc::new(Fake::default());
    let g3 = slammed(&rep3, opts(&rep3));
    assert_eq!(post(&g3, "application/json", big.as_bytes(), &[], true, false).0, Some(413), "observe mode answers too-large under the slam");
    // without a slam: unchanged (observe passes everything)
    let rep4 = Arc::new(Fake::default());
    let g4 = Arc::new(XDefend::new(opts(&rep4)));
    assert_eq!(post(&g4, "application/octet-stream", &opaque, &[], true, false).0, None);
    assert_eq!(post(&g4, "application/json", big.as_bytes(), &[], true, false).0, None);
    // strict uploads: body.unscanned reaches the reporter
    let rep5 = Arc::new(Fake::default());
    let g5 = Arc::new(XDefend::new(Options { mode: Mode::Block, strict_uploads: true, ..opts(&rep5) }));
    let mut mp = b"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
    mp.extend_from_slice(&[0u8, 1, 2, 0xff, 0xfe, 0x80, 0x81, 0, 0, 7]);
    mp.extend_from_slice(b"\r\n--XB--\r\n");
    let r5 = post(&g5, "multipart/form-data; boundary=XB", &mp, &[], true, false);
    assert_eq!(r5.0, Some(403), "{:?}", r5);
    assert_eq!(rep5.evs(), vec!["body.unscanned|blocked"], "{:?}", r5);
}

#[test]
fn slam_ineffective_warned_once_per_slam() {
    let rep = Arc::new(Fake::default());
    let errs: Arc<Mutex<Vec<String>>> = Arc::default();
    let e2 = errs.clone();
    let g = slammed(&rep, Options { inspect_body: false, on_error: Some(Arc::new(move |m: &str| e2.lock().unwrap().push(m.into()))), ..opts(&rep) });
    let mut i = Info { method: "POST".into(), url: "/pay".into(), ip: "203.0.113.9".into(), headers: vec![("content-length".into(), "5".into())], body: Body::Text("x".into()), ..Default::default() };
    assert_eq!(status(&g.decide(&i)), 200, "never refused");
    g.decide(&i);
    i.headers.clear();
    g.decide(&i);
    assert_eq!(errs.lock().unwrap().iter().filter(|m| m.starts_with("slam_ineffective")).count(), 1);
}

#[test]
fn concurrent_answers_and_decides() {
    let rep = Arc::new(Fake::default());
    let g = Arc::new(XDefend::new(Options { trap: slam_trap(), ..opts(&rep) }));
    rep.apply(&format!(r#"{{"slam":[{{"id":"{}","seconds":60,"path":"/admin","method":"GET"}}]}}"#, SLAM_ID));
    let hs: Vec<_> = (0..4)
        .map(|k| {
            let (g, rep) = (g.clone(), rep.clone());
            std::thread::spawn(move || {
                for i in 0..200 {
                    if k % 2 == 0 {
                        rep.apply(&format!(r#"{{"mode":"{}","slam":[{{"id":"{}","seconds":60,"path":"/admin","method":"GET"}}]}}"#, if i % 2 == 0 { "block" } else { "observe" }, SLAM_ID));
                    } else {
                        assert_eq!(status(&g.decide(&get("/admin"))), 403);
                    }
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
}

/// The core crate never talks to the network: no socket, client or console code in src/, no network dependency.
#[test]
fn core_has_no_network_code() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let banned = ["std::net", "TcpStream", "UdpSocket", "TcpListener", "ToSocketAddrs", "reqwest", "ureq", "hyper::client", "hyper_util", "xdefend_console", "tokio::net"];
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        n += 1;
        let text = std::fs::read_to_string(&p).unwrap();
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue; // docs may name the console crate
            }
            for b in banned {
                assert!(!line.contains(b), "{}:{} uses {}", p.display(), i + 1, b);
            }
        }
    }
    assert!(n > 10, "scanned {} files", n);
    let toml = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let deps = toml.split("[dependencies]").nth(1).unwrap().split("\n[").next().unwrap();
    for b in ["reqwest", "ureq", "hyper", "isahc", "curl", "surf", "attohttpc", "xdefend-console"] {
        assert!(!deps.lines().any(|l| l.trim_start().starts_with(b)), "core depends on {}", b);
    }
}

/// W11D-4 (AUTO-SEC-W11D2 3): a body an earlier layer drained (the guard gets an ended body: has_body false, or no bytes)
/// is unread under fail_closed_unknown_length; with the option off only the already-declared cases are (unchanged)
#[test]
fn drained_body_is_unread_under_fail_closed_unknown_length() {
    fn drained(g: &Arc<XDefend>, headers: &[(&str, &str)], has_body: bool) -> Option<u16> {
        let headers = headers.iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect();
        let head = RequestHead { method: "POST".into(), target: "/pay".into(), headers, peer: "203.0.113.9".into(), ip: None, has_body };
        let mut ins = Inspection::new(g.clone(), head, None);
        ins.finish(true, false).0.respond.map(|r| r.status)
    }
    for on in [true, false] {
        let rep = Arc::new(Fake::default());
        let g = slammed(&rep, Options { fail_closed_unknown_length: on, ..opts(&rep) });
        let want = if on { Some(403) } else { None };
        for ct in ["application/json", "multipart/form-data; boundary=XB"] {
            // the stream ended before the guard (an outer layer handed on an empty body)
            assert_eq!(drained(&g, &[("content-type", ct)], false), want, "{ct} no length, ended, option {on}");
            assert_eq!(drained(&g, &[("content-type", ct), ("content-length", "40")], false), want, "{ct} length 40, ended, option {on}");
            // confirm (no fix): a live HTTP/2 stream (has_body) that gives no bytes is unread in any case
            assert_eq!(drained(&g, &[("content-type", ct)], true), Some(403), "{ct} live stream, no bytes, option {on}");
        }
        // a request with no body evidence: never refused
        assert_eq!(drained(&g, &[], false), None, "no evidence, option {on}");
        assert_eq!(drained(&g, &[("content-type", "application/json"), ("content-length", "0")], false), None, "length 0, option {on}");
        assert_eq!(post(&g, "application/json", br#"{"amount":5}"#, &[], true, false).0, None, "a whole body, option {on}");
    }
}
