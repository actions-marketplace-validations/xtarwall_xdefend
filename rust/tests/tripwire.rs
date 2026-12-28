//! The response tripwire on the shared vectors (conformance/tripwire-cases.json) through XDefendLayer around a REAL
//! axum server on 127.0.0.1 (raw HTTP/1.0 over a socket), using expectStrict where a case has it. Skipped: cases that
//! need untypedOptions (a typed Rust API cannot express them) or flush (tower has no explicit flush). Then the edges the
//! vectors do not reach: a body error, a dropped body, trailers, charsets, the request a block-mode app sees.
use axum::body::Body;
use bytes::Bytes;
use http_body::Frame;
use http_body_util::BodyExt;
use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower_layer::Layer;
use xdefend::__internals::json_parse;
use xdefend::tower::XDefendLayer;
use xdefend::{Event, JsValue, Mode, Options, RateLimit, ResponseTripwire};

/// the shared-file features this port runs: a body scanned in its declared charset (and an undecodable one read as UTF-8
/// with a not_scannable event when clean), a clean 206 / Content-Range partial body flagged not_scannable, a body read in
/// the encoding its leading byte-order mark names whatever the declared charset
const CAPS: &[&str] = &["charset", "partial", "bom", "offload"];

/// a `{ hex }` chunk's raw bytes
fn hex(h: &str) -> Vec<u8> {
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex chunk")).collect()
}

fn cases() -> JsValue {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/tripwire-cases.json");
    json_parse(&std::fs::read_to_string(p).expect("tripwire-cases.json")).expect("json")
}

fn s(v: &JsValue) -> &str {
    v.as_str().unwrap_or("")
}

/// the option value as the typed API holds it; Err = the case needs untypedOptions
fn option(v: Option<&JsValue>) -> Result<Option<ResponseTripwire>, ()> {
    let v = match v {
        None | Some(JsValue::Null) | Some(JsValue::Bool(false)) => return Ok(None),
        Some(v) => v,
    };
    if v.as_object().is_none() {
        return Err(());
    }
    let mut rt = ResponseTripwire::default();
    if let Some(m) = v.get("markers") {
        for x in m.as_array().ok_or(())? {
            rt.markers.push(x.as_str().ok_or(())?.to_string());
        }
    }
    match v.get("maxScan") {
        None | Some(JsValue::Null) => {}
        Some(JsValue::Num(n)) => rt.max_scan = Some(*n),
        Some(_) => return Err(()),
    }
    if let Some(t) = v.get("onTimeout") {
        rt.on_timeout = Some(t.as_str().ok_or(())?.to_string());
    }
    Ok(Some(rt))
}

fn skipped(c: &JsValue) -> bool {
    c.get("requires").and_then(|r| r.as_array()).is_some_and(|r| r.iter().any(|x| !CAPS.contains(&s(x))))
}

type Seen = Arc<Mutex<Vec<Event>>>;

fn opts(mode: Mode, rt: Option<ResponseTripwire>, seen: &Seen) -> Options {
    let seen = seen.clone();
    Options {
        mode,
        hints: false,
        rate_limit: RateLimit::Off,
        response_tripwire: rt,
        on_event: Some(Arc::new(move |e: &Event| seen.lock().unwrap().push(e.clone()))),
        ..Default::default()
    }
}

struct Spec {
    status: u16,
    headers: Vec<(String, String)>,
    chunks: Vec<Vec<u8>>,
}

fn app_response(sp: &Spec) -> axum::response::Response {
    let mut b = axum::response::Response::builder().status(sp.status);
    for (k, v) in &sp.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    let chunks: Vec<Result<Bytes, Infallible>> = sp.chunks.iter().map(|c| Ok(Bytes::from(c.clone()))).collect();
    b.body(Body::from_stream(futures_util::stream::iter(chunks))).unwrap()
}

fn serve(rt: &tokio::runtime::Runtime, o: Options, sp: Spec) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let sp = Arc::new(sp);
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        let app = XDefendLayer::new(o).tripwire().layer(axum::Router::new().fallback(move || {
            let sp = sp.clone();
            async move { app_response(&sp) }
        }));
        let _ = axum::serve(l, axum::ServiceExt::<axum::extract::Request>::into_make_service(app)).await;
    });
    addr
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
    }
}

fn get(addr: SocketAddr, extra: &str) -> Reply {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(c, "GET /export?token=SECRET HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: tripwire-conformance/1\r\n{}\r\n", extra).unwrap();
    let mut buf = Vec::new();
    c.read_to_end(&mut buf).unwrap();
    let at = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("a response head");
    let head = String::from_utf8_lossy(&buf[..at]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    Reply { status, headers, body: buf[at + 4..].to_vec() }
}

fn wait_events(seen: &Seen, n: usize) -> Vec<Event> {
    for _ in 0..100 {
        if seen.lock().unwrap().iter().filter(|e| e.kind == "response_tripwire").count() >= n {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(20));
    seen.lock().unwrap().iter().filter(|e| e.kind == "response_tripwire").cloned().collect()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
}

#[test]
fn limits_match_the_shared_file() {
    let v = cases();
    let l = v.get("limits").unwrap();
    assert_eq!(l.get("markerMinLength").and_then(|x| x.as_f64()), Some(8.0));
    assert_eq!(l.get("markerMaxLength").and_then(|x| x.as_f64()), Some(512.0));
    assert_eq!(l.get("markerMaxCount").and_then(|x| x.as_f64()), Some(256.0));
    let m = l.get("maxScan").unwrap();
    assert_eq!((m.get("default").and_then(|x| x.as_f64()), m.get("min").and_then(|x| x.as_f64()), m.get("max").and_then(|x| x.as_f64())), (Some(65536.0), Some(256.0), Some(262144.0)));
}

#[test]
fn option_cases() {
    let v = cases();
    let rt = runtime();
    let (mut ran, mut skip) = (0, 0);
    for c in v.get("options").unwrap().as_array().unwrap() {
        let id = s(c.get("id").unwrap());
        let o = match option(c.get("tripwire")) {
            Ok(o) if !skipped(c) => o,
            _ => {
                skip += 1;
                continue;
            }
        };
        ran += 1;
        let ex = c.get("expect").unwrap();
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let markers = o.as_ref().map(|r| r.markers.join(" ")).unwrap_or_default();
        if let Some(t) = ex.get("throws") {
            let r = std::panic::catch_unwind(|| XDefendLayer::new(opts(Mode::Observe, o.clone(), &seen)));
            let msg = match r {
                Ok(_) => panic!("{}: expected a panic ({})", id, s(t)),
                Err(e) => e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|x| x.to_string())).unwrap_or_default(),
            };
            assert!(msg.contains(s(t)), "{}: panic {:?} does not say {:?}", id, msg, s(t));
            continue;
        }
        let count = ex.get("count").and_then(|x| x.as_f64()).unwrap() as usize;
        let addr = serve(&rt, opts(Mode::Observe, o, &seen), Spec { status: 200, headers: vec![], chunks: vec![markers.into_bytes()] });
        let r = get(addr, "");
        assert_eq!(r.status, 200, "{}", id);
        let evs = wait_events(&seen, if count > 0 { 1 } else { 0 });
        if count == 0 {
            assert!(evs.is_empty(), "{}: {:?}", id, evs);
        } else {
            assert_eq!(evs.len(), 1, "{}", id);
            assert_eq!(evs[0].ref_id.as_deref(), Some(count.to_string().as_str()), "{}", id);
        }
    }
    assert!(ran >= 18 && skip == 3, "ran {} skipped {}", ran, skip);
}

#[test]
fn response_cases() {
    let v = cases();
    let rt = runtime();
    let (mut ran, mut skip) = (0, 0);
    for c in v.get("responses").unwrap().as_array().unwrap() {
        let id = s(c.get("id").unwrap()).to_string();
        let o = match option(c.get("tripwire")) {
            Ok(o) if !skipped(c) => o,
            _ => {
                skip += 1;
                continue;
            }
        };
        let res = c.get("response").unwrap();
        // a chunk type this runner does not know skips the case (a newer shared file must never turn the suite red)
        let chunks: Option<Vec<Vec<u8>>> = res
            .get("chunks")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|ch| match (ch.get("pad").and_then(|p| p.as_f64()), ch.get("hex"), ch.as_str()) {
                (Some(n), _, _) => Some(vec![b'x'; n as usize]),
                (None, Some(h), _) => Some(hex(s(h))),
                (None, None, Some(t)) => Some(t.as_bytes().to_vec()),
                _ => None,
            })
            .collect();
        let chunks = match chunks {
            Some(c) => c,
            None => {
                skip += 1;
                continue;
            }
        };
        ran += 1;
        let ex = c.get("expectStrict").or_else(|| c.get("expect")).unwrap();
        let headers: Vec<(String, String)> = res.get("headers").and_then(|h| h.as_object()).map(|h| h.iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect()).unwrap_or_default();
        let original: Vec<u8> = chunks.concat();
        let mode = if s(c.get("mode").unwrap()) == "block" { Mode::Block } else { Mode::Observe };
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let status = res.get("status").and_then(|x| x.as_f64()).unwrap() as u16;
        let addr = serve(&rt, opts(mode, o, &seen), Spec { status, headers: headers.clone(), chunks });
        let r = get(addr, "");
        let want_status = ex.get("status").and_then(|x| x.as_f64()).unwrap() as u16;
        assert_eq!(r.status, want_status, "{}", id);
        if s(ex.get("body").unwrap()) == "original" {
            assert!(r.body == original, "{}: body differs ({} vs {} bytes)", id, r.body.len(), original.len());
        } else {
            assert_eq!(r.body, b"Forbidden", "{}", id);
            assert_eq!(r.header("content-type"), Some("text/plain"), "{}", id);
        }
        for h in ex.get("absentHeaders").and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
            assert!(r.header(s(h)).is_none(), "{}: header {} kept", id, s(h));
        }
        for h in ex.get("keptHeaders").and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
            let want = headers.iter().find(|(k, _)| k == s(h)).map(|(_, v)| v.as_str());
            assert_eq!(r.header(s(h)), want, "{}: header {}", id, s(h));
        }
        let want: Vec<(String, Option<String>)> = ex.get("events").unwrap().as_array().unwrap().iter().map(|e| (s(e.get("action").unwrap()).to_string(), e.get("ref").and_then(|x| x.as_str()).map(String::from))).collect();
        let evs = wait_events(&seen, want.len());
        let got: Vec<(String, Option<String>)> = evs.iter().map(|e| (e.action.clone(), e.ref_id.clone())).collect();
        assert_eq!(got, want, "{}: events", id);
        for e in &evs {
            assert!(e.rule_id.is_none() && e.method == "GET" && e.path == "/export" && e.user_agent.as_deref() == Some("tripwire-conformance/1"), "{}: {:?}", id, e);
            assert_eq!(e.action == "not_scannable", e.reason.is_some(), "{}: reason {:?}", id, e);
        }
    }
    assert!(ran >= 45 && skip == 7, "ran {} skipped {}", ran, skip);
}

// ---- edges, through the layer called directly (no socket) ------------------------------------------------------------

type Frames = Vec<Result<Frame<Bytes>, std::io::Error>>;

async fn call(mode: Mode, seen: &Seen, headers: &[(&str, &str)], frames: Frames, req_headers: &[(&str, &str)]) -> http::Response<Body> {
    let rt = ResponseTripwire { markers: vec!["CANARY_7f3a9b2c4d".into()], ..Default::default() };
    let hs: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let frames = Arc::new(Mutex::new(Some(frames)));
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let hs = hs.clone();
        let frames = frames.lock().unwrap().take().unwrap_or_default();
        async move {
            // the request headers the app saw, echoed back as x-seen-*
            let mut b = axum::response::Response::builder();
            for (k, v) in &hs {
                b = b.header(k.as_str(), v.as_str());
            }
            for n in ["range", "if-range", "accept-charset", "accept-encoding", "accept"] {
                b = b.header(format!("x-seen-{}", n), req.headers().get(n).map(|v| v.to_str().unwrap_or("?")).unwrap_or("-"));
            }
            b.body(Body::new(http_body_util::StreamBody::new(futures_util::stream::iter(frames)))).unwrap()
        }
    });
    let mut svc = XDefendLayer::new(opts(mode, Some(rt), seen)).tripwire().layer(app);
    let mut req = http::Request::builder().uri("/export?token=SECRET").header("user-agent", "tripwire-conformance/1");
    for (k, v) in req_headers {
        req = req.header(*k, *v);
    }
    let req = req.body(Body::empty()).unwrap();
    tower_service::Service::call(&mut svc, req).await.unwrap()
}

fn data(s: &[u8]) -> Result<Frame<Bytes>, std::io::Error> {
    Ok(Frame::data(Bytes::from(s.to_vec())))
}

fn reasons(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().iter().filter(|e| e.kind == "response_tripwire").map(|e| format!("{}:{}", e.action, e.reason.clone().unwrap_or_default())).collect()
}

#[tokio::test]
async fn a_byte_order_mark_wins_over_the_declared_charset() {
    let mk = "CANARY_7f3a9b2c4d";
    let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(format!("<p>a {} b</p>", mk).encode_utf16().flat_map(|u| u.to_le_bytes())).collect();
    let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(format!("{{\"k\":\"{}\"}}", mk).encode_utf16().flat_map(|u| u.to_be_bytes())).collect();
    let u32be: Vec<u8> = [0, 0, 0xFE, 0xFF].into_iter().chain(format!("a {}", mk).chars().flat_map(|c| (c as u32).to_be_bytes())).collect();
    let u32le: Vec<u8> = [0xFF, 0xFE, 0, 0].into_iter().chain(format!("a {}", mk).chars().flat_map(|c| (c as u32).to_le_bytes())).collect();
    for (ct, body) in [("text/html; charset=utf-8", &le), ("", &le), ("application/json", &be), ("text/plain; charset=utf-8", &u32be), ("", &u32le)] {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let hs: Vec<(&str, &str)> = if ct.is_empty() { vec![] } else { vec![("content-type", ct)] };
        let r = call(Mode::Block, &seen, &hs, vec![data(body)], &[]).await;
        assert_eq!((r.status().as_u16(), actions(&seen)), (403, vec!["blocked:1".to_string()]), "{:?}", ct);
    }
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Observe, &seen, &[("content-type", "text/html; charset=utf-8")], vec![data(&le)], &[]).await;
    let _ = r.into_body().collect().await;
    assert_eq!(actions(&seen), vec!["observed:1"]);
    // no BOM and no charset: UTF-8 only (a BOM-less UTF-16 body labelled nothing is not decoded as UTF-16)
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let plain: Vec<u8> = mk.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let r = call(Mode::Block, &seen, &[], vec![data(&plain)], &[]).await;
    assert_eq!((r.status().as_u16(), actions(&seen)), (200, Vec::<String>::new()));
}

#[tokio::test]
async fn an_offload_header_is_not_scannable_and_the_held_body_is_still_scanned() {
    let mk = "CANARY_7f3a9b2c4d";
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &[("x-accel-redirect", "/protected/a.csv")], vec![], &[]).await;
    assert_eq!((r.status().as_u16(), reasons(&seen)), (200, vec!["not_scannable:offload".to_string()]));
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &[("x-sendfile", "/srv/secret.txt")], vec![data(format!("debug {}", mk).as_bytes())], &[]).await;
    assert_eq!((r.status().as_u16(), reasons(&seen), r.headers().get("x-sendfile").is_none()), (403, vec!["blocked:".to_string()], true));
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Observe, &seen, &[("x-litespeed-location", "/f")], vec![data(format!("x {}", mk).as_bytes())], &[]).await;
    let _ = r.into_body().collect().await;
    assert_eq!(reasons(&seen), vec!["not_scannable:offload", "observed:"]);
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &[("x-lighttpd-send-file", "/a"), ("content-type", "text/plain; charset=shift_jis")], vec![data(b"clean")], &[]).await;
    assert_eq!((r.status().as_u16(), reasons(&seen)), (200, vec!["not_scannable:offload".to_string()]), "one event per response");
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &[("x-sendfile", "  ")], vec![data(b"ok")], &[]).await;
    assert_eq!((r.status().as_u16(), reasons(&seen)), (200, Vec::<String>::new()), "an empty offload header is ignored");
}

#[test]
fn accept_charset_strip_matches_guard_js() {
    for (i, w) in [
        ("text/html;charset=utf-16, application/json;q=0.9", "text/html, application/json;q=0.9"),
        ("text/plain; CharSet = \"utf-16\"; q=0.5", "text/plain;q=0.5"),
        ("text/html;foo=\"a,charset=x\", */*", "*/*"),
        (";charcharset=xset=utf-16", "*/*"),
        ("application/json", "application/json"),
        ("", "*/*"),
    ] {
        assert_eq!(xdefend::__internals::strip_accept_charset(i), w, "{}", i);
    }
}

fn actions(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().iter().filter(|e| e.kind == "response_tripwire").map(|e| format!("{}:{}", e.action, e.ref_id.clone().unwrap_or_default())).collect()
}

#[tokio::test]
async fn a_body_error_after_a_held_marker_is_still_refused() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &[], vec![data(b"dump CANARY_7f3a9b2c4d"), Err(std::io::Error::other("db gone"))], &[]).await;
    assert_eq!(r.status(), 403);
    assert_eq!(r.into_body().collect().await.ok().unwrap().to_bytes(), Bytes::from_static(b"Forbidden"));
    assert_eq!(actions(&seen), vec!["blocked:1"]);
}

#[tokio::test]
async fn a_body_error_after_a_clean_head_delivers_the_head_then_the_error() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &[], vec![data(b"clean head"), Err(std::io::Error::other("db gone"))], &[]).await;
    assert_eq!(r.status(), 200);
    let mut b = r.into_body();
    let f = b.frame().await.unwrap().ok().unwrap();
    assert_eq!(f.into_data().ok().unwrap(), Bytes::from_static(b"clean head"));
    assert!(b.frame().await.unwrap().is_err());
    assert!(actions(&seen).is_empty());
}

#[tokio::test]
async fn observe_a_dropped_body_still_records_what_was_delivered() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    // a stream that sends the marker and then never ends: the client goes away after the first frame
    let rt = ResponseTripwire { markers: vec!["CANARY_7f3a9b2c4d".into()], ..Default::default() };
    let app = axum::Router::new().fallback(|| async {
        let s = futures_util::stream::iter(vec![Ok::<Bytes, Infallible>(Bytes::from_static(b"CANARY_7f3a9b2c4d"))]).chain(futures_util::stream::pending());
        Body::from_stream(s)
    });
    let mut svc = XDefendLayer::new(opts(Mode::Observe, Some(rt), &seen)).tripwire().layer(app);
    let req = http::Request::builder().uri("/export").body(Body::empty()).unwrap();
    let r = tower_service::Service::call(&mut svc, req).await.unwrap();
    let mut b = r.into_body();
    let _ = b.frame().await;
    assert!(actions(&seen).is_empty(), "not before the end, a full window or a drop");
    drop(b);
    assert_eq!(actions(&seen), vec!["observed:1"]);
}

use futures_util::StreamExt;

#[tokio::test]
async fn trailers_are_not_body_bytes_and_are_delivered() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let mut t = http::HeaderMap::new();
    t.insert("x-checksum", http::HeaderValue::from_static("CANARY_7f3a9b2c4d"));
    let r = call(Mode::Block, &seen, &[], vec![data(b"clean"), Ok(Frame::trailers(t))], &[]).await;
    assert_eq!(r.status(), 200);
    let c = r.into_body().collect().await.ok().unwrap();
    assert_eq!(c.trailers().and_then(|t| t.get("x-checksum")).map(|v| v.as_bytes()), Some(&b"CANARY_7f3a9b2c4d"[..]));
    assert_eq!(c.to_bytes(), Bytes::from_static(b"clean"));
    assert!(actions(&seen).is_empty());
}

#[tokio::test]
async fn a_utf16_body_is_scanned_in_its_charset() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let body: Vec<u8> = "{\"k\":\"CANARY_7f3a9b2c4d\"}".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let r = call(Mode::Block, &seen, &[("content-type", "application/json; charset=UTF-16LE")], vec![data(&body)], &[]).await;
    assert_eq!(r.status(), 403);
    let seen2: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen2, &[("content-type", "text/plain; charset=\"iso-8859-1\"")], vec![data(b"caf\xe9 CANARY_7f3a9b2c4d")], &[]).await;
    assert_eq!(r.status(), 403);
}

#[tokio::test]
async fn an_upgrade_is_not_scannable() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let rt = ResponseTripwire { markers: vec!["CANARY_7f3a9b2c4d".into()], ..Default::default() };
    let app = axum::Router::new().fallback(|| async { axum::response::Response::builder().status(101).header("upgrade", "websocket").body(Body::empty()).unwrap() });
    let mut svc = XDefendLayer::new(opts(Mode::Block, Some(rt), &seen)).tripwire().layer(app);
    let r = tower_service::Service::call(&mut svc, http::Request::builder().uri("/export").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), 101);
    assert_eq!(reasons(&seen), vec!["not_scannable:upgrade"]);
}

#[tokio::test]
async fn an_undecodable_charset_is_scanned_as_utf8_and_flagged_when_clean() {
    let ct = [("content-type", "text/plain; charset=shift_jis")];
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &ct, vec![data(b"CANARY_7f3a9b2c4d")], &[]).await;
    assert_eq!(r.status(), 403);
    assert_eq!(actions(&seen), vec!["blocked:1"]);
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &ct, vec![data(b"clean")], &[]).await;
    assert_eq!(r.status(), 200);
    assert_eq!(reasons(&seen), vec!["not_scannable:charset"]);
    // observe: a delivered hit is observed (never also not_scannable); a clean body is flagged once, at the end
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Observe, &seen, &ct, vec![data(b"CANARY_7f3a9b2c4d")], &[]).await;
    let _ = r.into_body().collect().await;
    assert_eq!(actions(&seen), vec!["observed:1"]);
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Observe, &seen, &ct, vec![data(b"clean")], &[]).await;
    let _ = r.into_body().collect().await;
    assert_eq!(actions(&seen), vec!["not_scannable:"]);
    // an empty body in an undecodable charset hides nothing: no event
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Block, &seen, &ct, vec![], &[]).await;
    assert_eq!(r.status(), 200);
    assert!(actions(&seen).is_empty());
}

#[tokio::test]
async fn block_mode_hides_range_and_charset_and_asks_for_identity() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let rq = [("range", "bytes=0-3"), ("if-range", "\"e1\""), ("accept-charset", "utf-16"), ("accept-encoding", "gzip, br"), ("accept", "text/html;charset=utf-16, application/json;q=0.9")];
    let r = call(Mode::Block, &seen, &[], vec![data(b"ok")], &rq).await;
    let h = |n: &str| r.headers().get(format!("x-seen-{}", n)).unwrap().to_str().unwrap().to_string();
    assert_eq!((h("range"), h("if-range"), h("accept-charset"), h("accept-encoding")), ("-".into(), "-".into(), "-".into(), "identity".into()));
    assert_eq!(h("accept"), "text/html, application/json;q=0.9");
    let seen2: Seen = Arc::new(Mutex::new(Vec::new()));
    let r = call(Mode::Observe, &seen2, &[], vec![data(b"ok")], &rq).await;
    assert_eq!(r.headers().get("x-seen-range").unwrap(), "bytes=0-3", "observe mode leaves the request alone");
}

#[test]
fn a_clean_full_body_keeps_its_content_length() {
    let rt = runtime();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let o = opts(Mode::Block, Some(ResponseTripwire { markers: vec!["CANARY_7f3a9b2c4d".into()], ..Default::default() }), &seen);
    rt.spawn(async move {
        let l = tokio::net::TcpListener::from_std(l).unwrap();
        let app = XDefendLayer::new(o).tripwire().layer(axum::Router::new().fallback(|| async { "hello world" }));
        let _ = axum::serve(l, axum::ServiceExt::<axum::extract::Request>::into_make_service(app)).await;
    });
    let r = get(addr, "");
    assert_eq!((r.status, r.header("content-length"), r.body.as_slice()), (200, Some("11"), &b"hello world"[..]));
}

#[test]
fn feeds_describe_tripwire_events() {
    let ev = |action: &str, r: Option<&str>| { let mut ev = Event::new("response_tripwire", action); ev.ref_id = r.map(String::from); ev.method = "GET".into(); ev.path = "/export".into(); ev };
    assert_eq!(xdefend::feed_severity(&ev("blocked", Some("2"))), "high");
    assert_eq!(xdefend::feed_severity(&ev("observed", Some("1"))), "medium");
    assert_eq!(xdefend::feed_severity(&ev("not_scannable", None)), "info");
    assert_eq!(xdefend::describe_feed_event(&ev("blocked", Some("2"))), "Refused an outgoing response carrying 2 planted marker(s) (GET /export).");
    assert_eq!(xdefend::describe_feed_event(&ev("observed", Some("1"))), "Recorded an outgoing response carrying 1 planted marker(s) (GET /export).");
    assert_eq!(
        xdefend::describe_feed_event(&{ let mut ev = ev("not_scannable", None); ev.reason = Some("partial".into()); ev }),
        "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (GET /export)."
    );
    assert_eq!(
        xdefend::describe_feed_event(&{ let mut ev = ev("not_scannable", None); ev.reason = Some("charset".into()); ev }),
        "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (GET /export)."
    );
    assert_eq!(
        xdefend::describe_feed_event(&ev("not_scannable", None)),
        "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u{2014} check the guard's mounting (GET /export)."
    );
    let row = xdefend::to_siem_event(&ev("not_scannable", None), &Default::default()).to_json();
    assert!(row.contains("\"Severity\":\"Informational\""), "{}", row);
}

/// Records what the guard hands its console reporter (the console crate's signing and sending are tested there).
#[derive(Default)]
struct RecReporter {
    events: Mutex<Vec<(String, String, xdefend::ReportInfo)>>,
}

impl xdefend::Reporter for RecReporter {
    fn attach(&self, _sink: xdefend::Sink) -> Result<(), String> {
        Ok(())
    }
    fn event(&self, rule_id: &str, action: &str, info: xdefend::ReportInfo) {
        self.events.lock().unwrap().push((rule_id.into(), action.into(), info));
    }
    fn tick(&self) {}
    fn pull(&self) {}
    fn drain(&self, _: Duration) -> bool {
        true
    }
}

/// A planted marker in a response through a REAL axum server reaches the console reporter as rule
/// response.tripwire (blocked in block mode, observed in observe mode) with the minimal fields: the path from the raw
/// target without query or ;params, never the marker or the body.
#[test]
fn a_tripwire_hit_reaches_the_reporter_through_axum() {
    for (mode, action) in [(Mode::Block, "blocked"), (Mode::Observe, "observed")] {
        let rt = runtime();
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::new(RecReporter::default());
        let mut o = opts(
            mode,
            Some(ResponseTripwire {
                markers: vec!["CANARY_7f3a9b2c4d".into()],
                ..Default::default()
            }),
            &seen,
        );
        o.reporter = Some(rec.clone());
        let addr = serve(
            &rt,
            o,
            Spec {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                chunks: vec![b"row CANARY_7f3a9b2c4d end".to_vec()],
            },
        );
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(
            c,
            "GET /export;jsessionid=S3CR3T?token=SECRET HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: tripwire-conformance/1\r\n\r\n"
        )
        .unwrap();
        let mut buf = Vec::new();
        let _ = c.read_to_end(&mut buf);
        let head = String::from_utf8_lossy(&buf);
        assert!(!head.contains("CANARY_7f3a9b2c4d") || mode == Mode::Observe, "block mode never delivers the marker");
        for _ in 0..200 {
            if !rec.events.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let evs = rec.events.lock().unwrap().clone();
        let trip: Vec<_> = evs.iter().filter(|(r, _, _)| r == "response.tripwire").collect();
        assert_eq!(trip.len(), 1, "{:?}: one response.tripwire event, got {:?}", mode, evs);
        let (_, a, info) = trip[0];
        assert_eq!(a, action);
        assert_eq!((info.method.as_str(), info.path.as_str(), info.user_agent.as_str()), ("GET", "/export", "tripwire-conformance/1"));
    }
}
