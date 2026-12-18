//! The tower Layer around a real axum server: bodies replayed to axum's extractors (Form, Json, Multipart), form
//! duplicates, multipart filename*, observe vs block, fail open on an internal error.
mod common;

use axum::extract::{Form, Json, Multipart, Request};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use std::net::SocketAddr;
use tower_layer::Layer;
use xdefend::tower::XDefendLayer;
use xdefend::{Mode, Options, RateLimit, Report};

fn tag(rep: Option<axum::Extension<Report>>, mut r: Response) -> Response {
    let rep = rep.map(|x| x.0).unwrap_or_default();
    r.headers_mut().insert("x-rule", rep.rule.unwrap_or_default().parse().unwrap());
    r
}

async fn form(rep: Option<axum::Extension<Report>>, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    let text = pairs.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join("&");
    tag(rep, text.into_response())
}

#[derive(serde::Deserialize)]
struct J {
    a: String,
}

async fn json(rep: Option<axum::Extension<Report>>, Json(j): Json<J>) -> Response {
    tag(rep, j.a.into_response())
}

async fn multipart(rep: Option<axum::Extension<Report>>, mut m: Multipart) -> Response {
    let mut out = Vec::new();
    while let Ok(Some(f)) = m.next_field().await {
        let name = f.name().unwrap_or("").to_string();
        let file = f.file_name().is_some();
        let n = f.bytes().await.map(|b| b.len()).unwrap_or(0);
        out.push(format!("{}:{}:{}", name, if file { "file" } else { "field" }, n));
    }
    tag(rep, out.join(",").into_response())
}

async fn len(body: axum::body::Bytes) -> String {
    body.len().to_string()
}

async fn text(rep: Option<axum::Extension<Report>>, body: String) -> Response {
    tag(rep, body.into_response())
}

/// An idiomatic handler: the part named "url" read with field.text(), whatever its file name says.
async fn url_field(rep: Option<axum::Extension<Report>>, mut m: Multipart) -> Response {
    let mut url = String::new();
    while let Ok(Some(f)) = m.next_field().await {
        if f.name() == Some("url") {
            url = f.text().await.unwrap_or_default();
        }
    }
    tag(rep, url.into_response())
}

fn start(o: Options) -> SocketAddr {
    let o = Options { rate_limit: RateLimit::Off, ..o };
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        // 1 MiB worker stacks (half the default): a recursive drop of a 10,000-deep document would not fit
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_stack_size(1 << 20).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let router = axum::Router::new()
                .route("/form", post(form))
                .route("/json", post(json))
                .route("/mp", post(multipart))
                .route("/len", post(len))
                .route("/text", post(text))
                .route("/url", post(url_field))
                .layer(axum::extract::DefaultBodyLimit::disable());
            let app = XDefendLayer::new(o).layer(router);
            axum::serve(l, axum::ServiceExt::<Request>::into_make_service(app)).await.unwrap();
        });
    });
    addr
}

fn post_raw(addr: SocketAddr, path: &str, ct: &str, body: &[u8]) -> common::Reply {
    let h = vec![("Host".to_string(), "h.test".to_string()), ("Content-Type".to_string(), ct.to_string()), ("Content-Length".to_string(), body.len().to_string()), ("Connection".to_string(), "close".to_string())];
    common::send(addr, common::wire("POST", path, &h, body, false)).expect("a reply")
}

fn servers() -> (SocketAddr, SocketAddr) {
    (start(Options { mode: Mode::Block, hints: false, ..Default::default() }), start(Options { hints: false, ..Default::default() }))
}

const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn form_duplicates_and_replay_to_the_form_extractor() {
    let (block, observe) = servers();
    // the last value of a repeated key is negative: the guard reads the first-value and last-value views too
    let r = post_raw(block, "/form", FORM, b"amount=10&amount=-5");
    assert_eq!(r.status, 403);
    let r = post_raw(observe, "/form", FORM, b"amount=10&amount=-5");
    assert_eq!(r.status, 200);
    assert_eq!(r.header("x-rule"), "money.negative-amount");
    assert_eq!(String::from_utf8_lossy(&r.body), "amount=10&amount=-5", "Form read every pair the guard read");
    let r = post_raw(block, "/form", FORM, b"q=hello+world&n=2");
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).to_string()), (200, "q=hello world&n=2".to_string()));
}

#[test]
fn json_body_observe_vs_block_and_replay_to_the_json_extractor() {
    let (block, observe) = servers();
    let attack = br#"{"a":"http://169.254.169.254/latest/meta-data/"}"#;
    let r = post_raw(block, "/json", "application/json", attack);
    assert_eq!(r.status, 403, "block mode answers 403");
    let r = post_raw(observe, "/json", "application/json", attack);
    assert_eq!(r.status, 200, "observe mode lets it through");
    assert_eq!(r.header("x-rule"), "ssrf.metadata-host");
    assert_eq!(String::from_utf8_lossy(&r.body), "http://169.254.169.254/latest/meta-data/", "Json read the bytes the guard read");
    let r = post_raw(block, "/json", "application/json", br#"{"a":"hello"}"#);
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).to_string()), (200, "hello".to_string()));
}

fn mp(parts: &[(&str, &str, &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    for (cd, ct, data) in parts {
        b.extend_from_slice(b"--XB\r\nContent-Disposition: ");
        b.extend_from_slice(cd.as_bytes());
        b.extend_from_slice(b"\r\n");
        if !ct.is_empty() {
            b.extend_from_slice(format!("Content-Type: {}\r\n", ct).as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(data);
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(b"--XB--\r\n");
    b
}

const MP: &str = "multipart/form-data; boundary=XB";

#[test]
fn multipart_filename_star_alone_is_a_field_to_multer() {
    let (block, observe) = servers();
    // REVIEW-JVM #1 on axum: the guard's RFC 2231 reading says "file" (binary, skipped), multer says "field"
    let body = mp(&[("form-data; name=\"q\"; filename*=UTF-8''a.bin", "application/octet-stream", b"http://169.254.169.254/latest/meta-data/\x01")]);
    let r = post_raw(observe, "/mp", MP, &body);
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).starts_with("q:field:"), "multer reads filename* alone as a field: {:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.header("x-rule"), "body.uninspectable", "the readers disagree: uninspectable");
    assert_eq!(post_raw(block, "/mp", MP, &body).status, 403, "fail closed in block mode");
    // the clean binary upload of http-cases m-filename-star-valid-binary is refused the same way on axum
    let body = mp(&[("form-data; name=\"f\"; filename*=UTF-8''a%20b.bin", "application/octet-stream", b"\x00\x01\x02binary")]);
    assert_eq!(post_raw(block, "/mp", MP, &body).status, 403);
}

#[test]
fn multipart_replay_to_the_multipart_extractor_spooled_to_disk() {
    let (block, _) = servers();
    let big: Vec<u8> = (0..1_500_000u32).map(|i| if i % 97 == 0 { 0 } else { (i % 251) as u8 }).collect();
    let body = mp(&[("form-data; name=\"note\"", "", b"hello"), ("form-data; name=\"f\"; filename=\"a.bin\"", "application/octet-stream", &big)]);
    let r = post_raw(block, "/mp", MP, &body);
    assert_eq!(r.status, 200);
    assert_eq!(String::from_utf8_lossy(&r.body), format!("note:field:5,f:file:{}", big.len()), "the app read every byte, from the spool");
    let attack = mp(&[("form-data; name=\"note\"", "", b"http://169.254.169.254/latest/meta-data/")]);
    assert_eq!(post_raw(block, "/mp", MP, &attack).status, 403);
}

#[test]
fn fails_open_on_an_internal_error() {
    let addr = start(Options { mode: Mode::Block, hints: false, fault_injection: true, ..Default::default() });
    let r = post_raw(addr, "/json", "application/json", br#"{"a":"http://169.254.169.254/latest/meta-data/"}"#);
    assert_eq!(r.status, 200, "a panic inside the guard lets the request through");
    assert_eq!(String::from_utf8_lossy(&r.body), "http://169.254.169.254/latest/meta-data/", "and the app still gets the body");
}

#[test]
fn deep_json_never_takes_the_server_down() {
    let (block, _) = servers();
    let n = 10_000;
    let arr = [vec![b'['; n], vec![b']'; n]].concat();
    let r = post_raw(block, "/len", "application/json", &arr);
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).to_string()), (200, (2 * n).to_string()));
    let obj = [b"{\"a\":".repeat(n), b"1".to_vec(), vec![b'}'; n]].concat();
    assert_eq!(post_raw(block, "/len", "application/json", &obj).status, 200);
    let body = mp(&[("form-data; name=\"f\"; filename=\"a.json\"", "application/json", &arr)]);
    assert_eq!(post_raw(block, "/len", MP, &body).status, 200);
    let r = post_raw(block, "/json", "application/json", br#"{"a":"still here"}"#);
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).to_string()), (200, "still here".to_string()), "the server is still up");
}

#[test]
fn a_binary_file_part_read_by_name_with_field_text_is_inspected() {
    let (block, observe) = servers();
    // REVIEW-RUST #2: a file part the sniff calls binary, read by NAME with field.text()
    let body = mp(&[("form-data; name=\"url\"; filename=\"a.bin\"", "", b"\x01http://169.254.169.254/latest/meta-data/")]);
    let r = post_raw(observe, "/url", MP, &body);
    assert_eq!(r.status, 200);
    assert_eq!(String::from_utf8_lossy(&r.body), "\u{1}http://169.254.169.254/latest/meta-data/", "field.text() reads the part");
    assert_eq!(r.header("x-rule"), "ssrf.metadata-host");
    assert_eq!(post_raw(block, "/url", MP, &body).status, 403);
    // the same under a binary type, behind a NUL and a space
    let body = mp(&[("form-data; name=\"url\"; filename=\"a.bin\"", "application/octet-stream", b"\x00\x01 http://169.254.169.254/latest/meta-data/")]);
    assert_eq!(post_raw(block, "/url", MP, &body).status, 403);
    // a real binary upload still goes through
    let png: Vec<u8> = (0..300_000u32).map(|i| (i % 256) as u8).collect();
    let body = mp(&[("form-data; name=\"f\"; filename=\"a.png\"", "image/png", &png)]);
    assert_eq!(post_raw(block, "/len", MP, &body).status, 200);
}

#[test]
fn an_octet_stream_body_read_by_a_string_extractor_is_inspected() {
    let (block, observe) = servers();
    let attack = b"\x01http://169.254.169.254/latest/meta-data/";
    let r = post_raw(observe, "/text", "application/octet-stream", attack);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, attack.to_vec(), "String read the bytes the guard read");
    assert_eq!(r.header("x-rule"), "ssrf.metadata-host");
    assert_eq!(post_raw(block, "/text", "application/octet-stream", attack).status, 403);
    // a real binary body (invalid UTF-8, which a String extractor rejects) is exempt and reaches the handler
    let png: Vec<u8> = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a].into_iter().chain((0..5000u32).map(|i| (i % 256) as u8)).collect();
    let r = post_raw(block, "/len", "application/octet-stream", &png);
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).to_string()), (200, png.len().to_string()));
}

// ---- the feeds sink and the identity deny-list through the tower layer (called directly, no socket) -----------------

type Seen = std::sync::Arc<std::sync::Mutex<Vec<xdefend::Event>>>;

fn feed_layer(mode: Mode, strict: bool, deny: Vec<String>) -> (XDefendLayer, Seen) {
    use std::sync::Arc;
    let seen: Seen = Arc::default();
    let s2 = seen.clone();
    let decoys = xdefend::DecoyGuard::new(xdefend::DecoyOptions { routes: vec![xdefend::DecoyRoute { decoy_id: "d1".into(), path: "/admin-old".into() }], ..Default::default() });
    let l = XDefendLayer::new(Options {
        mode,
        hints: false,
        strict_uploads: strict,
        decoys: Some(Arc::new(decoys)),
        deny_list: deny,
        identity_of: Some(Arc::new(|i: &xdefend::Info| {
            // every value of the repeated header, empty values skipped, each hashed
            Ok(i.header_values("x-api-key").into_iter().filter(|v| !v.is_empty()).filter_map(|v| xdefend::hash_identity("k", v).ok()).collect())
        })),
        on_event: Some(Arc::new(move |e: &xdefend::Event| s2.lock().unwrap().push(e.clone()))),
        ..Default::default()
    })
    .ip_of(|_| Some("203.0.113.9".into()));
    (l, seen)
}

async fn call(l: &XDefendLayer, req: http::Request<axum::body::Body>) -> u16 {
    let app = axum::Router::new().fallback(|| async { "ok" });
    let mut svc = l.layer(app);
    std::future::poll_fn(|cx| <_ as tower_service::Service<http::Request<axum::body::Body>>>::poll_ready(&mut svc, cx)).await.unwrap();
    tower_service::Service::call(&mut svc, req).await.unwrap().status().as_u16()
}

fn opaque_upload(path: &str) -> http::Request<axum::body::Body> {
    let mut body = b"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
    body.extend_from_slice(&[0u8, 1, 2, 0xff, 0xfe, 0x80, 0x81, 0, 0, 7]);
    body.extend_from_slice(b"\r\n--XB--\r\n");
    http::Request::post(path).header("content-type", MP).body(axum::body::Body::from(body)).unwrap()
}

#[tokio::test]
async fn a_duplicated_api_key_header_cannot_hide_a_denied_token() {
    let (l, seen) = feed_layer(Mode::Block, false, vec![xdefend::hash_identity("k", "revoked").unwrap()]);
    let mut req = http::Request::get("/home").body(axum::body::Body::empty()).unwrap();
    req.headers_mut().append("x-api-key", http::HeaderValue::from_static("good"));
    req.headers_mut().append("x-api-key", http::HeaderValue::from_static(""));
    req.headers_mut().append("x-api-key", http::HeaderValue::from_static("revoked"));
    assert_eq!(call(&l, req).await, 403, "the third value is denied");
    let mut ok = http::Request::get("/home").body(axum::body::Body::empty()).unwrap();
    ok.headers_mut().append("x-api-key", http::HeaderValue::from_static("good"));
    assert_eq!(call(&l, ok).await, 200);
    let kinds: Vec<String> = seen.lock().unwrap().iter().map(|e| e.kind.clone()).collect();
    assert_eq!(kinds, vec!["identity_denied".to_string()]);
}

#[tokio::test]
async fn one_request_one_event_and_only_body_unscanned_among_body_rules() {
    // strict unscanned alone: exactly one body.unscanned event
    let (l, seen) = feed_layer(Mode::Block, true, Vec::new());
    assert_eq!(call(&l, opaque_upload("/up")).await, 403);
    let got: Vec<(String, Option<String>)> = seen.lock().unwrap().iter().map(|e| (e.kind.clone(), e.rule_id.clone())).collect();
    assert_eq!(got, vec![("rule_match".to_string(), Some("body.unscanned".to_string()))]);
    // a decoy touched with an unscanned upload: exactly one decoy_hit, no phantom body.unscanned
    seen.lock().unwrap().clear();
    assert_eq!(call(&l, opaque_upload("/admin-old")).await, 404);
    let got: Vec<(String, Option<String>)> = seen.lock().unwrap().iter().map(|e| (e.kind.clone(), e.ref_id.clone())).collect();
    assert_eq!(got, vec![("decoy_hit".to_string(), Some("d1".to_string()))]);
    // the source is now blocked: the early 403 emits nothing, even with an unscanned upload
    seen.lock().unwrap().clear();
    assert_eq!(call(&l, opaque_upload("/up")).await, 403);
    assert!(seen.lock().unwrap().is_empty(), "blocked source: no event");
    // an uninspectable body (two Content-Type values): body.uninspectable answers, never reaches on_event
    let (l, seen) = feed_layer(Mode::Block, false, Vec::new());
    let mut req = http::Request::post("/form").body(axum::body::Body::from("a=1")).unwrap();
    req.headers_mut().append("content-type", http::HeaderValue::from_static(FORM));
    req.headers_mut().append("content-type", http::HeaderValue::from_static("application/json"));
    assert_eq!(call(&l, req).await, 403);
    assert!(seen.lock().unwrap().is_empty(), "body.uninspectable is not an event");
    // observe mode: the unscanned upload passes and is recorded once
    let (l, seen) = feed_layer(Mode::Observe, true, Vec::new());
    assert_eq!(call(&l, opaque_upload("/up")).await, 200);
    let got: Vec<(String, String)> = seen.lock().unwrap().iter().map(|e| (e.rule_id.clone().unwrap_or_default(), e.action.clone())).collect();
    assert_eq!(got, vec![("body.unscanned".to_string(), "observed".to_string())]);
}

#[tokio::test]
async fn raw_header_bytes_reach_the_event_as_valid_utf8() {
    let (l, seen) = feed_layer(Mode::Observe, false, Vec::new());
    let mut req = http::Request::get("/.env").body(axum::body::Body::empty()).unwrap();
    req.headers_mut().insert("user-agent", http::HeaderValue::from_bytes(b"ua\xff\xfe").unwrap());
    assert_eq!(call(&l, req).await, 200);
    let evs = seen.lock().unwrap().clone();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].user_agent.as_deref(), Some("ua\u{ff}\u{fe}"));
    for out in [xdefend::to_ocsf(&evs[0], &Default::default()), xdefend::to_ecs(&evs[0], &Default::default()), xdefend::to_siem_event(&evs[0], &Default::default())] {
        assert!(xdefend::__internals::json_parse(&out.to_json()).is_some());
    }
}
