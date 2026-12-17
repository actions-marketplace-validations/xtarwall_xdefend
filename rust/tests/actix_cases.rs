//! conformance/http-cases.json through the actix-web middleware on a REAL actix server on 127.0.0.1.
mod common;

use actix_web::{web, App, HttpMessage, HttpRequest, HttpResponse, HttpServer};
use futures_util::StreamExt;
use std::net::SocketAddr;
use xdefend::{Mode, Options, RateLimit, Report};

async fn echo(req: HttpRequest, mut payload: web::Payload) -> HttpResponse {
    let rep = req.extensions().get::<Report>().cloned().unwrap_or_default();
    let mut b = Vec::new();
    let mut failed = false;
    while let Some(c) = payload.next().await {
        match c {
            Ok(c) => b.extend_from_slice(&c),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    HttpResponse::build(if failed { actix_web::http::StatusCode::INTERNAL_SERVER_ERROR } else { actix_web::http::StatusCode::OK })
        .insert_header(("x-rule", rep.rule.unwrap_or_default()))
        .insert_header(("x-unread", rep.unread.unwrap_or_default()))
        .insert_header(("x-len", b.len().to_string()))
        .insert_header(("x-hash", common::fnv(&b)))
        .finish()
}

fn start(o: Options) -> SocketAddr {
    let o = Options { rate_limit: RateLimit::Off, ..o };
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let mw = xdefend::actix::XDefend::new(o);
    std::thread::spawn(move || {
        actix_web::rt::System::new().block_on(async move {
            HttpServer::new(move || App::new().wrap(mw.clone()).default_service(web::to(echo))).workers(1).listen(l).unwrap().run().await.unwrap();
        });
    });
    addr
}

/// The proof for m-filename-star-valid-binary on actix: actix-web's ContentDisposition (what actix-multipart reads)
/// gives no file name for filename* alone, so the part is a field to the app, never the file the guard would skip.
#[test]
fn actix_reads_filename_star_alone_as_no_file_name() {
    let hv = actix_web::http::header::HeaderValue::from_static("form-data; name=\"f\"; filename*=UTF-8'en'a%20b.bin");
    let cd = actix_web::http::header::ContentDisposition::from_raw(&hv).unwrap();
    assert_eq!(cd.get_name(), Some("f"));
    assert_eq!(cd.get_filename(), None);
}

#[test]
fn http_cases_through_actix() {
    let block = start(Options { mode: Mode::Block, hints: false, ..Default::default() });
    let observe = start(Options { hints: false, ..Default::default() });
    let block_strict = start(Options { mode: Mode::Block, hints: false, strict_uploads: true, ..Default::default() });
    let observe_strict = start(Options { hints: false, strict_uploads: true, ..Default::default() });
    std::thread::sleep(std::time::Duration::from_millis(300));
    common::run_cases("actix", block, observe, block_strict, observe_strict);
}

fn post(addr: SocketAddr, path: &str, ct: &str, body: &[u8]) -> common::Reply {
    let h = vec![("Host".to_string(), "h.test".to_string()), ("Content-Type".to_string(), ct.to_string()), ("Content-Length".to_string(), body.len().to_string()), ("Connection".to_string(), "close".to_string())];
    common::send(addr, common::wire("POST", path, &h, body, false)).expect("a reply")
}

fn mp(cd: &str, ct: &str, data: &[u8]) -> Vec<u8> {
    let ct = if ct.is_empty() { String::new() } else { format!("Content-Type: {}\r\n", ct) };
    [format!("--XB\r\nContent-Disposition: {}\r\n{}\r\n", cd, ct).into_bytes(), data.to_vec(), b"\r\n--XB--\r\n".to_vec()].concat()
}

const MP: &str = "multipart/form-data; boundary=XB";

#[test]
fn actix_deep_json_binary_parts_and_octet_stream() {
    let block = start(Options { mode: Mode::Block, hints: false, ..Default::default() });
    let observe = start(Options { hints: false, ..Default::default() });
    std::thread::sleep(std::time::Duration::from_millis(300));
    let n = 10_000;
    let arr = [vec![b'['; n], vec![b']'; n]].concat();
    let r = post(block, "/x", "application/json", &arr);
    assert_eq!((r.status, r.header("x-len")), (200, "20000"));
    let obj = [b"{\"a\":".repeat(n), b"1".to_vec(), vec![b'}'; n]].concat();
    assert_eq!(post(block, "/x", "application/json", &obj).status, 200);
    assert_eq!(post(block, "/x", MP, &mp("form-data; name=\"f\"; filename=\"a.json\"", "application/json", &arr)).status, 200);
    // REVIEW-RUST #2: MultipartForm's Text<String> reads a part by name, whatever its file name
    let part = mp("form-data; name=\"url\"; filename=\"a.bin\"", "", b"\x01http://169.254.169.254/latest/meta-data/");
    assert_eq!(post(block, "/x", MP, &part).status, 403);
    let r = post(observe, "/x", MP, &part);
    assert_eq!((r.status, r.header("x-rule")), (200, "ssrf.metadata-host"));
    let attack = b"\x01http://169.254.169.254/latest/meta-data/";
    assert_eq!(post(block, "/x", "application/octet-stream", attack).status, 403);
    let r = post(observe, "/x", "application/octet-stream", attack);
    assert_eq!((r.status, r.header("x-rule"), r.header("x-len")), (200, "ssrf.metadata-host", "41"));
    let r = post(block, "/x", "application/json", br#"{"a":"hello"}"#);
    assert_eq!((r.status, r.header("x-len")), (200, "13"), "the server is still up");
}

/// REVIEW-RUST #4: an HTTP/2 body carries no Content-Length and no Transfer-Encoding; whether there is a body comes
/// from the payload. The request below is that shape (a payload, neither header) through the real middleware.
#[test]
fn actix_reads_a_body_that_has_no_length_headers() {
    actix_web::rt::System::new().block_on(async {
        let mw = xdefend::actix::XDefend::new(Options { mode: Mode::Block, hints: false, rate_limit: RateLimit::Off, ..Default::default() });
        let app = actix_web::test::init_service(App::new().wrap(mw).default_service(web::to(echo))).await;
        let shaped = |body: &'static [u8]| {
            let mut r = actix_web::test::TestRequest::post().uri("/json").insert_header(("content-type", "application/json")).set_payload(body).to_request();
            let _removed = r.headers_mut().remove(actix_web::http::header::CONTENT_LENGTH);
            r
        };
        let res = actix_web::test::call_service(&app, shaped(br#"{"a":"hello"}"#)).await;
        assert_eq!(res.status().as_u16(), 200);
        assert_eq!(res.headers().get("x-len").and_then(|v| v.to_str().ok()), Some("13"), "the app gets the body");
        let res = actix_web::test::call_service(&app, shaped(br#"{"a":"http://169.254.169.254/latest/meta-data/"}"#)).await;
        assert_eq!(res.status().as_u16(), 403, "and the guard inspects it");
    });
}
