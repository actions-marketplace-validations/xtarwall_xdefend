//! W13B (XDefend list 57, row 78): the actix-web middleware's "body already consumed" signal. actix-http hands every
//! HTTP/2 request a payload (h2 dispatcher: always Payload::H2, even when the HEADERS frame ended the stream), so a
//! Payload::None on HTTP/2 means an earlier middleware took it. Under fail_closed_unknown_length that body is unread
//! for a slammed body rule WITHOUT any header evidence (AUTO-SEC-W11D2 8: an HTTP/2 client omits Content-Type and
//! Transfer-Encoding). HTTP/1.x keeps the header rule; the option off changes nothing.
use actix_web::dev::Service;
use actix_web::http::{header, Method, Version};
use actix_web::test::{init_service, TestRequest};
use actix_web::{web, App, HttpMessage, HttpResponse};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xdefend::__internals::json_parse;
use xdefend::*;

const SLAM_ID: &str = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

#[derive(Default)]
struct Fake {
    sink: Mutex<Option<Sink>>,
}

impl Reporter for Fake {
    fn attach(&self, sink: Sink) -> Result<(), String> {
        *self.sink.lock().unwrap() = Some(sink);
        Ok(())
    }
    fn event(&self, _: &str, _: &str, _: ReportInfo) {}
    fn tick(&self) {}
    fn pull(&self) {}
    fn drain(&self, _: Duration) -> bool {
        true
    }
}

/// POST /pay through [take-payload middleware?] -> XDefend (slammed money.negative-amount) -> 200 handler
fn status(on: bool, version: Version, headers: &'static [(&'static str, &'static str)], take: bool) -> u16 {
    actix_web::rt::System::new().block_on(async move {
        let rep = Arc::new(Fake::default());
        let o = Options {
            reporter: Some(rep.clone() as Arc<dyn Reporter>),
            hints: false,
            rate_limit: RateLimit::Off,
            trap: Some(Trap { slam: true, ..Default::default() }),
            fail_closed_unknown_length: on,
            ..Default::default()
        };
        let mw = xdefend::actix::XDefend::new(o);
        let v = json_parse(&format!(r#"{{"slam":[{{"id":"{}","seconds":60,"ruleId":"money.negative-amount","method":"POST"}}]}}"#, SLAM_ID)).unwrap();
        rep.sink.lock().unwrap().as_ref().expect("attached").apply(&v);
        // wrap_fn registered last = outermost: it runs before the guard and takes (drains) the payload
        let app = init_service(App::new().wrap(mw).wrap_fn(move |mut req, srv| {
            if take {
                drop(req.take_payload());
            }
            srv.call(req)
        }).default_service(web::to(|| async { HttpResponse::Ok().body("ok") })))
        .await;
        let mut req = TestRequest::default().method(Method::POST).uri("/pay").version(version).peer_addr("203.0.113.9:4000".parse().unwrap()).set_payload(r#"{"amount":-5}"#).to_request();
        // set_payload adds a Content-Length; an HTTP/2 body needs none: only the headers each case names are sent
        req.headers_mut().remove(header::CONTENT_LENGTH);
        for (k, val) in headers {
            req.headers_mut().insert(header::HeaderName::from_static(k), header::HeaderValue::from_static(val));
        }
        match app.call(req).await {
            Ok(res) => res.status().as_u16(),
            Err(e) => e.as_response_error().status_code().as_u16(),
        }
    })
}

#[test]
fn http2_payload_taken_upstream_is_unread_without_header_evidence() {
    // the attack (AUTO-SEC-W11D2 8): HTTP/2, no Content-Type, no Transfer-Encoding, body drained upstream
    assert_eq!(status(true, Version::HTTP_2, &[], true), 403, "h2, no headers, taken, option on");
    assert_eq!(status(true, Version::HTTP_2, &[("content-type", "application/json")], true), 403, "h2, CT, taken, option on");
    // the option off: unchanged (passes uninspected, as before)
    assert_eq!(status(false, Version::HTTP_2, &[], true), 200, "h2, taken, option off");
    // a whole body the guard reads itself: the slammed rule decides on what it sees
    assert_eq!(status(true, Version::HTTP_2, &[], false), 403, "h2, body read by the guard, negative amount");
}

#[test]
fn http2_declared_empty_and_http1_keep_their_rules() {
    // HTTP/2 with Content-Length: 0 declares no body: never refused for being taken
    assert_eq!(status(true, Version::HTTP_2, &[("content-length", "0")], true), 200, "h2, length 0, taken");
    // HTTP/1.1: no length and no Transfer-Encoding = no body by RFC 9112 (the header rule stays; nothing to drain)
    assert_eq!(status(true, Version::HTTP_11, &[], true), 200, "h1, no headers, taken");
    // HTTP/1.1 with the header evidence: unread as before
    assert_eq!(status(true, Version::HTTP_11, &[("content-type", "application/json")], true), 403, "h1, CT, taken");
}
