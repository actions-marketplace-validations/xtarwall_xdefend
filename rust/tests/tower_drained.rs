//! W13B (XDefend list 57, row 78): the tower adapter's "body already consumed" signal. A body that ended before the
//! guard read it, with a size hint that does not prove 0 bytes (a drained hyper HTTP/2 Incoming passed on: hyper gives
//! an empty request an exact hint of 0), is unread under fail_closed_unknown_length for a slammed body rule WITHOUT any
//! header evidence (AUTO-SEC-W11D2 8). A body that proves 0 keeps the header rule; the option off changes nothing.
use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body, Frame, SizeHint};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tower_layer::Layer;
use tower_service::Service;
use xdefend::__internals::json_parse;
use xdefend::tower::{ReplayBody, XDefendLayer};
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

/// An ended body: `exact` = its hint proves 0 bytes (hyper's empty Incoming); else unknown (a drained HTTP/2 Incoming)
struct Ended {
    exact: bool,
}

impl Body for Ended {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(None)
    }
    fn is_end_stream(&self) -> bool {
        true
    }
    fn size_hint(&self) -> SizeHint {
        if self.exact {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}

#[derive(Clone)]
struct Ok200;

impl<B: Send + 'static> Service<Request<ReplayBody<B>>> for Ok200 {
    type Response = Response<String>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<String>, Infallible>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request<ReplayBody<B>>) -> Self::Future {
        Box::pin(async { Ok(Response::new("ok".to_string())) })
    }
}

async fn status(on: bool, exact: bool, headers: &[(&str, &str)]) -> u16 {
    let rep = Arc::new(Fake::default());
    let o = Options {
        reporter: Some(rep.clone() as Arc<dyn Reporter>),
        hints: false,
        rate_limit: RateLimit::Off,
        trap: Some(Trap { slam: true, ..Default::default() }),
        fail_closed_unknown_length: on,
        ..Default::default()
    };
    let mut svc = XDefendLayer::new(o).layer(Ok200);
    let v = json_parse(&format!(r#"{{"slam":[{{"id":"{}","seconds":60,"ruleId":"money.negative-amount","method":"POST"}}]}}"#, SLAM_ID)).unwrap();
    rep.sink.lock().unwrap().as_ref().expect("attached").apply(&v);
    let mut b = Request::builder().method("POST").uri("/pay").version(http::Version::HTTP_2).header("x-forwarded-for", "203.0.113.9");
    for (k, val) in headers {
        b = b.header(*k, *val);
    }
    let mut req = b.body(Ended { exact }).unwrap();
    req.extensions_mut().insert(std::net::SocketAddr::from(([203, 0, 113, 9], 4000)));
    svc.call(req).await.unwrap().status().as_u16()
}

#[tokio::test]
async fn ended_body_without_a_zero_proof_is_unread() {
    // the attack (AUTO-SEC-W11D2 8): HTTP/2, no Content-Type, no Transfer-Encoding, a drained Incoming passed on
    assert_eq!(status(true, false, &[]).await, 403, "unknown hint, no headers, option on");
    assert_eq!(status(false, false, &[]).await, 200, "unknown hint, option off: unchanged");
    // Content-Length: 0 declares no body
    assert_eq!(status(true, false, &[("content-length", "0")]).await, 200, "unknown hint, length 0");
}

#[tokio::test]
async fn ended_body_with_a_zero_proof_keeps_the_header_rule() {
    // hyper's empty request (exact hint 0) with no body evidence: never refused
    assert_eq!(status(true, true, &[]).await, 200, "exact 0, no headers");
    // the header rule still applies to a body that proves 0 (a layer may hand on an empty body after reading it)
    assert_eq!(status(true, true, &[("content-type", "application/json")]).await, 403, "exact 0, CT, no length");
    assert_eq!(status(true, true, &[("content-length", "40")]).await, 403, "exact 0, length 40");
}
