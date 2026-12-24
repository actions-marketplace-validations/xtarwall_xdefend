//! The tower layer on a PLAIN tower service (no axum): the response body is `String` or http-body-util's `Full<Bytes>`,
//! which are `From<String>` but not `ResponseBody`. This file compiling is the API check (feature `tower` only, so
//! axum's crates are never in the build); the tests prove the guard still refuses and passes, and that a plain layer
//! built with the response tripwire set never passes a response silently (a `not_scannable` event each time).

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Empty, Full};
use std::convert::Infallible;
use std::future::{ready, Ready};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;
use xdefend::tower::{ReplayBody, XDefendLayer, XDefendService};
use xdefend::{Event, Mode, Options, RateLimit, ResponseTripwire};

const MARKER: &str = "CANARY_7f3a9b2c4d";

#[derive(Clone)]
struct StringApp;

impl<B> Service<Request<ReplayBody<B>>> for StringApp {
    type Response = Response<String>;
    type Error = Infallible;
    type Future = Ready<Result<Response<String>, Infallible>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request<ReplayBody<B>>) -> Self::Future {
        ready(Ok(Response::new(format!("hello {}", MARKER))))
    }
}

#[derive(Clone)]
struct FullApp;

impl<B> Service<Request<ReplayBody<B>>> for FullApp {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = Ready<Result<Response<Full<Bytes>>, Infallible>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request<ReplayBody<B>>) -> Self::Future {
        ready(Ok(Response::new(Full::new(Bytes::from(format!("hello {}", MARKER))))))
    }
}

type Seen = Arc<Mutex<Vec<Event>>>;

fn opts(rt: Option<ResponseTripwire>, seen: &Seen) -> Options {
    let seen = seen.clone();
    Options {
        mode: Mode::Block,
        hints: false,
        rate_limit: RateLimit::Off,
        response_tripwire: rt,
        on_error: Some(Arc::new(|_: &str| {})),
        on_event: Some(Arc::new(move |e: &Event| seen.lock().unwrap().push(e.clone()))),
        ..Default::default()
    }
}

fn req(target: &str) -> Request<Empty<Bytes>> {
    Request::builder().uri(target).header("host", "h.test").body(Empty::new()).unwrap()
}

/// the layer's service type is still nameable as before
fn guarded<S>(o: Options, app: S) -> XDefendService<S> {
    XDefendLayer::new(o).layer(app)
}

async fn body_of<Bd: http_body::Body>(r: Response<Bd>) -> Vec<u8>
where
    Bd::Error: std::fmt::Debug,
{
    r.into_body().collect().await.unwrap().to_bytes().to_vec()
}

fn trip_actions(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().iter().filter(|e| e.kind == "response_tripwire").map(|e| e.action.clone()).collect()
}

#[tokio::test]
async fn a_string_body_service_is_guarded() {
    let seen: Seen = Arc::default();
    let mut svc = guarded(opts(None, &seen), StringApp);
    let r = svc.call(req("/item?id=1%27%20OR%201=1--")).await.unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(r.headers().get("content-type").unwrap(), "text/plain");
    assert_eq!(r.into_body(), "Forbidden");
    let r = svc.call(req("/ok")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.into_body(), format!("hello {}", MARKER));
    assert!(trip_actions(&seen).is_empty());
}

#[tokio::test]
async fn a_full_bytes_body_service_is_guarded() {
    let seen: Seen = Arc::default();
    let mut svc = guarded(opts(None, &seen), FullApp);
    let r = svc.call(req("/.env")).await.unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(body_of(r).await, b"Forbidden");
    let r = svc.call(req("/ok")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(body_of(r).await, format!("hello {}", MARKER).as_bytes());
}

#[tokio::test]
async fn a_plain_layer_with_the_tripwire_set_flags_every_response_not_scannable() {
    let seen: Seen = Arc::default();
    let rt = ResponseTripwire { markers: vec![MARKER.into()], ..Default::default() };
    let mut svc = guarded(opts(Some(rt.clone()), &seen), FullApp);
    for _ in 0..2 {
        let r = svc.call(req("/export")).await.unwrap();
        // delivered (fail open): this layer cannot scan, and says so
        assert_eq!(r.status(), 200);
        assert_eq!(body_of(r).await, format!("hello {}", MARKER).as_bytes());
    }
    assert_eq!(trip_actions(&seen), vec!["not_scannable", "not_scannable"]);
    // a refused request never reached the app: no tripwire event
    let r = svc.call(req("/.env")).await.unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(trip_actions(&seen).len(), 2);

    let seen2: Seen = Arc::default();
    let mut s = guarded(opts(Some(rt), &seen2), StringApp);
    assert_eq!(s.call(req("/export")).await.unwrap().status(), 200);
    assert_eq!(trip_actions(&seen2), vec!["not_scannable"]);
}
