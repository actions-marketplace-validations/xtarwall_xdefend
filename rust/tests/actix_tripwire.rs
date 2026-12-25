//! The RESPONSE TRIPWIRE through the actix-web middleware (XD021): positive (a marker is refused), the quiet twin (a
//! clean body passes with no event), over-budget (a marker past max_scan is delivered, never held), streaming bodies,
//! observe mode, an event stream, and the never-silent not_scannable reasons.
use actix_web::body::{to_bytes, BodySize, MessageBody};
use actix_web::{test, web, App, HttpRequest, HttpResponse};
use bytes::Bytes;
use futures_util::stream;
use std::sync::{Arc, Mutex};
use xdefend::{Event, Mode, Options, RateLimit, ResponseTripwire};

const MARK: &str = "CANARY_7f3a9b2c4d";

type Seen = Arc<Mutex<Vec<Event>>>;

fn opts(mode: Mode, max_scan: Option<f64>, seen: &Seen) -> Options {
    let seen = seen.clone();
    Options {
        mode,
        hints: false,
        rate_limit: RateLimit::Off,
        response_tripwire: Some(ResponseTripwire { markers: vec![MARK.into()], max_scan, ..Default::default() }),
        on_event: Some(Arc::new(move |e: &Event| seen.lock().unwrap().push(e.clone()))),
        ..Default::default()
    }
}

fn summary(seen: &Seen) -> String {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "response_tripwire")
        .map(|e| match &e.reason {
            Some(r) => format!("{}:{}", e.action, r),
            None => format!("{}/{}", e.action, e.ref_id.clone().unwrap_or_default()),
        })
        .collect::<Vec<_>>()
        .join(",")
}

async fn app(req: HttpRequest) -> HttpResponse {
    let q = req.query_string().to_string();
    let ae = req.headers().get("accept-encoding").map(|v| v.to_str().unwrap_or("").to_string()).unwrap_or_default();
    let range = req.headers().contains_key("range");
    match req.path() {
        "/hit" => HttpResponse::Ok().content_type("text/plain").body(format!("dump: {} end", MARK)),
        "/clean" => HttpResponse::Ok().content_type("text/plain").body("all quiet here"),
        "/stream-hit" => {
            let parts: Vec<Result<Bytes, actix_web::Error>> = vec![Ok(Bytes::from_static(b"row 1, ")), Ok(Bytes::from("CANARY_7f3a")), Ok(Bytes::from("9b2c4d, row 3"))];
            HttpResponse::Ok().content_type("text/plain").streaming(stream::iter(parts))
        }
        "/stream-clean" => {
            let parts: Vec<Result<Bytes, actix_web::Error>> = vec![Ok(Bytes::from_static(b"row 1, ")), Ok(Bytes::from_static(b"row 2"))];
            HttpResponse::Ok().content_type("text/plain").streaming(stream::iter(parts))
        }
        "/long" => {
            // 300 clean bytes, then the marker: past a 256-byte budget
            let parts: Vec<Result<Bytes, actix_web::Error>> = vec![Ok(Bytes::from(vec![b'a'; 300])), Ok(Bytes::from(MARK))];
            HttpResponse::Ok().content_type("text/plain").streaming(stream::iter(parts))
        }
        "/sse" => HttpResponse::Ok().content_type("text/event-stream").body(format!("data: {}\n\n", MARK)),
        "/gzip" => HttpResponse::Ok().content_type("text/plain").insert_header(("content-encoding", "gzip")).body(vec![0x1f, 0x8b, 0, 0]),
        "/sjis" => HttpResponse::Ok().content_type("text/plain; charset=shift_jis").body("plain"),
        "/partial" => HttpResponse::PartialContent().content_type("text/plain").insert_header(("content-range", "bytes 0-4/10")).body("hello"),
        "/offload" => HttpResponse::Ok().insert_header(("x-accel-redirect", "/protected/f")).finish(),
        "/empty" => HttpResponse::NoContent().finish(),
        _ => HttpResponse::Ok().insert_header(("x-ae", ae)).insert_header(("x-range", range.to_string())).body(q),
    }
}

async fn call(o: Options, path: &str, headers: &[(&str, &str)]) -> (u16, Vec<(String, String)>, Bytes) {
    let svc = test::init_service(App::new().wrap(xdefend::actix::XDefend::new(o)).default_service(web::to(app))).await;
    let mut r = test::TestRequest::get().uri(path);
    for (k, v) in headers {
        r = r.insert_header((*k, *v));
    }
    let res = test::call_service(&svc, r.to_request()).await;
    let status = res.status().as_u16();
    let hs = res.headers().iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = to_bytes(res.into_body()).await.unwrap_or_default();
    (status, hs, body)
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    actix_web::rt::System::new().block_on(f)
}

#[test]
fn actix_tripwire_block_positive_quiet_and_over_budget() {
    run(async {
        let seen: Seen = Default::default();
        let (st, hs, body) = call(opts(Mode::Block, None, &seen), "/hit", &[]).await;
        assert_eq!(st, 403);
        assert_eq!(&body[..], b"Forbidden");
        assert!(hs.iter().any(|(k, v)| k == "content-type" && v.starts_with("text/plain")));
        assert_eq!(summary(&seen), "blocked/1");

        let seen: Seen = Default::default();
        let (st, _, body) = call(opts(Mode::Block, None, &seen), "/clean", &[]).await;
        assert_eq!((st, &body[..]), (200, &b"all quiet here"[..]));
        assert_eq!(summary(&seen), "");

        // a streaming body with the marker split across chunks is held and refused
        let seen: Seen = Default::default();
        let (st, _, body) = call(opts(Mode::Block, None, &seen), "/stream-hit", &[]).await;
        assert_eq!((st, &body[..]), (403, &b"Forbidden"[..]));
        assert_eq!(summary(&seen), "blocked/1");

        let seen: Seen = Default::default();
        let (st, _, body) = call(opts(Mode::Block, None, &seen), "/stream-clean", &[]).await;
        assert_eq!((st, &body[..]), (200, &b"row 1, row 2"[..]));
        assert_eq!(summary(&seen), "");

        // over budget: only the first max_scan bytes are judged; the rest streams through, never held
        let seen: Seen = Default::default();
        let (st, _, body) = call(opts(Mode::Block, Some(256.0), &seen), "/long", &[]).await;
        assert_eq!(st, 200);
        assert_eq!(body.len(), 300 + MARK.len());
        assert_eq!(summary(&seen), "");
    });
}

#[test]
fn actix_tripwire_observe_and_event_stream_record_a_delivered_marker() {
    run(async {
        let seen: Seen = Default::default();
        let (st, _, body) = call(opts(Mode::Observe, None, &seen), "/stream-hit", &[]).await;
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains(MARK));
        assert_eq!(summary(&seen), "observed/1");

        let seen: Seen = Default::default();
        let (st, _, body) = call(opts(Mode::Block, None, &seen), "/sse", &[]).await;
        assert_eq!(st, 200, "a block-mode event stream goes live");
        assert!(String::from_utf8_lossy(&body).contains(MARK));
        assert_eq!(summary(&seen), "observed/1");

        let seen: Seen = Default::default();
        let (st, _, _) = call(opts(Mode::Observe, None, &seen), "/clean", &[]).await;
        assert_eq!(st, 200);
        assert_eq!(summary(&seen), "");
    });
}

#[test]
fn actix_tripwire_is_never_silent() {
    run(async {
        for (path, want) in [("/gzip", "not_scannable:encoding"), ("/sjis", "not_scannable:charset"), ("/partial", "not_scannable:partial"), ("/offload", "not_scannable:offload")] {
            for mode in [Mode::Block, Mode::Observe] {
                let seen: Seen = Default::default();
                let (st, _, _) = call(opts(mode, None, &seen), path, &[]).await;
                assert!(st == 200 || st == 206, "{} {:?}: {}", path, mode, st);
                assert_eq!(summary(&seen), want, "{} {:?}", path, mode);
            }
        }
        // no body: nothing can leave, no event
        let seen: Seen = Default::default();
        let (st, _, _) = call(opts(Mode::Block, None, &seen), "/empty", &[]).await;
        assert_eq!(st, 204);
        assert_eq!(summary(&seen), "");
    });
}

#[test]
fn actix_tripwire_block_mode_hides_range_and_asks_for_identity() {
    run(async {
        let seen: Seen = Default::default();
        let (_, hs, _) = call(opts(Mode::Block, None, &seen), "/echo", &[("range", "bytes=0-1"), ("accept-encoding", "gzip")]).await;
        let h = |n: &str| hs.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
        assert_eq!(h("x-ae"), "identity");
        assert_eq!(h("x-range"), "false");
        let (_, hs, _) = call(opts(Mode::Observe, None, &seen), "/echo", &[("range", "bytes=0-1"), ("accept-encoding", "gzip")]).await;
        let h = |n: &str| hs.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
        assert_eq!(h("x-ae"), "gzip", "observe mode never changes the request");
        assert_eq!(h("x-range"), "true");
    });
}

#[test]
fn actix_tripwire_keeps_a_sized_body_sized() {
    // the released body keeps its Content-Length (BodySize::Sized), so a clean response is not switched to chunked
    run(async {
        let seen: Seen = Default::default();
        let svc = test::init_service(App::new().wrap(xdefend::actix::XDefend::new(opts(Mode::Block, None, &seen))).default_service(web::to(app))).await;
        let res = test::call_service(&svc, test::TestRequest::get().uri("/clean").to_request()).await;
        assert_eq!(res.response().body().size(), BodySize::Sized(14));
    });
}

/// XD021B item 3: an inner service that returns Err (a middleware's ErrorInternalServerError) is rendered by actix from
/// e.error_response() AFTER this middleware: the tripwire scans that rendering too. Clean: the original error, unchanged.
#[test]
fn actix_tripwire_scans_an_inner_service_error() {
    use actix_web::dev::Service;
    use actix_web::error::ErrorInternalServerError;
    async fn call_err(o: Options, what: &'static str) -> (u16, Bytes) {
        let svc = test::init_service(
            App::new()
                .wrap_fn(move |_req, _srv| async move { Err::<actix_web::dev::ServiceResponse, _>(ErrorInternalServerError(what)) })
                .wrap(xdefend::actix::XDefend::new(o))
                .default_service(web::to(app)),
        )
        .await;
        // as actix's dispatcher does: an Err becomes e.error_response()
        let res = match svc.call(test::TestRequest::get().uri("/x").to_request()).await {
            Ok(res) => res.into_parts().1.map_into_boxed_body(),
            Err(e) => e.error_response(),
        };
        let st = res.status().as_u16();
        (st, to_bytes(res.into_body()).await.unwrap_or_default())
    }
    run(async {
        let seen: Seen = Default::default();
        let (st, body) = call_err(opts(Mode::Block, None, &seen), "dump: CANARY_7f3a9b2c4d end").await;
        assert_eq!((st, &body[..]), (403, &b"Forbidden"[..]));
        assert_eq!(summary(&seen), "blocked/1");

        let seen: Seen = Default::default();
        let (st, body) = call_err(opts(Mode::Block, None, &seen), "database unavailable").await;
        assert_eq!((st, &body[..]), (500, &b"database unavailable"[..]), "a clean error is the original one");
        assert_eq!(summary(&seen), "");

        let seen: Seen = Default::default();
        let (st, body) = call_err(opts(Mode::Observe, None, &seen), "dump: CANARY_7f3a9b2c4d end").await;
        assert_eq!(st, 500);
        assert!(String::from_utf8_lossy(&body).contains(MARK));
        assert_eq!(summary(&seen), "observed/1");
    });
}

/// item 3, a single-use error: InternalError::from_response hands its response out once (a bare 500 after), so the
/// scanned rendering is what is answered, clean or refused
#[test]
fn actix_tripwire_scans_a_single_use_error_response() {
    use actix_web::dev::Service;
    use actix_web::error::InternalError;
    async fn call_err(o: Options, body: &'static str) -> (u16, Bytes) {
        let svc = test::init_service(
            App::new()
                .wrap_fn(move |_req, _srv| async move { Err::<actix_web::dev::ServiceResponse, actix_web::Error>(InternalError::from_response("bad input", HttpResponse::BadRequest().content_type("text/plain").body(body)).into()) })
                .wrap(xdefend::actix::XDefend::new(o))
                .default_service(web::to(app)),
        )
        .await;
        let res = match svc.call(test::TestRequest::get().uri("/x").to_request()).await {
            Ok(res) => res.into_parts().1.map_into_boxed_body(),
            Err(e) => e.error_response(),
        };
        let st = res.status().as_u16();
        (st, to_bytes(res.into_body()).await.unwrap_or_default())
    }
    run(async {
        let seen: Seen = Default::default();
        let (st, body) = call_err(opts(Mode::Block, None, &seen), "rejected: CANARY_7f3a9b2c4d").await;
        assert_eq!((st, &body[..]), (403, &b"Forbidden"[..]));
        assert_eq!(summary(&seen), "blocked/1");

        let seen: Seen = Default::default();
        let (st, body) = call_err(opts(Mode::Block, None, &seen), "rejected: field missing").await;
        assert_eq!((st, &body[..]), (400, &b"rejected: field missing"[..]), "the clean rendering is answered whole");
        assert_eq!(summary(&seen), "");
    });
}

/// XD021C item 8: an error whose rendering changes per call (a counter in the body; only the later renderings carry the
/// marker, each the same status and size, so a "render twice and compare" heuristic calls it replayable). The middleware
/// renders it ONCE, scans that rendering and delivers exactly it: delivered bytes == scanned bytes.
#[test]
fn actix_tripwire_delivers_the_error_rendering_it_scanned() {
    use actix_web::dev::Service;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Debug)]
    struct Shifty(Arc<AtomicUsize>, usize);
    impl std::fmt::Display for Shifty {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("shifty")
        }
    }
    impl actix_web::ResponseError for Shifty {
        fn error_response(&self) -> HttpResponse {
            let k = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            // the marker from render `self.1` on (renders before it the same status and size, clean)
            let tail = if k >= self.1 { MARK.to_string() } else { "x".repeat(MARK.len()) };
            HttpResponse::InternalServerError().content_type("text/plain").body(format!("page {}: {}", k, tail))
        }
    }
    async fn call_err(o: Options, renders: Arc<AtomicUsize>, marked_from: usize) -> (u16, Bytes) {
        let svc = test::init_service(
            App::new()
                .wrap_fn(move |_req, _srv| {
                    let renders = renders.clone();
                    async move { Err::<actix_web::dev::ServiceResponse, actix_web::Error>(Shifty(renders, marked_from).into()) }
                })
                .wrap(xdefend::actix::XDefend::new(o))
                .default_service(web::to(app)),
        )
        .await;
        let res = match svc.call(test::TestRequest::get().uri("/x").to_request()).await {
            Ok(res) => res.into_parts().1.map_into_boxed_body(),
            Err(e) => e.error_response(),
        };
        let st = res.status().as_u16();
        (st, to_bytes(res.into_body()).await.unwrap_or_default())
    }
    run(async {
        let clean = format!("page 1: {}", "x".repeat(MARK.len()));
        // renders 1-2 clean, 3+ marked (a render-twice heuristic delivered render 3: the marker left unscanned), and
        // 2+ marked (it refused a clean page): the single scanned rendering is delivered in both modes
        for marked_from in [3, 2] {
            for mode in [Mode::Block, Mode::Observe] {
                let seen: Seen = Default::default();
                let renders = Arc::new(AtomicUsize::new(0));
                let (st, body) = call_err(opts(mode, None, &seen), renders.clone(), marked_from).await;
                assert_eq!((st, String::from_utf8_lossy(&body).into_owned()), (500, clean.clone()), "{:?} marked from {}: the scanned rendering is delivered", mode, marked_from);
                assert_eq!(summary(&seen), "", "{:?} marked from {}", mode, marked_from);
                assert_eq!(renders.load(Ordering::SeqCst), 1, "{:?} marked from {}: rendered once", mode, marked_from);
            }
        }
        // render 1 carries the marker: block refuses it, observe delivers exactly it and records it
        let seen: Seen = Default::default();
        let renders = Arc::new(AtomicUsize::new(0));
        let (st, body) = call_err(opts(Mode::Block, None, &seen), renders.clone(), 1).await;
        assert_eq!((st, &body[..]), (403, &b"Forbidden"[..]));
        assert_eq!((summary(&seen).as_str(), renders.load(Ordering::SeqCst)), ("blocked/1", 1));
        let seen: Seen = Default::default();
        let renders = Arc::new(AtomicUsize::new(0));
        let (st, body) = call_err(opts(Mode::Observe, None, &seen), renders.clone(), 1).await;
        assert_eq!((st, String::from_utf8_lossy(&body).into_owned()), (500, format!("page 1: {}", MARK)));
        assert_eq!((summary(&seen).as_str(), renders.load(Ordering::SeqCst)), ("observed/1", 1));
    });
}

#[derive(Debug)]
struct OuterErr(bool);
impl std::fmt::Display for OuterErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("outer err")
    }
}
impl actix_web::ResponseError for OuterErr {
    fn error_response(&self) -> HttpResponse {
        // true: the rendering carries the marker (block mode refuses it), false: a clean page
        HttpResponse::InternalServerError().content_type("text/plain").body(if self.0 { format!("trace: {}", MARK) } else { "oops".to_string() })
    }
}

type Found = Arc<Mutex<Option<(bool, bool, &'static str)>>>;

/// REVIEW-XD-PR78 finding 3: with the tripwire on, an inner Err reaches outer middleware as `Replayed` (scanned) or
/// `Blocked` (refused); `original_error` (and `cause()` on both) still reaches the original error for `as_error::<T>()`.
#[test]
fn actix_tripwire_outer_middleware_reaches_the_original_error() {
    use actix_web::dev::Service;
    run(async {
        for (mode, marked, want) in [(Mode::Block, false, "replayed"), (Mode::Block, true, "blocked"), (Mode::Observe, true, "replayed")] {
            let seen: Seen = Arc::new(Mutex::new(Vec::new()));
            let found: Found = Arc::new(Mutex::new(None));
            let f2 = found.clone();
            let svc = test::init_service(
                App::new()
                    .wrap_fn(move |_req, _srv| async move { Err::<actix_web::dev::ServiceResponse, actix_web::Error>(OuterErr(marked).into()) })
                    .wrap(xdefend::actix::XDefend::new(opts(mode, None, &seen)))
                    .wrap_fn(move |req, srv| {
                        let fut = srv.call(req);
                        let f2 = f2.clone();
                        async move {
                            let r = fut.await;
                            if let Err(e) = &r {
                                let direct = e.as_error::<OuterErr>().is_some();
                                let via = xdefend::actix::original_error(e).as_error::<OuterErr>().map(|o| o.0) == Some(marked);
                                let kind = if let Some(rp) = e.as_error::<xdefend::actix::Replayed>() {
                                    assert!(rp.cause().as_error::<OuterErr>().is_some());
                                    "replayed"
                                } else if let Some(b) = e.as_error::<xdefend::actix::Blocked>() {
                                    assert!(b.cause().as_error::<OuterErr>().is_some());
                                    "blocked"
                                } else {
                                    "other"
                                };
                                *f2.lock().unwrap() = Some((direct, via, kind));
                            }
                            r
                        }
                    })
                    .route("/", web::get().to(|| async { "x" })),
            )
            .await;
            let _ = svc.call(test::TestRequest::get().uri("/").to_request()).await;
            let got = found.lock().unwrap().take();
            assert_eq!(got, Some((false, true, want)), "{:?} marked={}", mode, marked);
        }
        // tripwire off: original_error is the error itself
        let e: actix_web::Error = OuterErr(false).into();
        assert!(xdefend::actix::original_error(&e).as_error::<OuterErr>().is_some());
    });
}
