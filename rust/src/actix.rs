//! actix-web 4 middleware. Register it as the outermost wrap, so the guard reads the raw request target and every
//! byte of the payload before any extractor:
//!
//! ```ignore
//! let guard = xdefend::actix::XDefend::new(xdefend::Options { mode: xdefend::Mode::Block, ..Default::default() });
//! HttpServer::new(move || App::new().wrap(guard.clone()).service(index)).bind(("0.0.0.0", 8080))?.run().await
//! ```
//!
//! The app reads every byte the guard read (the spooled multipart copy, or the chunks of any other body), then the
//! rest of the payload, through `set_payload`. A multipart part counts as a file only when actix-web's
//! ContentDisposition parser (what actix-multipart uses) and the guard agree. What the guard saw is in the request
//! extensions as `xdefend::Report`. A blocked request's unread payload is drained (only what has already arrived, at
//! most 4 MiB and 1024 chunks) before the answer, which then closes the connection. Whether a request has a body is
//! read from the payload itself, never from Content-Length / Transfer-Encoding alone (an HTTP/2 body has neither).
//!
//! The RESPONSE TRIPWIRE (`Options::response_tripwire`) scans every response body this middleware wraps, streaming
//! bodies included: block mode holds the body's chunks until `max_scan` bytes or its end (a chunk that crosses
//! `max_scan` is held whole, the rest of the stream is never held), then refuses (403) or releases them; observe mode
//! and a block-mode `text/event-stream` are delivered as they come, their first `max_scan` bytes counted (a delivered
//! marker = `observed`, also when the client disconnects). A body past `max_scan` is never buffered: only its first
//! `max_scan` bytes are judged. Block mode hides `Range` / `If-Range` / `Accept-Charset` and charset parameters in
//! `Accept`, and asks for `identity`. Not_scannable events (`Event::reason`): `encoding`, `charset`, `partial`,
//! `offload` (the body it holds still scanned) and `upgrade` (a 101). An inner service's `Err` (a middleware's
//! `ErrorInternalServerError(..)`) is rendered by actix after this middleware, so its `error_response()` is scanned here
//! too (rendered once; exactly the scanned rendering is delivered): a marker is refused (403, blocked event) or recorded (observe); a clean error goes on with that rendering. Mount `Compress` OUTSIDE this middleware
//! (`.wrap(xdefend)` first, then `.wrap(Compress::default())`: actix runs the last wrap first).

use crate::inspect::{Inspection, Replay, Report, RequestHead};
use crate::tripwire::{charset_of, charset_warning, encoded_as, event_stream, not_scannable_warning, offload_warning, partial_warning, Counter, OFFLOAD};
use crate::Info;
use actix_web::body::{BodySize, BoxBody, EitherBody, MessageBody};
use actix_web::dev::{forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::error::PayloadError;
use actix_web::http::header::{ContentDisposition, HeaderValue};
use actix_web::{HttpMessage, HttpResponse};
use bytes::Bytes;
use futures_util::future::{ready, FutureExt, LocalBoxFuture, Ready};
use futures_util::stream::{self, StreamExt};
use std::collections::VecDeque;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::sync::Arc;

const DRAIN_MAX: usize = 4 << 20;
const DRAIN_FRAMES: usize = 1024;

/// How actix-multipart reads a part's Content-Disposition (actix-web's own parser).
fn actix_reader(raw: &[u8]) -> Option<(Option<String>, bool)> {
    let hv = HeaderValue::from_bytes(raw).ok()?;
    let cd = ContentDisposition::from_raw(&hv).ok()?;
    if !cd.is_form_data() {
        return None;
    }
    Some((cd.get_name().map(String::from), cd.get_filename().is_some()))
}

/// The guard as actix-web middleware (cheap to clone: the guard is shared).
#[derive(Clone)]
pub struct XDefend {
    guard: Arc<crate::XDefend>,
}

impl XDefend {
    pub fn new(o: crate::Options) -> XDefend {
        XDefend { guard: Arc::new(crate::XDefend::new(o)) }
    }
    pub fn from_guard(guard: Arc<crate::XDefend>) -> XDefend {
        XDefend { guard }
    }
}

impl<S, B> Transform<S, ServiceRequest> for XDefend
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Transform = XDefendMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(XDefendMiddleware { service: Rc::new(service), guard: self.guard.clone() }))
    }
}

/// The guarded actix-web service.
pub struct XDefendMiddleware<S> {
    service: Rc<S>,
    guard: Arc<crate::XDefend>,
}

fn replay_stream(mut replay: Replay) -> impl futures_util::Stream<Item = Result<Bytes, PayloadError>> {
    stream::iter(std::iter::from_fn(move || replay.next_chunk().map(|r| r.map(Bytes::from).map_err(PayloadError::Io))))
}

impl<S, B> Service<ServiceRequest> for XDefendMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let guard = self.guard.clone();
        Box::pin(async move {
            let headers: Vec<(String, Vec<u8>)> = req.headers().iter().map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec())).collect();
            let mut payload = req.take_payload();
            // from the payload: an HTTP/2 body has no Content-Length and no Transfer-Encoding
            let has_body = !matches!(payload, Payload::None) && !headers.iter().any(|(k, v)| k == "content-length" && v.as_slice() == b"0");
            let head = RequestHead {
                method: req.method().as_str().to_string(),
                target: req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into()),
                headers,
                peer: req.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default(),
                ip: None,
                has_body,
            };
            let mut ins = Inspection::new(guard.clone(), head, Some(actix_reader));
            // W13B (list 57, row 78): actix-http hands EVERY HTTP/2 request a Payload::H2, even one whose HEADERS frame
            // ended the stream (h2/dispatcher.rs), so Payload::None on HTTP/2 can only mean an earlier middleware took the
            // payload: a trustworthy "consumed before the guard" signal that needs no header evidence (an HTTP/2 client
            // can omit Content-Type and Transfer-Encoding). HTTP/1.x keeps the header rule (no length and no
            // Transfer-Encoding = no body by RFC 9112).
            if matches!(payload, Payload::None) && req.version() >= actix_web::http::Version::HTTP_2 {
                ins.body_taken_upstream();
            }
            let (mut ended, mut err): (bool, Option<PayloadError>) = (!has_body, None);
            if ins.wants_body() {
                loop {
                    match payload.next().await {
                        None => {
                            ended = true;
                            break;
                        }
                        Some(Ok(b)) => {
                            if !ins.feed(&b) {
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
            }
            let (decision, report) = ins.finish(ended, err.is_some());
            let tarpit = if decision.tarpit { Some(ins.tarpit_wait()) } else { None };
            if let Some(r) = decision.respond {
                drop(ins);
                // TARPIT (contain on): a decoy route's 404 / an already-blocked source's 403 goes out after one bounded wait; a
                // client that hangs up drops this future, which ends the wait and frees its slot
                if let Some(w) = tarpit {
                    w.await;
                }
                let mut drained = ended || err.is_some();
                if !drained {
                    // only chunks already here (never waiting on a client that trickles or stalls)
                    let (mut n, mut frames) = (0usize, 0usize);
                    while n <= DRAIN_MAX && frames < DRAIN_FRAMES {
                        match payload.next().now_or_never() {
                            Some(Some(Ok(b))) => {
                                frames += 1;
                                n += b.len();
                            }
                            Some(None) => {
                                drained = true;
                                break;
                            }
                            _ => break,
                        }
                    }
                }
                let mut res = HttpResponse::build(actix_web::http::StatusCode::from_u16(r.status).unwrap_or(actix_web::http::StatusCode::FORBIDDEN));
                if !drained {
                    res.force_close();
                }
                res.insert_header(("content-type", "text/plain"));
                for (k, v) in r.headers {
                    res.insert_header((k, v));
                }
                return Ok(req.into_response(res.body(r.text)).map_into_right_body());
            }
            // the response tripwire (opt-in): the request as its events read it
            let trip = guard.trip.as_ref().map(|_| ins.event_info());
            let block = trip.is_some() && guard.mode() == crate::Mode::Block;
            let replayed = replay_stream(ins.into_replay());
            let tail: futures_util::stream::LocalBoxStream<'static, Result<Bytes, PayloadError>> = match err {
                Some(e) => Box::pin(stream::once(async move { Err(e) })),
                None if ended => Box::pin(stream::empty()),
                None => Box::pin(payload),
            };
            let all: futures_util::stream::LocalBoxStream<'static, Result<Bytes, PayloadError>> = Box::pin(replayed.chain(tail));
            req.set_payload(Payload::from(all));
            req.extensions_mut().insert::<Report>(report);
            if block {
                hide_for_scan(req.headers_mut());
            }
            let res = match service.call(req).await {
                Ok(res) => res,
                // an inner Err is rendered by actix (e.error_response()) after this middleware: scan that rendering
                Err(e) => {
                    return Err(match trip {
                        Some(info) => scan_error(guard, info, block, e).await,
                        None => e,
                    })
                }
            };
            match trip {
                Some(info) => Ok(respond(guard, info, block, res).await),
                None => Ok(res.map_into_left_body()),
            }
        })
    }
}

/// block mode: the app sees no Range / If-Range / Accept-Charset, no charset parameter in Accept, and
/// Accept-Encoding: identity, so the body it writes is whole, plain and in a charset the scan reads
fn hide_for_scan(h: &mut actix_web::http::header::HeaderMap) {
    use actix_web::http::header;
    h.remove(header::RANGE);
    h.remove(header::IF_RANGE);
    h.remove(header::ACCEPT_CHARSET);
    h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    let acc: Vec<String> = h.get_all(header::ACCEPT).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
    if acc.iter().any(|a| a.to_ascii_lowercase().contains("charset")) {
        if let Ok(v) = HeaderValue::from_str(&crate::tripwire::strip_accept_charset(&acc.join(", "))) {
            h.insert(header::ACCEPT, v);
        }
    }
}

fn header_text(h: &actix_web::http::header::HeaderMap, name: actix_web::http::header::HeaderName) -> String {
    h.get_all(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect::<Vec<_>>().join(", ")
}

type BoxErr = Box<dyn std::error::Error>;

/// The app's body under the tripwire: the chunks held for the scan first (block mode), then the rest of the stream,
/// its first max_scan bytes counted where a delivered marker must still be recorded (observe, event stream).
struct TripBody<B> {
    held: VecDeque<Bytes>,
    err: Option<BoxErr>,
    rest: Option<Pin<Box<B>>>,
    /// the app body's size before any chunk was read (a Sized body keeps its Content-Length)
    size: BodySize,
    sent: u64,
    counter: Option<Counter>,
}

impl<B> Unpin for TripBody<B> {}

impl<B: MessageBody> MessageBody for TripBody<B> {
    type Error = BoxErr;

    fn size(&self) -> BodySize {
        match self.size {
            BodySize::Sized(n) => BodySize::Sized(n.saturating_sub(self.sent)),
            s => s,
        }
    }

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, BoxErr>>> {
        let this = self.get_mut();
        if let Some(b) = this.held.pop_front() {
            this.sent += b.len() as u64;
            return Poll::Ready(Some(Ok(b)));
        }
        if let Some(e) = this.err.take() {
            return Poll::Ready(Some(Err(e)));
        }
        let r = match this.rest.as_mut() {
            Some(r) => r,
            None => {
                if let Some(c) = this.counter.as_mut() {
                    c.report();
                }
                return Poll::Ready(None);
            }
        };
        match r.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(b))) => {
                this.sent += b.len() as u64;
                if let Some(c) = this.counter.as_mut() {
                    c.note(&b);
                }
                Poll::Ready(Some(Ok(b)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.rest = None;
                if let Some(c) = this.counter.as_mut() {
                    c.report();
                }
                Poll::Ready(Some(Err(e.into())))
            }
            Poll::Ready(None) => {
                this.rest = None;
                if let Some(c) = this.counter.as_mut() {
                    c.report();
                }
                Poll::Ready(None)
            }
        }
    }
}

/// The tripwire over one response of the inner service (`info` = the request, for the event). FAIL OPEN: scanning
/// panics count 0 (trip_count); a body error while holding still scans what is held first.
async fn respond<B: MessageBody + 'static>(g: Arc<crate::XDefend>, info: Info, block: bool, res: ServiceResponse<B>) -> ServiceResponse<EitherBody<B>> {
    use actix_web::http::{header, StatusCode};
    if res.status() == StatusCode::SWITCHING_PROTOCOLS {
        g.trip_not_scannable(&info, "upgrade", &not_scannable_warning("an upgraded connection"));
        return res.map_into_left_body();
    }
    if let Some(enc) = encoded_as(res.headers().get_all(header::CONTENT_ENCODING).map(|v| v.as_bytes())) {
        g.trip_not_scannable(&info, "encoding", &not_scannable_warning(&format!("{}-encoded", enc)));
        return res.map_into_left_body();
    }
    let offload = OFFLOAD.iter().any(|h| res.headers().get_all(*h).any(|v| !String::from_utf8_lossy(v.as_bytes()).trim().is_empty()));
    let size = res.response().body().size();
    if matches!(size, BodySize::None) || size == BodySize::Sized(0) {
        // no body of its own (204 / 304 / HEAD / empty): nothing the guard sees can leave, but an offloaded file can
        if offload {
            g.trip_not_scannable(&info, "offload", &offload_warning());
        }
        return res.map_into_left_body();
    }
    let ct = header_text(res.headers(), header::CONTENT_TYPE);
    let (cs, flag) = match charset_of(&ct) {
        Ok(cs) => (cs, None),
        Err(name) => (crate::tripwire::Charset::Utf8, Some(("charset", charset_warning(&name)))),
    };
    let partial = res.status() == StatusCode::PARTIAL_CONTENT || res.headers().contains_key(header::CONTENT_RANGE);
    let flag = flag.or_else(|| partial.then(|| ("partial", partial_warning())));
    let (req, res) = res.into_parts();
    let (head, body) = res.into_parts();
    let mut body = Box::pin(body);
    if !block || event_stream(&ct) {
        let flag = if offload {
            g.trip_not_scannable(&info, "offload", &offload_warning());
            None
        } else {
            flag
        };
        let t = TripBody { held: VecDeque::new(), err: None, rest: Some(body), size, sent: 0, counter: Some(Counter::new(g, info, cs, flag)) };
        return ServiceResponse::new(req, head.set_body(BoxBody::new(t))).map_into_right_body();
    }
    // block mode: hold the chunks until max_scan bytes or the end, then refuse or release them
    let cap = g.trip_cap();
    let (mut held, mut buf, mut err): (VecDeque<Bytes>, Vec<u8>, Option<BoxErr>) = (VecDeque::new(), Vec::new(), None);
    let mut ended = false;
    while buf.len() < cap {
        match futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)).await {
            None => {
                ended = true;
                break;
            }
            Some(Ok(b)) => {
                let room = cap - buf.len();
                buf.extend_from_slice(&b[..b.len().min(room)]);
                held.push_back(b);
            }
            Some(Err(e)) => {
                err = Some(e.into());
                ended = true;
                break;
            }
        }
    }
    let n = g.trip_count(&buf, cs);
    if n > 0 {
        drop(body);
        drop(held);
        g.trip_event(&info, "blocked", n);
        let sp = crate::spec::spec();
        let r = HttpResponse::build(StatusCode::from_u16(sp.blocked.status).unwrap_or(StatusCode::FORBIDDEN)).insert_header((header::CONTENT_TYPE, sp.content_type.clone())).body(sp.blocked.text.clone());
        return ServiceResponse::new(req, r).map_into_right_body();
    }
    if offload {
        g.trip_not_scannable(&info, "offload", &offload_warning());
    } else if let Some((r, w)) = flag {
        if !buf.is_empty() {
            g.trip_not_scannable(&info, r, &w);
        }
    }
    let rest = if ended { None } else { Some(body) };
    let t = TripBody { held, err, rest, size, sent: 0, counter: None };
    ServiceResponse::new(req, head.set_body(BoxBody::new(t))).map_into_right_body()
}

/// The 403 a refused error rendering becomes (block mode): the guard's own blocked answer, rendered fresh each time.
/// With the tripwire on, an inner service's `Err` whose rendering carried a marker reaches outer middleware as this
/// type; the original error stays reachable through [`Blocked::cause`] or [`original_error`].
#[derive(Debug)]
pub struct Blocked {
    cause: actix_web::Error,
}

impl Blocked {
    /// The inner service's original error (its rendering was refused; never render it again: that page is unscanned).
    pub fn cause(&self) -> &actix_web::Error {
        &self.cause
    }
}

impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("xdefend: the response tripwire refused an error response")
    }
}

impl actix_web::ResponseError for Blocked {
    fn status_code(&self) -> actix_web::http::StatusCode {
        actix_web::http::StatusCode::from_u16(crate::spec::spec().blocked.status).unwrap_or(actix_web::http::StatusCode::FORBIDDEN)
    }
    fn error_response(&self) -> HttpResponse {
        let sp = crate::spec::spec();
        HttpResponse::build(self.status_code()).insert_header((actix_web::http::header::CONTENT_TYPE, sp.content_type.clone())).body(sp.blocked.text.clone())
    }
}

/// The rendering the tripwire scanned, delivered as the error's response (the original error kept as the cause:
/// Display / Debug). actix asks for it once; any later call gets a bare status with no body, never a fresh,
/// unscanned rendering of the cause. With the tripwire on, an inner service's `Err` reaches outer middleware as this
/// type, so `e.as_error::<MyErr>()` no longer matches directly: use [`original_error`]`(e).as_error::<MyErr>()` or
/// [`Replayed::cause`].
pub struct Replayed {
    status: actix_web::http::StatusCode,
    res: std::cell::RefCell<Option<HttpResponse>>,
    cause: actix_web::Error,
}

impl std::fmt::Debug for Replayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.cause, f)
    }
}

impl std::fmt::Display for Replayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.cause, f)
    }
}

impl actix_web::ResponseError for Replayed {
    fn status_code(&self) -> actix_web::http::StatusCode {
        self.status
    }
    fn error_response(&self) -> HttpResponse {
        self.res.borrow_mut().take().unwrap_or_else(|| HttpResponse::new(self.status))
    }
}

impl Replayed {
    /// The inner service's original error (to map or log it; never call `error_response()` on it: that page is unscanned).
    pub fn cause(&self) -> &actix_web::Error {
        &self.cause
    }
}

/// The error an inner service returned, seen through the tripwire's wrappers: for a [`Replayed`] or [`Blocked`] error
/// its cause, for any other error the error itself. Outer middleware that downcasts writes
/// `xdefend::actix::original_error(&e).as_error::<MyErr>()` and matches with the tripwire on or off.
pub fn original_error(e: &actix_web::Error) -> &actix_web::Error {
    if let Some(r) = e.as_error::<Replayed>() {
        return &r.cause;
    }
    if let Some(b) = e.as_error::<Blocked>() {
        return &b.cause;
    }
    e
}

fn replayed(cause: actix_web::Error, res: HttpResponse) -> actix_web::Error {
    Replayed { status: res.status(), res: std::cell::RefCell::new(Some(res)), cause }.into()
}

/// The tripwire over an inner service's Err (a middleware's `ErrorInternalServerError(..)`): actix renders it with
/// `e.error_response()` after this middleware, so that rendering is scanned here like `respond` (block mode: a marker =
/// 403 + a blocked event; observe mode: recorded; the not_scannable reasons as for a response). The error is rendered
/// ONCE and exactly that rendering is delivered (a rendering may differ per call: a counter, a timestamp, a single-use
/// InternalError::from_response), the original error kept only as its cause.
async fn scan_error(g: Arc<crate::XDefend>, info: Info, block: bool, e: actix_web::Error) -> actix_web::Error {
    use actix_web::http::{header, StatusCode};
    let res = e.error_response();
    if let Some(enc) = encoded_as(res.headers().get_all(header::CONTENT_ENCODING).map(|v| v.as_bytes())) {
        g.trip_not_scannable(&info, "encoding", &not_scannable_warning(&format!("{}-encoded", enc)));
        return replayed(e, res);
    }
    let offload = OFFLOAD.iter().any(|h| res.headers().get_all(*h).any(|v| !String::from_utf8_lossy(v.as_bytes()).trim().is_empty()));
    let size = res.body().size();
    if matches!(size, BodySize::None) || size == BodySize::Sized(0) {
        if offload {
            g.trip_not_scannable(&info, "offload", &offload_warning());
        }
        return replayed(e, res);
    }
    let ct = header_text(res.headers(), header::CONTENT_TYPE);
    let (cs, flag) = match charset_of(&ct) {
        Ok(cs) => (cs, None),
        Err(name) => (crate::tripwire::Charset::Utf8, Some(("charset", charset_warning(&name)))),
    };
    let partial = res.status() == StatusCode::PARTIAL_CONTENT || res.headers().contains_key(header::CONTENT_RANGE);
    let flag = flag.or_else(|| partial.then(|| ("partial", partial_warning())));
    let (head, body) = res.into_parts();
    let mut body = Box::pin(body);
    let cap = g.trip_cap();
    let (mut held, mut buf, mut err): (VecDeque<Bytes>, Vec<u8>, Option<BoxErr>) = (VecDeque::new(), Vec::new(), None);
    let mut ended = false;
    while buf.len() < cap {
        match futures_util::future::poll_fn(|cx| body.as_mut().poll_next(cx)).await {
            None => {
                ended = true;
                break;
            }
            Some(Ok(b)) => {
                let room = cap - buf.len();
                buf.extend_from_slice(&b[..b.len().min(room)]);
                held.push_back(b);
            }
            Some(Err(e)) => {
                err = Some(e);
                ended = true;
                break;
            }
        }
    }
    let n = g.trip_count(&buf, cs);
    if n > 0 && block {
        g.trip_event(&info, "blocked", n);
        return Blocked { cause: e }.into();
    }
    if n > 0 {
        g.trip_event(&info, "observed", n); // observe mode: the error page is delivered, the hit recorded
    } else if offload {
        g.trip_not_scannable(&info, "offload", &offload_warning());
    } else if let Some((r, w)) = flag {
        if !buf.is_empty() {
            g.trip_not_scannable(&info, r, &w);
        }
    }
    let rest = if ended { None } else { Some(body) };
    let t = TripBody { held, err, rest, size, sent: 0, counter: None };
    replayed(e, head.set_body(BoxBody::new(t)))
}
