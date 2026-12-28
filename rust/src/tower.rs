//! A tower Layer: axum, hyper and anything built on tower / http 1.x. Wrap the WHOLE app (the outermost service), so
//! the guard reads the raw request target and every byte of the body before any extractor, and serve it with the
//! peer address (feature `axum` reads axum's `ConnectInfo<SocketAddr>`; without an IP, rate limiting and decoy
//! blocking cannot work, which `on_error` is told once and `Report::ip_unknown` says):
//!
//! ```ignore
//! let app = axum::Router::new().route("/", axum::routing::post(handler));
//! let guarded = xdefend::tower::XDefendLayer::new(xdefend::Options { mode: xdefend::Mode::Block, ..Default::default() }).layer(app);
//! axum::serve(listener, axum::ServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<core::net::SocketAddr>(guarded)).await?;
//! ```
//!
//! Never `Router::route_layer(..)` (the fallback, so every unmatched path and every decoy, is never wrapped) and never a
//! layer inside `Router::nest` (the prefix is stripped before the guard). With feature `axum`, a guard that finds
//! itself inside a Router reads the path from `OriginalUri` and tells `on_error` once.
//!
//! The inner service gets `Request<ReplayBody<B>>`: every byte the guard read (the spooled multipart copy, or the
//! chunks of any other body), then the rest of the stream, so axum's Form, Json, Bytes and Multipart extractors read
//! exactly the bytes the guard read. A multipart part counts as a file only when multer (axum's Multipart) and the
//! guard agree. What the guard saw is in the request extensions as `xdefend::Report`. A blocked request's unread body
//! is drained (at most 4 MiB) before the answer, so the client reads the answer before the connection closes.
//!
//! Your service's response body type is any `From<String>` body (axum's `Body`, `String`, http-body-util's `Full<Bytes>`,
//! ...): the guard answers in it. The RESPONSE TRIPWIRE (`Options::response_tripwire`) needs `XDefendLayer::tripwire()`
//! (or `XDefendTripLayer`), whose service's body type must be a `ResponseBody` (axum's `Body` with feature `axum`, or
//! http-body-util's `BoxBody` / `UnsyncBoxBody` with `Bytes` data): it wraps your body around a scanning `TripBody`.
//! A plain `XDefendLayer` built with the tripwire set never scans: every response gets a `not_scannable` event. With
//! the tripwire on, block mode holds the body frames until `max_scan` bytes or the end of the body
//! and answers 403 when a planted marker is in them (the response head is sent only after that decision; a long-lived
//! stream that is not text/event-stream is held until then too: serve it as text/event-stream, or on a guard without
//! the tripwire); observe mode records a delivered marker. Mount compression OUTSIDE (wrapping) this layer: an encoded
//! response cannot be scanned and gets a `not_scannable` event every time (in block mode the inner service sees
//! `Accept-Encoding: identity`; in observe mode a compression layer inside the guard makes every compressed response
//! not_scannable).

use crate::inspect::{Inspection, Replay, Report, RequestHead};
use crate::multipart::multer_reader;
use crate::{Info, Mode, Options, XDefend};
pub use crate::tripwire::{ResponseBody, TripBody};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// The error type of the replayed body.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Your own source-IP function (overrides proxy_hops), e.g. reading axum's ConnectInfo from the extensions.
pub type IpOf = Arc<dyn Fn(&http::request::Parts) -> Option<String> + Send + Sync>;

const DRAIN_MAX: usize = 4 << 20;
const DRAIN_FRAMES: usize = 1024;

/// The guard as a tower Layer.
#[derive(Clone)]
pub struct XDefendLayer {
    guard: Arc<XDefend>,
    ip_of: Option<IpOf>,
}

impl XDefendLayer {
    pub fn new(o: Options) -> XDefendLayer {
        XDefendLayer { guard: Arc::new(XDefend::new(o)), ip_of: None }
    }
    /// A layer around a guard you already hold (to read `sources()` or `is_blocked()` too).
    pub fn from_guard(guard: Arc<XDefend>) -> XDefendLayer {
        XDefendLayer { guard, ip_of: None }
    }
    /// Your own source-IP function. By default the peer is a `core::net::SocketAddr` in the request extensions, or
    /// (feature `axum`) axum's `ConnectInfo<SocketAddr>` from `into_make_service_with_connect_info`; X-Forwarded-For
    /// is read only with `proxy_hops`.
    pub fn ip_of(mut self, f: impl Fn(&http::request::Parts) -> Option<String> + Send + Sync + 'static) -> XDefendLayer {
        self.ip_of = Some(Arc::new(f));
        self
    }
    pub fn guard(&self) -> &Arc<XDefend> {
        &self.guard
    }
}

impl<S> tower_layer::Layer<S> for XDefendLayer {
    type Service = XDefendService<S>;
    fn layer(&self, inner: S) -> XDefendService<S> {
        XDefendService { inner, guard: self.guard.clone(), ip_of: self.ip_of.clone() }
    }
}

/// The guarded service.
#[derive(Clone)]
pub struct XDefendService<S> {
    inner: S,
    guard: Arc<XDefend>,
    ip_of: Option<IpOf>,
}

/// The request body the inner service reads: the bytes the guard read, then the rest of the original body.
pub struct ReplayBody<B> {
    replay: Replay,
    err: Option<BoxError>,
    rest: Option<Pin<Box<B>>>,
    trailers: Option<HeaderMap>,
    /// the original body itself proved 0 bytes (ended with an exact size hint of 0) before the guard read it: only then
    /// does this body give that proof on, so a nested guard does not take a genuinely empty request for a consumed one.
    /// Never derived from "the replay ended": an outer guard with the option off would launder a drained body past an
    /// inner guard with it on
    zero: bool,
}

impl<B> HttpBody for ReplayBody<B>
where
    B: HttpBody<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(c) = this.replay.next_chunk() {
            return Poll::Ready(Some(c.map(|v| Frame::data(Bytes::from(v))).map_err(|e| Box::new(e) as BoxError)));
        }
        if let Some(e) = this.err.take() {
            this.rest = None;
            return Poll::Ready(Some(Err(e)));
        }
        if let Some(r) = this.rest.as_mut() {
            match r.as_mut().poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(f))) => return Poll::Ready(Some(Ok(f))),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into()))),
                Poll::Ready(None) => this.rest = None,
            }
        }
        if let Some(t) = this.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.replay.chunks.is_empty() && self.replay.spool.is_none() && self.err.is_none() && self.rest.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        if self.zero {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}

/// Inside an axum Router (Router::layer, route_layer or nest) axum has put OriginalUri in the extensions: the path as
/// the client sent it, before nest stripped a prefix.
#[cfg(feature = "axum")]
fn router_target(parts: &http::request::Parts, guard: &XDefend) -> Option<String> {
    let o = parts.extensions.get::<axum::extract::OriginalUri>()?;
    guard.inside_router();
    o.0.path_and_query().map(|p| p.as_str().to_string())
}

#[cfg(not(feature = "axum"))]
fn router_target(_: &http::request::Parts, _: &XDefend) -> Option<String> {
    None
}

/// axum's peer address from `into_make_service_with_connect_info::<SocketAddr>()`.
#[cfg(feature = "axum")]
fn connect_info(parts: &http::request::Parts) -> Option<String> {
    parts.extensions.get::<axum::extract::ConnectInfo<core::net::SocketAddr>>().map(|c| c.0.ip().to_string())
}

#[cfg(not(feature = "axum"))]
fn connect_info(_: &http::request::Parts) -> Option<String> {
    None
}

/// The head of a request as the guard reads it.
pub(crate) fn head_of(parts: &http::request::Parts, has_body: bool, ip_of: &Option<IpOf>, guard: &XDefend) -> RequestHead {
    let target = router_target(parts, guard).unwrap_or_else(|| parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into()));
    let headers = parts.headers.iter().map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec())).collect();
    let peer = parts.extensions.get::<core::net::SocketAddr>().map(|a| a.ip().to_string()).or_else(|| connect_info(parts)).unwrap_or_default();
    let ip = ip_of.as_ref().map(|f| {
        catch_unwind(AssertUnwindSafe(|| f(parts))).unwrap_or_else(|_| {
            guard.on_error("xdefend: ip_of: panic");
            None
        })
    });
    // a panicking or empty ip_of: the request is still checked, without an IP (guard.js)
    let ip = ip.map(|x| x.unwrap_or_default());
    RequestHead { method: parts.method.as_str().to_string(), target, headers, peer, ip, has_body }
}

fn answer<R>(r: crate::Response, make: impl FnOnce(String) -> R, close: bool) -> Response<R> {
    let mut res = Response::new(make(r.text));
    *res.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
    res.headers_mut().insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    for (k, v) in r.headers {
        if let (Ok(k), Ok(v)) = (http::header::HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
            res.headers_mut().insert(k, v);
        }
    }
    if close {
        res.headers_mut().insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    }
    res
}

/// What the request side decided: the guard's own answer (`close` = add Connection: close), or the request to pass on
/// with the tripwire's event info (Some whenever `Options::response_tripwire` is set).
enum Pre<B> {
    Answer(crate::Response, bool),
    Pass(Box<Request<ReplayBody<B>>>, Option<Info>),
}

/// The request side, shared by both services: inspect the head and body, drain a refused request, or build the replayed
/// request. `scan` = this service scans responses (XDefendTripService): only then does block mode hide Range /
/// If-Range / Accept-Charset and ask for Accept-Encoding: identity.
async fn pre<B>(guard: &Arc<XDefend>, ip_of: &Option<IpOf>, req: Request<B>, scan: bool) -> Pre<B>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let (parts, body) = req.into_parts();
    let mut body = Box::pin(body);
    let has_body = !body.is_end_stream();
    let head = head_of(&parts, has_body, ip_of, guard);
    let mut ins = Inspection::new(guard.clone(), head, Some(multer_reader));
    // W13B (list 57): on HTTP/2 or later, a body that ended before the guard read it, yet whose size hint does not prove
    // 0 bytes, was consumed by an earlier layer (hyper's Incoming proves an empty HTTP/2 body with an exact hint of 0 when
    // the HEADERS frame ended the stream; a drained HTTP/2 Incoming passed on keeps an unknown hint). Strictly tighter
    // than the header rule, which still applies to a body that proves 0. HTTP/1.x keeps the header rule alone, as on
    // actix: a body there has a Content-Length or a Transfer-Encoding (RFC 9112), so nothing is lost, and base bodies
    // that end without proving 0 (lambda_http's Body::Empty) no longer make an empty HTTP/1 request look consumed.
    // Known limit: http_body_util::Limited (tower-http RequestBodyLimitLayer) reports an exact 0 once its budget is
    // spent, so it forges the proof when it sits between a draining layer and the guard (rust/README.md)
    let zero = !has_body && body.size_hint().exact() == Some(0);
    if parts.version >= http::Version::HTTP_2 && !has_body && !zero {
        ins.body_taken_upstream();
    }
    let (mut ended, mut err, mut trailers): (bool, Option<BoxError>, Option<HeaderMap>) = (!has_body, None, None);
    if ins.wants_body() {
        loop {
            match body.frame().await {
                None => {
                    ended = true;
                    break;
                }
                Some(Ok(f)) => match f.into_data() {
                    Ok(d) => {
                        if !ins.feed(&d) {
                            break;
                        }
                    }
                    Err(f) => {
                        if let Ok(t) = f.into_trailers() {
                            trailers = Some(t);
                        }
                    }
                },
                Some(Err(e)) => {
                    err = Some(e.into());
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
            // only frames already here (never waiting on a client that trickles or stalls), at most
            // DRAIN_MAX bytes and DRAIN_FRAMES frames (empty frames count too)
            let (mut n, mut frames) = (0usize, 0usize);
            while n <= DRAIN_MAX && frames < DRAIN_FRAMES {
                let next = std::future::poll_fn(|cx| match body.as_mut().poll_frame(cx) {
                    Poll::Pending => Poll::Ready(None),
                    Poll::Ready(x) => Poll::Ready(Some(x)),
                })
                .await;
                match next {
                    Some(Some(Ok(f))) => {
                        frames += 1;
                        n += f.data_ref().map(|d| d.len()).unwrap_or(0);
                    }
                    Some(None) => {
                        drained = true;
                        break;
                    }
                    _ => break,
                }
            }
        }
        return Pre::Answer(r, !drained && parts.version <= http::Version::HTTP_11);
    }
    // the response tripwire (opt-in): the request as its events read it; in block mode a scanning service's inner
    // service sees no Range / If-Range / Accept-Charset and Accept-Encoding: identity (the guard decided on the original head)
    let trip = guard.trip.as_ref().map(|_| ins.event_info());
    let mut parts = parts;
    if scan && trip.is_some() && guard.mode() == Mode::Block {
        parts.headers.remove(http::header::RANGE);
        parts.headers.remove(http::header::IF_RANGE);
        parts.headers.remove(http::header::ACCEPT_CHARSET);
        parts.headers.insert(http::header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        // no charset parameter in Accept (a body in an odd charset could hide a marker)
        let acc: Vec<String> = parts.headers.get_all(http::header::ACCEPT).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
        if acc.iter().any(|a| a.to_ascii_lowercase().contains("charset")) {
            if let Ok(v) = HeaderValue::from_str(&crate::tripwire::strip_accept_charset(&acc.join(", "))) {
                parts.headers.insert(http::header::ACCEPT, v);
            }
        }
    }
    let replay = ins.into_replay();
    let rest = if ended || err.is_some() { None } else { Some(body) };
    let mut req = Request::from_parts(parts, ReplayBody { replay, err, rest, trailers, zero });
    req.extensions_mut().insert::<Report>(report);
    Pre::Pass(Box::new(req), trip)
}

const PLAIN_TRIP_WARNING: &str = "response tripwire: this layer was built with XDefendLayer::new / from_guard, which cannot scan responses, so every response is delivered unscanned (each gets a not_scannable event); build it with XDefendLayer::tripwire(..) (or XDefendTripLayer), whose service's body type must be a xdefend::tower::ResponseBody (axum's Body with feature `axum`, or http-body-util's BoxBody / UnsyncBoxBody)";

/// The plain guard: any response body type that is `From<String>` (axum's `Body`, `String`, `Full<Bytes>`, ...).
/// It never scans responses: with `Options::response_tripwire` set, every response gets a `not_scannable` event (use
/// `XDefendLayer::tripwire` for the scan).
impl<S, B, R> tower_service::Service<Request<B>> for XDefendService<S>
where
    S: tower_service::Service<Request<ReplayBody<B>>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
    R: From<String> + Send + 'static,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response<R>, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let guard = self.guard.clone();
        let ip_of = self.ip_of.clone();
        Box::pin(async move {
            match pre(&guard, &ip_of, req, false).await {
                Pre::Answer(r, close) => Ok(answer(r, R::from, close)),
                Pre::Pass(req, trip) => {
                    let res = inner.call(*req).await?;
                    if let Some(info) = trip {
                        guard.trip_not_scannable(&info, "unscanned", PLAIN_TRIP_WARNING);
                    }
                    Ok(res)
                }
            }
        })
    }
}

/// The guard with the RESPONSE TRIPWIRE (`XDefendLayer::tripwire`): the same request guard, plus the scan of every
/// response when `Options::response_tripwire` is set. Its service's response body type must be a `ResponseBody`.
#[derive(Clone)]
pub struct XDefendTripLayer {
    guard: Arc<XDefend>,
    ip_of: Option<IpOf>,
}

impl XDefendTripLayer {
    pub fn new(o: Options) -> XDefendTripLayer {
        XDefendLayer::new(o).tripwire()
    }
    /// A layer around a guard you already hold.
    pub fn from_guard(guard: Arc<XDefend>) -> XDefendTripLayer {
        XDefendLayer::from_guard(guard).tripwire()
    }
    /// Your own source-IP function (see `XDefendLayer::ip_of`).
    pub fn ip_of(mut self, f: impl Fn(&http::request::Parts) -> Option<String> + Send + Sync + 'static) -> XDefendTripLayer {
        self.ip_of = Some(Arc::new(f));
        self
    }
    pub fn guard(&self) -> &Arc<XDefend> {
        &self.guard
    }
}

impl XDefendLayer {
    /// The same guard as a layer that also runs the response tripwire (`Options::response_tripwire`). Its service's
    /// response body type must be a `ResponseBody`: axum's `Body` (feature `axum`), or http-body-util's `BoxBody` /
    /// `UnsyncBoxBody` with `Bytes` data.
    pub fn tripwire(self) -> XDefendTripLayer {
        XDefendTripLayer { guard: self.guard, ip_of: self.ip_of }
    }
}

impl<S> tower_layer::Layer<S> for XDefendTripLayer {
    type Service = XDefendTripService<S>;
    fn layer(&self, inner: S) -> XDefendTripService<S> {
        XDefendTripService { inner, guard: self.guard.clone(), ip_of: self.ip_of.clone() }
    }
}

/// The guarded service with the response tripwire.
#[derive(Clone)]
pub struct XDefendTripService<S> {
    inner: S,
    guard: Arc<XDefend>,
    ip_of: Option<IpOf>,
}

impl<S, B, R> tower_service::Service<Request<B>> for XDefendTripService<S>
where
    S: tower_service::Service<Request<ReplayBody<B>>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
    R: ResponseBody,
    R::Error: Send + 'static,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response<R>, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let guard = self.guard.clone();
        let ip_of = self.ip_of.clone();
        Box::pin(async move {
            match pre(&guard, &ip_of, req, true).await {
                Pre::Answer(r, close) => Ok(answer(r, R::from_text, close)),
                Pre::Pass(req, trip) => {
                    let res = inner.call(*req).await?;
                    let block = guard.mode() == Mode::Block;
                    Ok(match trip {
                        None => res,
                        Some(info) => crate::tripwire::respond(guard, info, block, res).await,
                    })
                }
            }
        })
    }
}
