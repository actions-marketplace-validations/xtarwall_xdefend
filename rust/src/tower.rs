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
//! Your service's response body type must be a `ResponseBody` (axum's `Body`, or http-body-util's `BoxBody` /
//! `UnsyncBoxBody` with `Bytes` data): the guard answers in it, and with `Options::response_tripwire` set it wraps
//! your body around a scanning `TripBody`. With the RESPONSE TRIPWIRE on, block mode holds the body frames until `max_scan` bytes or the end of the body
//! and answers 403 when a planted marker is in them (the response head is sent only after that decision; a long-lived
//! stream that is not text/event-stream is held until then too: serve it as text/event-stream, or on a guard without
//! the tripwire); observe mode records a delivered marker. Mount compression OUTSIDE (wrapping) this layer: an encoded
//! response cannot be scanned and gets a `not_scannable` event every time (in block mode the inner service sees
//! `Accept-Encoding: identity`; in observe mode a compression layer inside the guard makes every compressed response
//! not_scannable).

use crate::inspect::{Inspection, Replay, Report, RequestHead};
use crate::multipart::multer_reader;
use crate::{Mode, Options, XDefend};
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
        SizeHint::default()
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

fn answer<R: ResponseBody>(r: crate::Response) -> Response<R> {
    let mut res = Response::new(R::from_text(r.text));
    *res.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN);
    res.headers_mut().insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    for (k, v) in r.headers {
        if let (Ok(k), Ok(v)) = (http::header::HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
            res.headers_mut().insert(k, v);
        }
    }
    res
}

impl<S, B, R> tower_service::Service<Request<B>> for XDefendService<S>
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
            let (parts, body) = req.into_parts();
            let mut body = Box::pin(body);
            let has_body = !body.is_end_stream();
            let head = head_of(&parts, has_body, &ip_of, &guard);
            let mut ins = Inspection::new(guard.clone(), head, Some(multer_reader));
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
            if let Some(r) = decision.respond {
                drop(ins);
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
                let mut res = answer::<R>(r);
                if !drained && parts.version <= http::Version::HTTP_11 {
                    res.headers_mut().insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                }
                return Ok(res);
            }
            // the response tripwire (opt-in): the request as its events read it; in block mode the inner service sees no
            // Range / If-Range / Accept-Charset and Accept-Encoding: identity (the guard decided on the original head)
            let trip = guard.trip.as_ref().map(|_| ins.event_info());
            let block = guard.mode() == Mode::Block;
            let mut parts = parts;
            if trip.is_some() && block {
                parts.headers.remove(http::header::RANGE);
                parts.headers.remove(http::header::IF_RANGE);
                parts.headers.remove(http::header::ACCEPT_CHARSET);
                parts.headers.insert(http::header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
            }
            let replay = ins.into_replay();
            let rest = if ended || err.is_some() { None } else { Some(body) };
            let mut req = Request::from_parts(parts, ReplayBody { replay, err, rest, trailers });
            req.extensions_mut().insert::<Report>(report);
            let res = inner.call(req).await?;
            Ok(match trip {
                None => res,
                Some(info) => crate::tripwire::respond(guard, info, block, res).await,
            })
        })
    }
}
