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

use crate::inspect::{Inspection, Replay, Report, RequestHead};
use actix_web::body::EitherBody;
use actix_web::dev::{forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::error::PayloadError;
use actix_web::http::header::{ContentDisposition, HeaderValue};
use actix_web::{HttpMessage, HttpResponse};
use bytes::Bytes;
use futures_util::future::{ready, FutureExt, LocalBoxFuture, Ready};
use futures_util::stream::{self, StreamExt};
use std::rc::Rc;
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
    B: 'static,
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
    B: 'static,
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
            if let Some(r) = decision.respond {
                drop(ins);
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
            // the response tripwire is not built into the actix adapter yet: never silent, each response gets a
            // not_scannable event (on_error told once)
            let trip = guard.trip.as_ref().map(|_| ins.event_info());
            let replayed = replay_stream(ins.into_replay());
            let tail: futures_util::stream::LocalBoxStream<'static, Result<Bytes, PayloadError>> = match err {
                Some(e) => Box::pin(stream::once(async move { Err(e) })),
                None if ended => Box::pin(stream::empty()),
                None => Box::pin(payload),
            };
            let all: futures_util::stream::LocalBoxStream<'static, Result<Bytes, PayloadError>> = Box::pin(replayed.chain(tail));
            req.set_payload(Payload::from(all));
            req.extensions_mut().insert::<Report>(report);
            let res = service.call(req).await?;
            if let Some(info) = trip {
                guard.trip_not_scannable(&info, "unscanned", "response tripwire: the actix-web adapter cannot scan responses yet, so every response is delivered unscanned (each gets a not_scannable event); use the tower layer (axum, hyper) for the tripwire");
            }
            Ok(res.map_into_left_body())
        })
    }
}
