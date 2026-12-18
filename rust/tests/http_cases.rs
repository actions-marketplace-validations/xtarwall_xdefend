//! conformance/http-cases.json through XDefendLayer around a REAL axum server on 127.0.0.1, raw bytes over a socket.
mod common;

use axum::extract::Request;
use axum::response::Response;
use std::net::SocketAddr;
use tower_layer::Layer;
use xdefend::tower::XDefendLayer;
use xdefend::{Mode, Options, RateLimit, Report};

async fn echo(req: Request) -> Response {
    let rep = req.extensions().get::<Report>().cloned().unwrap_or_default();
    let body = axum::body::to_bytes(req.into_body(), usize::MAX).await;
    let (status, len, hash) = match &body {
        Ok(b) => (200, b.len(), common::fnv(b)),
        Err(_) => (500, 0, String::new()),
    };
    Response::builder()
        .status(status)
        .header("x-rule", rep.rule.unwrap_or_default())
        .header("x-unread", rep.unread.unwrap_or_default())
        .header("x-len", len.to_string())
        .header("x-hash", hash)
        .body(axum::body::Body::empty())
        .unwrap()
}

pub fn start(o: Options) -> SocketAddr {
    let o = Options { rate_limit: RateLimit::Off, ..o };
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let app = XDefendLayer::new(o).layer(axum::Router::new().fallback(echo));
            axum::serve(l, axum::ServiceExt::<Request>::into_make_service(app)).await.unwrap();
        });
    });
    addr
}

#[test]
fn http_cases_through_axum() {
    let block = start(Options { mode: Mode::Block, hints: false, ..Default::default() });
    let observe = start(Options { hints: false, ..Default::default() });
    let block_strict = start(Options { mode: Mode::Block, hints: false, strict_uploads: true, ..Default::default() });
    let observe_strict = start(Options { hints: false, strict_uploads: true, ..Default::default() });
    common::run_cases("tower", block, observe, block_strict, observe_strict);
}
