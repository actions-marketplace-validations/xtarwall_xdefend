//! Feature `axum`: the source IP from axum's ConnectInfo<SocketAddr> (the README setup), so rate limiting (429) and
//! decoy blocking work; without an IP the guard says so once (on_error) and in every Report. A layer inside
//! Router::nest reads the path from OriginalUri and says so once (REVIEW-RUST #3, #8).
mod common;

use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::get;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower_layer::Layer;
use xdefend::tower::XDefendLayer;
use xdefend::{DecoyGuard, DecoyOptions, DecoyRoute, Mode, Options, RateLimit, Report};

async fn ok(rep: Option<axum::Extension<Report>>) -> axum::response::Response {
    let rep = rep.map(|x| x.0).unwrap_or_default();
    let mut r = "ok".into_response();
    r.headers_mut().insert("x-ip-unknown", if rep.ip_unknown { "1" } else { "0" }.parse().unwrap());
    r
}

type Told = Arc<Mutex<Vec<String>>>;

fn opts(told: &Told, decoy: &str) -> Options {
    let t = told.clone();
    let on_error: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |e: &str| t.lock().unwrap().push(e.to_string()));
    let decoys = DecoyGuard::new(DecoyOptions { routes: vec![DecoyRoute { decoy_id: "d1".into(), path: decoy.into() }], ..Default::default() });
    Options {
        mode: Mode::Block,
        hints: false,
        decoys: Some(Arc::new(decoys)),
        rate_limit: RateLimit::On { matches: Some(3.0), per_seconds: Some(60.0), hold_seconds: Some(60.0) },
        on_error: Some(on_error),
        ..Default::default()
    }
}

/// The README setup (connect_info = true) or a bare into_make_service.
fn start(o: Options, connect_info: bool) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let app = XDefendLayer::new(o).layer(axum::Router::new().route("/ok", get(ok)));
            if connect_info {
                axum::serve(l, axum::ServiceExt::<Request>::into_make_service_with_connect_info::<SocketAddr>(app)).await.unwrap();
            } else {
                axum::serve(l, axum::ServiceExt::<Request>::into_make_service(app)).await.unwrap();
            }
        });
    });
    addr
}

/// The layer misplaced inside Router::nest("/api", ..).
fn start_nested(o: Options) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            let inner = axum::Router::new().route("/ok", get(ok)).route("/secret", get(ok)).layer(XDefendLayer::new(o));
            let app = axum::Router::new().nest("/api", inner);
            axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
    });
    addr
}

fn get_(addr: SocketAddr, path: &str) -> common::Reply {
    let h = vec![("Host".to_string(), "h.test".to_string()), ("Connection".to_string(), "close".to_string())];
    common::send(addr, common::wire("GET", path, &h, b"", false)).expect("a reply")
}

fn told(t: &Told, what: &str) -> usize {
    t.lock().unwrap().iter().filter(|e| e.contains(what)).count()
}

#[test]
fn with_connect_info_a_decoy_toucher_is_blocked() {
    let t: Told = Default::default();
    let a = start(opts(&t, "/.env"), true);
    let r = get_(a, "/ok");
    assert_eq!((r.status, r.header("x-ip-unknown")), (200, "0"));
    assert_eq!(get_(a, "/.env").status, 404, "the decoy answers believably");
    assert_ne!(get_(a, "/ok").status, 200, "the source that touched the decoy is now blocked");
    assert_eq!(told(&t, "no source IP"), 0);
}

#[test]
fn with_connect_info_a_source_that_keeps_matching_gets_429() {
    let t: Told = Default::default();
    let a = start(opts(&t, "/.env"), true);
    let mut seen = Vec::new();
    for _ in 0..30 {
        let s = get_(a, "/ok?u=http://169.254.169.254/latest/meta-data/").status;
        seen.push(s);
        if s == 429 {
            break;
        }
    }
    assert_eq!(seen.first(), Some(&403));
    assert_eq!(seen.last(), Some(&429), "{:?}", seen);
}

#[test]
fn without_an_ip_the_guard_says_so_once_and_in_the_report() {
    let t: Told = Default::default();
    let a = start(opts(&t, "/.env"), false);
    let r = get_(a, "/ok");
    assert_eq!((r.status, r.header("x-ip-unknown")), (200, "1"));
    assert_eq!(get_(a, "/.env").status, 404);
    assert_eq!(get_(a, "/ok").status, 200, "no IP: nobody can be blocked, which is said, never silent");
    assert_eq!(told(&t, "no source IP"), 1, "{:?}", t.lock().unwrap());
}

#[test]
fn inside_router_nest_the_original_path_is_read_and_it_is_said_once() {
    let t: Told = Default::default();
    let a = start_nested(opts(&t, "/api/secret"));
    assert_eq!(get_(a, "/api/ok").status, 200);
    assert_eq!(get_(a, "/api/secret").status, 404, "the decoy path as the client sent it, not as nest stripped it");
    assert_eq!(told(&t, "inside an axum Router"), 1, "{:?}", t.lock().unwrap());
}
