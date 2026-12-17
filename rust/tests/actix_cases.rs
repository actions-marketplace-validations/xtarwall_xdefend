//! conformance/http-cases.json through the actix-web middleware on a REAL actix server on 127.0.0.1.
mod common;

use actix_web::{web, App, HttpMessage, HttpRequest, HttpResponse, HttpServer};
use futures_util::StreamExt;
use std::net::SocketAddr;
use xdefend::{Mode, Options, Report};

async fn echo(req: HttpRequest, mut payload: web::Payload) -> HttpResponse {
    let rep = req.extensions().get::<Report>().cloned().unwrap_or_default();
    let mut b = Vec::new();
    let mut failed = false;
    while let Some(c) = payload.next().await {
        match c {
            Ok(c) => b.extend_from_slice(&c),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    HttpResponse::build(if failed { actix_web::http::StatusCode::INTERNAL_SERVER_ERROR } else { actix_web::http::StatusCode::OK })
        .insert_header(("x-rule", rep.rule.unwrap_or_default()))
        .insert_header(("x-unread", rep.unread.unwrap_or_default()))
        .insert_header(("x-len", b.len().to_string()))
        .insert_header(("x-hash", common::fnv(&b)))
        .finish()
}

fn start(o: Options) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let mw = xdefend::actix::XDefend::new(o);
    std::thread::spawn(move || {
        actix_web::rt::System::new().block_on(async move {
            HttpServer::new(move || App::new().wrap(mw.clone()).default_service(web::to(echo))).workers(1).listen(l).unwrap().run().await.unwrap();
        });
    });
    addr
}

#[test]
fn http_cases_through_actix() {
    let block = start(Options { mode: Mode::Block, hints: false, ..Default::default() });
    let observe = start(Options { hints: false, ..Default::default() });
    std::thread::sleep(std::time::Duration::from_millis(300));
    common::run_cases("actix", block, observe);
}
