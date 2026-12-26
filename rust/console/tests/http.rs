//! The default transport against loopback servers on 127.0.0.1 (never a real console): one deadline over the whole
//! exchange incl. a trickling body, no redirect followed, no environment proxy, statuses returned as statuses, the 1 MB
//! answer cap, and a signed answer applied end to end.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use xdefend::{Mode, Options, XDefend};
use xdefend_console::*;

const ORG: &str = "0b7c6a52-1f2e-4d3c-9b8a-7f6e5d4c3b2a";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// Reads one request (head + Content-Length body); returns the request line.
fn read_req(c: &mut TcpStream) -> String {
    let mut r = BufReader::new(c.try_clone().unwrap());
    let mut first = String::new();
    r.read_line(&mut first).unwrap();
    let mut len = 0usize;
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).unwrap() == 0 || l == "\r\n" {
            break;
        }
        if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap();
        }
    }
    let mut b = vec![0u8; len];
    r.read_exact(&mut b).unwrap();
    first
}

/// A server that answers each connection with `f`; counts connections.
fn serve(f: impl Fn(&mut TcpStream) + Send + Sync + 'static) -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    let f = Arc::new(f);
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = match c {
                Ok(c) => c,
                Err(_) => return,
            };
            n2.fetch_add(1, Ordering::SeqCst);
            let f = f.clone();
            std::thread::spawn(move || {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    read_req(&mut c);
                    f(&mut c);
                }));
            });
        }
    });
    (url, n)
}

fn post(t: &HttpTransport, url: &str, timeout_ms: u64) -> (Result<Reply, String>, Duration) {
    let at = Instant::now();
    let r = t.post(&format!("{}/api/defend/pull", url), &[("content-type", "application/json")], b"{}", Duration::from_millis(timeout_ms));
    (r, at.elapsed())
}

#[test]
fn a_trickling_body_is_cut_off_at_the_one_deadline() {
    let (url, _) = serve(|c| {
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nContent-Type: application/json\r\n\r\n");
        for _ in 0..64 {
            if c.write_all(b" ").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    });
    let t = HttpTransport::new(2);
    let (r, took) = post(&t, &url, 1000);
    assert!(took < Duration::from_millis(1600), "the whole exchange incl. the body is bounded by the timeout: {:?}", took);
    let r = r.unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_none(), "a body that did not arrive whole is not used");
    // the same through the reporter: a pull whose answer trickles never applies and frees its slot
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { console_url: url, org_id: ORG.into(), trip_key: KEY.into(), timeout_ms: Some(500.0), ..Default::default() }).unwrap());
    let g = XDefend::new(Options { reporter: Some(rep.clone()), ..Default::default() });
    let at = Instant::now();
    g.pull();
    assert!(g.drain(Duration::from_secs(3)));
    assert!(at.elapsed() < Duration::from_millis(1500), "{:?}", at.elapsed());
    assert_eq!(g.mode(), Mode::Observe);
}

#[test]
fn a_redirect_is_never_followed_and_statuses_come_back_as_statuses() {
    let (target, hits) = serve(|c| {
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    });
    let loc = format!("{}/elsewhere", target);
    let (url, _) = serve(move |c| {
        let _ = write!(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n", loc);
    });
    let t = HttpTransport::new(2);
    let (r, _) = post(&t, &url, 2000);
    assert_eq!(r.unwrap().status, 307);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the signed body never goes anywhere else");
    for (code, line) in [(429u16, "429 Too Many Requests"), (503, "503 Service Unavailable"), (400, "400 Bad Request")] {
        let (u, _) = serve(move |c| {
            let _ = write!(c, "HTTP/1.1 {}\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n", line);
        });
        let r = post(&t, &u, 2000).0.unwrap();
        assert_eq!(r.status, code);
        assert_eq!(r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("retry-after")).map(|(_, v)| v.as_str()), Some("1"));
    }
    let r = post(&t, "http://127.0.0.1:1", 1000).0;
    assert!(r.is_err(), "unreachable is an error (status 0)");
}

#[test]
fn no_environment_proxy_is_used() {
    let (proxy, proxied) = serve(|c| {
        let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
    });
    let (url, direct) = serve(|c| {
        let _ = c.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
    });
    for k in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(k, &proxy);
    }
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");
    let r = post(&HttpTransport::new(1), &url, 2000).0.unwrap();
    assert_eq!(r.status, 204);
    assert_eq!((proxied.load(Ordering::SeqCst), direct.load(Ordering::SeqCst)), (0, 1));
}

#[test]
fn an_answer_over_one_megabyte_is_never_read_whole() {
    let (url, _) = serve(|c| {
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000001\r\n\r\n");
        let _ = c.write_all(&vec![b' '; 1_000_001]);
    });
    let t = HttpTransport::new(1);
    assert!(post(&t, &url, 3000).0.unwrap().body.is_none(), "declared over 1 MB: not read");
    let (url, _) = serve(|c| {
        // no length: read until close, at most 1 MB + 1 byte
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        let _ = c.write_all(&vec![b' '; 1_200_000]);
    });
    let b = post(&t, &url, 3000).0.unwrap().body.unwrap();
    assert_eq!(b.len(), MAX_ANSWER + 1);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[test]
fn a_signed_answer_over_http_switches_the_guard() {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&(0u8..32).collect::<Vec<u8>>()).unwrap();
    m.update(DEFEND_KEY_CONTEXT.as_bytes());
    let key = m.finalize().into_bytes().to_vec();
    let (url, _) = serve(move |c| {
        let body = format!(r#"{{"orgId":"{}","mode":"block"}}"#, ORG);
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
        m.update(format!("{}.{}", t, body).as_bytes());
        let _ = write!(c, "HTTP/1.1 200 OK\r\n{}: t={},v1={}\r\nContent-Length: {}\r\n\r\n{}", SIGNATURE_HEADER, t, hex(&m.finalize().into_bytes()), body.len(), body);
    });
    let rep = Arc::new(ConsoleReporter::new(ConsoleOptions { console_url: url, org_id: ORG.into(), trip_key: KEY.into(), ..Default::default() }).unwrap());
    let g = XDefend::new(Options { reporter: Some(rep.clone()), ..Default::default() });
    g.pull();
    assert!(g.drain(Duration::from_secs(5)));
    assert_eq!(g.mode(), Mode::Block);
}
