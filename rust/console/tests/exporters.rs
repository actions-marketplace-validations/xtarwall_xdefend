//! The OTLP/HTTP logs and syslog RFC 5424 exporters (the Rust port of console/exporters.js): local fake endpoints only.
#![cfg(feature = "exporters")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use xdefend_console::exporters::{self, ExporterOptions, OtlpOptions, Record, SyslogFormat, SyslogOptions, Value};

fn errs() -> (Arc<Mutex<Vec<String>>>, ExporterOptions) {
    let e = Arc::new(Mutex::new(Vec::new()));
    let e2 = e.clone();
    (e, ExporterOptions { on_error: Some(Arc::new(move |m: &str| e2.lock().unwrap().push(m.to_string()))), ..Default::default() })
}

fn all(e: &Arc<Mutex<Vec<String>>>) -> String {
    e.lock().unwrap().join("\n")
}

fn ev(path: &str) -> xdefend::Event {
    let mut e = xdefend::Event::default();
    e.kind = "rule_match".into();
    e.action = "blocked".into();
    e.rule_id = Some("R-1".into());
    e.method = "GET".into();
    e.path = path.into();
    e.ip = Some("203.0.113.9".into());
    e.timestamp = 1_767_000_000_000.0;
    e
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

// the same record gives the same bytes as console/test/exporters.test.js (and the Python, Go and Ruby golden tests)
#[test]
fn syslog_format_is_the_javascript_one() {
    let bom = char::from_u32(0xFEFF).unwrap();
    let a64 = "a".repeat(64);
    let r = Record { ts: 1_767_000_000_000.0, sev: "high".into(), msg: "line\nbreak".into(), fields: vec![("type".into(), s("response")), ("path".into(), s("/a\"b]c\\")), ("identity.hash".into(), s(&a64))] };
    let f = SyslogFormat { hostname: Some("web-1".into()), proc_id: Some("42".into()), ..Default::default() };
    let want = format!("<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type=\"response\" path=\"/a\\\"b\\]c\\\\\" identity.hash=\"{a64}\"] {bom}linebreak");
    assert_eq!(exporters::format_syslog(&r, &f).as_bytes(), want.as_bytes());
    // no fields: "-" structured data; control, C1 and bidi characters never reach the message; an unknown severity is low
    let msg: String = ['a', char::from_u32(0x202E).unwrap(), 'b', char::from_u32(0x85).unwrap(), 'c'].iter().collect();
    let r2 = Record { ts: 0.0, sev: "nope".into(), msg, fields: vec![] };
    assert_eq!(exporters::format_syslog(&r2, &SyslogFormat::default()).as_bytes(), format!("<109>1 1970-01-01T00:00:00.000Z - xdefend - event - {bom}abc").as_bytes());
    // SD names made safe; numbers as JavaScript writes them
    let r3 = Record { ts: 0.0, sev: "low".into(), msg: String::new(), fields: vec![("a=b c]\"".into(), s("x")), ("n".into(), Value::Num(1.5)), ("z".into(), Value::Num(0.0)), ("ts".into(), Value::Num(1_767_000_000_000.0))] };
    let g = exporters::format_syslog(&r3, &SyslogFormat::default());
    assert!(g.contains("[xdefend@32473 a_b_c__=\"x\" n=\"1.5\" z=\"0\" ts=\"1767000000000\"]"), "{g}");
    // a cut through a surrogate pair is U+FFFD, as JavaScript's slice + UTF-8 encoding gives; an emoji in an SD name is "__"
    let emoji = char::from_u32(0x1F600).unwrap();
    assert_eq!(exporters::inert(&format!("{}{emoji}", "a".repeat(2047)), 2048), format!("{}{}", "a".repeat(2047), char::REPLACEMENT_CHARACTER));
    assert_eq!(exporters::sd_name(&format!("k{emoji}")), "k__");
}

type Hits = Arc<Mutex<Vec<(String, String)>>>;

/// a minimal HTTP/1.1 collector on 127.0.0.1 that records (head, body) and answers `status` after `hold`
fn fake_http(status: u16, hold: Duration) -> (u16, Hits) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits: Hits = Arc::default();
    let h = hits.clone();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let h = h.clone();
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let head_end = loop {
                    let n = c.read(&mut b).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let len: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                while buf.len() < head_end + len {
                    let n = c.read(&mut b).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&b[..n]);
                }
                h.lock().unwrap().push((head, String::from_utf8_lossy(&buf[head_end..]).to_string()));
                thread::sleep(hold);
                let loc = if (300..400).contains(&status) { "Location: http://127.0.0.1:1/elsewhere\r\n" } else { "" };
                let _ = c.write_all(format!("HTTP/1.1 {status} X\r\n{loc}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
            });
        }
    });
    (port, hits)
}

#[test]
fn otlp_posts_otlp_json_with_allow_listed_fields() {
    let (port, hits) = fake_http(200, Duration::ZERO);
    let (e, common) = errs();
    let x = exporters::otlp_log_exporter(OtlpOptions { endpoint: format!("http://127.0.0.1:{port}/v1/logs"), headers: vec![("Authorization".into(), "Bearer COLLECTOR-KEY".into())], common, ..Default::default() }).unwrap();
    assert!(x.push(&ev("/.env")));
    assert!(x.push(&ev("/.git/config")));
    x.flush();
    let st = x.stats();
    assert_eq!((st.sent, st.failed, st.dropped), (2, 0, 0), "{}", all(&e));
    x.close();
    let h = hits.lock().unwrap();
    assert_eq!(h.len(), 1);
    let (head, body) = &h[0];
    assert!(head.starts_with("POST /v1/logs HTTP/1.1"), "{head}");
    assert!(head.contains("Bearer COLLECTOR-KEY") && head.to_ascii_lowercase().contains("content-type: application/json"), "{head}");
    assert!(body.starts_with("{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"xdefend\"}}]},\"scopeLogs\":[{\"scope\":{\"name\":\"xdefend\"},\"logRecords\":[{\"timeUnixNano\":\"1767000000000000000\""), "{body}");
    assert!(body.contains("{\"key\":\"xdefend.path\",\"value\":{\"stringValue\":\"/.env\"}}"), "{body}");
    assert!(body.contains("{\"key\":\"xdefend.timestamp\",\"value\":{\"intValue\":\"1767000000000\"}}"), "{body}");
    assert!(body.contains("\"severityText\":\"WARN\"") && !body.contains("COLLECTOR-KEY"), "{body}");
}

#[test]
fn otlp_https_only_no_credentials_no_crlf_headers() {
    let mk = |ep: &str, hd: Vec<(String, String)>| exporters::otlp_log_exporter(OtlpOptions { endpoint: ep.into(), headers: hd, ..Default::default() }).err().unwrap_or_default();
    assert!(mk("http://collector.example/v1/logs", vec![]).contains("https"));
    assert!(mk("https://u:p@collector.example/v1/logs", vec![]).contains("user name"));
    assert!(mk("/v1/logs", vec![]).contains("absolute"));
    assert!(mk("https://c.example/", vec![("X-A".into(), "v\r\nX-Evil: 1".into())]).contains("not a valid header"));
    assert!(mk("https://c.example/", vec![("Bad Name".into(), "v".into())]).contains("(bad name)"));
    let e = mk("https://c.example/", vec![("Host".into(), "other.example".into())]);
    assert!(e.contains("not a valid header") && !e.contains("other.example"), "{e}");
    assert!(mk("https://c.example/", vec![]).is_empty(), "a good endpoint builds");
}

#[test]
fn otlp_redirect_never_followed_errors_name_the_host_only() {
    let (port, hits) = fake_http(302, Duration::ZERO);
    let (e, common) = errs();
    let x = exporters::otlp_log_exporter(OtlpOptions { endpoint: format!("http://127.0.0.1:{port}/v1/logs?token=QUERY-SECRET"), headers: vec![("Authorization".into(), "Bearer COLLECTOR-KEY".into())], common, ..Default::default() }).unwrap();
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().failed, 1);
    x.close();
    assert_eq!(hits.lock().unwrap().len(), 1, "the redirect is never followed");
    let m = all(&e);
    assert!(m.contains(&format!("HTTP 302 from 127.0.0.1:{port}")) && !m.contains("QUERY-SECRET") && !m.contains("COLLECTOR-KEY"), "{m}");
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (e, common) = errs();
    let x = exporters::otlp_log_exporter(OtlpOptions { endpoint: format!("http://127.0.0.1:{dead}/v1/logs"), common, ..Default::default() }).unwrap();
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().failed, 1);
    assert!(all(&e).contains(&format!("request to 127.0.0.1:{dead} failed")), "{}", all(&e));
}

// one total deadline: a collector that takes the request and never answers fails the batch at the timeout; push never waits
#[test]
fn otlp_one_total_deadline_and_bounded_queue() {
    let (port, _hits) = fake_http(200, Duration::from_secs(5));
    let (e, mut common) = errs();
    common.timeout_ms = 400;
    common.max_queue = 2;
    common.batch_size = 1;
    common.flush_ms = 10;
    let x = exporters::otlp_log_exporter(OtlpOptions { endpoint: format!("http://127.0.0.1:{port}/v1/logs"), common, ..Default::default() }).unwrap();
    let t0 = Instant::now();
    let ok = (0..10).filter(|_| x.push(&ev("/.env"))).count();
    assert!(t0.elapsed() < Duration::from_millis(300), "push never waits");
    assert!(ok <= 3, "two queued plus at most one already taken by the sender: {ok}");
    let t1 = Instant::now();
    x.flush();
    assert!(t1.elapsed() < Duration::from_millis(400 * 4 + 1500), "flush bounded: {:?}", t1.elapsed());
    let m = all(&e);
    assert_eq!(m.matches("queue full").count(), 1, "{m}");
    assert!(m.contains("timed out after 400 ms"), "{m}");
}

/// a throwaway CA and a leaf for 127.0.0.1 (IP SAN only), made at test time with the openssl command line
fn certs() -> (String, rustls::ServerConfig) {
    let dir = std::env::temp_dir().join(format!("xd-exp-{}-{:?}", std::process::id(), thread::current().id()).replace(['(', ')'], ""));
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_string_lossy().to_string();
    std::fs::write(p("ext.cnf"), "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n").unwrap();
    let run = |args: &[&str]| {
        let o = Command::new("openssl").args(args).output().expect("openssl on PATH");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    let ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
    run(&[&["req", "-x509"], &ec[..], &["-subj", "/CN=xd-test-ca", "-days", "1", "-keyout", &p("ca.key"), "-out", &p("ca.pem"), "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"]].concat());
    run(&[&["req", "-new"], &ec[..], &["-subj", "/CN=xd-test-leaf", "-keyout", &p("leaf.key"), "-out", &p("leaf.csr")]].concat());
    run(&["x509", "-req", "-in", &p("leaf.csr"), "-CA", &p("ca.pem"), "-CAkey", &p("ca.key"), "-set_serial", "2", "-days", "1", "-out", &p("leaf.pem"), "-extfile", &p("ext.cnf")]);
    let ca = std::fs::read_to_string(p("ca.pem")).unwrap();
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(p("leaf.pem")).unwrap().map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_file(p("leaf.key")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    (ca, cfg)
}

/// a collector on 127.0.0.1 (TLS when cfg is set) keeping every byte it reads, from up to `conns` connections
fn collector(cfg: Option<Arc<rustls::ServerConfig>>, conns: usize) -> (u16, thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let mut got = Vec::new();
        for _ in 0..conns {
            let Ok((mut s, _)) = l.accept() else { break };
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            match &cfg {
                None => {
                    let _ = s.read_to_end(&mut got);
                }
                Some(c) => {
                    let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(c.clone()).unwrap(), s);
                    let mut b = [0u8; 8192];
                    while let Ok(n) = t.read(&mut b) {
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&b[..n]);
                    }
                }
            }
        }
        got
    });
    (port, h)
}

fn frames(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let sp = i + buf[i..].iter().position(|b| *b == b' ').unwrap();
        let n: usize = std::str::from_utf8(&buf[i..sp]).unwrap().parse().unwrap();
        out.push(String::from_utf8(buf[sp + 1..sp + 1 + n].to_vec()).unwrap());
        i = sp + 1 + n;
    }
    out
}

#[test]
fn syslog_plain_tcp_loopback_only_and_frames_arrive() {
    assert!(exporters::syslog_exporter(SyslogOptions { host: "logs.example".into(), plain_tcp: true, ..Default::default() }).is_err());
    assert!(exporters::syslog_exporter(SyslogOptions { host: "bad host".into(), ..Default::default() }).is_err());
    let (port, h) = collector(None, 1);
    let (e, mut common) = errs();
    common.batch_size = 2;
    common.fields = Some(Arc::new(|ev: &xdefend::Event| {
        let mut f = exporters::default_fields(ev);
        f.push(("seen".into(), Value::Str(ev.path.clone())));
        f
    }));
    let x = exporters::syslog_exporter(SyslogOptions { host: "127.0.0.1".into(), port, plain_tcp: true, hostname: Some("web-1".into()), common, ..Default::default() }).unwrap();
    let mut cut = ev("/.env;jsessionid=SESSION-SECRET");
    cut.report_path = Some("/.env".into());
    x.push(&ev("/.env"));
    x.push(&cut);
    x.flush();
    assert_eq!(x.stats().sent, 2, "{}", all(&e));
    x.close();
    let fr = frames(&h.join().unwrap());
    assert_eq!(fr.len(), 2);
    let bom = char::from_u32(0xFEFF).unwrap();
    assert!(fr[0].starts_with("<108>1 2025-12-29T09:20:00.000Z web-1 xdefend "), "{}", fr[0]);
    assert!(fr[0].ends_with(&format!(" rule_match [xdefend@32473 type=\"rule_match\" action=\"blocked\" ruleId=\"R-1\" method=\"GET\" path=\"/.env\" ip=\"203.0.113.9\" timestamp=\"1767000000000\" seen=\"/.env\"] {bom}rule_match blocked GET /.env")), "{}", fr[0]);
    assert!(fr[1].contains("seen=\"/.env\"") && !fr[1].contains("SESSION-SECRET"), "formatters get the cut path: {}", fr[1]);
}

#[test]
fn syslog_tls_refuses_an_unknown_certificate_and_a_wrong_name_and_accepts_its_ca() {
    let (ca, cfg) = certs();
    let (port, h) = collector(Some(Arc::new(cfg)), 3);
    let (e, common) = errs();
    let base = SyslogOptions { host: "127.0.0.1".into(), port, hostname: Some("web-1".into()), common, ..Default::default() };
    let x = exporters::syslog_exporter(base.clone()).unwrap();
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().failed, 1, "the webpki roots do not know a private CA");
    x.close();
    let x = exporters::syslog_exporter(SyslogOptions { ca_pem: Some(ca.clone()), server_name: Some("logs.example".into()), ..base.clone() }).unwrap();
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().failed, 1, "the CA is right but the name is not");
    x.close();
    let x = exporters::syslog_exporter(SyslogOptions { ca_pem: Some(ca), ..base }).unwrap();
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().sent, 1, "{}", all(&e));
    x.close();
    let fr = frames(&h.join().unwrap());
    assert_eq!(fr.len(), 1);
    assert!(fr[0].contains(" web-1 xdefend "), "{}", fr[0]);
    assert!(all(&e).contains(&format!("127.0.0.1:{port}")), "{}", all(&e));
}

#[test]
fn otlp_tls_private_ca_for_this_exporter_only() {
    let (ca, cfg) = certs();
    let cfg = Arc::new(cfg);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(0));
    let h2 = hits.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { return };
            let cfg = cfg.clone();
            let h2 = h2.clone();
            thread::spawn(move || {
                let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), s);
                let mut b = [0u8; 65536];
                let mut got = Vec::new();
                while let Ok(n) = t.read(&mut b) {
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&b[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                if !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    return; // a refused handshake: no request
                }
                *h2.lock().unwrap() += 1;
                let _ = t.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = t.flush();
            });
        }
    });
    let (e, common) = errs();
    let mk = |host: &str, ca: Option<String>| exporters::otlp_log_exporter(OtlpOptions { endpoint: format!("https://{host}:{port}/v1/logs"), ca_pem: ca, common: common.clone(), ..Default::default() }).unwrap();
    let x = mk("127.0.0.1", None);
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().failed, 1, "unknown CA refused");
    let x = mk("localhost", Some(ca.clone()));
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().failed, 1, "right CA, wrong name: refused");
    assert_eq!(*hits.lock().unwrap(), 0);
    let x = mk("127.0.0.1", Some(ca));
    x.push(&ev("/.env"));
    x.flush();
    assert_eq!(x.stats().sent, 1, "{}", all(&e));
}

// a server that accepts and never reads: the write is cut at the one deadline, flush and close return
#[test]
fn syslog_write_has_one_deadline() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let keep = thread::spawn(move || l.accept().map(|(s, _)| s).ok());
    let big = "x".repeat(2048);
    let (e, mut common) = errs();
    common.timeout_ms = 500;
    common.batch_size = 1000;
    common.max_queue = 5000;
    let b2 = big.clone();
    common.describe = Some(Arc::new(move |_: &xdefend::Event| b2.clone()));
    common.fields = Some(Arc::new(move |_: &xdefend::Event| ["a", "b", "c", "d"].iter().map(|k| (k.to_string(), Value::Str(big.clone()))).collect()));
    let x = exporters::syslog_exporter(SyslogOptions { host: "127.0.0.1".into(), port, plain_tcp: true, common, ..Default::default() }).unwrap();
    for _ in 0..4000 {
        x.push(&ev("/.env"));
    }
    let t0 = Instant::now();
    x.flush();
    x.close();
    assert!(t0.elapsed() < Duration::from_millis(4 * 500 + 2000), "flush + close bounded: {:?}", t0.elapsed());
    assert!(x.stats().failed > 0);
    assert!(all(&e).contains(&format!("timed out after 500 ms (127.0.0.1:{port})")), "{}", all(&e));
    drop(keep.join().unwrap());
    let _: Option<TcpStream> = None;
}

#[test]
fn formatter_panic_drops_the_event_only() {
    let (port, _hits) = fake_http(200, Duration::ZERO);
    let (e, mut common) = errs();
    let n = Arc::new(Mutex::new(0));
    common.describe = Some(Arc::new(move |ev: &xdefend::Event| {
        let mut k = n.lock().unwrap();
        *k += 1;
        if *k == 1 {
            drop(k);
            panic!("boom");
        }
        format!("ok {}", ev.path)
    }));
    let x = exporters::otlp_log_exporter(OtlpOptions { endpoint: format!("http://127.0.0.1:{port}/v1/logs"), common, ..Default::default() }).unwrap();
    assert!(!x.push(&ev("/.env")));
    assert!(x.push(&ev("/.env")));
    x.flush();
    let st = x.stats();
    assert_eq!((st.sent, st.dropped), (1, 1));
    x.close();
    assert!(!x.push(&ev("/.env")), "closed");
    assert!(all(&e).contains("formatter panicked"));
}
