//! Raw HTTP over a real socket to a real server on 127.0.0.1, and the shared http-cases.json.
#![allow(dead_code)]
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;
use xdefend::__internals::json_parse;
use xdefend::JsValue;

pub fn fnv(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &c in b {
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, n: &str) -> &str {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str()).unwrap_or("")
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// (status, headers, body, complete)
fn parse(buf: &[u8]) -> Option<(Reply, bool)> {
    let he = find(buf, b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..he]).to_string();
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))).collect();
    let rest = &buf[he + 4..];
    let mut r = Reply { status, headers, body: Vec::new() };
    if let Some(n) = r.headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse::<usize>().ok()) {
        let done = rest.len() >= n;
        r.body = rest[..rest.len().min(n)].to_vec();
        return Some((r, done));
    }
    if r.header("transfer-encoding").eq_ignore_ascii_case("chunked") {
        let mut i = 0;
        loop {
            let le = match find(&rest[i..], b"\r\n") {
                Some(x) => x,
                None => return Some((r, false)),
            };
            let n = usize::from_str_radix(String::from_utf8_lossy(&rest[i..i + le]).trim(), 16).unwrap_or(0);
            i += le + 2;
            if n == 0 {
                return Some((r, true));
            }
            if rest.len() < i + n + 2 {
                return Some((r, false));
            }
            r.body.extend_from_slice(&rest[i..i + n]);
            i += n + 2;
        }
    }
    r.body = rest.to_vec();
    Some((r, false))
}

/// Sends raw bytes (in a writer thread: the server may answer before it reads them all) and reads the answer.
pub fn send(addr: SocketAddr, raw: Vec<u8>) -> Option<Reply> {
    let s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    let mut w = s.try_clone().ok()?;
    let writer = std::thread::spawn(move || {
        let _ = w.write_all(&raw);
        let _ = w.flush();
    });
    let mut r = s;
    let mut buf = Vec::new();
    let mut tmp = vec![0u8; 1 << 16];
    let mut out = None;
    loop {
        match r.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some((rep, true)) = parse(&buf) {
                    out = Some(rep);
                    break;
                }
            }
        }
    }
    let _ = r.shutdown(Shutdown::Both);
    let _ = writer.join();
    out.or_else(|| parse(&buf).map(|x| x.0))
}

pub fn wire(method: &str, target: &str, headers: &[(String, String)], body: &[u8], chunked: bool) -> Vec<u8> {
    let mut b = format!("{} {} HTTP/1.1\r\n", method, target).into_bytes();
    for (k, v) in headers {
        b.extend_from_slice(format!("{}: {}\r\n", k, v).as_bytes());
    }
    b.extend_from_slice(b"\r\n");
    if chunked {
        for c in body.chunks(4096) {
            b.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            b.extend_from_slice(c);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(b"0\r\n\r\n");
    } else {
        b.extend_from_slice(body);
    }
    b
}

pub fn b64decode(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let t: Vec<u8> = s.bytes().filter(|&c| c != b'=' && !c.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for c in t.chunks(4) {
        let mut n = 0u32;
        for (i, &x) in c.iter().enumerate() {
            n |= (val(x) as u32) << (18 - 6 * i);
        }
        let k = c.len() - 1;
        for i in 0..k {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    out
}

pub struct Case {
    pub id: String,
    pub about: String,
    pub raw: Vec<u8>,
    pub body: Vec<u8>,
    pub block: u16,
    pub observe: bool,
    /// the case asks for a guard with strict_uploads on (server-level; the runner routes it to the strict server pair)
    pub strict: bool,
}

/// the capabilities this port's adapter advertises; a case requiring one it does not is skipped (conformance/README.md)
pub const CAPS: &[&str] = &["strictUploads"];

pub fn repo_file(rel: &str) -> Option<String> {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(rel)).ok()
}

pub fn cases() -> Vec<Case> {
    let text = match repo_file("conformance/http-cases.json") {
        Some(t) => t,
        None => return Vec::new(),
    };
    let v = json_parse(&text).expect("http-cases.json");
    v.get("cases")
        .and_then(|c| c.as_array())
        .expect("cases")
        .iter()
        // capability-gating (conformance/README.md): a case requiring a capability this port does not advertise is skipped
        .filter(|c| c.get("requires").and_then(|r| r.as_array()).map_or(true, |a| a.iter().all(|x| x.as_str().is_some_and(|s| CAPS.contains(&s)))))
        .map(|c| {
            let s = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let headers: Vec<(String, String)> = c
                .get("headers")
                .and_then(|h| h.as_array())
                .map(|a| a.iter().filter_map(|p| p.as_array().map(|p| (p[0].as_str().unwrap_or("").to_string(), p[1].as_str().unwrap_or("").to_string()))).collect())
                .unwrap_or_default();
            let body = b64decode(&s("body64"));
            let chunked = matches!(c.get("chunked"), Some(JsValue::Bool(true)));
            Case {
                id: s("id"),
                about: s("about"),
                raw: wire(&s("method"), &s("target"), &headers, &body, chunked),
                body,
                block: c.get("block").and_then(|x| x.as_f64()).unwrap_or(0.0) as u16,
                observe: matches!(c.get("observe"), Some(JsValue::Bool(true))),
                strict: matches!(c.get("options").and_then(|o| o.get("strictUploads")), Some(JsValue::Bool(true))),
            }
        })
        .collect()
}

/// tests/http-cases-rust.json: the cases where a Rust stack hands the app different bytes than Node, with the
/// decision Rust gives, why, and the test that proves it. (id, stack) -> (block, observe)
pub fn deviations(stack: &str) -> Vec<(String, u16, bool)> {
    let text = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/http-cases-rust.json")).expect("tests/http-cases-rust.json");
    let v = json_parse(&text).expect("http-cases-rust.json");
    v.get("cases")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter(|c| c.get("stack").and_then(|x| x.as_str()) == Some(stack))
                .map(|c| {
                    let r = c.get("rust").expect("rust");
                    assert!(c.get("why").and_then(|x| x.as_str()).is_some_and(|w| !w.is_empty()), "a deviation needs a why");
                    assert!(c.get("proof").and_then(|x| x.as_str()).is_some_and(|w| !w.is_empty()), "a deviation needs a proof test");
                    (
                        c.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        r.get("block").and_then(|x| x.as_f64()).unwrap_or(0.0) as u16,
                        matches!(r.get("observe"), Some(JsValue::Bool(true))),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Runs every http case through a block-mode and an observe-mode server of one stack. The strict pair runs a guard with
/// strict_uploads on; a case that asks for it (its options.strictUploads) is routed there (strict_uploads is a guard-wide
/// option, set when the server builds the guard), the rest to the plain pair.
pub fn run_cases(stack: &str, block: SocketAddr, observe: SocketAddr, block_strict: SocketAddr, observe_strict: SocketAddr) {
    let dev = deviations(stack);
    let mut bad = Vec::new();
    let all = cases();
    if all.is_empty() {
        return;
    }
    for c in &all {
        let (bl, ob) = if c.strict { (block_strict, observe_strict) } else { (block, observe) };
        let b = send(bl, c.raw.clone());
        let o = send(ob, c.raw.clone());
        let (bs, ok_b) = match &b {
            Some(r) => (r.status, r.status != 200 || (r.header("x-hash") == fnv(&c.body))),
            None => (0, false),
        };
        let (obs, ok_o) = match &o {
            Some(r) if r.status == 200 => (!r.header("x-rule").is_empty() || !r.header("x-unread").is_empty(), r.header("x-hash") == fnv(&c.body)),
            Some(_) => (false, true),
            None => (false, false),
        };
        if !ok_b || !ok_o {
            bad.push(format!("{}: the app did not get the body unchanged (block {:?} observe {:?})", c.id, b.as_ref().map(|r| r.header("x-len").to_string()), o.as_ref().map(|r| r.header("x-len").to_string())));
        }
        let want = match dev.iter().find(|d| d.0 == c.id) {
            Some(d) => {
                if d.1 == c.block && d.2 == c.observe {
                    bad.push(format!("{}: listed in http-cases-rust.json but Rust gives the JS answer now: remove it", c.id));
                }
                (d.1, d.2)
            }
            None => (c.block, c.observe),
        };
        if (bs, obs) != want {
            bad.push(format!("{} [{}]: got block {} observe {} (rule {:?} unread {:?}), want block {} observe {} ({})", c.id, stack, bs, obs, o.as_ref().map(|r| r.header("x-rule").to_string()), o.as_ref().map(|r| r.header("x-unread").to_string()), want.0, want.1, c.about));
        }
    }
    println!("{}: {} http cases, {} listed deviations", stack, all.len(), dev.len());
    assert!(bad.is_empty(), "{} http-cases differences:\n{}", bad.len(), bad.join("\n"));
}
