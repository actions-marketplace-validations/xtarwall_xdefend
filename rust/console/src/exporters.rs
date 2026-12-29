//! Opt-in network exporters for the guard's events (cargo feature `exporters`, default off), the Rust port of
//! `@xtarwall/xdefend-console/exporters` (row 67). Nothing is sent unless you build an exporter and call `push(&ev)` from
//! your guard's `on_event`.
//!
//! - [`otlp_log_exporter`]: OpenTelemetry logs, OTLP/HTTP JSON, POST to the exact endpoint you give
//!   (`https://collector:4318/v1/logs`) through ureq with rustls: no environment proxy, no redirect followed, the
//!   certificate and host name always verified (the webpki roots, or ONLY your private CA through `ca_pem`), nothing kept
//!   alive, the response body never read, one total deadline per request.
//! - [`syslog_exporter`]: syslog RFC 5424 over TLS (RFC 5425 octet counting, port 6514) with rustls; the same bytes as the
//!   JavaScript exporter for the same record. One total deadline covers connect, handshake and write (the socket is shut
//!   down when it passes), and the close.
//!
//! Every exporter: a bounded queue (`max_queue`, default 1000): `push` never blocks and never panics; a full queue DROPS
//! the new event (counted, `on_error` told at most once a second). One sender thread; a failed send drops that batch
//! (never retried). Plain http / plain TCP only to localhost, 127.0.0.1 or ::1. Errors name the host only. Formatters see
//! the path cut from the raw target (`report_path`), never the raw path.

use std::collections::VecDeque;
use std::io::Write;
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use xdefend::Event;

/// One field value: a string, a number, an integer or a bool.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Num(f64),
    Int(i64),
    Bool(bool),
}

/// One queued event as the exporters send it: `ts` in ms since the epoch, `sev`, the message and the fields in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub ts: f64,
    pub sev: String,
    pub msg: String,
    pub fields: Vec<(String, Value)>,
}

/// What an exporter did so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExporterStats {
    pub queued: usize,
    pub sent: usize,
    pub dropped: usize,
    pub failed: usize,
}

pub type TextFn = Arc<dyn Fn(&Event) -> String + Send + Sync>;
pub type FieldsFn = Arc<dyn Fn(&Event) -> Vec<(String, Value)> + Send + Sync>;
pub type ErrorFn = Arc<dyn Fn(&str) + Send + Sync>;

/// The queue and formatting options every exporter shares; 0 / None = the default.
#[derive(Clone, Default)]
pub struct ExporterOptions {
    /// 1..100000, default 1000
    pub max_queue: usize,
    /// 1..1000, default 100
    pub batch_size: usize,
    /// 10..60000 ms, default 1000
    pub flush_ms: u64,
    /// one total deadline per request / connect + handshake + write, 100..60000 ms, default 5000
    pub timeout_ms: u64,
    /// told about drops and failed sends (host only); a panic in it is swallowed
    pub on_error: Option<ErrorFn>,
    pub describe: Option<TextFn>,
    /// critical, high, medium, low or info
    pub severity: Option<TextFn>,
    pub fields: Option<FieldsFn>,
}

/// Options of [`otlp_log_exporter`].
#[derive(Clone, Default)]
pub struct OtlpOptions {
    pub common: ExporterOptions,
    /// `https://collector:4318/v1/logs` (plain http only for localhost, 127.0.0.1, [::1])
    pub endpoint: String,
    /// request headers (e.g. Authorization); names and values are checked, no CR, LF or NUL
    pub headers: Vec<(String, String)>,
    /// resource service.name, default "xdefend"
    pub service_name: String,
    /// PEM certificate(s) of a private CA: the ONLY roots this exporter trusts; None = the webpki roots
    pub ca_pem: Option<String>,
}

/// Options of [`syslog_exporter`].
#[derive(Clone, Default)]
pub struct SyslogOptions {
    pub common: ExporterOptions,
    /// host name or address (an IPv6 address may be in brackets)
    pub host: String,
    /// default 6514 (TLS) or 601 (plain TCP)
    pub port: u16,
    /// plain TCP: only for localhost, 127.0.0.1 or ::1
    pub plain_tcp: bool,
    /// PEM certificate(s) of a private CA: the ONLY roots this exporter trusts. Certificate checks cannot be turned off.
    pub ca_pem: Option<String>,
    /// the name the certificate must carry when it differs from host
    pub server_name: Option<String>,
    /// 0..23, default 13 (log audit)
    pub facility: Option<u8>,
    /// default "xdefend"
    pub app_name: Option<String>,
    /// default this machine's name (HOSTNAME), else "-"
    pub hostname: Option<String>,
}

/// The RFC 5424 header of [`format_syslog`]; None = facility 13, app "xdefend", host and process "-", SD-ID xdefend@32473.
#[derive(Clone, Debug, Default)]
pub struct SyslogFormat {
    pub facility: Option<u8>,
    pub app_name: Option<String>,
    pub hostname: Option<String>,
    pub proc_id: Option<String>,
    pub sd_id: Option<String>,
}

fn sev_table(s: &str) -> Option<(u32, &'static str, u32)> {
    match s {
        "critical" => Some((21, "FATAL", 2)),
        "high" => Some((17, "ERROR", 3)),
        "medium" => Some((13, "WARN", 4)),
        "low" => Some((9, "INFO", 5)),
        "info" => Some((9, "INFO", 6)),
        _ => None,
    }
}

const MAX_ISO_MS: f64 = 253_402_300_799_999.0; // year 9999: anything else is the push time

fn clamp<T: Ord + Copy + Default>(v: T, lo: T, hi: T, d: T) -> T {
    if v == T::default() {
        d
    } else {
        v.max(lo).min(hi)
    }
}

fn invisible(c: char) -> bool {
    let u = c as u32;
    u <= 0x1f || (0x7f..=0x9f).contains(&u) || u == 0x200e || u == 0x200f || (0x202a..=0x202e).contains(&u) || (0x2066..=0x2069).contains(&u)
}

/// Drops control, C1 and bidi characters and cuts to `max` UTF-16 units, as JavaScript's replace + slice; a cut through
/// a surrogate pair is U+FFFD, which is what JavaScript's UTF-8 encoding writes for the lone half.
pub fn inert(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max * 3));
    let mut n = 0;
    for c in s.chars().filter(|c| !invisible(*c)) {
        let w = c.len_utf16();
        if n + w > max {
            if n < max {
                out.push(char::REPLACEMENT_CHARACTER);
            }
            break;
        }
        n += w;
        out.push(c);
    }
    out
}

/// a number as JavaScript's String(n) writes the values events carry (no exponent)
fn js_number(n: f64) -> String {
    if n.is_nan() {
        "NaN".into()
    } else if n.is_infinite() {
        if n > 0.0 { "Infinity".into() } else { "-Infinity".into() }
    } else if n == 0.0 {
        "0".into()
    } else {
        format!("{n}")
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The allow-list a record carries when no `fields` function is given (the event's path is already the cut one).
pub fn default_fields(ev: &Event) -> Vec<(String, Value)> {
    let mut f = Vec::new();
    let mut s = |k: &str, v: &str| f.push((k.to_string(), Value::Str(inert(v, 512))));
    if !ev.kind.is_empty() {
        s("type", &ev.kind);
    }
    if !ev.action.is_empty() {
        s("action", &ev.action);
    }
    if let Some(r) = &ev.rule_id {
        s("ruleId", r);
    }
    if !ev.method.is_empty() {
        s("method", &ev.method);
    }
    if !ev.path.is_empty() {
        s("path", &ev.path);
    }
    if let Some(ip) = &ev.ip {
        s("ip", ip);
    }
    if ev.timestamp.is_finite() {
        f.push(("timestamp".into(), Value::Num(ev.timestamp)));
    }
    if let Some(x) = ev.expires.filter(|x| x.is_finite()) {
        f.push(("expires".into(), Value::Num(x)));
    }
    if let Some(id) = ev.identity.as_ref().filter(|id| is_hex64(&id.hash)) {
        f.push(("identity.hash".into(), Value::Str(id.hash.clone())));
    }
    f
}

fn default_severity(ev: &Event) -> String {
    match ev.kind.as_str() {
        "response" | "decoy_hit" | "slam_blocked" => "high",
        _ if ev.action == "blocked" => "medium",
        _ => "low",
    }
    .into()
}

fn default_describe(ev: &Event) -> String {
    let mut s = if ev.kind.is_empty() { "event".to_string() } else { ev.kind.clone() };
    for p in [&ev.action, &ev.method, &ev.path] {
        if !p.is_empty() {
            s.push(' ');
            s.push_str(p);
        }
    }
    s
}

fn now_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as f64).unwrap_or(0.0)
}

trait Sender: Send {
    fn send(&mut self, batch: &[Record]) -> Result<(), String>;
    fn close(&mut self) {}
}

struct State {
    q: VecDeque<Record>,
    stats: ExporterStats,
    closed: bool,
    drop_told: Option<Instant>,
    flush_req: u64,
    flush_done: u64,
}

struct Shared {
    name: &'static str,
    max_queue: usize,
    batch: usize,
    flush_every: Duration,
    on_error: Option<ErrorFn>,
    describe: TextFn,
    severity: TextFn,
    fields: FieldsFn,
    st: Mutex<State>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn tell(&self, msg: &str) {
        if let Some(f) = &self.on_error {
            let _ = catch_unwind(AssertUnwindSafe(|| f(msg))); // never break the caller
        }
    }
}

/// A built exporter: `push` from `on_event`, `close` at shutdown (dropping it closes it too).
pub struct Exporter {
    kind: &'static str,
    sh: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
    worker_id: ThreadId,
}

impl Exporter {
    fn start(kind: &'static str, name: &'static str, o: &ExporterOptions, mut sender: Box<dyn Sender>) -> Exporter {
        let sh = Arc::new(Shared {
            name,
            max_queue: clamp(o.max_queue, 1, 100_000, 1000),
            batch: clamp(o.batch_size, 1, 1000, 100),
            flush_every: Duration::from_millis(clamp(o.flush_ms, 10, 60_000, 1000)),
            on_error: o.on_error.clone(),
            describe: o.describe.clone().unwrap_or_else(|| Arc::new(default_describe)),
            severity: o.severity.clone().unwrap_or_else(|| Arc::new(default_severity)),
            fields: o.fields.clone().unwrap_or_else(|| Arc::new(default_fields)),
            st: Mutex::new(State { q: VecDeque::new(), stats: ExporterStats::default(), closed: false, drop_told: None, flush_req: 0, flush_done: 0 }),
            cv: Condvar::new(),
        });
        let w = sh.clone();
        let handle = thread::Builder::new()
            .name(format!("xdefend-{}", name.replace(' ', "-")))
            .spawn(move || run(&w, sender.as_mut()))
            .expect("spawn the exporter thread");
        let worker_id = handle.thread().id();
        Exporter { kind, sh, worker: Mutex::new(Some(handle)), worker_id }
    }

    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Queue one guard event; false = dropped (queue full, closed, or a formatter panicked). Never blocks, never panics.
    pub fn push(&self, ev: &Event) -> bool {
        let sh = &self.sh;
        {
            let mut st = sh.lock();
            if st.closed {
                return false;
            }
            if st.q.len() >= sh.max_queue {
                st.stats.dropped += 1;
                let tell = st.drop_told.map_or(true, |t| t.elapsed() >= Duration::from_secs(1));
                if tell {
                    st.drop_told = Some(Instant::now());
                }
                let n = st.stats.dropped;
                drop(st);
                if tell {
                    sh.tell(&format!("{}: queue full ({}); events dropped ({} so far)", sh.name, sh.max_queue, n));
                }
                return false;
            }
        }
        let made = catch_unwind(AssertUnwindSafe(|| {
            let mut e = ev.clone(); // formatters see the path cut from the RAW target, never the raw path
            if let Some(rp) = ev.report_path.as_ref().filter(|p| !p.is_empty()) {
                e.path = rp.clone();
            }
            let sev = (sh.severity)(&e).to_lowercase();
            let fields = (sh.fields)(&e);
            let msg = inert(&(sh.describe)(&e), 2048);
            let ts = if e.timestamp.is_finite() && e.timestamp >= 0.0 && e.timestamp <= MAX_ISO_MS { e.timestamp } else { now_ms() };
            Record { ts, sev: if sev_table(&sev).is_some() { sev } else { "low".into() }, msg, fields }
        }));
        let mut st = sh.lock();
        match made {
            Err(_) => {
                st.stats.dropped += 1;
                drop(st);
                sh.tell(&format!("{}: formatter panicked; event dropped", sh.name));
                false
            }
            Ok(_) if st.closed => false,
            Ok(_) if st.q.len() >= sh.max_queue => {
                st.stats.dropped += 1; // filled while this one was formatted: still bounded
                false
            }
            Ok(r) => {
                st.q.push_back(r);
                st.stats.queued = st.q.len();
                if st.q.len() >= sh.batch {
                    sh.cv.notify_all();
                }
                true
            }
        }
    }

    /// Send everything queued now; returns when it is sent or dropped.
    pub fn flush(&self) {
        if thread::current().id() == self.worker_id {
            return;
        }
        let mut st = self.sh.lock();
        st.flush_req += 1;
        let my = st.flush_req;
        self.sh.cv.notify_all();
        while st.flush_done < my {
            st = self.sh.cv.wait_timeout(st, Duration::from_millis(100)).map(|r| r.0).unwrap_or_else(|p| p.into_inner().0);
        }
    }

    /// Stop taking events, send what is queued (bounded by the timeout per batch), then release the connection.
    pub fn close(&self) {
        {
            let mut st = self.sh.lock();
            st.closed = true;
            self.sh.cv.notify_all();
        }
        if thread::current().id() == self.worker_id {
            return;
        }
        let h = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(h) = h {
            let _ = h.join();
        }
    }

    pub fn stats(&self) -> ExporterStats {
        self.sh.lock().stats
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        self.close();
    }
}

fn run(sh: &Shared, sender: &mut dyn Sender) {
    let mut next = Instant::now() + sh.flush_every;
    loop {
        let req = {
            let mut st = sh.lock();
            while !st.closed && st.q.len() < sh.batch && st.flush_req == st.flush_done {
                let now = Instant::now();
                if now >= next {
                    break;
                }
                st = sh.cv.wait_timeout(st, next - now).map(|r| r.0).unwrap_or_else(|p| p.into_inner().0);
            }
            st.flush_req
        };
        loop {
            let batch: Vec<Record> = {
                let mut st = sh.lock();
                let n = sh.batch.min(st.q.len());
                let b = st.q.drain(..n).collect();
                st.stats.queued = st.q.len();
                b
            };
            if batch.is_empty() {
                break;
            }
            let res = catch_unwind(AssertUnwindSafe(|| sender.send(&batch))).unwrap_or_else(|_| Err("sender panicked".into()));
            let mut st = sh.lock();
            match res {
                Ok(()) => st.stats.sent += batch.len(),
                Err(e) => {
                    st.stats.failed += batch.len();
                    drop(st);
                    sh.tell(&format!("{}: send failed, {} event(s) dropped ({})", sh.name, batch.len(), inert(&e, 200)));
                }
            }
        }
        next = Instant::now() + sh.flush_every;
        let mut st = sh.lock();
        st.flush_done = req;
        sh.cv.notify_all();
        if st.closed && st.q.is_empty() {
            st.flush_done = u64::MAX;
            drop(st);
            let _ = catch_unwind(AssertUnwindSafe(|| sender.close()));
            sh.cv.notify_all();
            return;
        }
    }
}

const LOOPBACK: [&str; 4] = ["localhost", "127.0.0.1", "[::1]", "::1"];

fn header_name_ok(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b))
}

const RESERVED: [&str; 11] = ["host", "content-length", "transfer-encoding", "connection", "expect", "upgrade", "te", "keep-alive", "trailer", "proxy-connection", "content-type"];

/// the rustls client config: the webpki roots, or ONLY the private CA's certificates (never mixed)
fn tls_config(ca_pem: Option<&str>, name: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_pem {
        Some(p) => {
            for c in CertificateDer::pem_slice_iter(p.as_bytes()) {
                let c = c.map_err(|_| format!("{name}: ca_pem is not a PEM certificate"))?;
                roots.add(c).map_err(|_| format!("{name}: ca_pem is not a usable CA certificate"))?;
            }
            if roots.is_empty() {
                return Err(format!("{name}: ca_pem holds no certificate"));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    #[allow(deprecated)] // the ring provider ureq uses; newer rustls marks it deprecated (no post-quantum key exchange)
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| format!("{name}: no TLS"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn otlp_attr(out: &mut String, k: &str, v: &Value) {
    out.push_str("{\"key\":");
    json_str(out, k);
    out.push_str(",\"value\":{");
    match v {
        Value::Bool(b) => out.push_str(if *b { "\"boolValue\":true" } else { "\"boolValue\":false" }),
        Value::Int(i) => out.push_str(&format!("\"intValue\":\"{i}\"")),
        Value::Num(d) if !d.is_finite() => out.push_str("\"doubleValue\":null"),
        Value::Num(d) if d.fract() == 0.0 => out.push_str(&format!("\"intValue\":\"{}\"", js_number(*d))),
        Value::Num(d) => out.push_str(&format!("\"doubleValue\":{}", js_number(*d))),
        Value::Str(s) => {
            out.push_str("\"stringValue\":");
            json_str(out, &inert(s, 1024));
        }
    }
    out.push_str("}}");
}

/// split an absolute http(s) URL into (scheme, host lower-case, authority); refuses user info
fn split_url(u: &str, name: &str) -> Result<(String, String, String), String> {
    let bad = || format!("{name}: endpoint must be an absolute URL");
    let (scheme, rest) = u.split_once("://").ok_or_else(bad)?;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.is_empty() || u.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(bad());
    }
    if auth.contains('@') {
        return Err(format!("{name}: endpoint must not carry a user name or password (use headers)"));
    }
    let host = if let Some(r) = auth.strip_prefix('[') { format!("[{}]", r.split(']').next().unwrap_or("")) } else { auth.split(':').next().unwrap_or("").to_string() };
    Ok((scheme.to_ascii_lowercase(), host.to_ascii_lowercase(), auth.to_ascii_lowercase()))
}

struct OtlpSender {
    agent: ureq::Agent,
    url: String,
    headers: Vec<(String, String)>,
    service: String,
    where_: String,
    timeout_ms: u64,
}

impl Sender for OtlpSender {
    fn send(&mut self, batch: &[Record]) -> Result<(), String> {
        let mut b = String::from("{\"resourceLogs\":[{\"resource\":{\"attributes\":[");
        otlp_attr(&mut b, "service.name", &Value::Str(self.service.clone()));
        b.push_str("]},\"scopeLogs\":[{\"scope\":{\"name\":\"xdefend\"},\"logRecords\":[");
        let now = now_ms() as i64;
        for (i, r) in batch.iter().enumerate() {
            if i > 0 {
                b.push(',');
            }
            let (num, text, _) = sev_table(&r.sev).unwrap_or((9, "INFO", 5));
            b.push_str(&format!(
                "{{\"timeUnixNano\":\"{}000000\",\"observedTimeUnixNano\":\"{now}000000\",\"severityNumber\":{num},\"severityText\":\"{text}\",\"body\":{{\"stringValue\":",
                r.ts.floor() as i64
            ));
            json_str(&mut b, &r.msg);
            b.push_str("},\"attributes\":[");
            for (j, (k, v)) in r.fields.iter().enumerate() {
                if j > 0 {
                    b.push(',');
                }
                otlp_attr(&mut b, &format!("xdefend.{}", inert(k, 64)), v);
            }
            b.push_str("]}");
        }
        b.push_str("]}]}]}");
        let mut req = self.agent.post(&self.url).timeout(Duration::from_millis(self.timeout_ms)).set("Content-Type", "application/json");
        for (k, v) in &self.headers {
            req = req.set(k, v);
        }
        let status = match req.send_bytes(b.as_bytes()) {
            Ok(res) => res.status(), // the body is never read: dropped at the status line
            Err(ureq::Error::Status(code, _)) => code,
            Err(ureq::Error::Transport(t)) => {
                let timed = t.kind() == ureq::ErrorKind::Io && t.to_string().to_ascii_lowercase().contains("timed out");
                return Err(if timed { format!("timed out after {} ms ({})", self.timeout_ms, self.where_) } else { format!("request to {} failed", self.where_) });
            }
        };
        if !(200..=299).contains(&status) {
            return Err(format!("HTTP {status} from {}", self.where_));
        }
        Ok(())
    }
}

/// Build an OpenTelemetry logs exporter (OTLP/HTTP, JSON). Off until built; a bad option is an error.
pub fn otlp_log_exporter(o: OtlpOptions) -> Result<Exporter, String> {
    const NAME: &str = "otlp exporter";
    let (scheme, host, auth) = split_url(&o.endpoint, NAME)?;
    if scheme != "https" && !(scheme == "http" && LOOPBACK.contains(&host.as_str())) {
        return Err(format!("{NAME}: endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])"));
    }
    let mut headers = Vec::new();
    for (k, v) in &o.headers {
        if !header_name_ok(k) || v.contains(['\r', '\n', '\0']) || RESERVED.contains(&k.to_ascii_lowercase().as_str()) {
            let shown = if !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| (0x21..=0x7e).contains(&b)) { k.as_str() } else { "(bad name)" };
            return Err(format!("{NAME}: header {shown} is not a valid header"));
        }
        headers.push((k.clone(), v.clone()));
    }
    let timeout_ms = clamp(o.common.timeout_ms, 100, 60_000, 5000);
    let agent = ureq::AgentBuilder::new()
        .try_proxy_from_env(false) // no environment proxy
        .redirects(0) // a 3xx is an error, never followed
        .max_idle_connections(0)
        .timeout(Duration::from_millis(timeout_ms)) // one total deadline: resolve, connect, TLS, request, response head
        .tls_config(tls_config(o.ca_pem.as_deref(), NAME)?)
        .build();
    let service = match inert(&o.service_name, 128) {
        s if s.is_empty() => "xdefend".to_string(),
        s => s,
    };
    let sender = OtlpSender { agent, url: o.endpoint.clone(), headers, service, where_: auth, timeout_ms };
    Ok(Exporter::start("otlp", NAME, &o.common, Box::new(sender)))
}

fn print_us(s: &str, max: usize, d: &str) -> String {
    let t: String = inert(s, max).chars().filter(|c| ('\x21'..='\x7e').contains(c)).collect();
    if t.is_empty() { d.to_string() } else { t }
}

/// an SD-NAME per UTF-16 unit, as JavaScript's replace sees it (an emoji is two units, so "__")
pub fn sd_name(k: &str) -> String {
    let mut b = String::new();
    for c in inert(k, 32).chars() {
        if c.len_utf16() == 2 {
            b.push_str("__");
        } else if !('\x21'..='\x7e').contains(&c) || c == '=' || c == ']' || c == '"' {
            b.push('_');
        } else {
            b.push(c);
        }
    }
    if b.is_empty() { "_".into() } else { b }
}

fn sd_value(v: &str) -> String {
    let mut b = String::new();
    for c in inert(v, 512).chars() {
        if matches!(c, '\\' | '"' | ']') {
            b.push('\\');
        }
        b.push(c);
    }
    b
}

fn field_string(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Num(n) => js_number(*n),
        Value::Int(i) => i.to_string(),
        Value::Bool(b) => b.to_string(),
    }
}

/// ms since the epoch as 2025-12-29T09:20:00.000Z (UTC, truncated toward zero as new Date(ts))
fn iso(ts: f64) -> String {
    let ms = ts.trunc() as i64;
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3_600_000, rem / 60_000 % 60, rem / 1000 % 60, rem % 1000)
}

/// One record as an RFC 5424 message (no framing): byte for byte the JavaScript formatSyslog.
pub fn format_syslog(r: &Record, f: &SyslogFormat) -> String {
    let facility = u32::from(f.facility.unwrap_or(13));
    let (_, _, sys) = sev_table(&r.sev).unwrap_or((9, "INFO", 5));
    let mut msg_id = "event".to_string();
    let mut params = Vec::new();
    let mut type_seen = false;
    for (k, v) in &r.fields {
        let s = field_string(v);
        if k == "type" && !type_seen {
            type_seen = true;
            if !s.is_empty() && s != "0" && s != "false" && s != "NaN" {
                msg_id = print_us(&s, 32, "event");
            }
        }
        params.push(format!("{}=\"{}\"", sd_name(k), sd_value(&s)));
    }
    let sd = if params.is_empty() { "-".to_string() } else { format!("[{} {}]", f.sd_id.as_deref().unwrap_or("xdefend@32473"), params.join(" ")) };
    format!(
        "<{}>1 {} {} {} {} {} {} {}{}",
        facility * 8 + sys,
        iso(r.ts),
        print_us(f.hostname.as_deref().unwrap_or("-"), 255, "-"),
        print_us(f.app_name.as_deref().unwrap_or("xdefend"), 48, "-"),
        print_us(f.proc_id.as_deref().unwrap_or("-"), 128, "-"),
        msg_id,
        sd,
        char::from_u32(0xFEFF).unwrap_or(' '),
        inert(&r.msg, 2048)
    )
}

enum Conn {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Conn {
    fn sock(&self) -> &TcpStream {
        match self {
            Conn::Plain(s) => s,
            Conn::Tls(t) => &t.sock,
        }
    }
}

/// a watchdog for one operation: at the deadline it shuts the socket down (unblocking any read or write); dropping the
/// guard before that disarms it
struct Deadline {
    tx: Option<mpsc::Sender<()>>,
    fired: Arc<AtomicBool>,
    h: Option<JoinHandle<()>>,
}

impl Deadline {
    fn arm(sock: Option<TcpStream>, at: Instant, fired: Arc<AtomicBool>) -> Deadline {
        let (tx, rx) = mpsc::channel::<()>();
        let f = fired.clone();
        let h = thread::Builder::new()
            .name("xdefend-syslog-deadline".into())
            .spawn(move || {
                if let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(at.saturating_duration_since(Instant::now())) {
                    f.store(true, Ordering::SeqCst);
                    if let Some(s) = sock {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                }
            })
            .ok();
        Deadline { tx: Some(tx), fired, h }
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
        let _ = &self.fired;
    }
}

struct SyslogSender {
    host: String,
    port: u16,
    sni: Option<ServerName<'static>>,
    tls: Option<Arc<rustls::ClientConfig>>,
    fmt: SyslogFormat,
    timeout: Duration,
    where_: String,
    conn: Option<Conn>,
}

impl SyslogSender {
    fn timed_out(&self) -> String {
        format!("timed out after {} ms ({})", self.timeout.as_millis(), self.where_)
    }

    fn connect(&self, deadline: Instant, fired: &Arc<AtomicBool>) -> Result<Conn, String> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port).to_socket_addrs().map_err(|_| format!("connect to {} failed", self.where_))?.collect();
        let mut sock = None;
        for a in addrs {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(self.timed_out());
            }
            if let Ok(s) = TcpStream::connect_timeout(&a, left) {
                sock = Some(s);
                break;
            }
        }
        let sock = sock.ok_or_else(|| if Instant::now() >= deadline { self.timed_out() } else { format!("connect to {} failed", self.where_) })?;
        let _ = sock.set_nodelay(true);
        let (Some(cfg), Some(sni)) = (&self.tls, &self.sni) else { return Ok(Conn::Plain(sock)) };
        let _guard = Deadline::arm(sock.try_clone().ok(), deadline, fired.clone());
        let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        let _ = sock.set_read_timeout(Some(left));
        let _ = sock.set_write_timeout(Some(left));
        let conn = rustls::ClientConnection::new(cfg.clone(), sni.clone()).map_err(|_| format!("connect to {} failed", self.where_))?;
        let mut t = rustls::StreamOwned::new(conn, sock);
        while t.conn.is_handshaking() {
            if t.conn.complete_io(&mut t.sock).is_err() {
                return Err(if fired.load(Ordering::SeqCst) { self.timed_out() } else { format!("TLS to {} failed", self.where_) });
            }
        }
        Ok(Conn::Tls(Box::new(t)))
    }
}

impl Sender for SyslogSender {
    fn send(&mut self, batch: &[Record]) -> Result<(), String> {
        let mut data = Vec::new();
        for r in batch {
            let m = format_syslog(r, &self.fmt);
            data.extend_from_slice(format!("{} ", m.len()).as_bytes());
            data.extend_from_slice(m.as_bytes());
        }
        let deadline = Instant::now() + self.timeout; // ONE deadline for connect + handshake + write
        let fired = Arc::new(AtomicBool::new(false));
        if self.conn.is_none() {
            self.conn = Some(self.connect(deadline, &fired)?);
        }
        let res = {
            let conn = self.conn.as_mut().expect("connected");
            let _guard = Deadline::arm(conn.sock().try_clone().ok(), deadline, fired.clone());
            let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            let _ = conn.sock().set_write_timeout(Some(left));
            let _ = conn.sock().set_read_timeout(Some(left));
            match conn {
                Conn::Plain(s) => s.write_all(&data).and_then(|_| s.flush()),
                Conn::Tls(t) => t.write_all(&data).and_then(|_| t.flush()),
            }
        };
        if res.is_err() || fired.load(Ordering::SeqCst) {
            if let Some(c) = self.conn.take() {
                let _ = c.sock().shutdown(Shutdown::Both);
            }
            return Err(if fired.load(Ordering::SeqCst) { self.timed_out() } else { format!("write to {} failed", self.where_) });
        }
        Ok(())
    }

    fn close(&mut self) {
        if let Some(c) = self.conn.take() {
            let deadline = Instant::now() + self.timeout;
            let _guard = Deadline::arm(c.sock().try_clone().ok(), deadline, Arc::new(AtomicBool::new(false))); // a close_notify cannot hang
            if let Conn::Tls(mut t) = c {
                t.conn.send_close_notify();
                let _ = t.flush();
                let _ = t.sock.shutdown(Shutdown::Both);
            } else {
                let _ = c.sock().shutdown(Shutdown::Both);
            }
        }
    }
}

/// Build a syslog RFC 5424 exporter over TLS (RFC 5425 framing). Off until built; a bad option is an error.
pub fn syslog_exporter(o: SyslogOptions) -> Result<Exporter, String> {
    const NAME: &str = "syslog exporter";
    let h = o.host.as_str();
    if h.is_empty() || h.len() > 253 || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b)) {
        return Err(format!("{NAME}: host must be a host name or address"));
    }
    let host = h.trim_start_matches('[').trim_end_matches(']').to_string();
    if o.plain_tcp && !LOOPBACK.contains(&h) && !LOOPBACK.contains(&host.as_str()) {
        return Err(format!("{NAME}: plain TCP only for localhost, 127.0.0.1 or ::1; use TLS"));
    }
    let port = if o.port == 0 { if o.plain_tcp { 601 } else { 6514 } } else { o.port };
    let (tls, sni) = if o.plain_tcp {
        (None, None)
    } else {
        let name = o.server_name.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| host.clone());
        let sni = ServerName::try_from(name).map_err(|_| format!("{NAME}: host must be a host name or address"))?;
        (Some(tls_config(o.ca_pem.as_deref(), NAME)?), Some(sni))
    };
    let hostname = o.hostname.clone().filter(|s| !s.is_empty()).or_else(|| std::env::var("HOSTNAME").ok()).unwrap_or_else(|| "-".into());
    let fmt = SyslogFormat {
        facility: Some(o.facility.unwrap_or(13).min(23)),
        app_name: Some(o.app_name.clone().unwrap_or_else(|| "xdefend".into())),
        hostname: Some(hostname),
        proc_id: Some(std::process::id().to_string()),
        sd_id: None,
    };
    let sender = SyslogSender {
        host,
        port,
        sni,
        tls,
        fmt,
        timeout: Duration::from_millis(clamp(o.common.timeout_ms, 100, 60_000, 5000)),
        where_: format!("{h}:{port}"),
        conn: None,
    };
    Ok(Exporter::start("syslog", NAME, &o.common, Box::new(sender)))
}
