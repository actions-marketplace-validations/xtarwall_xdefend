//! The console reporter (port of go/console/console.go, itself ported from console/console.js).

use crate::sender::Sender;
use crate::transport::{HttpTransport, Reply, Transport};
use crate::wire::*;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xdefend::{JsValue, ReportInfo, Sink, TrapInfo};

const MAX_SOURCES: usize = 5000; // coalesce entries (distinct rule|action|source) waiting
const MAX_PER_NETWORK: usize = 312; // of which from one network (IPv4 /24, IPv6 /48; every non-IP source one bucket)
const MAX_PER_WIDE: usize = 500; // and from one wide network (IPv4 /16, IPv6 /32)
const MAX_TRAPS: usize = 256; // trap events outstanding (queued, in flight, waiting to retry)
const EVENT_RETRIES: u32 = 3;
const TRAP_RETRIES: u32 = 3;
const TRAP_COUNT_LIMIT: u64 = 100_000;

/// Options for `ConsoleReporter::new`. `console_url`, `org_id` and `trip_key` are required.
#[derive(Clone, Default)]
pub struct ConsoleOptions {
    /// https://<your console>; plain http only to localhost, 127.0.0.1 or [::1] (development). No user-info.
    pub console_url: String,
    /// your org's UUID (from the console)
    pub org_id: String,
    /// base64url (unpadded accepted), at least 32 bytes (from the console)
    pub trip_key: String,
    /// how often a pull is started from the guard's per-request tick (default 30, 0 = never, max 3600)
    pub pull_seconds: Option<f64>,
    /// per call, one deadline over the whole exchange incl. the answer body (default 3000, 100..30000)
    pub timeout_ms: Option<f64>,
    /// POSTs at once, events, trap events and pulls together (default 16, 1..256; 0 = the default); the rest wait in
    /// one FIFO. One slot is kept for the pull (events and trap events take max_in_flight - 1); with 1, the pull is
    /// queued at the head.
    pub max_in_flight: usize,
    /// repeats of one (rule, action, source) within this ride along as a count (default 5000, 0..60000)
    pub coalesce_ms: Option<f64>,
    /// the clock in milliseconds (tests); default the wall clock
    pub now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
    /// told about every report refused or dropped after its retries, every answer that failed to apply, and (once a
    /// second, with a count, off the request path) events dropped at a cap. Default: the guard's on_error.
    pub on_error: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    /// your own transport (tests, or a custom client); default `HttpTransport` (no env proxy, no redirects)
    pub transport: Option<Arc<dyn Transport>>,
    /// multiplies the retry waits (tests shrink them; the waits themselves are the JS ones)
    #[doc(hidden)]
    pub retry_delay_scale: Option<f64>,
    /// W13U-x6: `trip_release` sends TripBuffer releases to <console>/api/defend/trip-release (default false: it
    /// returns an error and sends nothing)
    pub trip_release: bool,
    /// W13U-x6F: `trip_release` returns by this wall-clock time after the call, whatever the console or the network
    /// does (default 120 s; 100 ms to 600 s)
    pub trip_release_deadline: Option<Duration>,
    /// how a trip-release 429 retry waits (tests); default a thread sleep
    #[doc(hidden)]
    pub sleep: Option<Arc<dyn Fn(Duration) + Send + Sync>>,
}

/// The console reporter: pass it as `xdefend::Options::reporter`. One reporter per live guard: once that guard is dropped
/// (a config reload) the same reporter attaches to the new one. On a reload, drop the old guard BEFORE building the new
/// one: building the new guard while the old one is still alive panics with "live guard: console reporter: already
/// attached to a live guard" (it fails loudly; no guard runs without its reporter).
///
/// ```no_run
/// use std::sync::Arc;
/// let rep = xdefend_console::ConsoleReporter::new(xdefend_console::ConsoleOptions {
///     console_url: "https://console.example".into(),
///     org_id: "00000000-0000-4000-8000-000000000000".into(),
///     trip_key: std::env::var("XTARWALL_TRIP_KEY").unwrap(),
///     ..Default::default()
/// })
/// .unwrap();
/// let g = xdefend::XDefend::new(xdefend::Options { reporter: Some(Arc::new(rep)), ..Default::default() });
/// # let _ = g;
/// ```
pub struct ConsoleReporter {
    inner: Arc<Inner>,
}

#[derive(Clone)]
struct Batch {
    id: String,
    n: u64,
    first: f64,
    sent: bool, // posted at least once (a retry): kept whole; an unsent batch waiting for a slot goes back to pending
}

struct Entry {
    k: String,
    net: String,
    wide: String,
    rule_id: String,
    action: String,
    info: ReportInfo,
    pending: u64,
    retry: Option<Batch>, // a batch that failed with a retryable status: re-sent as it was (same id, count, time)
    retries: u32,         // failed attempts of the current batch (reset after a send the console answered)
    timer: bool,
    waiting: bool, // queued in wait_q for a slot (no timer armed meanwhile)
    sending: i32,  // POSTs of it in flight: never closed meanwhile
    not_before: f64,
    sent_at: f64,
}

enum Wait {
    Held(u64),
    Trap(Arc<JsValue>, u32),
    Pull,
}

#[derive(Clone, Copy)]
enum Why {
    Sources = 0,
    Network = 1,
    Traps = 2,
    Wide = 3,
}

const DROP_WHY: [&str; 4] = ["too many distinct sources waiting", "too many sources waiting from one network", "too many trap events waiting", "too many sources waiting from one wide network"];

struct St {
    last_now: f64,
    sink: Option<Sink>,
    entries: HashMap<u64, Entry>,
    by_key: HashMap<String, u64>,
    next_id: u64,
    per_net: HashMap<String, usize>,
    per_wide: HashMap<String, usize>,
    in_flight: usize, // events and trap events in flight (at most ev_cap); the pull has its own slot (max_in_flight > 1)
    wait_q: VecDeque<Wait>,
    drops: [u64; 4],
    drop_timer: bool,
    last_pull: f64,
    pulling: bool,
    traps: usize,
    repulled: bool,
    early_next: bool,
}

struct Inner {
    org: String,
    key: [u8; 32],
    event_url: String,
    pull_url: String,
    trap_url: String,
    pull_ms: f64,
    coalesce_ms: f64,
    timeout: Duration,
    max_in_flight: usize,
    ev_cap: usize,
    transport: Arc<dyn Transport>,
    clock: Clock,
    user_on_err: ErrFn,
    delay_scale: f64,
    sender: Sender,
    mu: Mutex<St>,
    // per field (mode, disable, block with its blockSeconds, slam): the signed time of the newest answer that carried it
    answer_mu: Mutex<HashMap<&'static str, i64>>,
    // W13U-x6: TripBuffer releases (trip_release.rs), one in flight at a time
    trip_release: bool,
    release_url: String,
    release_gate: crate::trip_release::Gate,
    release_deadline: Duration,
    sleep: Option<Arc<dyn Fn(Duration) + Send + Sync>>,
}

impl ConsoleReporter {
    /// Checks the options; contacts nothing until the guard hands it work.
    pub fn new(o: ConsoleOptions) -> Result<ConsoleReporter, String> {
        let base = check_url(&o.console_url, "console reporter", "console_url")?;
        if !is_uuid(&o.org_id) {
            return Err("console reporter: org_id must be a UUID".into());
        }
        let trip = decode_key(&o.trip_key).unwrap_or_default();
        if trip.len() < 32 {
            return Err("console reporter: trip_key must be at least 32 bytes (base64url, from the console)".into());
        }
        let mif = if o.max_in_flight == 0 { 16 } else { o.max_in_flight.min(256) };
        let timeout = Duration::from_secs_f64(clamp(o.timeout_ms, 3000.0, 100.0, 30000.0) / 1000.0);
        let transport: Arc<dyn Transport> = match o.transport {
            Some(t) => t,
            None => Arc::new(HttpTransport::new(mif)),
        };
        let inner = Inner {
            org: o.org_id,
            key: hmac_sha256(&trip, &[DEFEND_KEY_CONTEXT.as_bytes()]),
            event_url: format!("{}/api/defend/event", base),
            pull_url: format!("{}/api/defend/pull", base),
            trap_url: format!("{}/api/defend/trap", base),
            pull_ms: clamp(o.pull_seconds, 30.0, 0.0, 3600.0) * 1000.0,
            coalesce_ms: clamp(o.coalesce_ms, 5000.0, 0.0, 60000.0),
            timeout,
            max_in_flight: mif,
            ev_cap: (mif - 1).max(1),
            transport,
            clock: o.now,
            user_on_err: o.on_error,
            delay_scale: clamp(o.retry_delay_scale, 1.0, 0.0, 1.0),
            // every POST holds a slot (at most max_in_flight + the pull) and timers are short jobs
            sender: Sender::new(mif + 2),
            mu: Mutex::new(St {
                last_now: 0.0,
                sink: None,
                entries: HashMap::new(),
                by_key: HashMap::new(),
                next_id: 0,
                per_net: HashMap::new(),
                per_wide: HashMap::new(),
                in_flight: 0,
                wait_q: VecDeque::new(),
                drops: [0; 4],
                drop_timer: false,
                last_pull: f64::NEG_INFINITY,
                pulling: false,
                traps: 0,
                repulled: false,
                early_next: false,
            }),
            answer_mu: Mutex::new(HashMap::new()),
            trip_release: o.trip_release,
            release_url: format!("{}/api/defend/trip-release", base),
            release_gate: Default::default(),
            release_deadline: o.trip_release_deadline.unwrap_or(Duration::from_secs(120)).clamp(Duration::from_millis(100), Duration::from_secs(600)),
            sleep: o.sleep,
        };
        Ok(ConsoleReporter { inner: Arc::new(inner) })
    }

    /// Verifies a console answer and hands the guard its fields (see the crate docs); true when applied. For tests and
    /// for an app that receives answers another way.
    #[doc(hidden)]
    pub fn apply_answer(&self, headers: &[(String, String)], body: &[u8]) -> bool {
        self.inner.apply_answer_fresh(headers, body).0
    }

    /// W13U-x6: send one TripBuffer release (see trip_release.rs); off unless `ConsoleOptions::trip_release`. The
    /// release id and the malformed rows dropped once the console recorded it; an error on every other outcome (so the buffer keeps its rows).
    pub fn trip_release(&self, rel: &crate::TripRelease) -> Result<crate::TripReleaseSent, String> {
        let i = &self.inner;
        let now = || i.stamp();
        crate::trip_release::send(
            &crate::trip_release::Parts { on: i.trip_release, org: &i.org, key: &i.key, url: &i.release_url, transport: &i.transport,
                timeout: i.timeout.max(Duration::from_secs(15)), now_ms: &now, sleep: i.sleep.as_ref(), gate: &i.release_gate,
                deadline: i.release_deadline },
            rel,
        )
    }
}

impl Inner {
    fn now_locked(&self, st: &mut St) -> f64 {
        let v = match &self.clock {
            Some(c) => c(),
            None => wall_ms(),
        };
        if v.is_finite() {
            st.last_now = v;
        }
        st.last_now
    }

    fn stamp(&self) -> f64 {
        let mut st = lock(&self.mu);
        self.now_locked(&mut st)
    }

    fn on_error(&self, msg: &str) {
        if let Some(f) = &self.user_on_err {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(msg)));
            return;
        }
        let sink = lock(&self.mu).sink.clone();
        if let Some(s) = sink {
            s.on_error(msg);
        }
    }

    /// Runs f on the reporter's threads after delay_ms; a panic reaches on_error, never the process.
    fn go(self: &Arc<Self>, delay_ms: f64, f: impl FnOnce(&Arc<Inner>) + Send + 'static) {
        let me = self.clone();
        self.sender.submit(
            delay_ms,
            Box::new(move || {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&me))).is_err() {
                    me.on_error("console reporter: panic in a background send");
                }
            }),
        );
    }

    // ---- answers ----------------------------------------------------------------------------------------------------

    /// Verifies an answer (one signature header, inside +-5 minutes, at most 1 MB declared and actual, the HMAC over the
    /// exact body in constant time, our org) and hands the guard each field not older than the newest answer that
    /// carried it. Returns (applied, a carried field was dropped as older).
    fn apply_answer_fresh(&self, headers: &[(String, String)], body: &[u8]) -> (bool, bool) {
        self.apply_answer_as(headers, body, false)
    }

    /// pull = the answer to a pull: a verified pull answer without "rising" carries rising: [] (no rules, W13U-x5)
    fn apply_answer_as(&self, headers: &[(String, String)], body: &[u8], pull: bool) -> (bool, bool) {
        let vals = header(headers, SIGNATURE_HEADER);
        if vals.len() != 1 {
            return (false, false);
        }
        let (t, mac) = match parse_sig(vals[0]) {
            Some(x) => x,
            None => return (false, false),
        };
        if (self.stamp() / 1000.0 - t as f64).abs() > TOLERANCE_SECONDS {
            return (false, false);
        }
        if let Some(cl) = header(headers, "content-length").first() {
            if cl.trim().parse::<u64>().is_ok_and(|n| n > MAX_ANSWER as u64) {
                return (false, false);
            }
        }
        if body.len() > MAX_ANSWER {
            return (false, false);
        }
        if !hmac_verify(&self.key, &[t.to_string().as_bytes(), b".", body], mac) {
            return (false, false);
        }
        let j = match JsValue::parse(&String::from_utf8_lossy(body)) {
            Some(j @ JsValue::Obj(_)) => j,
            _ => return (false, false),
        };
        if j.get("orgId").and_then(|v| v.as_str()) != Some(self.org.as_str()) {
            return (false, false);
        }
        let mut j = j;
        if pull && j.get("rising").is_none() {
            if let JsValue::Obj(p) = &mut j {
                p.push(("rising".into(), JsValue::Arr(Vec::new()))); // W13U-x5: a pull answer without rising = no rules
            }
        }
        // per field: never apply a field older than the newest answer that carried it (a replayed or reordered answer
        // inside the window would roll it back); checked and applied under one lock, so two answers in flight apply in
        // their signed order; the same signed second re-applies (a re-sent answer is idempotent). The sink is read under
        // that lock (lock order answer_mu -> mu, nowhere the other way) and a time is recorded only for a live sink: an
        // answer that reached no guard (its guard dropped by a reload) never becomes the floor for the next guard.
        let mut newest = lock(&self.answer_mu);
        let sink = match lock(&self.mu).sink.clone() {
            Some(s) if s.is_live() => s,
            _ => return (false, false),
        };
        let mut ans: Vec<(String, JsValue)> = Vec::new();
        let (mut carried, mut stale) = (0, false);
        for k in ["mode", "disable", "block", "slam", "rising"] {
            let v = match j.get(k) {
                Some(v) => v,
                None => continue,
            };
            carried += 1;
            if newest.get(k).is_some_and(|n| t < *n) {
                stale = true;
                continue;
            }
            newest.insert(k, t);
            ans.push((k.to_string(), v.clone()));
            if k == "block" {
                if let Some(bs) = j.get("blockSeconds") {
                    ans.push(("blockSeconds".into(), bs.clone()));
                }
            }
        }
        let applied = !ans.is_empty();
        if applied {
            sink.apply(&JsValue::Obj(ans));
        }
        (applied || carried == 0, stale)
    }

    /// One signed POST; its status (0 = unreachable / timed out). on_answer (pulls) is told whether a verified answer had
    /// a field dropped as older.
    fn post(&self, url: &str, v: &JsValue, on_answer: Option<&dyn Fn(bool)>) -> u16 {
        let body = v.stringify();
        let t = (self.stamp() / 1000.0).floor() as i64;
        let sig = sign(&self.key, t, body.as_bytes());
        let headers = [("content-type", "application/json"), (SIGNATURE_HEADER, sig.as_str())];
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.transport.post(url, &headers, body.as_bytes(), self.timeout)));
        match r {
            Ok(Ok(Reply { status, headers, body })) => {
                if status == 200 {
                    if let Some(b) = body {
                        // a pull answer is known from the posted body's kind (as console.js checks kind === "pull"),
                        // never from whether a caller passed on_answer
                        let pull = v.get("kind").and_then(|k| k.as_str()) == Some("pull");
                        let (ok, stale) = self.apply_answer_as(&headers, &b, pull);
                        if ok || stale {
                            if let Some(f) = on_answer {
                                f(stale);
                            }
                        }
                    }
                }
                status
            }
            Ok(Err(e)) => {
                self.on_error(&format!("console reporter: {}", e));
                0
            }
            Err(_) => {
                self.on_error("console reporter: the transport panicked");
                0
            }
        }
    }

    // ---- events (coalesced per rule, action and source network key) -------------------------------------------------

    fn event(self: &Arc<Self>, rule_id: &str, action: &str, mut info: ReportInfo) {
        info.ip = cut(&info.ip, IP_MAX);
        info.country = info.country.map(|c| cut(&c, COUNTRY_MAX));
        info.user_agent = cut(&info.user_agent, USER_AGENT_MAX);
        info.method = cut(&info.method, METHOD_MAX);
        info.path = cut(&info.path, PATH_MAX);
        // the guard's source key (/32, IPv6 /64, IPv4-mapped as IPv4), its /24 or /48 and its /16 or /32; every non-IP
        // source shares one bucket "-" in both tiers
        let (src, nw, wd) = match xdefend::source_keys(&info.ip) {
            Some(k) if k.len() >= 3 => (k[0].clone(), k[1].clone(), k[2].clone()),
            _ => ("-".to_string(), "-".to_string(), "-".to_string()),
        };
        let k = format!("{}|{}|{}", rule_id, action, src);
        let mut st = lock(&self.mu);
        if let Some(&id) = st.by_key.get(&k) {
            if let Some(e) = st.entries.get_mut(&id) {
                e.pending += 1;
            }
            drop(st);
            self.schedule(id, 0.0);
            return;
        }
        let why = if st.entries.len() >= MAX_SOURCES {
            Some(Why::Sources)
        } else if st.per_net.get(&nw).copied().unwrap_or(0) >= MAX_PER_NETWORK {
            Some(Why::Network)
        } else if st.per_wide.get(&wd).copied().unwrap_or(0) >= MAX_PER_WIDE {
            Some(Why::Wide)
        } else {
            None
        };
        if let Some(w) = why {
            self.drop_locked(&mut st, w);
            return;
        }
        let t = self.now_locked(&mut st);
        st.next_id += 1;
        let id = st.next_id;
        // created claimed (sending 1: its first batch) and with its timer flag set until that send is done
        let e = Entry {
            k: k.clone(),
            net: nw.clone(),
            wide: wd.clone(),
            rule_id: rule_id.to_string(),
            action: action.to_string(),
            info,
            pending: 0,
            retry: None,
            retries: 0,
            timer: true,
            waiting: false,
            sending: 1,
            not_before: 0.0,
            sent_at: t,
        };
        st.entries.insert(id, e);
        st.by_key.insert(k, id);
        *st.per_net.entry(nw).or_insert(0) += 1;
        *st.per_wide.entry(wd).or_insert(0) += 1;
        drop(st);
        self.go(0.0, move |me| {
            me.send(id, Batch { id: uuid4(), n: 1, first: t, sent: false });
            if let Some(e) = lock(&me.mu).entries.get_mut(&id) {
                e.timer = false;
            }
            me.schedule(id, 0.0); // closes the entry (or flushes what came in meanwhile) after coalesce_ms
        });
    }

    /// Arms the entry's timer. Nothing while it is sending or waiting for a slot: one batch of an entry in flight at a
    /// time, and that send's caller schedules again once it is done.
    fn schedule(self: &Arc<Self>, id: u64, min_ms: f64) {
        let mut st = lock(&self.mu);
        let t = self.now_locked(&mut st);
        let (cms, scale) = (self.coalesce_ms, self.delay_scale);
        let e = match st.entries.get_mut(&id) {
            Some(e) => e,
            None => return,
        };
        if e.timer || e.waiting || e.sending > 0 {
            return;
        }
        let wait = (min_ms * scale).max(e.sent_at + cms - t).max((e.not_before - t).max(0.0));
        e.timer = true;
        drop(st);
        self.go(wait, move |me| {
            if let Some(e) = lock(&me.mu).entries.get_mut(&id) {
                e.timer = false;
            }
            me.flush(id);
        });
    }

    fn flush(self: &Arc<Self>, id: u64) {
        let mut st = lock(&self.mu);
        let t = self.now_locked(&mut st);
        let e = match st.entries.get_mut(&id) {
            Some(e) => e,
            None => return,
        };
        if e.sending > 0 || e.waiting {
            return; // one batch of an entry in flight: its caller schedules again when it is done
        }
        if e.pending == 0 && e.retry.is_none() {
            let (k, net, wide) = (e.k.clone(), e.net.clone(), e.wide.clone());
            st.entries.remove(&id);
            if st.by_key.get(&k) == Some(&id) {
                st.by_key.remove(&k);
            }
            dec(&mut st.per_net, &net);
            dec(&mut st.per_wide, &wide);
            return;
        }
        if t < e.not_before {
            drop(st); // a timer armed before a failed send fired early: keep the retry backoff
            self.schedule(id, 0.0);
            return;
        }
        let b = take(e, t);
        e.sending += 1; // claimed in the step that took b
        drop(st);
        self.send(id, b);
        self.schedule(id, 0.0);
    }

    /// Posts batch b now when a slot is free; with every slot taken the matches wait in the entry (and the entry once in
    /// the FIFO) until a finishing POST hands its slot over (send_held). No timer re-arms meanwhile. The caller claimed
    /// the entry (sending += 1 in the step that took b); a batch that cannot get a slot unclaims it.
    fn send(self: &Arc<Self>, id: u64, b: Batch) {
        let mut st = lock(&self.mu);
        if st.in_flight >= self.ev_cap {
            let St { entries, wait_q, .. } = &mut *st;
            if let Some(e) = entries.get_mut(&id) {
                e.sending -= 1;
                if b.sent {
                    e.retry = Some(b); // a retry waits as it was (same id, count, time)
                } else {
                    e.pending += b.n; // never posted: its matches wait as pending and form the next batch
                }
                if !e.waiting {
                    e.waiting = true;
                    wait_q.push_back(Wait::Held(id));
                }
            }
            return;
        }
        st.in_flight += 1;
        drop(st);
        self.post_event(id, b);
    }

    /// Runs with a slot handed over by release: sends what the entry collected while it waited, or passes the slot on.
    fn send_held(self: &Arc<Self>, id: u64) {
        let mut st = lock(&self.mu);
        let t = self.now_locked(&mut st);
        let e = match st.entries.get_mut(&id) {
            Some(e) => e,
            None => {
                drop(st);
                self.release();
                return;
            }
        };
        e.waiting = false;
        if (e.pending == 0 && e.retry.is_none()) || t < e.not_before {
            drop(st);
            self.release();
            self.schedule(id, 0.0);
            return;
        }
        let b = take(e, t);
        e.sending += 1;
        drop(st);
        self.post_event(id, b);
        self.schedule(id, 0.0);
    }

    /// Takes a slot for one POST, or queues w to run (holding the slot) when one is released; front puts w at the head
    /// of the FIFO (the pull with max_in_flight 1: never behind events or trap events).
    fn acquire(&self, w: Wait, front: bool) -> bool {
        let mut st = lock(&self.mu);
        if st.in_flight < self.ev_cap {
            st.in_flight += 1;
            return true;
        }
        if front {
            st.wait_q.push_front(w);
        } else {
            st.wait_q.push_back(w);
        }
        false
    }

    /// Ends one POST: its slot goes straight to the oldest waiting work, or back to the pool.
    fn release(self: &Arc<Self>) {
        let mut st = lock(&self.mu);
        match st.wait_q.pop_front() {
            None => st.in_flight -= 1,
            Some(w) => {
                drop(st);
                self.go(0.0, move |me| match w {
                    Wait::Held(id) => me.send_held(id),
                    Wait::Trap(body, i) => me.trap_post(body, i),
                    Wait::Pull => me.pull_run(false),
                });
            }
        }
    }

    /// Posts batch b holding a slot, then releases it; a retryable failure keeps the JS 2/4/8 s backoff and re-sends b as
    /// it was (same event id: a send that timed out but landed is counted once by the console).
    fn post_event(self: &Arc<Self>, id: u64, mut b: Batch) {
        let body = {
            let st = lock(&self.mu);
            st.entries.get(&id).map(|e| {
                let i = &e.info;
                obj(vec![
                    ("v", JsValue::Num(1.0)),
                    ("orgId", s(&self.org)),
                    ("eventId", s(&b.id)),
                    ("ruleId", s(&e.rule_id)),
                    ("action", s(&e.action)),
                    ("count", JsValue::Num(b.n as f64)),
                    ("observedAt", s(&iso(b.first))),
                    ("source", source(&i.ip, i.asn, i.country.as_deref(), &i.user_agent, &i.method, &i.path, false)),
                ])
            })
        };
        let status = match body {
            Some(v) => self.post(&self.event_url, &v, None),
            None => 200,
        };
        self.release();
        // the end of the send and its retry bookkeeping are one locked step: no other batch of the entry can start
        // between them
        let n = b.n;
        let mut st = lock(&self.mu);
        let now = self.now_locked(&mut st);
        let e = match st.entries.get_mut(&id) {
            Some(e) => e,
            None => return,
        };
        e.sending -= 1;
        if retryable(status) {
            e.retries += 1;
            if e.retries <= EVENT_RETRIES {
                b.sent = true;
                // not_before, not a timer: the first send runs with the timer flag still set, so a schedule here would
                // return early and the later schedule would retry at once with coalesce_ms 0
                e.not_before = now + 1000.0 * 2f64.powi(e.retries as i32) * self.delay_scale;
                e.retry = Some(b);
                drop(st);
                self.schedule(id, 0.0);
            } else {
                e.retries = 0; // the next batch starts with its own 3 retries
                drop(st);
                self.on_error(&format!("console reporter: event not accepted (status {}); {} dropped", status, n));
            }
        } else {
            e.retries = 0; // answered: the next batch gets its own 3 retries
            drop(st);
            if status != 200 {
                self.on_error(&format!("console reporter: event refused (status {})", status));
            }
        }
    }

    // ---- pulls ------------------------------------------------------------------------------------------------------

    fn maybe_pull(self: &Arc<Self>) {
        if self.pull_ms == 0.0 {
            return;
        }
        let mut st = lock(&self.mu);
        let t = self.now_locked(&mut st);
        if st.pulling || t - st.last_pull < self.pull_ms {
            return;
        }
        st.last_pull = t;
        st.pulling = true;
        if st.early_next {
            st.early_next = false; // this is the early re-pull: its own stale answer asks for none
        } else {
            st.repulled = false; // a regular cycle may ask for one early re-pull again
        }
        drop(st);
        // the pull carries policy updates: it never waits behind events or trap events an attacker can fill the queue
        // with. With max_in_flight > 1 it has its own slot (pulling keeps it to one); with 1 it takes the shared slot
        // or the head of the FIFO.
        let reserved = self.max_in_flight > 1;
        self.go(0.0, move |me| {
            if reserved || me.acquire(Wait::Pull, true) {
                me.pull_run(reserved);
            }
        });
    }

    fn pull_run(self: &Arc<Self>, reserved: bool) {
        let body = obj(vec![("v", JsValue::Num(1.0)), ("orgId", s(&self.org)), ("kind", s("pull"))]);
        let me = self.clone();
        let on = move |stale: bool| me.on_pull_answer(stale);
        self.post(&self.pull_url, &body, Some(&on));
        if !reserved {
            self.release();
        }
        lock(&self.mu).pulling = false;
    }

    /// A pull answer with a field older than the newest applied makes the next pull due in 1 s instead of pull_seconds;
    /// once per pull cycle (never chained), so a stale console cannot storm.
    fn on_pull_answer(&self, stale: bool) {
        if !stale {
            return;
        }
        let mut st = lock(&self.mu);
        if st.repulled {
            return;
        }
        st.repulled = true;
        st.early_next = true;
        let t = self.now_locked(&mut st);
        st.last_pull = st.last_pull.min(t - self.pull_ms + self.pull_ms.min(1000.0));
    }

    // ---- trap events (slam) -----------------------------------------------------------------------------------------

    fn trap(self: &Arc<Self>, kind: &str, info: TrapInfo) {
        if kind != "rule_slammed" && kind != "slam_blocked" {
            return;
        }
        let mut st = lock(&self.mu);
        if st.traps >= MAX_TRAPS {
            self.drop_locked(&mut st, Why::Traps);
            return;
        }
        st.traps += 1;
        let t = self.now_locked(&mut st);
        drop(st);
        let r = match info.ref_id.as_deref() {
            Some(r) if is_uuid(r) => s(r),
            _ => JsValue::Null,
        };
        let count = info.count.clamp(1, TRAP_COUNT_LIMIT);
        let body = Arc::new(obj(vec![
            ("v", JsValue::Num(1.0)),
            ("orgId", s(&self.org)),
            ("eventId", s(&uuid4())),
            ("kind", s(kind)),
            ("ref", r),
            ("count", JsValue::Num(count as f64)),
            ("observedAt", s(&iso(t))),
            ("source", source(&info.ip, info.asn, info.country.as_deref(), &info.user_agent, &info.method, &info.path, true)),
        ]));
        self.go(0.0, move |me| me.trap_attempt(body, 0));
    }

    fn trap_attempt(self: &Arc<Self>, body: Arc<JsValue>, i: u32) {
        // a slot like every event (a new one per retry)
        if self.acquire(Wait::Trap(body.clone(), i), false) {
            self.trap_post(body, i);
        }
    }

    /// Posts one trap event holding a slot; a retryable failure tries again later with the SAME event id.
    fn trap_post(self: &Arc<Self>, body: Arc<JsValue>, i: u32) {
        let status = self.post(&self.trap_url, &body, None);
        self.release();
        if retryable(status) && i < TRAP_RETRIES {
            self.go(1000.0 * 2f64.powi(i as i32) * self.delay_scale, move |me| me.trap_attempt(body, i + 1));
            return;
        }
        if retryable(status) {
            self.on_error("console reporter: trap event not accepted; dropped");
        } else if status != 200 {
            self.on_error(&format!("console reporter: trap event refused (status {})", status));
        }
        lock(&self.mu).traps -= 1;
    }

    // ---- drops ------------------------------------------------------------------------------------------------------

    /// Counts one dropped event; the first drop of a quiet spell arms one report a second later, so a flood calls
    /// on_error at most once a second and never on the request thread.
    fn drop_locked(self: &Arc<Self>, st: &mut St, why: Why) {
        st.drops[why as usize] += 1;
        if st.drop_timer {
            return;
        }
        st.drop_timer = true;
        // its own short-lived thread (at most one a second), never a sender thread: those may all be held by slow POSTs
        let me = self.clone();
        let spawned = std::thread::Builder::new().name("xdefend-console".into()).spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            me.report_drops();
        });
        if spawned.is_err() {
            st.drop_timer = false;
        }
    }

    fn report_drops(&self) {
        let d = {
            let mut st = lock(&self.mu);
            st.drop_timer = false;
            std::mem::take(&mut st.drops)
        };
        for (why, n) in d.iter().enumerate() {
            if *n > 0 {
                self.on_error(&format!("console reporter: {}; {} events dropped", DROP_WHY[why], n));
            }
        }
    }

    fn busy(&self) -> bool {
        let st = lock(&self.mu);
        !st.entries.is_empty() || st.in_flight > 0 || !st.wait_q.is_empty() || st.pulling || st.traps > 0 || st.drop_timer
    }
}

fn dec(m: &mut HashMap<String, usize>, k: &str) {
    if let Some(n) = m.get_mut(k) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            m.remove(k);
        }
    }
}

/// The next batch of e: the failed one as it was (same id, count and time), else what is pending as a new batch.
fn take(e: &mut Entry, t: f64) -> Batch {
    if let Some(b) = e.retry.take() {
        e.sent_at = t;
        return b;
    }
    let b = Batch { id: uuid4(), n: e.pending, first: t, sent: false };
    e.pending = 0;
    e.sent_at = t;
    b
}

impl xdefend::Reporter for ConsoleReporter {
    /// Called once by the guard it is passed to; the guard hands over the only way to apply a verified answer.
    fn attach(&self, sink: Sink) -> Result<(), String> {
        let mut st = lock(&self.inner.mu);
        // a sink whose guard was dropped (a config reload) no longer counts: the reporter re-attaches to the new guard
        if st.sink.as_ref().is_some_and(Sink::is_live) {
            return Err("console reporter: already attached to a live guard (create one reporter per guard)".into());
        }
        if st.sink.is_some() {
            // a re-attach: the new guard starts without the console's mode, blocks and slams, so its first tick pulls at
            // once (a pull still in flight ends with last_pull already due, so the next tick pulls again for this guard)
            // and the early re-pull state of the old guard's cycle is dropped. The per-field signed-time floor is kept
            // (replay protection): the console's current answer is newer than any it signed for the old guard.
            st.last_pull = f64::NEG_INFINITY;
            st.repulled = false;
            st.early_next = false;
        }
        st.sink = Some(sink);
        Ok(())
    }

    /// One match: the first of a (rule, action, source) is sent at once, repeats within coalesce_ms ride along later as
    /// a count. Queues only; never blocks the caller.
    fn event(&self, rule_id: &str, action: &str, info: ReportInfo) {
        self.inner.event(rule_id, action, info);
    }

    /// Called by the guard on each request: starts a pull when one is due.
    fn tick(&self) {
        self.inner.maybe_pull();
    }

    /// Pulls now, whatever pull_seconds says (a pull already running counts; pull_seconds 0 = never).
    fn pull(&self) {
        if self.inner.pull_ms == 0.0 {
            return;
        }
        lock(&self.inner.mu).last_pull = f64::NEG_INFINITY;
        self.inner.maybe_pull();
    }

    /// Waits at most timeout for every report still queued, waiting to retry or in flight (tests; a graceful shutdown).
    fn drain(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        loop {
            if !self.inner.busy() && self.inner.sender.pending() == 0 {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// One signed slam event (rule_slammed / slam_blocked), the same event id on every retry. Queues only.
    fn trap(&self, kind: &str, info: TrapInfo) {
        self.inner.trap(kind, info);
    }
}

#[cfg(test)]
mod pull_kind_tests {
    // W13U-x5F (REVIEW-XD-PR136 LOW 4): a pull answer is known from the posted body's kind, never from on_answer
    use super::*;
    use std::sync::Mutex;

    struct T {
        key: Mutex<[u8; 32]>,
        body: Mutex<String>,
    }
    impl Transport for T {
        fn post(&self, _: &str, _: &[(&str, &str)], _: &[u8], _: Duration) -> Result<Reply, String> {
            let t = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() / 1000) as i64;
            let b = self.body.lock().unwrap().clone();
            let sig = sign(&*self.key.lock().unwrap(), t, b.as_bytes());
            Ok(Reply { status: 200, headers: vec![(SIGNATURE_HEADER.into(), sig)], body: Some(b.into_bytes()) })
        }
    }

    #[test]
    fn an_event_answer_handed_a_callback_keeps_the_rising_rules() {
        const ORG: &str = "0b7c6a52-1f2e-4d3c-9b8a-7f6e5d4c3b2a";
        let t = Arc::new(T { key: Mutex::new([0; 32]), body: Mutex::new(String::new()) });
        let rep = ConsoleReporter::new(ConsoleOptions {
            console_url: "https://console.example/".into(), org_id: ORG.into(), trip_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".into(),
            transport: Some(t.clone()), ..Default::default()
        })
        .unwrap();
        *t.key.lock().unwrap() = rep.inner.key;
        let inner = rep.inner.clone();
        let g = xdefend::XDefend::new(xdefend::Options { reporter: Some(Arc::new(rep)), hints: false, ..Default::default() });
        let mut b = vec![("v".to_string(), JsValue::Num(1.0)), ("orgId".to_string(), JsValue::Str(ORG.into()))];
        *t.body.lock().unwrap() = format!(r#"{{"orgId":"{}","rising":[{{"id":"g2.v1.a","match":["sqli.tautology"]}}]}}"#, ORG);
        b.push(("kind".into(), JsValue::Str("pull".into())));
        inner.post(&inner.pull_url, &JsValue::Obj(b.clone()), Some(&|_| {}));
        assert_eq!(g.rising().len(), 1);
        std::thread::sleep(Duration::from_millis(1100)); // a later signed second
        *t.body.lock().unwrap() = format!(r#"{{"orgId":"{}","mode":"block"}}"#, ORG);
        b.pop();
        b.push(("ruleId".into(), JsValue::Str("probe.secret-file".into())));
        let called = std::sync::atomic::AtomicBool::new(false);
        inner.post(&inner.event_url, &JsValue::Obj(b.clone()), Some(&|_| called.store(true, std::sync::atomic::Ordering::SeqCst)));
        assert!(called.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(g.mode(), xdefend::Mode::Block);
        assert_eq!(g.rising().len(), 1, "an event answer never clears the rising rules, callback or not");
        std::thread::sleep(Duration::from_millis(1100));
        *t.body.lock().unwrap() = format!(r#"{{"orgId":"{}","mode":"observe"}}"#, ORG);
        b.pop();
        b.push(("kind".into(), JsValue::Str("pull".into())));
        inner.post(&inner.pull_url, &JsValue::Obj(b), None);
        assert!(g.rising().is_empty(), "a pull answer without rising clears them, callback or not");
    }
}
