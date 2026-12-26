//! The decoy-touch reporter (port of the Python `DecoyReporter` in python/console/xdefend_console): one signed report
//! per decoy touch to your report URL, signed with the raw trip key, sent off the request path.

use crate::sender::Sender;
use crate::transport::{HttpTransport, Transport};
use crate::wire::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use xdefend::JsValue;

const MAX_SOURCES: usize = 5000; // (decoy, source key) pairs in their window
const NET_SHARE: usize = MAX_SOURCES / 16; // 312 from one IPv4 /24 or IPv6 /48
const WIDE_SHARE: usize = 500; // from one IPv4 /16 or IPv6 /32
/// decoy touches outstanding at once (queued + in flight + waiting to retry)
const MAX_OUTSTANDING: usize = 256;
const NET_OPEN: usize = MAX_OUTSTANDING / 16; // 16 from one /24 | /48
const WIDE_OPEN: usize = MAX_OUTSTANDING / 10; // 25 from one /16 | /32
/// the last QUIET_SLOTS outstanding slots take only a touch from a network with none open
const QUIET_SLOTS: usize = 16;
// touches sent without a window (the window table or a network's share of it full): token buckets (rate per second,
// burst) per /24 | /48, in all, and a reserve for a quiet network's first touch once the global bucket is empty; at most
// UNCOALESCED_NETS network buckets (a full one is forgotten; past the cap new networks share one overflow bucket)
const UNCOALESCED_NET: (f64, f64) = (2.0, 4.0);
const UNCOALESCED_ALL: (f64, f64) = (50.0, 50.0);
const UNCOALESCED_QUIET: (f64, f64) = (10.0, 10.0);
const UNCOALESCED_NETS: usize = 1024;
const RETRY_BUDGET_MS: f64 = 20000.0;
const RETRY_MAX_WAIT_MS: f64 = 8000.0;
const MAX_WAITING: usize = 100;

const DROP_WHY: [&str; 6] = [
    "too many reports outstanding",
    "too many reports outstanding from one network",
    "too many reports outstanding from one wide network",
    "too many reports waiting to retry",
    "too many uncoalesced reports from one network",
    "too many uncoalesced reports",
];

/// Options for `DecoyReporter::new`. `report_url`, `org_id` and `trip_key` are required (from the decoy mint response).
#[derive(Clone, Default)]
pub struct DecoyOptions {
    /// https://...; plain http only to localhost, 127.0.0.1 or [::1]. No user-info.
    pub report_url: String,
    pub org_id: String,
    /// base64url (unpadded accepted), at least 32 bytes
    pub trip_key: String,
    /// per attempt, one deadline over the whole exchange (default 5000, 100..30000)
    pub timeout_ms: Option<f64>,
    /// retries of a 429 / 5xx / unreachable report within 20 s (default 4, 0..4)
    pub max_retries: Option<u32>,
    /// repeats of one (decoy, source key) within this are not sent again (default 5000, 0..60000; 0 = every touch)
    pub coalesce_ms: Option<f64>,
    pub now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
    /// told about reports not accepted and (once a second, with a count, off the request path) touches dropped at a cap
    pub on_error: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    pub transport: Option<Arc<dyn Transport>>,
    #[doc(hidden)]
    pub retry_delay_scale: Option<f64>,
}

/// What a decoy touch report carries: the minimal source of the request. `url` is the RAW request target (path and
/// query as the server saw them); when you only have an already-decoded path, leave `url` empty and set `path`
/// (everything from its first ';' is then cut).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecoyTouch {
    pub ip: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
    pub user_agent: String,
    pub method: String,
    pub url: String,
    pub path: String,
}

impl DecoyTouch {
    /// The touch of a request the guard saw (`DecoyGuard::inspect` returned a hit for it).
    pub fn from_info(info: &xdefend::Info) -> DecoyTouch {
        DecoyTouch {
            ip: info.ip.clone(),
            asn: info.asn,
            country: info.country.clone(),
            user_agent: info.header_values("user-agent").first().map(|s| s.to_string()).unwrap_or_default(),
            method: info.method.clone(),
            url: info.url.clone(),
            path: String::new(),
        }
    }

    fn report_path(&self) -> String {
        if !self.url.is_empty() {
            return xdefend::report_path(&self.url);
        }
        let p = if self.path.is_empty() { "/" } else { self.path.as_str() };
        xdefend::report_path(p.split(';').next().unwrap_or("/"))
    }
}

/// Reports decoy touches; `trip` returns at once. Repeats of one (decoy, source key) within coalesce_ms are not sent
/// again (at most 5,000 pairs in that window, at most 312 from one IPv4 /24 or IPv6 /48 and 500 from one /16 or /32; a
/// source that is not an IP is never coalesced). Outstanding reports (queued, in flight or retrying): at most 256, at
/// most 16 from one /24 | /48 and 25 from one /16 | /32 (every non-IP source one bucket), the last 16 slots only for a
/// network with none open. A touch past a full window table is sent uncoalesced, rate-bounded (2/s burst 4 per network,
/// 50/s in all, a 10/s reserve for a quiet network). Each report is retried at most 4 times within 20 s (backoff 1..8 s,
/// Retry-After honoured, 0-250 ms jitter; at most 100 waiting to retry), re-signed each attempt with the same trip id.
/// A touch dropped at any cap is counted and reaches on_error at most once a second, never from `trip`.
pub struct DecoyReporter {
    inner: Arc<DInner>,
}

struct Win {
    until: f64,
    net: String,
    wide: String,
    gen: u64,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: f64,
}

struct DSt {
    last_now: f64,
    waiting: usize,
    open: usize,
    wins: HashMap<String, Win>,
    win_net: HashMap<String, usize>,
    win_wide: HashMap<String, usize>,
    open_net: HashMap<String, usize>,
    open_wide: HashMap<String, usize>,
    next_sweep: f64,
    gen: u64,
    drops: [u64; 6],
    drop_timer: bool,
    all_b: Bucket,
    quiet_b: Bucket,
    net_b: HashMap<String, Bucket>,
}

struct DInner {
    url: String,
    org: String,
    key: Vec<u8>,
    transport: Arc<dyn Transport>,
    clock: Clock,
    user_on_err: ErrFn,
    timeout: Duration,
    max_retries: u32,
    coalesce_ms: f64,
    delay_scale: f64,
    sender: Sender,
    mu: Mutex<DSt>,
}

fn inc(m: &mut HashMap<String, usize>, k: &str) {
    *m.entry(k.to_string()).or_insert(0) += 1;
}

fn dec(m: &mut HashMap<String, usize>, k: &str) {
    if let Some(n) = m.get_mut(k) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            m.remove(k);
        }
    }
}

fn get(m: &HashMap<String, usize>, k: &str) -> usize {
    m.get(k).copied().unwrap_or(0)
}

fn refill(b: &mut Bucket, rb: (f64, f64), t: f64) -> f64 {
    if t > b.at {
        b.tokens = rb.1.min(b.tokens + (t - b.at) / 1000.0 * rb.0);
        b.at = t;
    }
    b.tokens
}

impl DSt {
    fn forget(&mut self, k: &str, gen: u64) {
        if self.wins.get(k).map(|w| w.gen) != Some(gen) {
            return;
        }
        if let Some(w) = self.wins.remove(k) {
            dec(&mut self.win_net, &w.net);
            dec(&mut self.win_wide, &w.wide);
        }
    }

    fn sweep(&mut self, t: f64, coalesce_ms: f64) {
        let old: Vec<(String, u64)> = self.wins.iter().filter(|(_, w)| t >= w.until).map(|(k, w)| (k.clone(), w.gen)).collect();
        for (k, g) in old {
            self.forget(&k, g);
        }
        self.next_sweep = t + (coalesce_ms / 2.0).max(100.0);
    }

    /// The network's bucket key (the overflow bucket "*" past UNCOALESCED_NETS networks).
    fn net_bucket(&mut self, net: &str, t: f64) -> String {
        if self.net_b.contains_key(net) {
            return net.to_string();
        }
        if self.net_b.len() >= UNCOALESCED_NETS {
            self.net_b.retain(|_, b| refill(b, UNCOALESCED_NET, t) < UNCOALESCED_NET.1);
        }
        let key = if self.net_b.len() >= UNCOALESCED_NETS { "*".to_string() } else { net.to_string() };
        self.net_b.entry(key.clone()).or_insert(Bucket { tokens: UNCOALESCED_NET.1, at: t });
        key
    }
}

impl DecoyReporter {
    pub fn new(o: DecoyOptions) -> Result<DecoyReporter, String> {
        let url = check_url(&o.report_url, "decoy reporter", "report_url").map(|_| o.report_url.clone())?;
        if !is_uuid(&o.org_id) {
            return Err("decoy reporter: org_id is required (a UUID)".into());
        }
        let key = decode_key(&o.trip_key).unwrap_or_default();
        if key.len() < 32 {
            return Err("decoy reporter: trip_key is required (base64url, at least 32 bytes, from the mint response)".into());
        }
        let transport: Arc<dyn Transport> = match o.transport {
            Some(t) => t,
            None => Arc::new(HttpTransport::new(16)),
        };
        Ok(DecoyReporter {
            inner: Arc::new(DInner {
                url,
                org: o.org_id,
                key,
                transport,
                clock: o.now,
                user_on_err: o.on_error,
                timeout: Duration::from_secs_f64(clamp(o.timeout_ms, 5000.0, 100.0, 30000.0) / 1000.0),
                max_retries: o.max_retries.unwrap_or(4).min(4),
                coalesce_ms: clamp(o.coalesce_ms, 5000.0, 0.0, 60000.0),
                delay_scale: clamp(o.retry_delay_scale, 1.0, 0.0, 1.0),
                sender: Sender::new(16),
                mu: Mutex::new(DSt {
                    last_now: 0.0,
                    waiting: 0,
                    open: 0,
                    wins: HashMap::new(),
                    win_net: HashMap::new(),
                    win_wide: HashMap::new(),
                    open_net: HashMap::new(),
                    open_wide: HashMap::new(),
                    next_sweep: f64::NEG_INFINITY,
                    gen: 0,
                    drops: [0; 6],
                    drop_timer: false,
                    all_b: Bucket { tokens: UNCOALESCED_ALL.1, at: f64::NEG_INFINITY },
                    quiet_b: Bucket { tokens: UNCOALESCED_QUIET.1, at: f64::NEG_INFINITY },
                    net_b: HashMap::new(),
                }),
            }),
        })
    }

    /// Reports one touch (signed) in the background; returns at once (the status reaches no caller).
    pub fn trip(&self, decoy_id: &str, touch: &DecoyTouch) {
        self.inner.trip(decoy_id, touch);
    }

    /// Waits at most timeout for every report still queued, in flight or waiting to retry; true when nothing is left.
    pub fn drain(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        loop {
            let busy = {
                let st = lock(&self.inner.mu);
                st.open > 0 || st.drop_timer
            };
            if !busy && self.inner.sender.pending() == 0 {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl DInner {
    fn now_locked(&self, st: &mut DSt) -> f64 {
        let v = match &self.clock {
            Some(c) => c(),
            None => wall_ms(),
        };
        if v.is_finite() {
            st.last_now = v;
        }
        st.last_now
    }

    fn on_error(&self, msg: &str) {
        if let Some(f) = &self.user_on_err {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(msg)));
        }
    }

    fn go(self: &Arc<Self>, delay_ms: f64, f: impl FnOnce(&Arc<DInner>) + Send + 'static) {
        let me = self.clone();
        self.sender.submit(
            delay_ms,
            Box::new(move || {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&me))).is_err() {
                    me.on_error("decoy reporter: panic in a background send");
                }
            }),
        );
    }

    /// Counts one dropped touch; the first drop of a quiet spell arms one report a second later on the sender thread.
    fn drop_locked(self: &Arc<Self>, st: &mut DSt, why: usize) {
        st.drops[why] += 1;
        if !st.drop_timer {
            st.drop_timer = true;
            // its own short-lived thread (at most one a second), never a sender thread: those may all be held by slow
            // POSTs
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("xdefend-console".into()).spawn(move || {
                std::thread::sleep(Duration::from_secs(1));
                let d = {
                    let mut st = lock(&me.mu);
                    st.drop_timer = false;
                    std::mem::take(&mut st.drops)
                };
                for (i, n) in d.iter().enumerate() {
                    if *n > 0 {
                        me.on_error(&format!("decoy reporter: {}; {} dropped", DROP_WHY[i], n));
                    }
                }
            });
            if spawned.is_err() {
                st.drop_timer = false;
            }
        }
    }

    /// A touch without a window: may it go out now? (takes the tokens when it may)
    fn uncoalesced_ok(self: &Arc<Self>, st: &mut DSt, net: &str, t: f64) -> bool {
        let known_full = match st.net_b.get_mut(net) {
            None => true,
            Some(b) => refill(b, UNCOALESCED_NET, t) >= UNCOALESCED_NET.1,
        };
        let quiet = get(&st.open_net, net) == 0 && get(&st.win_net, net) == 0 && known_full;
        let nk = st.net_bucket(net, t);
        let nb_tokens = refill(st.net_b.get_mut(&nk).expect("bucket"), UNCOALESCED_NET, t);
        if nb_tokens < 1.0 {
            self.drop_locked(st, 4);
            return false;
        }
        if refill(&mut st.all_b, UNCOALESCED_ALL, t) >= 1.0 {
            st.all_b.tokens -= 1.0;
        } else if quiet && refill(&mut st.quiet_b, UNCOALESCED_QUIET, t) >= 1.0 {
            st.quiet_b.tokens -= 1.0;
        } else {
            self.drop_locked(st, 5);
            return false;
        }
        if let Some(b) = st.net_b.get_mut(&nk) {
            b.tokens -= 1.0;
        }
        true
    }

    fn trip(self: &Arc<Self>, decoy_id: &str, touch: &DecoyTouch) {
        let keys = xdefend::source_keys(&touch.ip).filter(|k| k.len() >= 3);
        // every non-IP source one bucket in both shares
        let (net, wide) = match &keys {
            Some(k) => (k[1].clone(), k[2].clone()),
            None => ("-".to_string(), "-".to_string()),
        };
        // a non-IP source is never coalesced
        let k = match &keys {
            Some(ks) if self.coalesce_ms > 0.0 => Some(format!("{}:{}|{}", decoy_id.encode_utf16().count(), decoy_id, ks[0])),
            _ => None,
        };
        let mut st = lock(&self.mu);
        let t = self.now_locked(&mut st);
        if t >= st.next_sweep {
            st.sweep(t, self.coalesce_ms);
        }
        let mut win: Option<u64> = None;
        if let Some(k) = &k {
            if let Some((until, g)) = st.wins.get(k).map(|w| (w.until, w.gen)) {
                if t < until {
                    return; // a repeat inside the window: the console already has this source's touch of this decoy
                }
                st.forget(k, g);
            }
        }
        if st.open >= MAX_OUTSTANDING {
            self.drop_locked(&mut st, 0);
            return;
        }
        // the last slots are kept for a network with none open: a flood cannot take every slot from a quiet network
        if st.open >= MAX_OUTSTANDING - QUIET_SLOTS && get(&st.open_net, &net) > 0 {
            self.drop_locked(&mut st, 0);
            return;
        }
        if get(&st.open_net, &net) >= NET_OPEN {
            self.drop_locked(&mut st, 1);
            return;
        }
        if get(&st.open_wide, &wide) >= WIDE_OPEN {
            self.drop_locked(&mut st, 2);
            return;
        }
        if let Some(k) = &k {
            let room = |st: &DSt| st.wins.len() < MAX_SOURCES && get(&st.win_net, &net) < NET_SHARE && get(&st.win_wide, &wide) < WIDE_SHARE;
            if !room(&st) {
                st.sweep(t, self.coalesce_ms);
            }
            // the window table (or this network's share of it) full: the touch is sent without coalescing (a flood
            // cannot hide a new source's first touch), rate-bounded per network and in all, with a quiet reserve
            if room(&st) {
                st.gen += 1;
                let g = st.gen;
                st.wins.insert(k.clone(), Win { until: t + self.coalesce_ms, net: net.clone(), wide: wide.clone(), gen: g });
                inc(&mut st.win_net, &net);
                inc(&mut st.win_wide, &wide);
                win = Some(g);
            } else if !self.uncoalesced_ok(&mut st, &net, t) {
                return;
            }
        }
        st.open += 1;
        inc(&mut st.open_net, &net);
        inc(&mut st.open_wide, &wide);
        drop(st);
        let body = obj(vec![
            ("v", JsValue::Num(1.0)),
            ("orgId", s(&self.org)),
            ("decoyId", s(decoy_id)),
            ("tripId", s(&uuid4())),
            ("observedAt", s(&iso(t))),
            ("source", source(&touch.ip, touch.asn, touch.country.as_deref(), &touch.user_agent, &touch.method, &touch.report_path(), false)),
        ])
        .stringify();
        let job = Arc::new(Job { body, net, wide, key: k, win, sent: Mutex::new(false) });
        self.go(0.0, move |me| me.step(job, 0, 0.0));
    }

    /// One attempt: signed afresh (a new t), same body and trip id, so the console records the touch once.
    fn attempt(&self, body: &str) -> (u16, Option<f64>) {
        let t = {
            let mut st = lock(&self.mu);
            (self.now_locked(&mut st) / 1000.0).floor() as i64
        };
        let sig = sign(&self.key, t, body.as_bytes());
        let headers = [("content-type", "application/json"), (DECOY_SIGNATURE_HEADER, sig.as_str())];
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.transport.post(&self.url, &headers, body.as_bytes(), self.timeout))) {
            Ok(Ok(r)) => {
                let ra = header(&r.headers, "retry-after").first().and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0);
                (r.status, ra.map(|v| v * 1000.0))
            }
            Ok(Err(e)) => {
                self.on_error(&format!("decoy reporter: {}", e));
                (0, None)
            }
            Err(_) => {
                self.on_error("decoy reporter: the transport panicked");
                (0, None)
            }
        }
    }

    fn finish(&self, job: &Job) {
        let mut st = lock(&self.mu);
        st.open = st.open.saturating_sub(1);
        dec(&mut st.open_net, &job.net);
        dec(&mut st.open_wide, &job.wide);
        if let (Some(k), Some(g)) = (&job.key, job.win) {
            if !*lock(&job.sent) {
                st.forget(k, g); // an unreachable / dropped report frees its pair (the next touch is sent)
            }
        }
    }

    fn step(self: &Arc<Self>, job: Arc<Job>, i: u32, spent: f64) {
        let (status, ra) = self.attempt(&job.body);
        let retry = retryable(status);
        if !retry {
            *lock(&job.sent) = true; // an answer (accepted or refused) keeps the (decoy, source) window
        }
        if retry && i < self.max_retries {
            let backoff = (1000.0 * 2f64.powi(i as i32)).min(RETRY_MAX_WAIT_MS);
            let jitter = (u16::from_le_bytes(random_bytes::<2>()) % 250) as f64;
            let wait = (ra.unwrap_or(0.0).max(backoff) + jitter).min(RETRY_MAX_WAIT_MS + 250.0);
            if spent + wait <= RETRY_BUDGET_MS {
                let mut st = lock(&self.mu);
                if st.waiting < MAX_WAITING {
                    st.waiting += 1;
                    drop(st);
                    self.go(wait * self.delay_scale, move |me| {
                        lock(&me.mu).waiting -= 1;
                        me.step(job, i + 1, spent + wait);
                    });
                    return;
                }
                self.drop_locked(&mut st, 3);
            }
        }
        if retry {
            self.on_error(&format!("decoy reporter: report not accepted (status {})", status));
        }
        self.finish(&job);
    }
}

struct Job {
    body: String,
    net: String,
    wide: String,
    key: Option<String>,
    win: Option<u64>,
    sent: Mutex<bool>,
}
