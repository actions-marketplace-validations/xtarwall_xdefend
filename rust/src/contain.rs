//! CONTAIN (opt-in, OFF by default), ported from guard.js / contain.py / contain.go.
//!
//! Nothing here runs unless the app sets `Options::contain` AND its OWN `Mode::Block` (`allow_block` not false) AND
//! supplies the hook in `Options::trap`. The guard only CALLS the app's own hooks; it never ends a session, rotates a key
//! or switches anything off itself. No network code.
//!
//! Signals: the request that ITSELF hit a decoy route, presented a canary key, or read a honey record
//! (`XDefend::honey_read`). Never a later request from the now-blocked source. Each hook call runs on its own thread
//! (`std::thread`, so the core needs no async runtime), never on the request path, so a stalled hook never holds back a
//! later one; an `Err` or a panic goes to `on_error` and never changes the answer. At most 256 calls of EACH hook run at
//! once (stalled evicts never block a rotate; past it the call is not started: failed, `on_error` told, retried on a
//! later hit; a thread that cannot be spawned is the same). Rust cannot stop a running thread: give a hook that talks to
//! a network its own deadline. A canary always rotates (once per key reference per process; a failed rotate is retried on
//! a later hit); it isolates or evicts only for a same-origin script request, or a request with no browser marks (no
//! Sec-Fetch-*, Origin, Upgrade-Insecure-Requests or cross-origin Referer) that also carries no ambient browser
//! credentials (no Cookie, and the canary not in HTTP Basic credentials). The tarpit (features `tower` / `actix`) delays
//! a decoy route's 404 and an already-blocked source's 403 by one bounded async wait: at most `max_concurrent` at once
//! and at most ONE per source (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4), no free slot = no wait (fail open);
//! the wait is a future, so a client that hangs up (the future is dropped) ends it and frees its slot.

use crate::Info;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

/// What `Trap::identify` returns: a SERVER-VERIFIED identity only (a session your app already checked, a JWT whose
/// signature you verified), never a raw header. `None` / "" = unknown. `on_evict` gets both values WHOLE (never cut
/// short); a value over `IDENTITY_MAX_BYTES` bytes is refused (nothing evicted or isolated for it) and reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub user_id: Option<String>,
    pub session_id: Option<String>,
}

/// An `Identity` value longer than this (UTF-8 bytes) is refused, never cut short.
pub const IDENTITY_MAX_BYTES: usize = 4096;

/// Passed to every hook. `reason` is "decoy_route", "canary_key" or "honey_record"; `path` has no query string; `at` is
/// the guard's clock in ms. `path` is at most 512 characters, `source` 64, `method` 16, `decoy_id` 256; nothing from
/// headers or bodies is passed, never the canary value.
#[derive(Clone, Debug)]
pub struct ContainContext {
    pub reason: &'static str,
    pub decoy_id: String,
    pub source: String,
    pub method: String,
    pub path: String,
    pub at: f64,
}

/// A contain hook's result: `Err` goes to `on_error` and marks the call failed (a rotate is then retried later).
pub type HookResult = Result<(), String>;

/// The tarpit: `delay_ms` (default 5000, 0..30000) and `max_concurrent` (default 32, 1..1024).
#[derive(Clone, Debug, Default)]
pub struct Tarpit {
    pub delay_ms: Option<f64>,
    pub max_concurrent: Option<f64>,
}

/// The contain hooks (`Options::trap`). Leave a hook `None` and it is never called.
#[derive(Clone, Default)]
#[allow(clippy::type_complexity)]
pub struct Trap {
    /// Reads the hit request's identity (read your session cookie from `info.header_values("cookie")`; the guard runs
    /// before your session layer). Must be fast; a panic = no identity (`on_error` told).
    pub identify: Option<Arc<dyn Fn(&Info) -> Option<Identity> + Send + Sync>>,
    /// Ends that identity's session (decoy route and honey read: only on a same-origin script request).
    pub on_evict: Option<Arc<dyn Fn(&Identity, &ContainContext) -> HookResult + Send + Sync>>,
    /// Rotates the key you mapped in `keys` for the canary presented (once per key reference per process).
    pub on_rotate: Option<Arc<dyn Fn(&str, &ContainContext) -> HookResult + Send + Sync>>,
    /// Fences off the component you mapped in `components` (a route decoy also needs `isolate_on_route`).
    pub on_isolate: Option<Arc<dyn Fn(&str, &ContainContext) -> HookResult + Send + Sync>>,
    /// canary decoy id -> your own key reference; decoy id -> your component. At most 1,000 each, values 1..256 chars.
    pub keys: HashMap<String, String>,
    pub components: HashMap<String, String>,
    /// route decoy ids that may isolate (needs `identify`; a same-origin script request with an identity).
    pub isolate_on_route: Vec<String>,
    /// each (hook, key) at most once per this (default 300, 10..86400); each hook at most this many calls a minute
    /// (default 30, 1..1000).
    pub dedupe_seconds: Option<f64>,
    pub max_per_minute: Option<f64>,
    /// a hook call still running after this many ms (default 30000, 10..300000) is reported once (`on_error`) and
    /// counted failed, checked on each later containment (Rust cannot stop a thread: give your hook its own timeout
    /// too). A call still running 600 s after it started also frees its running slot, so stalled hooks never stop
    /// containment for good.
    pub hook_timeout_ms: Option<f64>,
    /// the bounded wait on a decoy route's 404 and an already-blocked source's 403 (features `tower` / `actix`).
    pub tarpit: Option<Tarpit>,
    /// SLAM (opt-in, default false; needs `Options::reporter` and `allow_block` not false): apply the slam list of the
    /// console's verified answers: a slammed path (exact, its one method; HEAD hits a GET slam) is answered 403 in any
    /// mode, a slammed rule blocks in observe mode too. Not a contain hook: it needs neither `contain` nor block mode.
    pub slam: bool,
    /// slam paths compare case-sensitively (default false: lower case, as JS toLowerCase)
    pub case_sensitive_paths: bool,
}

impl Trap {
    pub(crate) fn wants(&self) -> bool {
        self.identify.is_some() || self.on_evict.is_some() || self.on_rotate.is_some() || self.on_isolate.is_some() || self.tarpit.is_some()
    }
}

const SEEN_MAX: usize = 10000;

fn clampf(v: Option<f64>, def: f64, lo: f64, hi: f64) -> f64 {
    match v {
        Some(x) if x.is_finite() => x.clamp(lo, hi),
        _ => def,
    }
}

/// `s` capped at `n` characters.
pub(crate) fn cap(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The evict dedupe key: SHA-256 of the length-prefixed WHOLE values (`None` is "-"), the same key as Python's.
pub fn identity_key(id: &Identity) -> String {
    let mut buf: Vec<u8> = Vec::new();
    for (i, v) in [&id.session_id, &id.user_id].iter().enumerate() {
        if i > 0 {
            buf.push(b'|');
        }
        match v {
            None => buf.push(b'-'),
            Some(s) => {
                buf.extend_from_slice(format!("{}:", s.len()).as_bytes());
                buf.extend_from_slice(s.as_bytes());
            }
        }
    }
    crate::sha256::sha256_hex(&buf)
}

fn h(info: &Info, n: &str) -> String {
    info.header_values(n).first().map(|v| v.trim().to_ascii_lowercase()).unwrap_or_default()
}

fn present(info: &Info, n: &str) -> bool {
    !info.header_values(n).is_empty()
}

/// host[:port] of an absolute http(s) URL, the scheme's default port dropped; "" when it is not one.
pub(crate) fn origin_host(s: &str) -> String {
    let l = s.trim().to_ascii_lowercase();
    let (sc, rest) = if let Some(r) = l.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = l.strip_prefix("http://") {
        ("http", r)
    } else {
        return String::new();
    };
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let mut host = &rest[..end];
    if let Some(at) = host.rfind('@') {
        host = &host[at + 1..];
    }
    if (sc == "https" && host.ends_with(":443")) || (sc == "http" && host.ends_with(":80")) {
        host = &host[..host.rfind(':').unwrap_or(host.len())];
    }
    host.to_string()
}

/// Your own page's script calling your own origin (Sec-Fetch-Site same-origin, mode cors / same-origin, dest empty;
/// without Sec-Fetch-* an Origin whose host is the Host header).
pub(crate) fn same_origin_script(info: &Info) -> bool {
    let site = h(info, "sec-fetch-site");
    if !site.is_empty() {
        let m = h(info, "sec-fetch-mode");
        return site == "same-origin" && (m == "cors" || m == "same-origin") && h(info, "sec-fetch-dest") == "empty";
    }
    let (origin, host) = (h(info, "origin"), h(info, "host"));
    if origin.is_empty() || host.is_empty() || origin == "null" {
        return false;
    }
    let oh = origin_host(&origin);
    !oh.is_empty() && oh == host
}

/// The request looks like a browser's: any Sec-Fetch-*, an Origin (also "null"), Upgrade-Insecure-Requests, or a
/// Referer that is not this origin (unreadable, or no host to compare with, counts as a mark).
pub(crate) fn browser_marked(info: &Info) -> bool {
    for n in ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "origin", "upgrade-insecure-requests"] {
        if present(info, n) {
            return true;
        }
    }
    if present(info, "referer") {
        let host = h(info, "host");
        return host.is_empty() || origin_host(&h(info, "referer")) != host;
    }
    false
}

pub(crate) fn has_cookie(info: &Info) -> bool {
    present(info, "cookie")
}

/// The path of a request target: no query or fragment, printable ASCII only, at most 512 characters.
pub(crate) fn path_of(s: &str) -> String {
    let mut s = if s.is_empty() { "/".to_string() } else { s.to_string() };
    let l = s.to_ascii_lowercase();
    if l.starts_with("http://") || l.starts_with("https://") {
        let rest = &s[if l.starts_with("https://") { 8 } else { 7 }..];
        s = match rest.find(['/', '?', '#']) {
            Some(i) if rest.as_bytes()[i] == b'/' => rest[i..].to_string(),
            _ => "/".to_string(),
        };
    }
    if let Some(i) = s.find(['?', '#']) {
        s.truncate(i);
    }
    if !s.starts_with('/') {
        s = "/".to_string();
    }
    let out: String = s.bytes().filter(|b| (b'!'..=b'~').contains(b)).take(512).map(|b| b as char).collect();
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

fn table(m: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in m {
        if out.len() >= 1000 {
            break;
        }
        let n = v.chars().count();
        if n > 0 && n <= 256 {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// The hooks' counters (`XDefend::contain`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookStats {
    pub called: u64,
    pub deduped: u64,
    pub dropped: u64,
    pub failed: u64,
    /// calls started again over an in-flight hold older than 600 s (a hook that never returned), every kind
    pub rearmed: u64,
    /// per kind, the calls really unfinished (stalled ones whose slot the 600 s reclaim freed included)
    pub alive: AliveStats,
    /// true while some kind is at its alive ceiling (4 x the slot max): its new calls are not started until calls
    /// return (the block / tarpit / mark still applies). The same shape in every port (decision 11+12 (a)).
    pub saturated: bool,
}

/// Per hook kind, the calls really unfinished (`HookStats::alive`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AliveStats {
    pub evict: u64,
    pub rotate: u64,
    pub isolate: u64,
}

/// The tarpit's counters (`XDefend::contain`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TarpitStats {
    pub active: u64,
    pub applied: u64,
    pub skipped: u64,
    pub peak: u64,
    pub delay_ms: f64,
    pub max_concurrent: u64,
}

/// `XDefend::contain()`: whether contain is on, and the hooks' and the tarpit's counters (None when off).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ContainStats {
    pub on: bool,
    pub hooks: Option<HookStats>,
    pub tarpit: Option<TarpitStats>,
}

pub(crate) type Run = Box<dyn FnOnce() -> HookResult + Send>;

pub(crate) struct Call {
    pub kind: &'static str,
    pub key: String,
    pub run: Run,
    /// run once the hook returned Ok (a response event); None = nobody told
    pub then: Option<Box<dyn FnOnce() + Send>>,
}

#[derive(Default)]
struct HookState {
    seen: HashMap<String, f64>,
    order: VecDeque<String>,
    win_at: f64,
    win_n: f64,
}

#[derive(Default)]
struct St {
    per: HashMap<&'static str, HookState>,
    rotated: HashSet<String>,
    /// (kind, key) -> (when its in-flight mark was taken, the mark's number), every kind: an evict / isolate still
    /// running past dedupe_seconds is not started again either
    inflight: HashMap<(&'static str, String), (f64, u64)>,
    fly_n: u64,
    live: HashMap<&'static str, usize>,
    /// each running call's slot in `live`: whoever removes it frees the slot (the call's end, or the 600 s reclaim in
    /// `run`), so a late return never frees a slot twice
    slots: HashMap<u64, Slot>,
    slot_n: u64,
    running: usize,
    /// per hook: threads really alive (+1 at the reservation, -1 only when the thread ends or fails to spawn; the
    /// reclaim never lowers it)
    alive: HashMap<&'static str, usize>,
    stats: HookStats,
}

struct Slot {
    kind: &'static str,
    at: f64,
    /// 0 running, 1 ended, 2 timed out (reported + counted failed once; the late end counts nothing)
    state: Arc<std::sync::atomic::AtomicU8>,
}

/// Per hook: the calls running at once; past it a call is not started.
pub(crate) const LIVE_MAX: usize = 256;
/// per hook: threads really alive (stalled ones whose slot the 600 s reclaim freed included) stay under
/// ALIVE_FACTOR x live_max; at it a hook is not started (on_error told; the block / tarpit / mark still applies)
pub(crate) const ALIVE_FACTOR: usize = 4;

/// a monotonic millisecond reading (slot age): a wall-clock step never frees running slots early
pub(crate) fn mono_ms() -> f64 {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(std::time::Instant::now).elapsed().as_secs_f64() * 1000.0
}

/// A rotate still in flight after this long (ms) no longer holds its key: a new canary may rotate it again.
pub(crate) const ROTATING_TTL_MS: f64 = 600_000.0;

pub(crate) struct Hooks {
    pub trap: Trap,
    pub keys: HashMap<String, String>,
    pub comps: HashMap<String, String>,
    pub route_isolate: HashSet<String>,
    per_minute: f64,
    dedupe_ms: f64,
    timeout_ms: f64,
    pub(crate) live_max: usize,
    st: Arc<(Mutex<St>, Condvar)>,
}

impl Hooks {
    pub(crate) fn new(t: &Trap, on_err: &dyn Fn(&str)) -> Hooks {
        let mut st = St::default();
        for k in ["evict", "rotate", "isolate"] {
            st.per.insert(k, HookState { win_at: f64::NEG_INFINITY, ..Default::default() });
            st.live.insert(k, 0);
        }
        let route_isolate: HashSet<String> = t.isolate_on_route.iter().take(1000).cloned().collect();
        if !route_isolate.is_empty() && t.identify.is_none() {
            on_err("live guard: trap.isolate_on_route needs trap.identify (a route isolates only for a verified identity); no route will isolate");
        }
        Hooks {
            trap: t.clone(),
            keys: table(&t.keys),
            comps: table(&t.components),
            route_isolate,
            per_minute: clampf(t.max_per_minute, 30.0, 1.0, 1000.0),
            dedupe_ms: clampf(t.dedupe_seconds, 300.0, 10.0, 86400.0) * 1000.0,
            timeout_ms: clampf(t.hook_timeout_ms, 30000.0, 10.0, 300000.0),
            live_max: LIVE_MAX,
            st: Arc::new((Mutex::new(St::default_with(st)), Condvar::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, St> {
        self.st.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn has(&self, kind: &str) -> bool {
        match kind {
            "evict" => self.trap.on_evict.is_some(),
            "rotate" => self.trap.on_rotate.is_some(),
            "isolate" => self.trap.on_isolate.is_some(),
            _ => false,
        }
    }

    /// Dedupe and the per-minute cap for one call; true = it goes ahead (counted as called). A rotate is marked in
    /// flight here, BEFORE identify runs app code; `run` always starts or releases it.
    pub(crate) fn take(&self, kind: &'static str, key: &str, now: f64, on_err: &dyn Fn(&str)) -> bool {
        if !self.has(kind) {
            return false;
        }
        let (capped, stale) = {
            let mut st = self.lock();
            let st = &mut *st;
            let fly = st.inflight.get(&(kind, key.to_string())).map(|f| f.0);
            if (kind == "rotate" && st.rotated.contains(key)) || fly.is_some_and(|at| now - at < ROTATING_TTL_MS) {
                st.stats.deduped += 1;
                return false;
            }
            let stale = fly.is_some(); // a hung call: its mark expired; replaced below only if this call goes ahead
            let hs = st.per.get_mut(kind).expect("kind");
            if let Some(last) = hs.seen.get(key) {
                if now - last < self.dedupe_ms {
                    st.stats.deduped += 1;
                    return false;
                }
            }
            if now - hs.win_at >= 60000.0 {
                hs.win_at = now;
                hs.win_n = 0.0;
            }
            if hs.win_n >= self.per_minute {
                st.stats.dropped += 1;
                (true, stale)
            } else {
                hs.win_n += 1.0;
                if hs.seen.remove(key).is_some() {
                    hs.order.retain(|k| k != key);
                }
                if hs.seen.len() >= SEEN_MAX {
                    if let Some(k) = hs.order.pop_front() {
                        hs.seen.remove(&k);
                    }
                }
                hs.seen.insert(key.to_string(), now);
                hs.order.push_back(key.to_string());
                st.fly_n += 1;
                let n = st.fly_n;
                st.inflight.insert((kind, key.to_string()), (now, n));
                if stale {
                    st.stats.rearmed += 1;
                }
                st.stats.called += 1;
                (false, stale)
            }
        };
        if stale && !capped {
            if kind == "rotate" {
                on_err(&format!("live guard: contain rotate for {} still in flight after {}s; its mark expired, so a new canary may rotate it again", key, (ROTATING_TTL_MS / 1000.0) as i64));
            } else {
                on_err(&format!("live guard: contain {} for {} still in flight after {}s; its mark expired, so it is started again", kind, key, (ROTATING_TTL_MS / 1000.0) as i64));
            }
        }
        if capped {
            on_err(&format!("live guard: contain {} cap ({} a minute) reached; hook not called", kind, self.per_minute as i64));
            return false;
        }
        true
    }

    /// A call ended: its own rotate mark goes (`fly` None = whatever mark the key has; a newer mark taken after this one
    /// expired stays); ok = rotated for good.
    fn done(st: &mut St, kind: &'static str, key: &str, fly: Option<u64>, ok: bool, count: bool) {
        let fk = (kind, key.to_string());
        if fly.is_none() || st.inflight.get(&fk).map(|f| f.1) == fly {
            st.inflight.remove(&fk);
        }
        if ok && kind == "rotate" {
            st.rotated.insert(key.to_string());
        }
        if !ok && count {
            st.stats.failed += 1;
        }
    }

    /// The lazy sweep, on each containment: a call running past timeout_ms is reported once and counted failed; at a
    /// hook's running cap, its calls started ROTATING_TTL_MS ago or more free their slots. Messages are returned (told
    /// outside the lock).
    fn sweep(&self, st: &mut St, kind: &'static str, t: f64) -> Vec<String> {
        use std::sync::atomic::Ordering;
        let mut msgs = Vec::new();
        let full = st.live.get(kind).copied().unwrap_or(0) >= self.live_max;
        let mut gone = Vec::new();
        for (id, s) in st.slots.iter() {
            if t - s.at >= self.timeout_ms && s.state.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                st.stats.failed += 1;
                msgs.push(format!("live guard: contain {} hook still running after {}ms; counted failed (a thread cannot be stopped; it keeps running)", s.kind, self.timeout_ms as i64));
            }
            if full && s.kind == kind && t - s.at >= ROTATING_TTL_MS {
                gone.push(*id);
            }
        }
        let mut freed = 0usize;
        for id in gone {
            if let Some(s) = st.slots.remove(&id) {
                if let Some(n) = st.live.get_mut(s.kind) {
                    *n = n.saturating_sub(1);
                }
                freed += 1;
            }
        }
        if freed > 0 {
            msgs.push(format!("live guard: {} contain {} hook call(s) have not returned after {} s; their running slots are freed (the calls may still be running)", freed, kind, (ROTATING_TTL_MS / 1000.0) as i64));
        }
        msgs
    }

    /// identify on the hit request only; a panic = no identity; a value over IDENTITY_MAX_BYTES = refused.
    pub(crate) fn identity(&self, info: &Info, on_err: &dyn Fn(&str)) -> Option<Identity> {
        let f = self.trap.identify.as_ref()?;
        let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(info))) {
            Ok(r) => r,
            Err(_) => {
                on_err("live guard: trap.identify panicked (no identity used)");
                return None;
            }
        }?;
        let norm = |v: Option<String>| v.filter(|s| !s.is_empty());
        let id = Identity { user_id: norm(r.user_id), session_id: norm(r.session_id) };
        if id.user_id.is_none() && id.session_id.is_none() {
            return None;
        }
        if id.user_id.as_ref().map_or(0, |s| s.len()) > IDENTITY_MAX_BYTES || id.session_id.as_ref().map_or(0, |s| s.len()) > IDENTITY_MAX_BYTES {
            on_err(&format!("live guard: trap.identify returned a user_id / session_id over {} bytes; refused (no identity used, nothing evicted or isolated)", IDENTITY_MAX_BYTES));
            return None;
        }
        Some(id)
    }

    /// Starts each call on its own thread: a stalled hook never holds back a later one. Never panics.
    pub(crate) fn run(&self, calls: Vec<Call>, now: &(dyn Fn() -> f64 + Sync), slot_now: &(dyn Fn() -> f64 + Sync), on_err: Arc<dyn Fn(&str) + Send + Sync>) {
        for c in calls {
            let (kind, key) = (c.kind, c.key.clone());
            // a panicking clock never unwinds out of contain_for: the slot is then held until the call ends
            // two clock domains, never mixed (AUTO-SEC-W11A item 13): the slot age (reclaim + timeout sweep) on slot_now
            // (monotonic unless injected), the dedupe stamp on the guard clock `now`
            let started_at = std::panic::catch_unwind(std::panic::AssertUnwindSafe(slot_now)).ok();
            let stamp_at = std::panic::catch_unwind(std::panic::AssertUnwindSafe(now)).ok();
            let state = Arc::new(std::sync::atomic::AtomicU8::new(0));
            let (full, fly, slot, msgs) = {
                let mut st = self.lock();
                let msgs = match started_at {
                    Some(t) => self.sweep(&mut st, kind, t),
                    None => Vec::new(),
                };
                let live = st.live.get(kind).copied().unwrap_or(0);
                let alive = st.alive.get(kind).copied().unwrap_or(0);
                let fly = st.inflight.get(&(kind, key.clone())).map(|f| f.1);
                if live >= self.live_max {
                    (Some(format!("live guard: {} contain {} hooks still running; {} hook not started", self.live_max, kind, kind)), fly, 0, msgs)
                } else if alive >= ALIVE_FACTOR * self.live_max {
                    (Some(format!("live guard: {} contain {} hook calls still alive (stalled ones included); {} hook not started (the containment itself still applies)", ALIVE_FACTOR * self.live_max, kind, kind)), fly, 0, msgs)
                } else {
                    st.live.insert(kind, live + 1);
                    st.alive.insert(kind, alive + 1);
                    st.running += 1;
                    st.slot_n += 1;
                    let id = st.slot_n;
                    st.slots.insert(id, Slot { kind, at: started_at.unwrap_or(f64::INFINITY), state: state.clone() });
                    (None, fly, id, msgs)
                }
            };
            let not_started = |why: String| {
                let mut st = self.lock();
                if let Some(hs) = st.per.get_mut(kind) {
                    if hs.seen.remove(&key).is_some() {
                        hs.order.retain(|k| k != &key);
                    }
                }
                Hooks::done(&mut st, kind, &key, None, false, true);
                drop(st);
                on_err(&why);
            };
            if let Some(why) = full {
                for m in &msgs {
                    on_err(m);
                }
                not_started(why);
                continue;
            }
            let shared = self.st.clone();
            let err = on_err.clone();
            let k2 = key.clone();
            let run = c.run;
            let then = c.then;
            let spawned = std::thread::Builder::new().name("xdefend-contain".into()).spawn(move || {
                {
                    let mut st = shared.0.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(hs) = st.per.get_mut(kind) {
                        if let (Some(v), Some(at)) = (hs.seen.get_mut(&k2), stamp_at) {
                            *v = at; // the dedupe time is stamped when the hook starts
                        }
                    }
                }
                let ok = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
                    Ok(Ok(())) => true,
                    Ok(Err(e)) => {
                        err(&e);
                        false
                    }
                    Err(_) => {
                        err(&format!("live guard: contain {} hook panicked", kind));
                        false
                    }
                };
                // a response event only after the hook SUCCEEDED (a hook that failed or panicked took no action); told
                // before the slot is released, so drain() sees it, and in its own catch_unwind
                if let (true, Some(t)) = (ok, then) {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(t)).is_err() {
                        err("xdefend: response event: panic");
                    }
                }
                // decided once: a call the sweep already reported timed out was counted failed then
                let late = state.compare_exchange(0, 1, std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire).is_err();
                let (m, cv) = &*shared;
                let mut st = m.lock().unwrap_or_else(|p| p.into_inner());
                Hooks::done(&mut st, kind, &k2, fly, ok, !late);
                if st.slots.remove(&slot).is_some() {
                    if let Some(n) = st.live.get_mut(kind) {
                        *n = n.saturating_sub(1);
                    }
                }
                if let Some(n) = st.alive.get_mut(kind) {
                    *n = n.saturating_sub(1); // this thread really ends: once
                }
                st.running -= 1;
                cv.notify_all();
            });
            if let Err(e) = spawned {
                {
                    let mut st = self.lock();
                    if st.slots.remove(&slot).is_some() {
                        if let Some(n) = st.live.get_mut(kind) {
                            *n = n.saturating_sub(1);
                        }
                    }
                    if let Some(n) = st.alive.get_mut(kind) {
                        *n = n.saturating_sub(1);
                    }
                    st.running -= 1;
                }
                for m in &msgs {
                    on_err(m);
                }
                not_started(format!("live guard: contain {} hook not started: {}", kind, e));
            } else {
                for m in &msgs {
                    on_err(m); // the freed slots are told once, after the start (AUTO-SEC-W11A item 8 ordering)
                }
            }
        }
    }

    /// Waits up to `ms` for every hook started so far to return (tests; never the request path).
    pub(crate) fn drain(&self, ms: u64) -> bool {
        let (m, cv) = &*self.st;
        let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        let mut st = m.lock().unwrap_or_else(|p| p.into_inner());
        while st.running > 0 {
            let now = std::time::Instant::now();
            if now >= end {
                return false;
            }
            st = cv.wait_timeout(st, end - now).unwrap_or_else(|p| p.into_inner()).0;
        }
        true
    }

    pub(crate) fn stats(&self) -> HookStats {
        let st = self.lock();
        let mut s = st.stats;
        let n = |k: &str| st.alive.get(k).copied().unwrap_or(0);
        s.alive = AliveStats { evict: n("evict") as u64, rotate: n("rotate") as u64, isolate: n("isolate") as u64 };
        s.saturated = ["evict", "rotate", "isolate"].iter().any(|k| n(k) >= ALIVE_FACTOR * self.live_max);
        s
    }
}

impl St {
    fn default_with(s: St) -> St {
        s
    }
}

// ---- tarpit -----------------------------------------------------------------------------------------------------

#[derive(Default)]
struct TpState {
    sources: HashSet<String>,
    stats: TarpitStats,
}

pub(crate) struct TarpitGate {
    pub delay_ms: f64,
    max_concurrent: u64,
    st: Arc<Mutex<TpState>>,
}

/// A held tarpit slot: dropping it (the wait ended, or the request future was dropped) frees the slot.
pub struct TarpitPermit {
    st: Arc<Mutex<TpState>>,
    key: String,
    /// how long to wait
    pub delay: std::time::Duration,
}

impl Drop for TarpitPermit {
    fn drop(&mut self) {
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        st.stats.active = st.stats.active.saturating_sub(1);
        if !self.key.is_empty() {
            st.sources.remove(&self.key);
        }
    }
}

impl TarpitGate {
    pub(crate) fn new(t: &Tarpit) -> TarpitGate {
        let delay_ms = clampf(t.delay_ms, 5000.0, 0.0, 30000.0);
        let max_concurrent = clampf(t.max_concurrent, 32.0, 1.0, 1024.0) as u64;
        let st = TpState { stats: TarpitStats { delay_ms, max_concurrent, ..Default::default() }, ..Default::default() };
        TarpitGate { delay_ms, max_concurrent, st: Arc::new(Mutex::new(st)) }
    }

    /// Takes one wait slot for `source` (keyed by its /64 / IPv4-mapped key; raw value when unparsable): None = no wait.
    pub(crate) fn take(&self, source: &str) -> Option<TarpitPermit> {
        let key = if source.is_empty() {
            String::new()
        } else {
            let k = crate::source_key(source);
            if k.is_empty() {
                source.to_string()
            } else {
                k
            }
        };
        let mut st = self.st.lock().unwrap_or_else(|p| p.into_inner());
        if self.delay_ms <= 0.0 || st.stats.active >= self.max_concurrent || (!key.is_empty() && st.sources.contains(&key)) {
            st.stats.skipped += 1;
            return None;
        }
        if !key.is_empty() {
            st.sources.insert(key.clone());
        }
        st.stats.active += 1;
        st.stats.applied += 1;
        if st.stats.active > st.stats.peak {
            st.stats.peak = st.stats.active;
        }
        Some(TarpitPermit { st: self.st.clone(), key, delay: std::time::Duration::from_secs_f64(self.delay_ms / 1000.0) })
    }

    pub(crate) fn stats(&self) -> TarpitStats {
        self.st.lock().unwrap_or_else(|p| p.into_inner()).stats
    }
}

#[cfg(test)]
mod w11a3_tests {
    /// W11A-3 (d): slot age reads a monotonic clock (Instant), never the wall clock
    #[test]
    fn mono_ms_is_monotonic_and_not_wall_time() {
        let a = super::mono_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let b = super::mono_ms();
        assert!(b - a >= 4.0 && b - a < 5_000.0, "{} -> {}", a, b);
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as f64;
        assert!(b < wall / 2.0, "not epoch milliseconds");
    }
}
