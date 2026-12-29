//! The console side of the guard, ported from guard.js (applyConsole, slam, trapEvent) through the Go and JVM ports:
//! still NO network code here. A `Reporter` (the separate crate `xdefend-console`, the ONLY code of XDefend for Rust
//! that talks to the network) is handed each rule match and, when the console answers with a VERIFIED answer
//! (signature, time window, org: the reporter's job), gives the guard that answer through the `Sink` it was attached
//! with. The guard bounds every field again here: a mode of "observe" or "block" only, only the console toggles
//! switched off, at most 1,000 blocks for 1 s .. a day, and (only with `Trap::slam`) the slam list.

use crate::json::JsValue;
use crate::jsutil::{is_js_space, js_len, js_slice, lenient_decode};
use crate::rules::{absolute_path_search, header_of, is_absolute_target, new_ctx};
use crate::spec::spec;
use crate::{Info, OMap, State};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// The minimal, PII-light request a `Reporter` gets with each rule match: never a body, a query string, a cookie, a
/// session or any other header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportInfo {
    pub ip: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
    /// at most 512 UTF-16 units
    pub user_agent: String,
    pub method: String,
    /// built from the RAW target: no query string, every `;params` cut, non-printable bytes dropped, at most 512
    pub path: String,
}

/// One slam action (`rule_slammed` / `slam_blocked`) for `Reporter::trap`: the same minimal fields, the slam's id as
/// `ref_id` (None: no one slam proved it) and `count` = how many times it happened since the last event for that
/// (kind, source, slam).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrapInfo {
    pub ip: String,
    pub asn: Option<u32>,
    pub country: Option<String>,
    pub user_agent: String,
    pub method: String,
    pub path: String,
    pub ref_id: Option<String>,
    pub count: u64,
}

/// The console plug-in a guard reports to (`Options::reporter`). Every method must return at once: they are called on
/// the request path and may only queue work for the reporter's own threads or tasks. One reporter per guard: `attach`
/// returns an error when it is attached a second time (`XDefend::new` then panics).
pub trait Reporter: Send + Sync {
    /// Called once by `XDefend::new` with the guard's sink.
    fn attach(&self, sink: Sink) -> Result<(), String>;
    /// One rule match; action is "observed" or "blocked".
    fn event(&self, rule_id: &str, action: &str, info: ReportInfo);
    /// Called on every request: a reporter starts a pull when one is due.
    fn tick(&self);
    /// Asks the console for its answer now.
    fn pull(&self);
    /// Waits at most `timeout` for every report still queued or in flight; true when nothing is left.
    fn drain(&self, timeout: Duration) -> bool;
    /// Optional: each slam the guard applies (kind "rule_slammed") and each request a slam blocked ("slam_blocked").
    fn trap(&self, _kind: &str, _info: TrapInfo) {}
}

/// What a guard hands its `Reporter`, once, at `XDefend::new`: the ONLY way to apply a console answer.
#[derive(Clone)]
pub struct Sink {
    shared: Weak<ConsoleShared>,
}

impl Sink {
    /// Whether the guard that handed this sink over still exists. Once it is gone the reporter may be attached to a new
    /// guard (a config reload builds a new `XDefend` with the same reporter).
    pub fn is_live(&self) -> bool {
        self.shared.strong_count() > 0
    }

    /// Applies the fields of an answer the reporter has already verified (the decoded JSON object: mode, disable,
    /// block, blockSeconds, slam; anything else is ignored). Safe to call from any thread; a panic inside is reported
    /// to the guard's `on_error`. Nothing happens once the guard is gone.
    pub fn apply(&self, answer: &JsValue) {
        if let Some(c) = self.shared.upgrade() {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.apply(answer))).is_err() {
                c.on_error("live guard: applying a console answer: panic");
            }
        }
    }

    /// The guard's `on_error`.
    pub fn on_error(&self, msg: &str) {
        if let Some(c) = self.shared.upgrade() {
            c.on_error(msg);
        }
    }
}

/// One slam in force (`XDefend::slam`). `path` "" = a rule slam only; `rule_id` "" = a path slam only.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SlamEntry {
    pub id: String,
    pub path: String,
    pub method: String,
    pub rule_id: String,
    /// the guard's clock, in milliseconds
    pub until: f64,
    /// the deny comparison's folded forms of the case-preserved path (never reported)
    pub(crate) folds: Vec<String>,
}

/// `XDefend::slam()`: whether slams are switched on (`Trap::slam`), and the slams in force now.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SlamState {
    pub on: bool,
    pub slams: Vec<SlamEntry>,
}

pub(crate) const TRAP_COALESCE_MS: f64 = 60000.0;
pub(crate) const TRAP_SOURCES: usize = 5000;
const SLAM_MAX: usize = 100;
const CONSOLE_BLOCKS: usize = 1000;
const SLAM_SEEN_MAX: usize = 1000;
/// the rules that read the request body (rules.json "procedure" names the body): a slam on one of them applies the
/// block-mode body refusals in observe mode too (a body it could not read whole is refused)
pub(crate) const SLAM_BODY_RULES: &[&str] = &["ssrf.metadata-host", "money.negative-amount"];

/// What a verified answer sets that decide reads, swapped whole (copy on write).
#[derive(Default)]
pub(crate) struct ConsoleState {
    pub mode: Option<crate::Mode>,
    pub off: HashSet<String>,
    pub slams: Vec<SlamEntry>,
    /// the rising rules of the last verified answer carrying "rising" (W13U-x5)
    pub rising: Vec<RisingRule>,
}

/// One rising rule in force (`XDefend::rising()`, W13U-x5): the console's signed pull carries
/// "rising": [{"id": "g2.v1.<slug>", "match": [rule ids], "action": ...}]. A rule TAGS a match of a listed rule (one more
/// event, rule id = the rising id, same action); action "block" (exactly) also blocks it in observe mode, never with
/// allow_block false. Not a list (or a pull answer without it) = no rules. Shared vectors: conformance/rising-cases.json.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RisingRule {
    pub id: String,
    pub r#match: Vec<String>,
    /// "block" or "observe"
    pub action: String,
}

/// the most rising rules a guard keeps from one answer
pub const RISING_MAX: usize = 64;
/// The most rising tags (extra events) one matched request gets: the first ones, in list order (W13U-x5F).
pub const RISING_TAGS_MAX: usize = 8;

/// the brain's id pattern ^g2\.v1\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$ and at most 64 characters
pub fn rising_id_ok(id: &str) -> bool {
    let rest = match id.strip_prefix("g2.v1.") {
        Some(r) => r,
        None => return false,
    };
    let b = rest.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    id.len() <= 64
        && !b.is_empty()
        && b.len() <= 80
        && alnum(b[0])
        && alnum(b[b.len() - 1])
        && b.iter().all(|&c| alnum(c) || c == b'-')
}

/// parseRising: the rising list of a verified console answer, bounded again; empty for anything that is not a list.
pub fn parse_rising(v: &JsValue) -> Vec<RisingRule> {
    let known: HashSet<&str> = crate::rules::all_rules().iter().map(|r| r.id.as_str()).collect();
    parse_rising_known(v, &known)
}

fn parse_rising_known(v: &JsValue, known: &HashSet<&str>) -> Vec<RisingRule> {
    let mut out = Vec::new();
    let list = match v {
        JsValue::Arr(l) => l,
        _ => return out,
    };
    let mut seen: HashSet<&str> = HashSet::new();
    for r in list.iter().take(RISING_MAX) {
        if !matches!(r, JsValue::Obj(_)) {
            continue;
        }
        let id = match r.get("id") {
            Some(JsValue::Str(s)) => s.as_str(),
            _ => continue,
        };
        if !rising_id_ok(id) || seen.contains(id) {
            continue;
        }
        let ms = match r.get("match") {
            Some(JsValue::Arr(m)) => m,
            _ => continue,
        };
        let mut matched: Vec<String> = Vec::new();
        for m in ms.iter().take(known.len() * 2) {
            if let JsValue::Str(s) = m {
                if known.contains(s.as_str()) && !matched.iter().any(|x| x == s) {
                    matched.push(s.clone());
                }
            }
        }
        if matched.is_empty() {
            continue;
        }
        seen.insert(id);
        let action = if matches!(r.get("action"), Some(JsValue::Str(a)) if a == "block") { "block" } else { "observe" };
        out.push(RisingRule { id: id.to_string(), r#match: matched, action: action.into() });
    }
    out
}

struct TrapSeen {
    at: f64,
    n: u64,
}

pub(crate) struct Seen {
    slam_seen: HashSet<String>,
    pub slam_warned: HashSet<String>,
    trap: OMap<TrapSeen>,
    trap_drops: u64,
    trap_drop_at: f64,
}

pub(crate) type Clock = Option<Arc<dyn Fn() -> f64 + Send + Sync>>;
pub(crate) type ErrFn = Option<Arc<dyn Fn(&str) + Send + Sync>>;

/// The guard's console side, shared with the reporter's `Sink` (which holds it weakly: no cycle, nothing applied
/// after the guard is dropped).
pub(crate) struct ConsoleShared {
    pub tables: Arc<Mutex<State>>,
    clock: Clock,
    max_sources: f64,
    on_err: ErrFn,
    allow_block: bool,
    pub slam_on: bool,
    pub slam_case: bool,
    toggles: HashSet<String>,
    known: HashSet<String>,
    state: Mutex<Arc<ConsoleState>>,
    apply_mu: Mutex<()>,
    pub seen: Mutex<Seen>,
    pub reporter: Option<Arc<dyn Reporter>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl ConsoleShared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        tables: Arc<Mutex<State>>,
        clock: Clock,
        max_sources: f64,
        on_err: ErrFn,
        allow_block: bool,
        slam_on: bool,
        slam_case: bool,
        reporter: Option<Arc<dyn Reporter>>,
    ) -> ConsoleShared {
        ConsoleShared {
            tables,
            clock,
            max_sources,
            on_err,
            allow_block,
            slam_on,
            slam_case,
            toggles: spec().console_toggles.iter().cloned().collect(),
            known: crate::rules::all_rules().iter().map(|r| r.id.clone()).collect(),
            state: Mutex::new(Arc::new(ConsoleState::default())),
            apply_mu: Mutex::new(()),
            seen: Mutex::new(Seen { slam_seen: HashSet::new(), slam_warned: HashSet::new(), trap: OMap::new(), trap_drops: 0, trap_drop_at: 0.0 }),
            reporter,
        }
    }

    pub(crate) fn sink(self: &Arc<Self>) -> Sink {
        Sink { shared: Arc::downgrade(self) }
    }

    pub(crate) fn on_error(&self, e: &str) {
        if let Some(f) = &self.on_err {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(e)));
        }
    }

    pub(crate) fn now(&self) -> f64 {
        let mut st = lock(&self.tables);
        crate::now_with(&self.clock, &mut st)
    }

    pub(crate) fn snapshot(&self) -> Arc<ConsoleState> {
        lock(&self.state).clone()
    }

    /// applyConsole: an answer the reporter verified; the guard still bounds every field.
    pub(crate) fn apply(&self, j: &JsValue) {
        if !matches!(j, JsValue::Obj(_)) {
            return;
        }
        let _one = lock(&self.apply_mu); // answers are serialised: each replaces the state built from the last
        let old = self.snapshot();
        let mut mode = old.mode;
        let mut off = old.off.clone();
        let mut slams = old.slams.clone();
        let mut rising = old.rising.clone();
        if let Some(JsValue::Str(m)) = j.get("mode") {
            match m.as_str() {
                "observe" => mode = Some(crate::Mode::Observe),
                "block" => mode = Some(crate::Mode::Block),
                _ => {}
            }
        }
        if let Some(JsValue::Arr(d)) = j.get("disable") {
            off = d.iter().filter_map(|x| x.as_str()).filter(|s| self.toggles.contains(*s)).map(String::from).collect();
        }
        if let Some(JsValue::Arr(b)) = j.get("block") {
            let ms = js_clamp(j.get("blockSeconds"), spec().console_block_seconds) * 1000.0;
            let mut refused = 0usize;
            {
                let mut st = lock(&self.tables);
                for x in b.iter().take(CONSOLE_BLOCKS) {
                    if let JsValue::Str(ip) = x {
                        if !crate::block_ip_with(&self.clock, self.max_sources, &mut st, ip, ms) {
                            refused += 1;
                        }
                    }
                }
            }
            if refused > 0 {
                // reported once, after the lock: a slow or re-entrant on_error never stalls requests
                self.on_error(&format!("live guard: block table full of longer blocks; {} console blocks not added", refused));
            }
        }
        let mut fresh: Vec<SlamEntry> = Vec::new();
        // SLAM: only when the app opted in (Trap::slam) and blocking is allowed; the list replaces the old one ([] clears)
        if let Some(JsValue::Arr(sl)) = j.get("slam") {
            if self.slam_on && self.allow_block {
                let lst = parse_slams(sl, self.now(), self.slam_case, &self.known);
                {
                    let mut seen = lock(&self.seen);
                    for s in &lst {
                        if !seen.slam_seen.contains(&s.id) {
                            if seen.slam_seen.len() >= SLAM_SEEN_MAX {
                                seen.slam_seen.clear();
                            }
                            seen.slam_seen.insert(s.id.clone());
                            fresh.push(s.clone());
                        }
                    }
                }
                slams = lst;
            }
        }
        // RISING (W13U-x5), last so a bad value never stops the fields above: the list replaces the old one; anything
        // that is not a list, or a panic while reading it, = no rules (never the old list)
        if let Some(v) = j.get("rising") {
            rising = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_rising(v))) {
                Ok(l) => l,
                Err(_) => {
                    self.on_error("live guard: reading the rising rules: panic");
                    Vec::new()
                }
            };
        }
        *lock(&self.state) = Arc::new(ConsoleState { mode, off, slams, rising });
        drop(_one);
        for s in fresh {
            self.trap_event("rule_slammed", &Info::default(), s.path.clone(), Some(s.id.clone()));
        }
    }

    /// the rule ids a rising "block" rule covers (empty while allow_block is false: then rising rules only tag)
    pub(crate) fn rising_block_ids(&self, st: &ConsoleState) -> HashSet<String> {
        if !self.allow_block {
            return HashSet::new();
        }
        st.rising.iter().filter(|x| x.action == "block").flat_map(|x| x.r#match.iter().cloned()).collect()
    }

    pub(crate) fn active_slams(&self, st: &ConsoleState) -> Vec<SlamEntry> {
        if !self.slam_on || !self.allow_block || st.slams.is_empty() {
            return Vec::new();
        }
        let t = self.now();
        st.slams.iter().filter(|s| s.until > t).cloned().collect()
    }

    /// trapEvent: one slam action through the reporter's `trap`: one per (kind, source, slam) a minute, repeats ride
    /// along as a count. Never panics; the reporter is called outside every lock.
    pub(crate) fn trap_event(&self, kind: &str, info: &Info, path: String, ref_id: Option<String>) {
        let rep = match &self.reporter {
            Some(r) => r.clone(),
            None => return,
        };
        let sk = crate::source_key(&info.ip);
        let sk = if sk.is_empty() { "-".to_string() } else { sk };
        let rk = ref_id.clone().unwrap_or_else(|| "-".into());
        let k = format!("{}|{}|{}", kind, sk, rk);
        let t = self.now();
        let count;
        {
            let mut seen = lock(&self.seen);
            let prev = seen.trap.get(&k).map(|s| (s.at, s.n));
            if let Some((at, _)) = prev {
                if t - at < TRAP_COALESCE_MS {
                    if let Some(s) = seen.trap.get_mut(&k) {
                        s.n += 1;
                    }
                    return;
                }
            }
            // rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id)
            if prev.is_none() && kind != "rule_slammed" && seen.trap.len() >= TRAP_SOURCES {
                let first = seen.trap.first_key();
                let first_at = first.as_ref().and_then(|f| seen.trap.get(f)).map(|s| s.at).unwrap_or(f64::NEG_INFINITY);
                if t - first_at < TRAP_COALESCE_MS {
                    // counted, and told at most once a second: never one on_error per dropped event on the request path
                    seen.trap_drops += 1;
                    let mut n = 0;
                    if t - seen.trap_drop_at >= 1000.0 || t < seen.trap_drop_at {
                        n = seen.trap_drops;
                        seen.trap_drops = 0;
                        seen.trap_drop_at = t;
                    }
                    drop(seen);
                    if n > 0 {
                        self.on_error(&format!("live guard: too many trap sources this minute; {} trap events dropped", n));
                    }
                    return;
                }
                if let Some(f) = first {
                    seen.trap.del(&f);
                }
            }
            count = prev.map(|(_, n)| n + 1).unwrap_or(1);
            seen.trap.del(&k);
            seen.trap.set(&k, TrapSeen { at: t, n: 0 });
        }
        let ti = TrapInfo {
            ip: info.ip.clone(),
            asn: info.asn,
            country: info.country.clone(),
            user_agent: js_slice(header_of(&info.headers, "user-agent"), 512),
            method: info.method.clone(),
            path,
            ref_id,
            count,
        };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rep.trap(kind, ti))).is_err() {
            self.on_error("live guard: reporter: panic");
        }
    }
}

// ---- JS Number over a decoded JSON value -----------------------------------------------------------------------------

/// JS Number(v) for a decoded JSON value; None is JS undefined (NaN).
pub(crate) fn js_num(v: Option<&JsValue>) -> f64 {
    let v = match v {
        Some(v) => v,
        None => return f64::NAN,
    };
    match v {
        JsValue::Null => 0.0,
        JsValue::Bool(b) => f64::from(u8::from(*b)),
        JsValue::Num(n) => *n,
        JsValue::Str(s) => {
            let s = s.trim_matches(is_js_space);
            if s.is_empty() {
                return 0.0;
            }
            if s == "Infinity" || s == "+Infinity" || s == "-Infinity" {
                return f64::INFINITY;
            }
            let low = s.to_ascii_lowercase();
            if low.contains("inf") || low.contains("nan") || s.contains('_') || low.contains('p') {
                return f64::NAN;
            }
            s.parse::<f64>().unwrap_or(f64::NAN)
        }
        JsValue::Arr(a) => match a.len() {
            0 => 0.0,
            1 => match &a[0] {
                JsValue::Null => 0.0,
                x @ (JsValue::Str(_) | JsValue::Num(_) | JsValue::Bool(_)) => js_num(Some(x)),
                _ => f64::NAN,
            },
            _ => f64::NAN,
        },
        JsValue::Obj(_) => f64::NAN,
    }
}

fn js_clamp(v: Option<&JsValue>, c: crate::spec::Clamp) -> f64 {
    let n = js_num(v);
    if !n.is_finite() {
        return c.default;
    }
    c.min.max(n.min(c.max))
}

// ---- the one canonical form and the slam list ------------------------------------------------------------------------

/// The ONE canonical form a slam compares (guard.js canonPath), used on both sides, each already percent-decoded
/// once: '\' read as '/', repeated slashes collapsed, `;params` stripped from every segment, '.' and '..' resolved
/// (clamped at the root), the trailing slash dropped, lower case (as JS toLowerCase, İ and final sigma included)
/// unless `case_sensitive`.
pub fn canon_path(p: &str, case_sensitive: bool) -> String {
    let mut out: Vec<&str> = Vec::new();
    let p2 = p.replace('\\', "/");
    for raw in p2.split('/') {
        let seg = match raw.find(';') {
            Some(i) => &raw[..i],
            None => raw,
        };
        match seg {
            "" | "." => continue,
            ".." => {
                out.pop();
                continue;
            }
            _ => out.push(seg),
        }
    }
    let c = format!("/{}", out.join("/"));
    if case_sensitive {
        c
    } else {
        js_lower(&c)
    }
}

/// A slam path in its canonical form; None = refused ("/" or anything that canonicalises to it, empty, a wildcard,
/// a query or fragment, whitespace, over 256 characters). guard.js slamPath.
pub fn slam_path(p: &str, case_sensitive: bool) -> Option<String> {
    let bad = |c: char| c == '?' || c == '#' || c == '*' || is_js_space(c);
    if js_len(p) < 2 || js_len(p) > 256 || !p.starts_with('/') || p.chars().any(bad) {
        return None;
    }
    let info = Info { method: "GET".into(), url: p.to_string(), ..Default::default() };
    let n = new_ctx(&info, false, 0).path;
    let c = canon_path(&n, case_sensitive);
    if js_len(&c) >= 2 && c.starts_with('/') && !c.chars().any(|ch| ch == '*' || is_js_space(ch)) {
        Some(c)
    } else {
        None
    }
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

fn is_slam_method(m: &str) -> bool {
    (3..=7).contains(&m.len()) && m.bytes().all(|c| c.is_ascii_uppercase())
}

/// parseSlams: the slam list of a verified answer bounded again: at most 100, uuid ids, a known rule id and/or a
/// refused-if-broad path, the one method proven (HEAD read as GET), 1 s .. a day. An entry with anything wrong is
/// dropped whole.
pub(crate) fn parse_slams(list: &[JsValue], t: f64, case_sensitive: bool, known: &HashSet<String>) -> Vec<SlamEntry> {
    let mut out = Vec::new();
    for x in list.iter().take(SLAM_MAX) {
        if !matches!(x, JsValue::Obj(_)) {
            continue;
        }
        let id = match x.get("id") {
            Some(JsValue::Str(s)) if is_uuid(s) => s.clone(),
            _ => continue,
        };
        let ms = js_clamp(x.get("seconds"), crate::spec::Clamp { default: 0.0, min: 0.0, max: 86400.0 }) * 1000.0;
        if ms.is_nan() || ms <= 0.0 {
            continue;
        }
        let rv = x.get("ruleId").filter(|v| !matches!(v, JsValue::Null));
        let pv = x.get("path").filter(|v| !matches!(v, JsValue::Null));
        let rule_id = match rv {
            Some(JsValue::Str(r)) if known.contains(r) => r.clone(),
            _ => String::new(),
        };
        let (path, raw_path) = match pv {
            Some(JsValue::Str(p)) => (slam_path(p, case_sensitive).unwrap_or_default(), Some(p.as_str())),
            _ => (String::new(), None),
        };
        if (rv.is_some() && rule_id.is_empty()) || (pv.is_some() && path.is_empty()) || (rule_id.is_empty() && path.is_empty()) {
            continue;
        }
        let mut m = match x.get("method") {
            Some(JsValue::Str(m)) if is_slam_method(m) => m.clone(),
            _ => continue,
        };
        if m == "HEAD" {
            m = "GET".into();
        }
        let folds = match raw_path {
            Some(p) if !path.is_empty() => slam_folds(&slam_path(p, true).unwrap_or_default(), case_sensitive),
            _ => Vec::new(),
        };
        out.push(SlamEntry { id, path, method: m, rule_id, until: t + ms, folds });
    }
    out
}

// ---- the slam DENY comparison: a superset of the one canonical form (guard.js slamReadings / slamFolds) --------------
// canon_path / slam_path stay the ONE form every port reports. The deny check is wider on purpose: a request is denied
// when ANY of its readings, under ANY of the folds, equals the slam's path under the same fold.
// Readings (case preserved): R1 = canon_path (';params' stripped BEFORE dots resolve); R2 = dots resolved with ';params'
// KEPT as part of the segment, then params stripped from the surviving segments and empty ones dropped.
// Folds: F1 = JS toLowerCase (str::to_lowercase: İ -> i + U+0307 and Final_Sigma, as JS); F2 = each code point
// lowercased on its own (the simple mapping, as Go's strings.ToLower); F3 = each code point upper- then lowercased on its
// own (simple mappings, as Go's unicode.ToUpper / ToLower). Full case folding (ß = ss) is not compared, as in JS and Go.

/// JS toLowerCase: Rust's str::to_lowercase applies the same full mapping (İ -> "i̇", Σ by Final_Sigma).
pub(crate) fn js_lower(s: &str) -> String {
    s.to_lowercase()
}

/// The simple (one code point) lowercase mapping: std's full mapping, except U+0130 whose full mapping is two code
/// points (its simple mapping is 'i').
fn simple_lower(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

/// The simple (one code point) uppercase mapping. Where std's full mapping has more than one code point, the simple
/// mapping is the code point itself, except the Greek iota-subscript letters whose simple mapping is their titlecase.
fn simple_upper(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) => u,
        _ => {
            let n = c as u32;
            let t = match n {
                0x1F80..=0x1FAF if n & 0xF < 8 => n + 8,
                0x1FB3 => 0x1FBC,
                0x1FC3 => 0x1FCC,
                0x1FF3 => 0x1FFC,
                _ => n,
            };
            char::from_u32(t).unwrap_or(c)
        }
    }
}

/// The folded forms of a case-preserved canonical path: [F1, F2, F3] (case-insensitive) or [p].
pub(crate) fn slam_folds(p: &str, case_sensitive: bool) -> Vec<String> {
    if case_sensitive {
        return vec![p.to_string()];
    }
    if p.is_ascii() {
        let l = p.to_ascii_lowercase();
        return vec![l.clone(), l.clone(), l];
    }
    vec![js_lower(p), p.chars().map(simple_lower).collect(), p.chars().map(|c| simple_lower(simple_upper(c))).collect()]
}

/// The case-preserved readings (R1, R2) of an already percent-decoded request path.
pub(crate) fn slam_readings(p: &str) -> Vec<String> {
    let r1 = canon_path(p, true);
    let p2 = p.replace('\\', "/");
    let mut kept: Vec<&str> = Vec::new();
    for seg in p2.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                kept.pop();
                continue;
            }
            _ => kept.push(seg),
        }
    }
    let segs: Vec<&str> = kept
        .into_iter()
        .map(|s| match s.find(';') {
            Some(i) => &s[..i],
            None => s,
        })
        .filter(|s| !s.is_empty())
        .collect();
    let r2 = format!("/{}", segs.join("/"));
    if r1 == r2 {
        vec![r1]
    } else {
        vec![r1, r2]
    }
}

// ---- path parameters read from the RAW target (guard.js cutRawParams / slamRawReading / reportPath) -----------------

/// The byte index of the first ';' that starts a path parameter in a RAW segment: a raw ';' or an encoded one (%3B
/// any case, nested %253B, ...).
fn raw_param_at(seg: &str) -> Option<usize> {
    let b = seg.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b';' {
            return Some(i);
        }
        if b[i] == b'%' {
            let mut j = i + 1;
            while j + 1 < b.len() && b[j] == b'2' && b[j + 1] == b'5' {
                j += 2;
            }
            if j + 1 < b.len() && b[j] == b'3' && (b[j + 1] == b'b' || b[j + 1] == b'B') {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Whether the RAW path (query and fragment cut, before decoding) carries a path parameter (a raw or encoded ';'):
/// only then can the decoded on_event path hold one.
pub(crate) fn has_raw_param(url: &str) -> bool {
    raw_path_of(url).split('/').any(|seg| raw_param_at(seg).is_some())
}

/// Each RAW path segment cut at its first raw or encoded ';' (before any percent-decoding, so an encoded '/' inside a
/// parameter never reads as a segment boundary).
pub(crate) fn cut_raw_params(raw: &str) -> String {
    raw.split('/')
        .map(|seg| match raw_param_at(seg) {
            Some(i) => &seg[..i],
            None => seg,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The raw path of a request target: absolute form resolved, query and fragment cut, never decoded.
pub(crate) fn raw_path_of(url: &str) -> String {
    let mut raw = if url.is_empty() { "/".to_string() } else { url.to_string() };
    if is_absolute_target(&raw) {
        raw = absolute_path_search(&raw);
    }
    if let Some(i) = raw.find(['?', '#']) {
        raw.truncate(i);
    }
    raw
}

/// The extra reading of an app that reads `;params` before decoding (a servlet container): each raw segment's
/// parameters cut BEFORE percent-decoding, then decoded once ("/admin;%2Fx" reads "/admin").
fn slam_raw_reading(url: &str) -> Option<String> {
    let raw = raw_path_of(url);
    if !raw.split('/').any(|s| raw_param_at(s).is_some()) {
        return None;
    }
    Some(lenient_decode(&cut_raw_params(&raw)))
}

/// The second raw reading: each RAW segment cut ONLY at a literal ';' (an encoded %3B stays part of the segment), then
/// decoded once.
fn slam_literal_reading(url: &str) -> Option<String> {
    let raw = raw_path_of(url);
    if !raw.contains(';') {
        return None;
    }
    let cut: Vec<&str> = raw
        .split('/')
        .map(|s| match s.find(';') {
            Some(j) => &s[..j],
            None => s,
        })
        .collect();
    Some(lenient_decode(&cut.join("/")))
}

/// guard.js eventPath: a path ("/" when it does not start with one), non-printable characters dropped, 512 UTF-16
/// units.
pub(crate) fn event_path(p: &str) -> String {
    let p = if p.starts_with('/') { p } else { "/" };
    let clean: String = p.chars().filter(|c| ('!'..='~').contains(c)).collect();
    let out = js_slice(&clean, 512);
    if out.is_empty() {
        "/".into()
    } else {
        out
    }
}

/// The path a Reporter (events, trap events, response tripwire events) gets, built from the RAW target: absolute form
/// resolved, query and fragment cut, capped at the path cap the rules read, each raw segment cut at its first raw or
/// encoded ';', decoded, any decoded ';' cut too, then event_path. A jsessionid or other path parameter never leaves
/// the server ("/a;token=x%2FS3CR3T/.env" is "/a/.env"); the local on_event feed keeps the decoded request path.
/// Public for the console plug-in's decoy-touch reports (crate `xdefend-console`), which cut the same way.
pub fn report_path(url: &str) -> String {
    let dec = lenient_decode(&cut_raw_params(&js_slice(&raw_path_of(url), spec().path_max)));
    let cut: Vec<&str> = dec
        .split('/')
        .map(|s| match s.find(';') {
            Some(j) => &s[..j],
            None => s,
        })
        .collect();
    event_path(&cut.join("/"))
}

/// Every reading of a request under every fold, computed ONCE per request: the rules' decoded path and, when the raw
/// target carries a path parameter, the raw `;params` readings (a slam only ever denies more, so the union is compared).
pub(crate) fn slam_request_forms(p: &str, url: &str, case_sensitive: bool) -> Vec<Vec<String>> {
    let mut rd = slam_readings(p);
    for rr in [slam_raw_reading(url), slam_literal_reading(url)].into_iter().flatten() {
        for r in slam_readings(&rr) {
            if !rd.contains(&r) {
                rd.push(r);
            }
        }
    }
    rd.iter().map(|r| slam_folds(r, case_sensitive)).collect()
}

/// Whether a request (its readings x folds) reaches a slam's path under the same fold.
pub(crate) fn slam_fold_hit(forms: &[Vec<String>], s: &SlamEntry) -> bool {
    forms.iter().any(|f| f.iter().enumerate().any(|(i, x)| s.folds.get(i) == Some(x)))
}

pub(crate) fn slam_method_hit(s: &SlamEntry, m: &str) -> bool {
    s.method == m || (s.method == "GET" && m == "HEAD")
}

/// A raw request target a slam cannot read whole: a raw '#' anywhere, or a raw path (absolute form handled, query
/// removed, before decoding) longer than the path cap the rules read (UTF-16 units, as JS counts).
pub(crate) fn slam_unreadable(url: &str) -> bool {
    if url.contains('#') {
        return true;
    }
    let mut raw = url.to_string();
    if is_absolute_target(&raw) {
        raw = absolute_path_search(&raw);
    }
    if let Some(q) = raw.find('?') {
        raw.truncate(q);
    }
    js_len(&raw) > spec().path_max
}

/// A raw query (absolute form handled, before decoding) longer than the query cap the rules read.
pub(crate) fn slam_query_long(url: &str) -> bool {
    let mut raw = if url.is_empty() { "/".to_string() } else { url.to_string() };
    if is_absolute_target(&raw) {
        raw = absolute_path_search(&raw);
    }
    if let Some(h) = raw.find('#') {
        raw.truncate(h);
    }
    match raw.find('?') {
        Some(q) => js_len(&raw[q + 1..]) > spec().query_max,
        None => false,
    }
}

/// An absolute-form target a path slam cannot read one way (guard.js slamAbsoluteSplit): an empty authority, a '\' in
/// the authority, or a WHATWG path that differs from the raw text after the authority (each percent-decoded once,
/// then canon_path with case kept). A target the WHATWG parser rejects is read by its raw text alone.
pub(crate) fn slam_absolute_split(url: &str) -> bool {
    if !is_absolute_target(url) {
        return false;
    }
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => return false,
    };
    let ai = rest.find(['/', '?', '#']);
    let auth = match ai {
        Some(i) => &rest[..i],
        None => rest,
    };
    if auth.is_empty() || auth.contains('\\') {
        return true;
    }
    let after = match ai {
        Some(i) if rest.as_bytes()[i] == b'/' => rest[i..].to_string(),
        Some(i) => format!("/{}", &rest[i..]),
        None => "/".into(),
    };
    let w = match crate::host::whatwg_path_search(url) {
        Some(w) => w,
        None => return false,
    };
    let read = |s: &str| {
        let s = match s.find(['?', '#']) {
            Some(q) => &s[..q],
            None => s,
        };
        canon_path(&lenient_decode(s), true)
    };
    read(&w) != read(&after)
}

/// The rule ids slammed for THIS request: a rule-only entry for its one method; an entry with a path and a rule only
/// when the path and the method match too.
pub(crate) fn slam_rules_for(method: &str, lst: &[SlamEntry], forms: &dyn Fn() -> Vec<Vec<String>>) -> HashSet<String> {
    let m = method.to_uppercase();
    let mut out = HashSet::new();
    let mut f: Option<Vec<Vec<String>>> = None;
    for s in lst {
        if s.rule_id.is_empty() || !slam_method_hit(s, &m) {
            continue;
        }
        if !s.path.is_empty() && !slam_fold_hit(f.get_or_insert_with(forms), s) {
            continue;
        }
        out.insert(s.rule_id.clone());
    }
    out
}

/// A PATH-ONLY slam whose path the request reaches under any reading and fold, with the slam's one method (HEAD hits
/// a GET slam); EXACT, never the paths below it.
pub(crate) fn slam_path_hit<'a>(method: &str, lst: &'a [SlamEntry], forms: &dyn Fn() -> Vec<Vec<String>>) -> Option<&'a SlamEntry> {
    let m = method.to_uppercase();
    let mut f: Option<Vec<Vec<String>>> = None;
    lst.iter().find(|s| !s.path.is_empty() && s.rule_id.is_empty() && slam_method_hit(s, &m) && slam_fold_hit(f.get_or_insert_with(forms), s))
}

/// The rules the console switched off, in rule order.
pub(crate) fn ordered_off(st: &ConsoleState) -> Vec<String> {
    crate::rules::all_rules().iter().filter(|r| st.off.contains(&r.id)).map(|r| r.id.clone()).collect()
}
