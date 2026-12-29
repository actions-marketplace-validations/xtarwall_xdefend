//! XDefend for Rust: the in-app request guard, ported from guard.js through the Go port. No network code in
//! this crate: console reporting is the opt-in crate `xdefend-console` (a `Reporter`). Every request is checked in your own process against the rules of rules.json. In
//! observe mode (the default) a match lets the request through and records the rule; in block mode it is answered
//! 403, a source that keeps matching gets 429 for a while, and a source that touched one of your decoys gets 403 for
//! `block_seconds`. Any error inside the guard lets the request through (fail open; `on_error` is told).
//!
//! ```
//! let g = xdefend::XDefend::new(xdefend::Options { mode: xdefend::Mode::Block, hints: false, ..Default::default() });
//! let d = g.decide(&xdefend::Info { method: "GET".into(), url: "/.env".into(), ..Default::default() });
//! assert_eq!(d.respond.map(|r| r.status), Some(403));
//! ```
//!
//! Ready-made adapters: `tower::XDefendLayer` (feature `tower`: axum, hyper and anything on tower / http 1.x) and
//! `actix::XDefend` middleware (feature `actix`).
#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop, clippy::too_many_arguments, clippy::type_complexity, clippy::manual_range_contains, clippy::collapsible_else_if, clippy::comparison_chain)]

mod avad;
mod body;
mod contain;
mod decoys;
mod feeds;
mod host;
mod identity;
mod identity_list;
mod idna_table;
mod inflate;
mod inspect;
mod json;
mod jsutil;
mod multipart;
mod reporter;
mod rules;
mod sha256;
mod spec;
mod tripwire;

#[cfg(feature = "actix")]
pub mod actix;
#[cfg(feature = "tower")]
pub mod tower;

pub use contain::{identity_key, AliveStats, ContainContext, ContainStats, HookResult, HookStats, Identity, Tarpit, TarpitPermit, TarpitStats, Trap, IDENTITY_MAX_BYTES};
pub use decoys::{canary_sha256, Canary, DecoyGuard, DecoyHit, DecoyOptions, DecoyRoute, HoneyRecord, MintOptions, MintedCanaries, PlantedCanary, CANARY_LOCATIONS};
#[cfg(feature = "mint")]
pub use decoys::mint_canaries;
pub use avad::{avad_identity, avad_inert, to_avad, AvadIdentity, AvadOptions, AVAD_PLACEMENTS, AVAD_RESPONSES, AVAD_SPEC};
pub use feeds::{describe_feed_event, feed_severity, to_ecs, to_ocsf, to_siem_event, Event, FeedOptions, Product, SIEM_COLUMNS};
pub use identity::{hash_identity, IdentityError, IdentityKey, IDENTITY_SCAN_CAP};
pub use identity_list::{is_identity_token, IdentityList, IdentityListOptions, IdentityOrderResult, IDENTITY_LIST_FORMAT};
pub use inspect::{Inspection, Replay, Report, RequestHead};
pub use json::JsValue;
pub use multipart::PartReader;
pub use reporter::{canon_path, parse_rising, report_path, rising_id_ok, slam_path, ReportInfo, Reporter, RisingRule, Sink, SlamEntry, SlamState, TrapInfo, RISING_MAX, RISING_TAGS_MAX};
pub use tripwire::ResponseTripwire;

use rules::{match_rules, new_ctx, set_view, Rule};
use spec::{pat, spec, Clamp};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Observe (the default: record a match, let the request through) or Block (answer it 403).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Observe,
    Block,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Block => "block",
        }
    }
}

/// A request body, when body inspection is on.
#[derive(Clone, Debug, Default)]
pub enum Body {
    #[default]
    None,
    /// body text
    Text(String),
    /// body bytes (read as UTF-8, invalid bytes as U+FFFD)
    Bytes(Vec<u8>),
    /// a JSON body as text: an object or array is walked whole by the SSRF rule, as a body your app already parsed
    Json(String),
    /// a body your app already parsed
    Value(JsValue),
    /// every view of a body the ready-made adapters read (each checked whole and on its own)
    Views(BodyViews),
}

/// The views of a body an adapter read: each checked whole, never joined to another and cut.
#[derive(Clone, Debug, Default)]
pub struct BodyViews {
    pub(crate) views: Vec<View>,
    pub(crate) uninspectable: bool,
    /// the body was not read whole (past max_read, a content encoding, an opaque or failed part, a read error, a body
    /// shorter than its Content-Length) and an operator toggle dropped that answer, or it was never scanned: a slammed
    /// body-reading rule still refuses it (in observe mode too)
    pub(crate) unread: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum View {
    Text(String),
    Doc(JsValue),
}

/// fail_closed_unknown_length (0.1.10 item 21; guard.js unknownLength; W11D-3 order): a Transfer-Encoding header = unknown, even with a Content-Length (RFC 9112);
/// else a Content-Length counts only as ASCII digits 0-9 (space / tab around them allowed), anything else = unknown, with or without a body; else a non-empty body
/// (text, bytes, a JSON object with a key or a non-empty array, views).
fn unknown_length(info: &Info) -> bool {
    let ows = |n: &str| rules::header_of(&info.headers, n).trim_matches([' ', '\t']);
    if !ows("transfer-encoding").is_empty() {
        return true;
    }
    let cl = ows("content-length");
    if !cl.is_empty() {
        return !cl.bytes().all(|b| b.is_ascii_digit());
    }
    fn doc(v: &JsValue) -> bool {
        match v {
            JsValue::Null => false,
            JsValue::Str(s) => !s.is_empty(),
            JsValue::Arr(a) => !a.is_empty(),
            JsValue::Obj(o) => !o.is_empty(),
            _ => true,
        }
    }
    match &info.body {
        Body::None => false,
        Body::Text(s) => !s.is_empty(),
        Body::Bytes(b) => !b.is_empty(),
        Body::Json(s) => json::json_parse(s).map_or(!s.is_empty(), |v| doc(&v)),
        Body::Value(v) => doc(v),
        Body::Views(bv) => bv.uninspectable || bv.unread || !bv.views.is_empty(),
    }
}

/// What the guard needs to know about one request.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub method: String,
    /// the path and query exactly as the server saw them (still percent-encoded), or an absolute http(s) URL
    pub url: String,
    /// headers with lower-case names, a repeated header joined as Node joins it (what the rules read)
    pub headers: Vec<(String, String)>,
    /// optional: every raw header value (a decoy canary is looked for in each of them as well)
    pub raw_headers: Vec<(String, String)>,
    /// the source address; "" when unknown (nothing is then counted or blocked for it)
    pub ip: String,
    pub body: Body,
    /// optional source enrichment carried only on an `on_event` event (for example from your CDN's headers); the rules
    /// never read it. None = unknown.
    pub asn: Option<u32>,
    /// optional source country, carried only on an `on_event` event; the rules never read it
    pub country: Option<String>,
}

/// How many values `Info::header_values` returns, at most.
pub const HEADER_VALUES_CAP: usize = 1024;

impl Info {
    /// Every value of a header, each one separately (a repeated header is NOT joined), in the order the request sent
    /// them, at most HEADER_VALUES_CAP. The name is matched in lower case. Reads `raw_headers` (the ready-made adapters
    /// fill it from every value of the request's header map, each byte read as one Latin-1 character, so ASCII values
    /// are unchanged), else `headers`. For `identity_of`: a duplicated X-Api-Key or Cookie line cannot hide a value.
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        let n = name.to_ascii_lowercase();
        let src = if self.raw_headers.is_empty() { &self.headers } else { &self.raw_headers };
        src.iter().filter(|(k, _)| k.eq_ignore_ascii_case(&n)).map(|(_, v)| v.as_str()).take(HEADER_VALUES_CAP).collect()
    }
}

/// The answer the guard gives instead of your handler (content type text/plain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub text: String,
    /// extra headers (retry-after on a 429)
    pub headers: Vec<(String, String)>,
}

/// The guard's answer for one request: `respond` is None when the request goes on to your handler; `rule` is the id
/// of the rule that matched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    pub respond: Option<Response>,
    pub rule: Option<String>,
    /// true = contain's tarpit is on and this answer (a decoy route's 404, an already-blocked source's 403) should go
    /// out after one bounded wait: hold `XDefend::tarpit_permit` for its delay first. The tower / actix adapters do it.
    pub tarpit: bool,
}

/// A source that matches `matches` rules within `per_seconds` is held (429) for `hold_seconds`.
#[derive(Clone, Debug)]
pub enum RateLimit {
    Off,
    On { matches: Option<f64>, per_seconds: Option<f64>, hold_seconds: Option<f64> },
}

impl Default for RateLimit {
    fn default() -> Self {
        RateLimit::On { matches: None, per_seconds: None, hold_seconds: None }
    }
}

/// Options for `XDefend::new`. `Options::default()` is observe mode with every default.
#[derive(Clone)]
pub struct Options {
    pub mode: Mode,
    /// false = never block, whatever `mode` says
    pub allow_block: bool,
    /// rule ids that are switched off
    pub disable: Vec<String>,
    /// your decoy routes and canary keys: a touch answers 404 / 401 and, in block mode, blocks the source
    pub decoys: Option<Arc<DecoyGuard>>,
    /// CONTAIN (opt-in, default false): with `Mode::Block` (`allow_block` not false) and `trap`, the guard calls your
    /// own contain hooks on a high-confidence signal (see `Trap`).
    pub contain: bool,
    /// your contain hooks and the tarpit (used only with `contain: true` and `Mode::Block`)
    pub trap: Option<Trap>,
    /// how long a decoy toucher is blocked (default 600, 0..86400)
    pub block_seconds: Option<f64>,
    pub rate_limit: RateLimit,
    /// false = never read bodies
    pub inspect_body: bool,
    /// body characters the text rules read (default 16384, at most 65536); 0 = the default
    pub max_body: usize,
    /// bytes an adapter reads from a body that is not multipart (default 102400; at most 64 MiB); 0 = the default
    pub max_read: usize,
    /// bytes an adapter reads (and spools for your handler) from a multipart body (default 25 MiB); 0 = the default
    pub max_upload: usize,
    /// how many proxies YOU run in front of the app: X-Forwarded-For is read that many entries from the RIGHT
    pub proxy_hops: usize,
    /// the size of the block and rate-limit tables (default 50000, 100..1000000); 0 = the default
    pub max_sources: usize,
    /// strict uploads (default false): when a multipart body holds a part the guard cannot fully inspect (opaque binary
    /// bytes it does not decode), refuse it in block mode (403, rule body.unscanned) instead of letting the upload
    /// through. Default off: such a part passes un-scanned and uploads keep working. Does nothing when inspect_body is off.
    pub strict_uploads: bool,
    /// fail closed on an unknown length (default false, 0.1.10 item 21): while a slammed body-reading rule is active, a
    /// request body whose length nothing declares (a Transfer-Encoding header, even with a Content-Length; a Content-Length
    /// that is not plain ASCII digits; or a non-empty body with neither header, as HTTP/2 can send) is treated as not read
    /// whole (403, rule body.unscanned): code that ran before the guard may have consumed part of it unseen
    pub fail_closed_unknown_length: bool,
    /// false = never print the one-time hint line
    pub hints: bool,
    /// the clock in milliseconds (tests); default: the wall clock
    pub now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
    /// told about errors the guard swallowed (it always fails open)
    pub on_error: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    /// opt-in, default None: a LOCAL sink called once for each security event the guard produces (a rule match in
    /// observe or block mode, a decoy hit, a body.unscanned refusal under strict uploads, an identity deny), after the
    /// decision is made and outside the guard's lock. Keep it fast (push to a queue); a panic in it is reported to
    /// `on_error` and never changes the answer. None = no event is even built. Shape an event with `to_ocsf`, `to_ecs`
    /// or `to_siem_event` and ship it with your own client, outside the guard (the crate has no network code).
    pub on_event: Option<Arc<dyn Fn(&Event) + Send + Sync>>,
    /// opt-in: the request's opaque identity token(s), each already hashed with `IdentityKey::hash` /
    /// `hash_identity`, matched against `deny_list`. The deny-list is OFF unless both `identity_of` and a non-empty
    /// `deny_list` are given. It runs INLINE on the request's thread, every time (as the JavaScript core runs a
    /// synchronous identityOf), so it is never skipped under load and has no timeout: keep it fast and local. An `Err`
    /// or a panic lets the request go on to the ordinary checks (fail open; `on_error` is told, without the value). At
    /// most IDENTITY_SCAN_CAP (1024) returned values are examined.
    pub identity_of: Option<Arc<dyn Fn(&Info) -> Result<Vec<String>, String> + Send + Sync>>,
    /// opt-in, default OFF (AVAD 0.2 section 4.2, as guard.js eventIdentity): return the request's identity as an
    /// already-KEYED hash (`hash` = 64 lower-case hex HMAC-SHA-256 YOUR code made, e.g. `avad_identity`). The guard does
    /// no crypto: it checks the shape and sets `Event::identity` on on_event events (not response tripwires) for
    /// `to_avad`. None = no identity known; a panic or a wrong shape = no identity on that event (`on_error` told).
    /// Unrelated to the deny-list, which stays OFF unless `identity_of` and `deny_list` are both given.
    pub event_identity: Option<Arc<dyn Fn(&Info) -> Option<AvadIdentity> + Send + Sync>>,
    /// the opaque identity tokens to deny (the same form `identity_of` returns). Read once by `XDefend::new`. A
    /// non-empty list with no non-empty token panics there (a typo'd list would silently leave the control off).
    pub deny_list: Vec<String>,
    /// opt-in, default None: the RESPONSE TRIPWIRE. The tower layer built with `XDefendLayer::tripwire()` (a plain
    /// `XDefendLayer::new` gives each response a `not_scannable` event instead) scans each outgoing response for your planted
    /// honey-markers: block mode refuses a response carrying one (403), observe mode records a `response_tripwire`
    /// event. Never silent: a response it cannot scan gets a `not_scannable` event. See `ResponseTripwire`. The actix
    /// adapter cannot scan responses yet: with this set, each response it serves gets a `not_scannable` event.
    ///
    /// # Panics
    ///
    /// At `XDefend::new`, when `on_timeout` is not None / "open" / "closed", or `markers` is non-empty but holds no
    /// usable marker (each 8-512 characters).
    pub response_tripwire: Option<ResponseTripwire>,
    /// opt-in, default None (local-only): the console plug-in (`xdefend_console::Console` from the separate crate
    /// `xdefend-console`, the only XDefend code for Rust that talks to the network). The guard hands it each rule match
    /// and applies only the answers it verified (mode, the console toggles, blocks and, with `Trap::slam`, the slam
    /// list). Its calls never wait on the network in the request path. One reporter per guard (`XDefend::new` panics
    /// when `attach` refuses).
    pub reporter: Option<Arc<dyn Reporter>>,
    /// opt-in, default None = off: the SAME `Arc<IdentityList>` handed to every guard you run. An `identity_of` token on
    /// it is refused (block mode) or recorded (observe mode), exactly like `deny_list`; the list is read live, so a
    /// console order or a quarantine from another guard applies at once. A list that panics fails OPEN.
    pub identity_list: Option<Arc<IdentityList>>,
    /// opt-in, default None = off (AVAD 0.2 section 6 identity_quarantine): with `identity_list`,
    /// `quarantine_identity` and your OWN `Mode::Block` (`allow_block` not false), the keyed hash of the request that
    /// ITSELF touched a decoy route, presented a canary or read a honey record goes on the list for
    /// `Quarantine::seconds` (default 3600, at most 604800; the list caps it at its `max_ttl_seconds`), after the same
    /// browser checks the evict hook uses. A console that switches the mode to block never switches quarantine on
    /// (`on_error` told at `XDefend::new` when it is off).
    ///
    /// # Panics
    ///
    /// At `XDefend::new`, when set without `identity_list` or without `quarantine_identity`.
    pub quarantine: Option<Quarantine>,
    /// quarantine's OWN hook, never `event_identity` (which may hash a client-sent, unverified id for telemetry). Return
    /// the keyed hash (kind, hash = 64 lower-case hex HMAC-SHA-256, hash_key_id) of a credential your server VERIFIED
    /// and the client has to hold (the session token or API key value), never an id the client can name: otherwise one
    /// anonymous decoy touch could lock a named user out. None = nothing quarantined.
    pub quarantine_identity: Option<Arc<dyn Fn(&Info) -> Option<AvadIdentity> + Send + Sync>>,
    #[doc(hidden)]
    pub fault_injection: bool,
}

/// `Options::quarantine`: `seconds` (None, 0 or not finite = the default 3600; at most 604800).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Quarantine {
    pub seconds: Option<f64>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            mode: Mode::Observe,
            allow_block: true,
            disable: Vec::new(),
            decoys: None,
            contain: false,
            trap: None,
            block_seconds: None,
            rate_limit: RateLimit::default(),
            inspect_body: true,
            max_body: 0,
            max_read: 0,
            max_upload: 0,
            proxy_hops: 0,
            max_sources: 0,
            strict_uploads: false,
            fail_closed_unknown_length: false,
            hints: true,
            now: None,
            on_error: None,
            on_event: None,
            identity_of: None,
            event_identity: None,
            deny_list: Vec::new(),
            response_tripwire: None,
            reporter: None,
            identity_list: None,
            quarantine: None,
            quarantine_identity: None,
            fault_injection: false,
        }
    }
}

pub(crate) const DEFAULT_MAX_UPLOAD: usize = 25 << 20;
pub(crate) const TOO_LARGE_ID: &str = "body.too-large";
pub(crate) const ENCODING_ID: &str = "body.encoding";
pub(crate) const UNINSPECTABLE_ID: &str = "body.uninspectable";
pub(crate) const UNSCANNED_ID: &str = "body.unscanned";

// ---- source keys ----------------------------------------------------------------------------------------------------

fn v4_keys(s: &str) -> Option<Vec<String>> {
    let o: Vec<&str> = s.split('.').collect();
    if o.len() != 4 {
        return None;
    }
    Some(vec![s.to_string(), format!("{}.{}.{}.0/24", o[0], o[1], o[2]), format!("{}.{}.0.0/16", o[0], o[1])])
}

/// The source key of an IP and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32 (IPv4-mapped IPv6 as
/// IPv4). None when ip is not an address.
pub fn source_keys(ip: &str) -> Option<Vec<String>> {
    let p = pat();
    if !p.ip_re.is_match(ip) {
        return None;
    }
    let s = ip.to_lowercase();
    if !s.contains(':') {
        return if p.v4_re.is_match(&s) { v4_keys(&s) } else { None };
    }
    if let Some(m) = p.mapped_re.captures(&s) {
        return v4_keys(m.get(1)?.as_str());
    }
    let mut v = s.clone();
    if let Some(c) = p.v4_tail.captures(&s) {
        let (m0, g1) = (c.get(0)?, c.get(1)?);
        let o: Vec<i64> = g1.as_str().split('.').map(|x| x.parse::<i64>().unwrap_or(0)).collect();
        if o.len() != 4 {
            return None;
        }
        v = format!("{}{:x}:{:x}", &s[..m0.start() + 1], o[0] << 8 | o[1], o[2] << 8 | o[3]);
    }
    let halves: Vec<&str> = v.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let head = host::split_non_empty(halves[0], ":");
    let groups: Vec<&str> = if halves.len() == 2 {
        let rest = host::split_non_empty(halves[1], ":");
        let mut g = head.clone();
        let fill = 8i64 - head.len() as i64 - rest.len() as i64;
        g.extend(std::iter::repeat("0").take(fill.max(0) as usize));
        g.extend(rest);
        g
    } else {
        head
    };
    if groups.len() != 8 {
        return None;
    }
    if groups.iter().any(|g| g.is_empty() || g.len() > 4 || !host::all_in(g, "0123456789abcdef")) {
        return None;
    }
    let num = |g: &str| i64::from_str_radix(g, 16).unwrap_or(0);
    let mapped = groups[..5].iter().all(|g| g.trim_matches('0').is_empty()) && groups[5] == "ffff";
    if mapped {
        let (a, b) = (num(groups[6]), num(groups[7]));
        return v4_keys(&format!("{}.{}.{}.{}", a >> 8, a & 255, b >> 8, b & 255));
    }
    let g: Vec<String> = groups.iter().map(|x| format!("{:x}", num(x))).collect();
    Some(vec![format!("{}::/64", g[..4].join(":")), format!("{}::/48", g[..3].join(":")), format!("{}::/32", g[..2].join(":"))])
}

pub(crate) fn source_key(ip: &str) -> String {
    source_keys(ip).map(|k| k[0].clone()).unwrap_or_default()
}

pub(crate) fn clamp_opt(v: Option<f64>, c: Clamp) -> f64 {
    match v {
        Some(x) if x.is_finite() => c.min.max(x.min(c.max)),
        _ => c.default,
    }
}

fn clamp_int(v: usize, c: Clamp) -> f64 {
    if v == 0 {
        c.default
    } else {
        c.min.max((v as f64).min(c.max))
    }
}

// ---- the one-time hint ------------------------------------------------------------------------------------------------

static HINTED: AtomicBool = AtomicBool::new(false);

fn hint_once(rule_id: &str, blocked: bool) {
    if HINTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let s = spec();
    let mut id = pat().rule_id_clean.replace_all(rule_id, "").into_owned();
    id.truncate(64);
    let what = if blocked { &s.hint_blocked } else { &s.hint_observed }.replace("{id}", &id);
    let line = s.hint_line.replace("{what}", &what).replace("{off}", "Options { hints: false, .. }");
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{}", line);
}

// ---- insertion-ordered tables -------------------------------------------------------------------------------------------

/// A map that remembers insertion order (as a JS Map): set keeps an existing key's place; to_end moves a key last.
struct OMap<V> {
    seq: u64,
    map: HashMap<String, (u64, V)>,
    order: BTreeMap<u64, String>,
}

impl<V> OMap<V> {
    fn new() -> Self {
        OMap { seq: 0, map: HashMap::new(), order: BTreeMap::new() }
    }
    fn get(&self, k: &str) -> Option<&V> {
        self.map.get(k).map(|e| &e.1)
    }
    fn get_mut(&mut self, k: &str) -> Option<&mut V> {
        self.map.get_mut(k).map(|e| &mut e.1)
    }
    fn set(&mut self, k: &str, v: V) {
        if let Some(e) = self.map.get_mut(k) {
            e.1 = v;
            return;
        }
        self.seq += 1;
        self.order.insert(self.seq, k.to_string());
        self.map.insert(k.to_string(), (self.seq, v));
    }
    fn del(&mut self, k: &str) {
        if let Some((s, _)) = self.map.remove(k) {
            self.order.remove(&s);
        }
    }
    fn move_to_end(&mut self, k: &str) {
        if let Some(e) = self.map.get_mut(k) {
            self.order.remove(&e.0);
            self.seq += 1;
            e.0 = self.seq;
            self.order.insert(self.seq, k.to_string());
        }
    }
    fn first_key(&self) -> Option<String> {
        self.order.values().next().cloned()
    }
    fn len(&self) -> usize {
        self.map.len()
    }
}

struct Window {
    ws: f64,
    prev: f64,
    cur: f64,
    nets: [String; 2],
}

#[derive(PartialEq)]
struct HeapItem(f64, String);
impl Eq for HeapItem {}
impl PartialOrd for HeapItem {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for HeapItem {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&o.0).then_with(|| self.1.cmp(&o.1))
    }
}

struct State {
    last_now: f64,
    blocked: HashMap<String, f64>,
    bheap: BinaryHeap<Reverse<HeapItem>>,
    holds: OMap<f64>,
    counts: OMap<Window>,
    nets: HashMap<String, OMap<()>>,
    bucket_t: f64,
    bucket_at: f64,
}

/// The size of the guard's tables.
#[derive(Clone, Debug, PartialEq)]
pub struct Sources {
    pub blocked: usize,
    pub held: usize,
    pub counting: usize,
    pub networks: usize,
    pub heap_nodes: usize,
    pub overflow_tokens: f64,
}

/// The live guard. Safe for concurrent use (share it in an `Arc`).
pub struct XDefend {
    local_mode: Mode,
    allow_block: bool,
    hints: bool,
    rules: Vec<&'static Rule>,
    decoys: Option<Arc<DecoyGuard>>,
    contain: Option<contain::Hooks>,
    tarpit: Option<contain::TarpitGate>,
    block_ms: f64,
    rl_on: bool,
    rl_matches: f64,
    rl_per_ms: f64,
    rl_hold_ms: f64,
    pub(crate) inspect_body: bool,
    pub(crate) max_body: usize,
    pub(crate) max_read: usize,
    pub(crate) max_upload: usize,
    pub(crate) too_large_on: bool,
    pub(crate) encoding_on: bool,
    pub(crate) uninspect_on: bool,
    pub(crate) unscanned_on: bool,
    pub(crate) strict_uploads: bool,
    pub(crate) fail_closed_unknown_length: bool,
    pub(crate) proxy_hops: usize,
    max_sources: f64,
    clock: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
    on_err: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    on_event: Option<Arc<dyn Fn(&Event) + Send + Sync>>,
    identity_of: Option<Arc<dyn Fn(&Info) -> Result<Vec<String>, String> + Send + Sync>>,
    event_identity: Option<Arc<dyn Fn(&Info) -> Option<AvadIdentity> + Send + Sync>>,
    deny: HashSet<String>,
    identity_list: Option<Arc<IdentityList>>,
    /// quarantine length (ms); 0 = not configured
    quarantine_ms: f64,
    quarantine_identity: Option<Arc<dyn Fn(&Info) -> Option<AvadIdentity> + Send + Sync>>,
    /// configured AND the app's own mode is block (allow_block not false)
    quarantine_on: bool,
    pub(crate) fault: bool,
    state: Arc<Mutex<State>>,
    console: Arc<reporter::ConsoleShared>,
    no_ip_told: AtomicBool,
    placement_told: AtomicBool,
    pub(crate) trip: Option<tripwire::TripConfig>,
    /// the not_scannable reasons on_error was already warned about (once per guard per reason)
    pub(crate) trip_warned: Mutex<std::collections::HashSet<&'static str>>,
}

/// The guard's clock (milliseconds), kept monotonic over a clock that returns a non-finite value.
pub(crate) fn now_with(clock: &reporter::Clock, st: &mut State) -> f64 {
    let v = match clock {
        Some(f) => f(),
        None => wall_ms(),
    };
    if v.is_finite() {
        st.last_now = v;
    }
    st.last_now
}

fn block_room_with(clock: &reporter::Clock, max_sources: f64, st: &mut State, k: &str, until: f64) -> bool {
    if st.blocked.contains_key(k) || (st.blocked.len() as f64) < max_sources {
        return true;
    }
    let t = now_with(clock, st);
    while let Some(Reverse(top)) = st.bheap.peek() {
        let (tu, tk) = (top.0, top.1.clone());
        if st.blocked.get(&tk) != Some(&tu) {
            st.bheap.pop();
            continue;
        }
        if tu <= t || tu < until {
            st.bheap.pop();
            st.blocked.remove(&tk);
            return true;
        }
        return false;
    }
    false
}

/// Blocks ip's source for ms; false only when the table is full of longer blocks (not added).
pub(crate) fn block_ip_with(clock: &reporter::Clock, max_sources: f64, st: &mut State, ip: &str, ms: f64) -> bool {
    let k = source_key(ip);
    if k.is_empty() || ms.is_nan() || ms <= 0.0 {
        return true;
    }
    let until = now_with(clock, st) + ms;
    if st.blocked.get(&k).is_some_and(|&u| u >= until) {
        return true;
    }
    if !block_room_with(clock, max_sources, st, &k, until) {
        return false;
    }
    st.blocked.insert(k.clone(), until);
    st.bheap.push(Reverse(HeapItem(until, k)));
    if st.bheap.len() > 4 * st.blocked.len() + 1024 {
        st.bheap = st.blocked.iter().map(|(k, &u)| Reverse(HeapItem(u, k.clone()))).collect();
    }
    true
}

pub(crate) fn wall_ms() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0)
}

impl XDefend {
    /// A new guard. It never contacts anything: there is no network code in this crate.
    ///
    /// # Panics
    ///
    /// When `deny_list` is set but holds no valid token (the JS guard throws in the same case), so a broken list
    /// fails loudly at start-up instead of silently turning the deny-list off.
    pub fn new(o: Options) -> XDefend {
        let g = spec();
        let all = rules::all_rules();
        let off = |id: &str| o.disable.iter().any(|x| x == id);
        let (rl_on, rl_matches, rl_per_ms, rl_hold_ms) = match &o.rate_limit {
            RateLimit::Off => (false, 0.0, 1.0, 0.0),
            RateLimit::On { matches, per_seconds, hold_seconds } => {
                (true, clamp_opt(*matches, g.rl_matches), clamp_opt(*per_seconds, g.rl_per_seconds) * 1000.0, clamp_opt(*hold_seconds, g.rl_hold_seconds) * 1000.0)
            }
        };
        let deny: HashSet<String> = o.deny_list.iter().filter(|t| !t.is_empty()).cloned().collect();
        if !o.deny_list.is_empty() && deny.is_empty() {
            panic!("live guard: deny_list must hold non-empty strings (received a non-empty list with no valid token)");
        }
        let trip = tripwire::parse(o.response_tripwire.as_ref());
        // CONTAIN (opt-in): needs contain: true, Mode::Block and allow_block not false; else configured hooks are reported off
        let report = |e: &str| {
            if let Some(f) = &o.on_error {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(e)));
            }
        };
        let (contain, tarpit) = match &o.trap {
            Some(t) => {
                let on = o.contain && o.mode == Mode::Block && o.allow_block;
                if t.wants() && !on {
                    report("live guard: contain hooks / tarpit are configured but off (they need contain: true, Mode::Block and allow_block not false); nothing will be called");
                    (None, None)
                } else if on {
                    (Some(contain::Hooks::new(t, &report)), t.tarpit.as_ref().map(contain::TarpitGate::new))
                } else {
                    (None, None)
                }
            }
            None => (None, None),
        };
        let (quarantine_ms, quarantine_on) = match &o.quarantine {
            Some(q) => {
                let secs = match q.seconds {
                    Some(x) if x.is_finite() && x != 0.0 => x.floor().clamp(1.0, 604800.0),
                    _ => 3600.0,
                };
                if o.identity_list.is_none() {
                    panic!("live guard: quarantine needs an identity_list (IdentityList::new)");
                }
                if o.quarantine_identity.is_none() {
                    panic!("live guard: quarantine needs quarantine_identity (the keyed hash of a server-verified credential; event_identity is never used to quarantine)");
                }
                let on = o.mode == Mode::Block && o.allow_block;
                if !on {
                    report("live guard: quarantine is configured but off (it needs Mode::Block and allow_block not false); nothing will be quarantined");
                }
                (secs * 1000.0, on)
            }
            None => (0.0, false),
        };
        let max_read = if o.max_read == 0 { g.body_read_cap } else { o.max_read }.min(64 << 20);
        let tables = Arc::new(Mutex::new(State {
            last_now: 0.0,
            blocked: HashMap::new(),
            bheap: BinaryHeap::new(),
            holds: OMap::new(),
            counts: OMap::new(),
            nets: HashMap::new(),
            bucket_t: 0.0,
            bucket_at: 0.0,
        }));
        let max_sources = clamp_int(o.max_sources, g.max_sources);
        let (slam_on, slam_case) = o.trap.as_ref().map_or((false, false), |t| (t.slam, t.case_sensitive_paths));
        let console = Arc::new(reporter::ConsoleShared::new(tables.clone(), o.now.clone(), max_sources, o.on_error.clone(), o.allow_block, slam_on, slam_case, o.reporter.clone()));
        if let Some(rep) = &o.reporter {
            // the reporter gets the only way to apply an answer, once, here; it is never exposed on the guard
            if let Err(e) = rep.attach(console.sink()) {
                panic!("live guard: {}", e);
            }
        }
        XDefend {
            local_mode: o.mode,
            allow_block: o.allow_block,
            hints: o.hints,
            rules: all.iter().filter(|r| !off(&r.id)).collect(),
            decoys: o.decoys.clone(),
            contain,
            tarpit,
            block_ms: clamp_opt(o.block_seconds, g.block_seconds) * 1000.0,
            rl_on,
            rl_matches,
            rl_per_ms,
            rl_hold_ms,
            inspect_body: o.inspect_body,
            max_body: o.max_body,
            max_read,
            max_upload: if o.max_upload == 0 { DEFAULT_MAX_UPLOAD } else { o.max_upload },
            too_large_on: !off(TOO_LARGE_ID),
            encoding_on: !off(ENCODING_ID),
            uninspect_on: !off(UNINSPECTABLE_ID),
            unscanned_on: !off(UNSCANNED_ID),
            strict_uploads: o.strict_uploads,
            fail_closed_unknown_length: o.fail_closed_unknown_length,
            proxy_hops: clamp_int(o.proxy_hops, g.proxy_hops) as usize,
            max_sources,
            clock: o.now.clone(),
            on_err: o.on_error.clone(),
            on_event: o.on_event.clone(),
            // the identity check stays on with a shared identity list even when the local deny_list is empty
            identity_of: if deny.is_empty() && o.identity_list.is_none() { None } else { o.identity_of.clone() },
            event_identity: o.event_identity.clone(),
            deny,
            identity_list: o.identity_list.clone(),
            quarantine_ms,
            quarantine_identity: o.quarantine_identity.clone(),
            quarantine_on,
            fault: o.fault_injection,
            state: tables,
            console,
            no_ip_told: AtomicBool::new(false),
            placement_told: AtomicBool::new(false),
            trip,
            trip_warned: Mutex::new(std::collections::HashSet::new()),
        }
    }

    fn tell_once(&self, flag: &AtomicBool, msg: &str) {
        if flag.swap(true, Ordering::SeqCst) {
            return;
        }
        if self.on_err.is_some() {
            self.on_error(msg);
        } else if self.hints {
            eprintln!("{}", msg);
        }
    }

    /// Once per guard: a request reached it with no source IP while rate limiting or decoys are on, so neither can
    /// count or block anyone (never silently off).
    pub(crate) fn no_ip(&self) {
        if self.rl_on || self.decoys.is_some() {
            self.tell_once(&self.no_ip_told, "xdefend: a request came with no source IP, so rate limiting and decoy blocking cannot work: with axum serve into_make_service_with_connect_info::<SocketAddr>() and turn on the feature \"axum\", or pass ip_of (Report.ip_unknown is true on such requests)");
        }
    }

    /// Once per guard: the tower layer runs inside a Router (Router::layer, route_layer or nest), not around it.
    #[cfg_attr(not(feature = "axum"), allow(dead_code))]
    pub(crate) fn inside_router(&self) {
        self.tell_once(&self.placement_told, "xdefend: the layer runs inside an axum Router (Router::layer, route_layer or nest): wrap the WHOLE app instead (XDefendLayer::new(..).layer(app)); inside it, unmatched paths and decoys may never reach the guard (route_layer) and nested paths are read from OriginalUri");
    }

    /// The mode in force: observe when allow_block is false, else the mode of the last verified console answer (with
    /// a reporter), else the mode option.
    pub fn mode(&self) -> Mode {
        if !self.allow_block {
            return Mode::Observe;
        }
        if self.console.reporter.is_none() {
            return self.local_mode; // local-only: no console answer can arrive, no lock taken
        }
        self.console.snapshot().mode.unwrap_or(self.local_mode)
    }

    /// The ids of the rules in force, in match order.
    pub fn rules(&self) -> Vec<String> {
        self.rules.iter().map(|r| r.id.clone()).collect()
    }

    pub(crate) fn on_error(&self, e: &str) {
        if let Some(f) = &self.on_err {
            let f = f.clone();
            let e = e.to_string();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || f(&e)));
        }
    }

    /// Hands one event to the local on_event sink. With no sink, build is never called. The build and the call run
    /// inside their own catch_unwind (a panic is reported, never turns a deny into a pass) and outside the lock.
    pub(crate) fn emit(&self, build: impl FnOnce() -> Event) {
        let f = match &self.on_event {
            Some(f) => f.clone(),
            None => return,
        };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || f(&build()))).is_err() {
            self.on_error("xdefend: on_event: panic");
        }
    }

    /// The one builder of every event: the request is read once (no body) for the method, the path (no query,
    /// printable ASCII, 512) and the user-agent (512 UTF-16 units, cut at a character), as guard.js does.
    pub(crate) fn build_event(&self, kind: &str, action: &str, rule_id: Option<&str>, ref_id: Option<&str>, info: &Info) -> Event {
        let head = Info { method: String::new(), url: info.url.clone(), headers: info.headers.clone(), ..Default::default() };
        let c = new_ctx(&head, false, self.max_body);
        let p = if c.path.starts_with('/') { c.path.as_str() } else { "/" };
        let path: String = p.chars().filter(|ch| ('!'..='~').contains(ch)).take(512).collect();
        let method = info.method.to_uppercase();
        let ts = {
            let mut st = self.lock();
            self.now(&mut st)
        };
        Event {
            kind: kind.into(),
            action: action.into(),
            rule_id: rule_id.map(String::from),
            ref_id: ref_id.map(String::from),
            method: if method.is_empty() { "GET".into() } else { method },
            path: if path.is_empty() { "/".into() } else { path },
            ip: if info.ip.is_empty() { None } else { Some(info.ip.clone()) },
            asn: info.asn,
            country: info.country.clone(),
            user_agent: Some(jsutil::js_slice(c.header("user-agent"), 512)),
            timestamp: ts.trunc(),
            reason: None,
            decoy_kind: None,
            decoy_location: None,
            report_path: if reporter::has_raw_param(&info.url) { Some(reporter::report_path(&info.url)) } else { None },
            // a "response" event (an action the guard took) names only the verified identity that action used, set by
            // its caller (quarantine: quarantine_identity's keyed hash); the telemetry event_identity, which may hash a
            // client-sent, unverified id, never fills it (AUTO-SEC-W13M 22)
            identity: if kind != "response_tripwire" && kind != "response" { self.identity_for_event(info) } else { None },
            expires: None,
        }
    }

    /// event_identity(info), kept only when it is a well-formed keyed identity (a panic or a wrong shape: on_error).
    fn identity_for_event(&self, info: &Info) -> Option<AvadIdentity> {
        let f = self.event_identity.as_ref()?;
        let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(info))) {
            Ok(r) => r?,
            Err(_) => {
                self.on_error("xdefend: event_identity: panic");
                return None;
            }
        };
        if r.kind.is_empty() || r.hash_key_id.is_empty() || !avad::is_keyed_hash(&r.hash) {
            self.on_error("xdefend: event_identity must return { kind, hash, hash_key_id } with hash = 64 lower-case hex (a keyed HMAC-SHA-256); no identity on this event");
            return None;
        }
        Some(r)
    }

    /// true when identity_of returned a deny-listed token. Fails open: an Err or a panic is reported (never the value)
    /// and the request goes on to the ordinary checks.
    fn identity_denied(&self, info: &Info) -> bool {
        let f = match &self.identity_of {
            Some(f) => f,
            None => return false,
        };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(info))) {
            Ok(Ok(tokens)) => (!self.deny.is_empty() && identity::identity_hit(&tokens, &self.deny)) || self.identity_list_hit(&tokens),
            Ok(Err(_)) => {
                self.on_error("xdefend: identity_of returned an error; the request goes on to the ordinary checks");
                false
            }
            Err(_) => {
                self.on_error("xdefend: identity_of panicked; the request goes on to the ordinary checks");
                false
            }
        }
    }

    /// one of the identity_of tokens (the first IDENTITY_SCAN_CAP) is on the shared list. Fails open (a panic = false,
    /// on_error told).
    fn identity_list_hit(&self, tokens: &[String]) -> bool {
        let l = match &self.identity_list {
            Some(l) => l,
            None => return false,
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tokens.iter().take(IDENTITY_SCAN_CAP).any(|t| !t.is_empty() && l.has(t)))).unwrap_or_else(|_| {
            self.on_error("xdefend: identity_list: panic");
            false
        })
    }

    /// QUARANTINE (block mode, quarantine on): the keyed hash of THIS request (quarantine_identity) on the shared list,
    /// after the same browser checks evict uses, then a response event naming the token and when the list really lets
    /// go. Fails open: a panic or a bad shape = nothing added (on_error told); never changes the answer.
    fn quarantine_for(&self, info: &Info, kind: &str, basic: bool) {
        if !self.quarantine_on || self.mode() != Mode::Block {
            return;
        }
        let (l, f) = match (&self.identity_list, &self.quarantine_identity) {
            (Some(l), Some(f)) => (l, f),
            _ => return,
        };
        let canary = kind == "canary";
        if !contain::same_origin_script(info) && !(canary && !basic && !contain::has_cookie(info) && !contain::browser_marked(info)) {
            return;
        }
        let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(info))) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(_) => {
                self.on_error("xdefend: quarantine_identity: panic; nothing quarantined");
                return;
            }
        };
        if r.kind.is_empty() || r.hash_key_id.is_empty() || !is_identity_token(&r.hash) {
            self.on_error("live guard: quarantine_identity must return { kind, hash, hash_key_id } with hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential); nothing quarantined");
            return;
        }
        let added = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| l.add_for(&r.hash, self.quarantine_ms / 1000.0))).unwrap_or(false);
        if !added {
            // the list refuses a local catch only when every entry is a live console order (it never evicts one)
            self.on_error("xdefend: identity list is full of console orders; nothing quarantined");
            return;
        }
        let exp = l.expires_at(&r.hash).unwrap_or_else(|| {
            let mut st = self.lock();
            self.now(&mut st) + self.quarantine_ms
        });
        self.emit(|| Event { expires: Some(exp), identity: Some(r.clone()), ..self.build_event("response", "identity_quarantine", None, None, info) });
    }

    /// told(action): the response event for a contain hook, built HERE on the request thread, sent (stamped then) only
    /// once the hook SUCCEEDED; None when no on_event sink is set
    fn told(&self, action: &str, info: &Info) -> Option<Box<dyn FnOnce() + Send>> {
        let sink = self.on_event.clone()?;
        let mut ev = self.build_event("response", action, None, None, info);
        let (clock, state, on_err) = (self.clock.clone(), self.state.clone(), self.on_err.clone());
        Some(Box::new(move || {
            ev.timestamp = {
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                now_with(&clock, &mut st).trunc()
            };
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(&ev))).is_err() {
                if let Some(f) = &on_err {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f("xdefend: on_event: panic")));
                }
            }
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self, st: &mut State) -> f64 {
        now_with(&self.clock, st)
    }

    fn block_ip(&self, st: &mut State, ip: &str, ms: f64) {
        if !block_ip_with(&self.clock, self.max_sources, st, ip, ms) {
            self.on_error("live guard: block table full of longer blocks; block not added");
        }
    }

    fn is_blocked_in(&self, st: &mut State, ip: &str) -> bool {
        let k = source_key(ip);
        if k.is_empty() {
            return false;
        }
        let u = match st.blocked.get(&k) {
            Some(&u) => u,
            None => return false,
        };
        if u <= self.now(st) {
            st.blocked.remove(&k);
            return false;
        }
        true
    }

    /// Whether ip's source is blocked (a decoy toucher, in block mode).
    pub fn is_blocked(&self, ip: &str) -> bool {
        let mut st = self.lock();
        self.is_blocked_in(&mut st, ip)
    }

    /// Whether ip's source is held by the rate limit (answered 429).
    pub fn is_held(&self, ip: &str) -> bool {
        let mut st = self.lock();
        let k = source_key(ip);
        if k.is_empty() {
            return false;
        }
        let t = self.now(&mut st);
        st.holds.get(&k).is_some_and(|&h| h > t)
    }

    fn purge_holds(st: &mut State, t: f64) {
        while let Some(k) = st.holds.first_key() {
            match st.holds.get(&k) {
                Some(&u) if u <= t => st.holds.del(&k),
                _ => return,
            }
        }
    }

    fn uncount(st: &mut State, k: &str) {
        let nets = match st.counts.get(k) {
            Some(w) => w.nets.clone(),
            None => return,
        };
        st.counts.del(k);
        for p in nets.iter() {
            if let Some(s) = st.nets.get_mut(p) {
                s.del(k);
                if s.len() == 0 {
                    st.nets.remove(p);
                }
            }
        }
    }

    fn refill(&self, st: &mut State, t: f64) -> f64 {
        if st.bucket_at == 0.0 {
            st.bucket_t = self.rl_matches;
            st.bucket_at = t;
        }
        if t > st.bucket_at {
            st.bucket_t = self.rl_matches.min(st.bucket_t + ((t - st.bucket_at) * self.rl_matches) / self.rl_per_ms);
            st.bucket_at = t;
        }
        st.bucket_t
    }

    fn note_match(&self, st: &mut State, ip: &str) {
        let keys = match source_keys(ip) {
            Some(k) if self.rl_on => k,
            _ => return,
        };
        let t = self.now(st);
        let k = keys[0].as_str();
        Self::purge_holds(st, t);
        if let Some(&h) = st.holds.get(k) {
            if h > t {
                return;
            }
            st.holds.del(k);
        }
        if let Some(w) = st.counts.get(k) {
            let nets = w.nets.clone();
            st.counts.move_to_end(k);
            for p in nets.iter() {
                if let Some(s) = st.nets.get_mut(p) {
                    s.move_to_end(k);
                }
            }
        } else {
            let sp = spec();
            for i in 1..=2 {
                let cap_n = if i == 2 { sp.wide_cap } else { sp.net_cap };
                let old = st.nets.get(&keys[i]).filter(|s| s.len() >= cap_n).and_then(|s| s.first_key());
                if let Some(o) = old {
                    Self::uncount(st, &o);
                }
            }
            if (st.counts.len() + st.holds.len()) as f64 >= self.max_sources {
                if st.counts.len() == 0 {
                    self.refill(st, t);
                    st.bucket_t = (st.bucket_t - 1.0).max(0.0);
                    return;
                }
                if let Some(o) = st.counts.first_key() {
                    Self::uncount(st, &o);
                }
            }
            st.counts.set(k, Window { ws: t, prev: 0.0, cur: 0.0, nets: [keys[1].clone(), keys[2].clone()] });
            for p in [&keys[1], &keys[2]] {
                st.nets.entry(p.clone()).or_insert_with(OMap::new).set(k, ());
            }
        }
        let (per, matches) = (self.rl_per_ms, self.rl_matches);
        let hit = match st.counts.get_mut(k) {
            Some(w) => {
                let d = t - w.ws;
                if d >= 2.0 * per {
                    w.prev = 0.0;
                    w.cur = 0.0;
                    w.ws = t;
                } else if d >= per {
                    w.prev = w.cur;
                    w.cur = 0.0;
                    w.ws += per;
                }
                w.cur += 1.0;
                let inside = (1.0 - (t - w.ws) / per).clamp(0.0, 1.0);
                w.prev * inside + w.cur >= matches
            }
            None => false,
        };
        if hit {
            Self::uncount(st, k);
            st.holds.del(k);
            st.holds.set(k, t + self.rl_hold_ms);
        }
    }

    fn limited_for(&self, st: &mut State, ip: &str) -> f64 {
        if !self.rl_on {
            return 0.0;
        }
        let k = source_key(ip);
        if k.is_empty() {
            return 0.0;
        }
        let t = self.now(st);
        if let Some(&h) = st.holds.get(&k) {
            if h > t {
                return h - t;
            }
            st.holds.del(&k);
        }
        if st.counts.get(&k).is_some() || (st.holds.len() as f64) < self.max_sources {
            return 0.0;
        }
        Self::purge_holds(st, t);
        if (st.holds.len() as f64) < self.max_sources {
            return 0.0;
        }
        let tokens = self.refill(st, t);
        if tokens < 1.0 {
            return (((1.0 - tokens) * self.rl_per_ms) / self.rl_matches).ceil();
        }
        0.0
    }

    /// The size of the block and rate-limit tables.
    pub fn sources(&self) -> Sources {
        let st = self.lock();
        Sources { blocked: st.blocked.len(), held: st.holds.len(), counting: st.counts.len(), networks: st.nets.len(), heap_nodes: st.bheap.len(), overflow_tokens: st.bucket_t }
    }

    /// Decides one request. It never panics: any error inside the guard lets the request through (`on_error` is
    /// told).
    pub fn decide(&self, info: &Info) -> Decision {
        self.decide_full(info).0
    }

    /// CONTAIN for one high-confidence signal (block mode, contain on): rotate (a mapped canary), isolate (a mapped
    /// decoy), evict (a verified identity); each on its own thread. Never panics, never changes the answer.
    fn contain_for(&self, reason: &'static str, info: &Info, decoy_id: &str, kind: &str, basic: bool) {
        let c = match &self.contain {
            Some(c) if self.mode() == Mode::Block && !decoy_id.is_empty() => c,
            _ => return,
        };
        let now = || {
            let mut st = self.lock();
            self.now(&mut st)
        };
        let err = |e: &str| self.on_error(e);
        let mut calls: Vec<contain::Call> = Vec::new();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let ctx = ContainContext {
                reason,
                decoy_id: contain::cap(decoy_id, 256),
                source: contain::cap(&info.ip, 64),
                method: contain::cap(&info.method, 16),
                path: contain::path_of(&info.url),
                at: now(),
            };
            let canary = kind == "canary";
            if canary {
                if let Some(r) = c.keys.get(decoy_id) {
                    // the rotate is marked in flight HERE, before identify runs app code; run() below always starts it
                    if c.take("rotate", r, now(), &err) {
                        let (f, r2, cx) = (c.trap.on_rotate.clone().expect("rotate"), r.clone(), ctx.clone());
                        calls.push(contain::Call { kind: "rotate", key: r.clone(), run: Box::new(move || f(&r2, &cx)), then: self.told("key_rotate", info) });
                    }
                }
            }
            if contain::same_origin_script(info) || (canary && !basic && !contain::has_cookie(info) && !contain::browser_marked(info)) {
                let comp = c.comps.get(decoy_id).cloned();
                let want_isolate = comp.is_some() && (kind != "route" || c.route_isolate.contains(decoy_id));
                if want_isolate || c.has("evict") {
                    let id = if c.trap.identify.is_some() { c.identity(info, &err) } else { None };
                    let known = id.is_some();
                    if let Some(comp) = comp.filter(|_| want_isolate && (canary || known)) {
                        if c.take("isolate", &comp, now(), &err) {
                            let (f, cx, k) = (c.trap.on_isolate.clone().expect("isolate"), ctx.clone(), comp.clone());
                            calls.push(contain::Call { kind: "isolate", key: comp, run: Box::new(move || f(&k, &cx)), then: self.told("component_isolate", info) });
                        }
                    }
                    if let Some(id) = id {
                        let k = contain::identity_key(&id);
                        if c.take("evict", &k, now(), &err) {
                            let (f, cx) = (c.trap.on_evict.clone().expect("evict"), ctx.clone());
                            calls.push(contain::Call { kind: "evict", key: k, run: Box::new(move || f(&id, &cx)), then: self.told("session_kill", info) });
                        }
                    }
                }
            }
        }));
        if r.is_err() {
            self.on_error("xdefend: contain: panic"); // never changes the answer
        }
        let e = self.on_err.clone();
        let sink: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |m: &str| {
            if let Some(f) = &e {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(m)));
            }
        });
        // slot age (the 600 s reclaim and the hook timeout sweep) on a monotonic clock: a wall-clock step never frees
        // running slots early; an injected `now` (tests, a simulated clock) is used for it too
        let mono = contain::mono_ms;
        let slot_now: &(dyn Fn() -> f64 + Sync) = if self.clock.is_some() { &now } else { &mono };
        c.run(calls, &now, slot_now, sink); // every call taken (a rotate's in-flight mark included) is started or released
    }

    /// Your code read a row: when `reference` is one of the decoy guard's honey records, the reader's source is blocked
    /// (as a decoy hit) and the contain hooks run (when on). Returns the decoy id, or None (not a honey record).
    pub fn honey_read(&self, reference: &str, info: &Info) -> Option<String> {
        let d = self.decoys.as_ref()?;
        let id = d.record_of(reference)?;
        {
            let mut st = self.lock();
            self.block_ip(&mut st, &info.ip, self.block_ms);
        }
        self.emit(|| Event { decoy_kind: Some("honey".into()), ..self.build_event("decoy_hit", "blocked", None, Some(&id), info) });
        if self.mode() == Mode::Block {
            self.contain_for("honey_record", info, &id, "record", false);
            self.quarantine_for(info, "record", false);
        }
        Some(id)
    }

    /// TARPIT: one wait slot for a `Decision::tarpit` answer from `source` (at most `max_concurrent` at once, at most one
    /// per source). Wait `permit.delay` while holding it (dropping it frees the slot). None = no wait.
    pub fn tarpit_permit(&self, source: &str) -> Option<TarpitPermit> {
        self.tarpit.as_ref().and_then(|t| t.take(source))
    }

    /// TARPIT, async (features `tower` / `actix`, on a tokio runtime): one bounded wait before a `Decision::tarpit`
    /// answer; false = no wait (no slot, or not on a tokio runtime: fail open). Drop the future to end it early.
    #[cfg(any(feature = "tower", feature = "actix"))]
    pub async fn tarpit(&self, source: &str) -> bool {
        match self.tarpit_permit(source) {
            Some(p) => crate::contain_sleep(p).await,
            None => false,
        }
    }

    /// Whether contain is on, and the hooks' and the tarpit's counters.
    pub fn contain(&self) -> ContainStats {
        ContainStats { on: self.contain.is_some(), hooks: self.contain.as_ref().map(|c| c.stats()), tarpit: self.tarpit.as_ref().map(|t| t.stats()) }
    }

    #[doc(hidden)]
    pub fn drain_contain(&self, ms: u64) -> bool {
        self.contain.as_ref().map_or(true, |c| c.drain(ms))
    }

    #[doc(hidden)]
    pub fn set_contain_live_max(&mut self, n: usize) {
        if let Some(c) = &mut self.contain {
            c.live_max = n;
        }
    }

    /// The rules over the request: the adapter's body views each whole and on their own (the first view that matches
    /// decides), else the body handed to decide.
    fn match_body(&self, info: &Info, views: Option<&BodyViews>, rs: &[&'static Rule]) -> Option<&'static Rule> {
        match views {
            Some(bv) => {
                // the head only: the body views are never copied (a deep document is cloned or dropped once, not per view)
                let one = Info {
                    method: info.method.clone(),
                    url: info.url.clone(),
                    headers: info.headers.clone(),
                    raw_headers: info.raw_headers.clone(),
                    ip: info.ip.clone(),
                    body: Body::None,
                    asn: None,
                    country: None,
                };
                let mut c = new_ctx(&one, false, self.max_body);
                if bv.views.is_empty() {
                    return match_rules(&c, rs);
                }
                for v in &bv.views {
                    set_view(&mut c, v);
                    if let Some(r) = match_rules(&c, rs) {
                        return Some(r);
                    }
                }
                None
            }
            None => match_rules(&new_ctx(info, self.inspect_body, self.max_body), rs),
        }
    }

    /// Runs one reporter call: a panic never reaches the request (on_error is told).
    pub(crate) fn fire(&self, f: impl FnOnce(&dyn Reporter)) {
        if let Some(rep) = &self.console.reporter {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(rep.as_ref()))).is_err() {
                self.on_error("live guard: reporter: panic");
            }
        }
    }

    /// Hands one rule match to the reporter (when one is plugged in); its path is built from the RAW target with every
    /// `;params` cut (never the decoded path on_event shows).
    pub(crate) fn report(&self, rule_id: &str, action: &str, info: &Info) {
        if self.console.reporter.is_none() {
            return;
        }
        let ri = ReportInfo {
            ip: info.ip.clone(),
            asn: info.asn,
            country: info.country.clone(),
            user_agent: jsutil::js_slice(rules::header_of(&info.headers, "user-agent"), 512),
            method: info.method.clone(),
            path: reporter::report_path(&info.url),
        };
        self.fire(|r| r.event(rule_id, action, ri));
    }

    /// Asks the console for its answer now (with a reporter); nothing in local-only mode.
    pub fn pull(&self) {
        self.fire(|r| r.pull());
    }

    /// Waits at most `timeout` for every report the reporter still has queued or in flight (tests; a graceful
    /// shutdown). true when nothing is left (local-only mode: always).
    pub fn drain(&self, timeout: std::time::Duration) -> bool {
        if self.console.reporter.is_none() {
            return true;
        }
        let mut ok = false;
        self.fire(|r| ok = r.drain(timeout));
        ok
    }

    /// Whether slams are switched on (`Trap::slam`), and the slams in force now.
    /// The rising rules in force (W13U-x5), a copy.
    pub fn rising(&self) -> Vec<RisingRule> {
        self.console.snapshot().rising.clone()
    }

    pub fn slam(&self) -> SlamState {
        let st = self.console.snapshot();
        let mut slams = self.console.active_slams(&st);
        for s in slams.iter_mut() {
            s.folds.clear();
        }
        SlamState { on: self.console.slam_on, slams }
    }

    /// The rules the org switched off in its console (console toggles only), from the last verified answer.
    pub fn console_disabled(&self) -> Vec<String> {
        reporter::ordered_off(&self.console.snapshot())
    }

    /// Whether the guard is local-only (no reporter).
    pub fn local(&self) -> bool {
        self.console.reporter.is_none()
    }

    /// slam_ineffective: a slammed body-reading rule covers a request carrying a body (Content-Length > 0 or
    /// Transfer-Encoding) while body inspection is off. ONE on_error warning per slam (by id), never a refusal.
    fn slam_ineffective(&self, info: &Info, sl: &[SlamEntry], sr: &HashSet<String>) {
        let cl = rules::header_of(&info.headers, "content-length").trim();
        let carries = cl.parse::<u64>().is_ok_and(|n| n > 0) || !rules::header_of(&info.headers, "transfer-encoding").is_empty();
        if !carries {
            return;
        }
        let mut names: Vec<String> = Vec::new();
        {
            let mut seen = self.console.seen.lock().unwrap_or_else(|e| e.into_inner());
            for s in sl {
                if s.rule_id.is_empty() || !sr.contains(&s.rule_id) || seen.slam_warned.contains(&s.id) || !reporter::SLAM_BODY_RULES.contains(&s.rule_id.as_str()) {
                    continue;
                }
                if seen.slam_warned.len() >= 1000 {
                    seen.slam_warned.clear();
                }
                seen.slam_warned.insert(s.id.clone());
                names.push(s.rule_id.clone());
            }
        }
        if names.is_empty() {
            return;
        }
        self.on_error(&format!("slam_ineffective: body inspection off: a slam on a body-reading rule ({}) cannot see request bodies on this guard; only the rest of the rule (path, query) is enforced. Turn body inspection on (inspect_body) to enforce it on bodies", names.join(", ")));
    }

    /// decide, plus whether a slammed body-reading rule covers this request in observe mode (the adapter then applies
    /// the block-mode body refusals: too large, encoding, unscanned).
    pub(crate) fn decide_full(&self, info: &Info) -> (Decision, bool) {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.decide_inner(info))) {
            Ok(d) => d,
            Err(e) => {
                let msg = e.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| e.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into());
                self.on_error(&format!("xdefend: {}", msg));
                (Decision::default(), false)
            }
        }
    }

    fn decide_inner(&self, info: &Info) -> (Decision, bool) {
        let s = spec();
        let resp = |r: &spec::RespSpec| Response { status: r.status, text: r.text.clone(), headers: Vec::new() };
        self.fire(|r| r.tick()); // queues a pull when one is due; never waits for it
        let blocking = self.mode() == Mode::Block;
        let wait = {
            let mut st = self.lock();
            if blocking && self.is_blocked_in(&mut st, &info.ip) {
                // TARPIT (contain on): an already-blocked source's 403 goes out after one bounded wait; no hook fires here
                return (Decision { respond: Some(resp(&s.blocked)), rule: None, tarpit: self.tarpit.is_some() }, false);
            }
            if blocking {
                self.limited_for(&mut st, &info.ip)
            } else {
                0.0
            }
        };
        if wait > 0.0 {
            let mut r = resp(&s.limited);
            r.headers.push((s.limited.retry_after_header.clone(), format!("{}", (wait / 1000.0).ceil() as i64)));
            return (Decision { respond: Some(r), rule: None, tarpit: false }, false);
        }
        if let Some(d) = &self.decoys {
            let hit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.inspect(info))).unwrap_or_else(|_| {
                self.on_error("xdefend: decoys: panic");
                None
            });
            if let Some(hit) = hit {
                {
                    let mut st = self.lock();
                    self.block_ip(&mut st, &info.ip, self.block_ms);
                }
                // decoyLocation: a canary only, and only a value on the list (checked again here, so nothing else reaches an event)
                let loc = if hit.kind == "canary" { hit.location.and_then(decoys::listed_location).map(String::from) } else { None };
                self.emit(|| Event { decoy_kind: Some(hit.kind.to_string()), decoy_location: loc.clone(), ..self.build_event("decoy_hit", "blocked", None, Some(&hit.decoy_id), info) });
                if blocking {
                    self.contain_for(if hit.kind == "route" { "decoy_route" } else { "canary_key" }, info, &hit.decoy_id, hit.kind, hit.basic);
                    self.quarantine_for(info, hit.kind, hit.basic);
                }
                if hit.kind == "route" {
                    // TARPIT: decoy routes only, never a canary's 401
                    return (Decision { respond: Some(resp(&s.decoy_route)), rule: None, tarpit: blocking && self.tarpit.is_some() }, false);
                }
                return (Decision { respond: Some(resp(&s.decoy_canary)), rule: None, tarpit: false }, false);
            }
        }
        // IDENTITY DENY-LIST (opt-in): after the decoys, before the body rules. Never rate-limit-counted, never blocks
        // the source IP, LOCAL only (on_event; never the reporter: privacy gate G2).
        if self.identity_of.is_some() && self.identity_denied(info) {
            self.emit(|| self.build_event("identity_denied", if blocking { "blocked" } else { "observed" }, None, None, info));
            if blocking {
                return (Decision { respond: Some(resp(&s.blocked)), rule: Some("identity.denied".into()), tarpit: false }, false);
            }
            // observe mode: fall through to the ordinary rule checks
        }
        if self.fault {
            panic!("fault injection");
        }
        // SLAM (with a reporter and Trap::slam): a path Xtarwall proved for your org is denied (any mode); a slammed
        // rule blocks even in observe mode. Checked after the decoys and the identity deny, before the rules.
        let cs = self.console.snapshot();
        let sl = self.console.active_slams(&cs);
        let forms_cell: std::cell::OnceCell<Vec<Vec<String>>> = std::cell::OnceCell::new();
        let forms = || {
            forms_cell
                .get_or_init(|| {
                    let head = Info { method: info.method.clone(), url: info.url.clone(), ..Default::default() };
                    let p = new_ctx(&head, false, self.max_body).path;
                    reporter::slam_request_forms(&p, &info.url, self.console.slam_case)
                })
                .clone()
        };
        let mut forced_body = false;
        let mut slam_body = false;
        let mut sr: HashSet<String> = HashSet::new();
        if !sl.is_empty() {
            // a target a slam cannot read whole (a raw '#', or a raw path past the path cap) is refused while any slam
            // is active: never matched on a cut path, by a path slam or a forced rule (ref None: no one slam proved it)
            let mut cut = reporter::slam_unreadable(&info.url);
            if !cut && sl.iter().any(|x| !x.path.is_empty()) && reporter::slam_absolute_split(&info.url) {
                cut = true; // an absolute-form target read two ways is refused while a path slam is active
            }
            let sp = if cut { None } else { reporter::slam_path_hit(&info.method, &sl, &forms) };
            if cut || sp.is_some() {
                let r = sp.map(|x| x.id.clone());
                self.emit(|| self.build_event("slam_blocked", "blocked", None, r.as_deref(), info));
                self.console.trap_event("slam_blocked", info, reporter::report_path(&info.url), r);
                return (Decision { respond: Some(resp(&s.blocked)), rule: None, tarpit: false }, false);
            }
            sr = reporter::slam_rules_for(&info.method, &sl, &forms);
            if !sr.is_empty() && (reporter::slam_query_long(&info.url) || reporter::slam_absolute_split(&info.url)) {
                // a slammed rule never reads a cut query (a raw query past the query cap), nor an absolute-form target
                // read two ways: refused in any mode
                self.emit(|| self.build_event("slam_blocked", "blocked", None, None, info));
                self.console.trap_event("slam_blocked", info, reporter::report_path(&info.url), None);
                return (Decision { respond: Some(resp(&s.blocked)), rule: None, tarpit: false }, false);
            }
            slam_body = reporter::SLAM_BODY_RULES.iter().any(|id| sr.contains(*id));
            forced_body = !blocking && slam_body;
            if slam_body && !self.inspect_body {
                // body inspection off: the slammed body rule cannot see a body (warned once per slam, never refused)
                self.slam_ineffective(info, &sl, &sr);
            }
        }
        let forced_rules: Vec<&'static Rule> = self.rules.iter().copied().filter(|r| sr.contains(&r.id)).collect();
        // a rising block rule's ids are exempt from the console's disable list in BOTH modes, as slammed rules are (W13U-x5F)
        let rb_all = self.console.rising_block_ids(&cs);
        let owned: Vec<&'static Rule>;
        let rules: &[&'static Rule] = if cs.off.is_empty() {
            &self.rules
        } else {
            owned = self.rules.iter().copied().filter(|r| !cs.off.contains(&r.id) || sr.contains(&r.id) || rb_all.contains(&r.id)).collect();
            &owned
        };
        let views = match &info.body {
            Body::Views(bv) if self.inspect_body => Some(bv),
            _ => None,
        };
        // a slammed body-reading rule: a body cut at max_body or one that cannot be read as text at all (a body handed
        // to decide whole; the adapter's views are read whole) is refused in any mode; the rule would read only its head
        let mut body_cut = false;
        if slam_body && self.inspect_body {
            body_cut = match views {
                Some(bv) => bv.unread,
                None => rules::body_truncated(&info.body, self.max_body),
            };
            // fail_closed_unknown_length on (default off): a body of unknown length is unread (guard.js bodyCut)
            body_cut = body_cut || (self.fail_closed_unknown_length && unknown_length(info));
        }
        let mut r: Option<&'static Rule> = None;
        let mut forced = false;
        if !blocking && !forced_rules.is_empty() {
            r = self.match_body(info, views, &forced_rules);
            forced = r.is_some();
        }
        // RISING block rules (W13U-x5): tried first, as a slammed rule is, so an earlier rule's observe-only match never
        // hides them; they block in observe mode too (an org's allow-block choice), never with allow_block false
        if r.is_none() && !blocking {
            let rb = &rb_all;
            if !rb.is_empty() {
                let rr: Vec<&'static Rule> = self.rules.iter().copied().filter(|x| rb.contains(&x.id)).collect();
                if !rr.is_empty() {
                    r = self.match_body(info, views, &rr);
                    forced = r.is_some();
                }
            }
        }
        let uninspectable = views.is_some_and(|v| v.uninspectable) && self.uninspect_on;
        if r.is_none() {
            r = self.match_body(info, views, rules);
            if r.is_none() && uninspectable {
                r = Some(uninspectable_rule()); // after every rule: a body read the wrong way
                forced = forced_body; // a slammed body-reading rule refuses it in observe mode too
            }
        }
        let r = match r {
            Some(r) => r,
            None if body_cut => {
                // the cut body under a slammed body-reading rule: 403, rule body.unscanned (as guard.js answers it)
                self.emit(|| self.build_event("rule_match", "blocked", Some(UNSCANNED_ID), None, info));
                self.report(UNSCANNED_ID, "blocked", info);
                return (Decision { respond: Some(resp(&s.blocked)), rule: Some(UNSCANNED_ID.into()), tarpit: false }, forced_body);
            }
            None => return (Decision::default(), forced_body),
        };
        let synthetic = r.id == UNINSPECTABLE_ID;
        // an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces (a body
        // read the wrong way, or cut at max_body): 403, the matched rule kept and reported as observed
        let body_refused = !blocking && !forced && !synthetic && (forced_body && uninspectable || body_cut);
        let action = if blocking || forced { "blocked" } else { "observed" };
        if self.console.reporter.is_none() && self.hints && !HINTED.load(Ordering::SeqCst) {
            hint_once(&r.id, blocking || forced);
        }
        // among the synthetic body.* answers only body.unscanned reaches on_event (emitted by the adapters); the
        // reporter gets the same matches
        if r.id != UNINSPECTABLE_ID && r.id != TOO_LARGE_ID && r.id != ENCODING_ID {
            self.emit(|| self.build_event("rule_match", action, Some(&r.id), None, info));
            self.report(&r.id, action, info);
            // RISING tags (W13U-x5): one more event per rising rule that lists the matched rule, rule id = the rising id
            for x in cs.rising.iter().filter(|x| x.r#match.contains(&r.id)).take(RISING_TAGS_MAX) {
                self.emit(|| self.build_event("rule_match", action, Some(&x.id), None, info));
                self.report(&x.id, action, info);
            }
        }
        if forced || body_refused {
            return (Decision { respond: Some(resp(&s.blocked)), rule: Some(r.id.clone()), tarpit: false }, forced_body);
        }
        if !blocking {
            return (Decision { respond: None, rule: Some(r.id.clone()), tarpit: false }, forced_body);
        }
        {
            let mut st = self.lock();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.note_match(&mut st, &info.ip)));
            if res.is_err() {
                drop(st);
                self.on_error("xdefend: rate limit: panic");
            }
        }
        (Decision { respond: Some(resp(&s.blocked)), rule: Some(r.id.clone()), tarpit: false }, false)
    }
}

fn uninspectable_rule() -> &'static Rule {
    static R: std::sync::OnceLock<Rule> = std::sync::OnceLock::new();
    R.get_or_init(|| Rule {
        id: UNINSPECTABLE_ID.into(),
        family: "evasion".into(),
        title: "a body the guard cannot read the way the app would (a charset that reads two ways or that this port cannot decode, a multipart body the frameworks read differently)".into(),
        test: |_| false,
    })
}

/// The id of every rule this version knows, in match order.
pub fn rule_ids() -> Vec<String> {
    rules::all_rules().iter().map(|r| r.id.clone()).collect()
}

/// Internals the conformance tests check (not a stable API).
#[doc(hidden)]
pub mod __internals {
    use super::*;
    pub use crate::json::{json_parse, json_stringify};
    pub use crate::tripwire::strip_accept_charset;
    pub const RULES_JSON: &str = crate::spec::RULES_JSON;
    pub fn lenient_decode(s: &str) -> String {
        crate::jsutil::lenient_decode(s)
    }
    /// path, query, params (key, value), parts, malformed
    pub fn request_context(url: &str) -> (String, String, Vec<(String, Option<String>)>, Vec<String>, bool) {
        let info = Info { url: url.into(), ..Default::default() };
        let c = new_ctx(&info, false, 0);
        (c.path.clone(), c.query.clone(), c.params.iter().map(|p| (p.k.clone(), p.v.clone())).collect(), c.parts.clone(), c.malformed)
    }
    pub fn whatwg_host(authority: &str) -> Option<String> {
        crate::host::whatwg_authority_host(authority)
    }
    pub fn parse_v4(s: &str) -> i64 {
        crate::host::parse_v4(s)
    }
    pub fn parse_v6(s: &str) -> Option<Vec<i64>> {
        crate::host::parse_v6(s).map(|a| a.to_vec())
    }
    /// every rule that fires on its own, in rule order
    /// a body the adapter could not read the way the app would (the slam conformance's request.unscanned)
    pub fn uninspectable_body() -> Body {
        Body::Views(BodyViews { views: Vec::new(), uninspectable: true, unread: false })
    }
    pub fn report_path(url: &str) -> String {
        crate::reporter::report_path(url)
    }
    pub fn matches(info: &Info) -> Vec<String> {
        let c = new_ctx(info, true, 0);
        rules::all_rules().iter().filter(|r| (r.test)(&c)).map(|r| r.id.clone()).collect()
    }
}

/// Waits one tarpit delay holding the permit (tokio's timer; not on a tokio runtime = no wait, fail open).
#[cfg(any(feature = "tower", feature = "actix"))]
pub(crate) async fn contain_sleep(p: TarpitPermit) -> bool {
    if tokio::runtime::Handle::try_current().is_err() {
        return false;
    }
    tokio::time::sleep(p.delay).await;
    drop(p);
    true
}
