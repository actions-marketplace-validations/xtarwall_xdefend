//! ONE opaque-token identity list that every guard you run can share, OFF by default (a port of identity-list.js, the
//! reference; conformance/avad-l2-l3-cases.json is replayed on it). Nothing uses it unless you build one with
//! `IdentityList::new` and hand the SAME `Arc<IdentityList>` to each guard as `Options::identity_list` (with that
//! guard's `identity_of`). No network code.
//!
//! What it holds: only keyed identity hashes, the 64 lower-case hex HMAC-SHA-256 tokens `hash_identity` makes (AVAD 0.2
//! section 4.2). Anything else is refused, so a raw identity can never sit on the list.
//!
//! Bounds (AVAD section 4.4 and section 6 identity_quarantine): at most `max_entries` tokens, every entry has an expiry
//! and none lives longer than `max_ttl_seconds`. A local catch that needs room evicts the local catch that expires
//! soonest, never a token your console ordered: when every entry holds a live console order, the new local catch is
//! refused (`add` returns false). A signed order from your console must verify (HMAC-SHA-256 over
//! "<unix seconds>.<raw body>", header "t=<s>,v1=<hex>"), name your org, be at most 300 s old or ahead and be newer
//! than the last order applied; anything else is dropped and the list keeps its last verified state (fail open: a
//! broken console never empties or fills the list).
//!
//! Three sources, kept apart so one never wipes another: `add` (a guard that caught an identity on a near-certain decoy
//! trigger, or your own code), `apply_signed_order` (your console's full list; an empty list clears the console's
//! entries only) and `load` (THIS process's own restart cache). The ONLY cross-guard path is your console's signed
//! order. Orders are sequenced per org by issuedAt (whole seconds): one at or below the last applied is a replay and is
//! dropped. `snapshot` / `load` are a LOCAL restart cache: `load` takes only a snapshot this list's own origin made,
//! merges it (an empty or older copy never erases newer state) and refuses a snapshot whose generation is not above
//! one this list already made or loaded. A release (`remove`) keeps a tombstone for `max_ttl_seconds`, so no copy made
//! before the release can bring the identity back. Every method takes the list's own lock: one list is safe to share
//! between threads.

use crate::json::JsValue;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The snapshot format name every port writes and reads.
pub const IDENTITY_LIST_FORMAT: &str = "xdefend-identity-list/1";

const ORDER_SKEW_S: f64 = 300.0;
const MAX_ORDER_BYTES: usize = 4 * 1024 * 1024;
const MAX_SAFE_INT: f64 = 9007199254740991.0;

/// Options for `IdentityList::new`. None numbers take the defaults: `max_entries` 10000 (1..100000), `max_ttl_seconds`
/// 86400 (60..604800), `default_ttl_seconds` 3600 (1..604800, never above `max_ttl_seconds`). `org_id` + `order_key`
/// are needed only for `apply_signed_order` (`order_key`: the key that signs your console's orders, at least 16
/// characters; never the report key). `origin_id` names this list for its restart cache (random by default; give a
/// stable one, unique per worker process, to `load` the cache after a restart): 1-64 of A-Z a-z 0-9 . _ : -. `now`
/// returns ms since the epoch (tests); it is called under the list's lock, so it must not call back into the list.
#[derive(Clone, Default)]
pub struct IdentityListOptions {
    pub max_entries: Option<f64>,
    pub max_ttl_seconds: Option<f64>,
    pub default_ttl_seconds: Option<f64>,
    pub org_id: Option<String>,
    pub order_key: Option<String>,
    pub origin_id: Option<String>,
    pub now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
}

/// What `apply_signed_order` returns: `ok` with `applied` (distinct tokens of the order now on the list), or not ok with
/// `reason` ("not_configured", "bad_body", "bad_signature", "stale", "wrong_org", "replay", "error").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityOrderResult {
    pub ok: bool,
    pub applied: usize,
    pub reason: Option<&'static str>,
}

impl IdentityOrderResult {
    fn bad(r: &'static str) -> Self {
        IdentityOrderResult { ok: false, applied: 0, reason: Some(r) }
    }
}

struct Entry {
    local: f64,
    local_at: f64,
    order: f64,
    seq: u64, // insertion order (a JS Map keeps it): ties evict the earlier entry
}

struct Tomb {
    at: f64,
    until: f64,
    seq: u64,
}

struct Inner {
    entries: HashMap<String, Entry>,
    tombs: HashMap<String, Tomb>,
    seq: u64,
    last_order_at: f64, // issuedAt of the last order applied (s); -inf = none
    generation: f64,    // the highest snapshot generation this list made or loaded
}

/// One shared list (`IdentityList::new`). Safe for concurrent use: share it in an `Arc`.
pub struct IdentityList {
    inner: Mutex<Inner>,
    max_entries: usize,
    max_ttl: f64,
    def_ttl: f64,
    org_id: String,
    order_key: String,
    origin: String,
    now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
}

impl std::fmt::Debug for IdentityList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityList").field("origin", &self.origin).field("max_entries", &self.max_entries).finish_non_exhaustive()
    }
}

/// true for a token the list accepts: 64 lower-case hex (an HMAC-SHA-256 from `hash_identity`).
pub fn is_identity_token(t: &str) -> bool {
    crate::avad::is_keyed_hash(t)
}

fn is_origin(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// identity-list.js clampInt: a finite v floored into [lo, hi], else d.
fn clamp(v: Option<f64>, d: f64, lo: f64, hi: f64) -> f64 {
    match v {
        Some(x) if x.is_finite() => x.floor().clamp(lo, hi),
        _ => d,
    }
}

fn expiry(e: &Entry) -> f64 {
    e.local.max(e.order)
}

/// a JSON number the way JavaScript reads it (an integer too large for a double is an infinity); a bool, a string or
/// null is not a number
fn num(v: Option<&JsValue>) -> Option<f64> {
    match v {
        Some(JsValue::Num(n)) => Some(*n),
        _ => None,
    }
}

fn time(v: Option<&JsValue>) -> Option<f64> {
    num(v).filter(|f| f.is_finite())
}

fn count(v: Option<&JsValue>) -> Option<f64> {
    time(v).filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= MAX_SAFE_INT)
}

fn first_n(v: Option<&JsValue>, n: usize) -> &[JsValue] {
    match v {
        Some(JsValue::Arr(a)) => &a[..a.len().min(n)],
        _ => &[],
    }
}

fn token_of(r: &JsValue) -> Option<&str> {
    r.get("token").and_then(|t| t.as_str()).filter(|t| is_identity_token(t))
}

/// a random origin id from the standard library only (its per-process random hasher keys, the clock and a counter;
/// the core has no OS random dependency): "o-" + 16 hex
fn random_origin() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(N.fetch_add(1, Ordering::Relaxed));
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    h.write_u32(std::process::id());
    format!("o-{:016x}", h.finish())
}

/// constant-time equality of two byte strings of the same length (the MAC compare)
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// "t=<1-12 ASCII digits>,v1=<64 lower-case hex>" exactly (whole string; the caller trims it with the JavaScript
/// whitespace set first)
fn parse_order_header(h: &str) -> Option<(&str, &str)> {
    let rest = h.strip_prefix("t=")?;
    let n = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    let (digits, tail) = rest.split_at(n);
    let mac = tail.strip_prefix(",v1=")?;
    if digits.is_empty() || digits.len() > 12 || !is_identity_token(mac) {
        return None;
    }
    Some((digits, mac))
}

fn obj(v: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Obj(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

impl IdentityList {
    /// One shared list. Hand the SAME list to every guard (`Options::identity_list`).
    ///
    /// # Errors
    ///
    /// An `order_key` shorter than 16 characters (UTF-16 units, as JavaScript counts) or an `origin_id` outside 1-64
    /// of A-Z a-z 0-9 . _ : -.
    pub fn new(o: IdentityListOptions) -> Result<IdentityList, String> {
        if let Some(k) = &o.order_key {
            if crate::jsutil::js_len(k) < 16 {
                return Err("identity list: orderKey must be a string of at least 16 characters".into());
            }
        }
        if let Some(id) = &o.origin_id {
            if !is_origin(id) {
                return Err("identity list: originId must be 1-64 characters of A-Z a-z 0-9 . _ : -".into());
            }
        }
        let max_ttl = clamp(o.max_ttl_seconds, 86400.0, 60.0, 604800.0);
        Ok(IdentityList {
            inner: Mutex::new(Inner { entries: HashMap::new(), tombs: HashMap::new(), seq: 0, last_order_at: f64::NEG_INFINITY, generation: 0.0 }),
            max_entries: clamp(o.max_entries, 10000.0, 1.0, 100000.0) as usize,
            max_ttl,
            def_ttl: max_ttl.min(clamp(o.default_ttl_seconds, 3600.0, 1.0, 604800.0)),
            org_id: o.org_id.unwrap_or_default(),
            order_key: o.order_key.unwrap_or_default(),
            origin: o.origin_id.unwrap_or_else(random_origin),
            now: o.now,
        })
    }

    /// This list's origin id: its snapshots carry it and `load` takes only its own.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn t(&self) -> f64 {
        match &self.now {
            Some(f) => f(),
            None => crate::wall_ms(),
        }
    }

    fn cap_at(&self, t: f64) -> f64 {
        t + self.max_ttl * 1000.0
    }

    fn ttl_of(&self, v: Option<f64>) -> f64 {
        match v {
            Some(x) if x.is_finite() => x.floor().clamp(1.0, self.max_ttl),
            _ => self.def_ttl,
        }
    }

    fn purge(st: &mut Inner, t: f64) {
        st.entries.retain(|_, e| {
            if e.local <= t {
                e.local = 0.0;
                e.local_at = 0.0;
            }
            if e.order <= t {
                e.order = 0.0;
            }
            expiry(e) != 0.0
        });
        st.tombs.retain(|_, x| x.until > t);
    }

    /// Room for one more token (07:16 decision, identity-list.js on W13M-3d): expired entries go first, then the entry
    /// that expires soonest among those with NO live console-order part. A live console-order entry is never evicted to
    /// make room (a flood of local catches must never push out a console block): when every entry is console-ordered
    /// there is no room (false) and a local catch is refused. A console order itself always fits (it is cleared before
    /// it is applied and takes at most `max_entries`).
    fn make_room(&self, st: &mut Inner, t: f64) -> bool {
        if st.entries.len() < self.max_entries {
            return true;
        }
        Self::purge(st, t);
        if st.entries.len() < self.max_entries {
            return true;
        }
        let worst = st.entries.iter().filter(|(_, e)| e.order == 0.0).min_by(|a, b| expiry(a.1).total_cmp(&expiry(b.1)).then(a.1.seq.cmp(&b.1.seq))).map(|(k, _)| k.clone());
        match worst {
            Some(k) => {
                st.entries.remove(&k);
                true
            }
            None => false,
        }
    }

    fn entry<'a>(&self, st: &'a mut Inner, token: &str, t: f64) -> Option<&'a mut Entry> {
        if !st.entries.contains_key(token) {
            if !self.make_room(st, t) {
                return None;
            }
            st.seq += 1;
            let seq = st.seq;
            st.entries.insert(token.to_string(), Entry { local: 0.0, local_at: 0.0, order: 0.0, seq });
        }
        st.entries.get_mut(token)
    }

    fn tomb(&self, st: &mut Inner, token: &str, at: f64, until: f64, t: f64) {
        if let Some(old) = st.tombs.get_mut(token) {
            old.at = old.at.max(at);
            old.until = old.until.max(until);
            return;
        }
        if st.tombs.len() >= self.max_entries {
            st.tombs.retain(|_, x| x.until > t);
            if st.tombs.len() >= self.max_entries {
                let worst = st.tombs.iter().min_by(|a, b| a.1.until.total_cmp(&b.1.until).then(a.1.seq.cmp(&b.1.seq))).map(|(k, _)| k.clone());
                if let Some(k) = worst {
                    st.tombs.remove(&k);
                }
            }
        }
        st.seq += 1;
        let seq = st.seq;
        st.tombs.insert(token.to_string(), Tomb { at, until, seq });
    }

    /// a release drops this list's own entry when it was caught at or before `at`; console orders stay
    fn honour(st: &mut Inner, token: &str, at: f64) {
        if let Some(e) = st.entries.get_mut(token) {
            if e.local != 0.0 && e.local_at <= at {
                e.local = 0.0;
                e.local_at = 0.0;
            }
            if expiry(e) == 0.0 {
                st.entries.remove(token);
            }
        }
    }

    fn clear_order(st: &mut Inner) {
        st.entries.retain(|_, e| {
            e.order = 0.0;
            expiry(e) != 0.0
        });
    }

    /// Puts one token on the list for `default_ttl_seconds`. false = refused (not a keyed token, or the list is full
    /// of tokens your console ordered).
    pub fn add(&self, token: &str) -> bool {
        self.add_ttl(token, None)
    }

    /// Puts one token on the list for `ttl_seconds` (capped at `max_ttl_seconds`; NaN or an infinity = the default). A
    /// release (tombstone) of that token stays; the new catch is stamped strictly after it, so it survives a reload.
    /// false = refused (not a keyed token, or the list is full of tokens your console ordered).
    pub fn add_for(&self, token: &str, ttl_seconds: f64) -> bool {
        self.add_ttl(token, Some(ttl_seconds))
    }

    fn add_ttl(&self, token: &str, ttl: Option<f64>) -> bool {
        if !is_identity_token(token) {
            return false;
        }
        let mut st = self.lock();
        let t = self.t();
        let after = st.tombs.get(token).map_or(0.0, |d| d.at + 1.0);
        let ttl = self.ttl_of(ttl);
        match self.entry(&mut st, token, t) {
            Some(e) => {
                e.local = e.local.max(t + ttl * 1000.0);
                e.local_at = e.local_at.max(t.max(after));
                true
            }
            None => false,
        }
    }

    /// true while the token is on the list (any source) and not expired. Never panics on its own.
    pub fn has(&self, token: &str) -> bool {
        let mut st = self.lock();
        let x = match st.entries.get(token) {
            Some(e) => expiry(e),
            None => return false,
        };
        if x > self.t() {
            return true;
        }
        st.entries.remove(token);
        false
    }

    /// When the token comes off the list (ms since the epoch); None when it is not on it.
    pub fn expires_at(&self, token: &str) -> Option<f64> {
        let st = self.lock();
        let x = expiry(st.entries.get(token)?);
        if x > self.t() {
            Some(x)
        } else {
            None
        }
    }

    /// Takes one token off every source (your release step: AVAD section 6 "a one-step release") and keeps a tombstone
    /// for `max_ttl_seconds`: a restart cache made before the release never brings that catch back. true = it was on
    /// the list.
    pub fn remove(&self, token: &str) -> bool {
        if !is_identity_token(token) {
            return false;
        }
        let mut st = self.lock();
        let t = self.t();
        let x = st.entries.remove(token).map_or(0.0, |e| expiry(&e));
        let until = self.cap_at(t);
        self.tomb(&mut st, token, t, until, t);
        x > t
    }

    /// How many tokens are on the list now (expired ones dropped first).
    pub fn size(&self) -> usize {
        let mut st = self.lock();
        let t = self.t();
        Self::purge(&mut st, t);
        st.entries.len()
    }

    /// A LOCAL restart cache of this list, as a JSON value in the reference's key order (`.to_json()` to save it;
    /// `load` reads that text back). Times are ms since the epoch; orderAt is the issuedAt of the last console order
    /// applied (null when none). Each call numbers its snapshot above any this list made or loaded.
    pub fn snapshot(&self) -> JsValue {
        let mut st = self.lock();
        let t = self.t();
        Self::purge(&mut st, t);
        let mut ents: Vec<(&String, &Entry)> = st.entries.iter().collect();
        ents.sort_by(|a, b| a.0.cmp(b.0));
        let mut tombs: Vec<(&String, &Tomb)> = st.tombs.iter().filter(|(_, x)| x.until > t).collect();
        tombs.sort_by(|a, b| a.0.cmp(b.0));
        let n = JsValue::Num;
        let s = |k: &str| JsValue::Str(k.to_string());
        let entries: Vec<JsValue> = ents.iter().filter(|(_, e)| e.local > t).map(|(k, e)| obj(vec![("token", s(k)), ("expires", n(e.local)), ("at", n(e.local_at))])).collect();
        let orders: Vec<JsValue> = ents.iter().filter(|(_, e)| e.order > t).map(|(k, e)| obj(vec![("token", s(k)), ("expires", n(e.order))])).collect();
        let removed: Vec<JsValue> = tombs.iter().map(|(k, x)| obj(vec![("token", s(k)), ("at", n(x.at)), ("until", n(x.until))])).collect();
        let order_at = if st.last_order_at.is_finite() { n(st.last_order_at) } else { JsValue::Null };
        drop(ents);
        drop(tombs);
        st.generation += 1.0;
        obj(vec![
            ("format", s(IDENTITY_LIST_FORMAT)),
            ("origin", s(&self.origin)),
            ("generation", n(st.generation)),
            ("entries", JsValue::Arr(entries)),
            ("removed", JsValue::Arr(removed)),
            ("orderAt", order_at),
            ("orders", JsValue::Arr(orders)),
        ])
    }

    /// Restores this list's OWN snapshot (the JSON text of `snapshot()`; after a restart give the list the same
    /// `origin_id`). It MERGES: nothing the list holds is erased; its releases drop only entries caught at or before
    /// them; an entry caught at or before a known release is skipped; the console part is taken only when its orderAt is
    /// newer than the last order applied here (and not more than 300 s ahead), skipping a token released here after
    /// that order was issued. A bad entry is skipped; an entry's `at` more than 300 s ahead is skipped, and a release
    /// dated after now is skipped; expiries are capped at now + `max_ttl_seconds`. Returns how many entries were taken.
    ///
    /// # Errors
    ///
    /// Bad JSON, another origin, a bad format, a missing generation or one not above every generation this list made
    /// or loaded (so each copy is taken at most once): nothing changed.
    pub fn load(&self, json: &str) -> Result<usize, String> {
        let need = || format!("identity list: load needs a {} snapshot", IDENTITY_LIST_FORMAT);
        let snap = JsValue::parse(json).ok_or_else(need)?;
        if snap.as_object().is_none() || snap.get("format").and_then(|f| f.as_str()) != Some(IDENTITY_LIST_FORMAT) || snap.get("entries").and_then(|e| e.as_array()).is_none() {
            return Err(need());
        }
        let org = snap.get("origin").and_then(|o| o.as_str()).filter(|o| is_origin(o)).ok_or("identity list: load needs a snapshot with an origin")?;
        if org != self.origin {
            return Err("identity list: load takes only this list's own snapshot (same origin_id); share across guards with signed console orders".into());
        }
        if snap.get("removed").is_some_and(|r| r.as_array().is_none()) {
            return Err("identity list: snapshot removed must be a list".into());
        }
        if snap.get("orders").is_some_and(|r| r.as_array().is_none()) {
            return Err("identity list: snapshot orders must be a list".into());
        }
        let gen = count(snap.get("generation")).ok_or("identity list: snapshot generation must be a whole number")?;
        let oa = snap.get("orderAt");
        let order_at = count(oa);
        if oa.is_some_and(|v| *v != JsValue::Null) && order_at.is_none() {
            return Err("identity list: snapshot orderAt must be a whole number or null".into());
        }
        let mut st = self.lock();
        if gen <= st.generation {
            return Err("identity list: snapshot is not newer than one this list already made or loaded".into());
        }
        let t = self.t();
        let mut gone: Vec<(&str, f64, f64)> = Vec::new();
        for r in first_n(snap.get("removed"), self.max_entries) {
            let (tok, at, until) = (token_of(r), time(r.get("at")), time(r.get("until")));
            // a release dated after now (the clock moved back) is skipped, never clamped
            if let (Some(tok), Some(at), Some(until)) = (tok, at, until) {
                if until > t && at <= t {
                    gone.push((tok, at, until.min(self.cap_at(t))));
                }
            }
        }
        let skew = ORDER_SKEW_S * 1000.0;
        let mut take: Vec<(&str, f64, f64)> = Vec::new();
        for r in first_n(snap.get("entries"), self.max_entries) {
            if let (Some(tok), Some(exp), Some(at)) = (token_of(r), time(r.get("expires")), time(r.get("at"))) {
                if exp > t && at <= t + skew {
                    take.push((tok, exp.min(self.cap_at(t)), at));
                }
            }
        }
        let newer_order = order_at.filter(|oa| *oa > st.last_order_at && *oa <= (t / 1000.0).floor() + ORDER_SKEW_S);
        let mut ords: Vec<(&str, f64)> = Vec::new();
        if let Some(oa) = newer_order {
            for r in first_n(snap.get("orders"), self.max_entries) {
                if let (Some(tok), Some(exp)) = (token_of(r), time(r.get("expires"))) {
                    if exp <= t {
                        continue;
                    }
                    if st.tombs.get(tok).is_some_and(|d| oa * 1000.0 <= d.at) {
                        continue; // released here after that order was issued (seconds vs ms): stale
                    }
                    ords.push((tok, exp.min(self.cap_at(t))));
                }
            }
        }
        // validated: now mutate
        st.generation = gen;
        for (tok, at, until) in gone {
            self.tomb(&mut st, tok, at, until, t);
            Self::honour(&mut st, tok, at);
        }
        let mut n = 0;
        for (tok, exp, at) in take {
            if st.tombs.get(tok).is_some_and(|d| at <= d.at) {
                continue; // caught before a release we know of: stale
            }
            // a cached local catch is a local catch: it never pushes out a console order (skipped when no room)
            if let Some(e) = self.entry(&mut st, tok, t) {
                e.local = e.local.max(exp);
                e.local_at = e.local_at.max(at);
                n += 1;
            }
        }
        if let Some(oa) = newer_order {
            Self::clear_order(&mut st);
            for (tok, exp) in ords {
                if let Some(e) = self.entry(&mut st, tok, t) {
                    e.order = e.order.max(exp);
                }
            }
            st.last_order_at = oa;
        }
        Ok(n)
    }

    /// Applies your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]} with the
    /// header "t=<unix s>,v1=<hex HMAC-SHA-256(order_key, t + "." + raw_body)>". Never panics; on any failure the list
    /// is unchanged. The signed order is your console's word: it is applied even over a local release (tombstone).
    pub fn apply_signed_order(&self, raw_body: &str, header: &str) -> IdentityOrderResult {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.apply_order(raw_body, header))).unwrap_or_else(|_| IdentityOrderResult::bad("error"))
    }

    fn apply_order(&self, raw_body: &str, header: &str) -> IdentityOrderResult {
        if self.order_key.is_empty() || self.org_id.is_empty() {
            return IdentityOrderResult::bad("not_configured");
        }
        if raw_body.len() > MAX_ORDER_BYTES {
            return IdentityOrderResult::bad("bad_body");
        }
        let (digits, mac) = match parse_order_header(crate::jsutil::js_trim(header)) {
            Some(x) => x,
            None => return IdentityOrderResult::bad("bad_signature"),
        };
        let ts: f64 = digits.parse().unwrap_or(f64::NAN);
        let mut st = self.lock();
        let now_s = (self.t() / 1000.0).floor();
        if (now_s - ts).abs() > ORDER_SKEW_S {
            return IdentityOrderResult::bad("stale");
        }
        let mut msg = Vec::with_capacity(digits.len() + 1 + raw_body.len());
        msg.extend_from_slice(digits.as_bytes());
        msg.push(b'.');
        msg.extend_from_slice(raw_body.as_bytes());
        let want: String = crate::identity::hmac_sha256(self.order_key.as_bytes(), &msg).iter().map(|b| format!("{:02x}", b)).collect();
        if !ct_eq(want.as_bytes(), mac.as_bytes()) {
            return IdentityOrderResult::bad("bad_signature");
        }
        let j = match JsValue::parse(raw_body) {
            Some(j) => j,
            None => return IdentityOrderResult::bad("bad_body"),
        };
        if j.get("orgId").and_then(|o| o.as_str()) != Some(self.org_id.as_str()) {
            return IdentityOrderResult::bad("wrong_org");
        }
        let issued = match time(j.get("issuedAt")) {
            Some(i) if i.fract() == 0.0 && i == ts => i,
            _ => return IdentityOrderResult::bad("bad_body"),
        };
        if issued <= st.last_order_at {
            return IdentityOrderResult::bad("replay");
        }
        let ids = match j.get("identities") {
            Some(JsValue::Arr(a)) => a,
            _ => return IdentityOrderResult::bad("bad_body"),
        };
        let t = self.t();
        let take: Vec<(&str, f64)> = ids.iter().take(self.max_entries).filter_map(|x| token_of(x).map(|tok| (tok, self.ttl_of(num(x.get("ttlSeconds")))))).collect();
        Self::clear_order(&mut st);
        for (tok, ttl) in &take {
            if let Some(e) = self.entry(&mut st, tok, t) {
                e.order = e.order.max(t + ttl * 1000.0);
            }
        }
        st.last_order_at = issued;
        // applied = the distinct tokens of this order now on the list (a duplicate or a token with no room is not
        // counted; AUTO-SEC-W13M 18, as PHP and Ruby)
        let on: std::collections::HashSet<&str> = take.iter().map(|(tok, _)| *tok).filter(|tok| st.entries.get(*tok).is_some_and(|e| e.order > t)).collect();
        IdentityOrderResult { ok: true, applied: on.len(), reason: None }
    }
}
