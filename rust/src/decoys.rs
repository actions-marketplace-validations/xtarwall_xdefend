//! The XDefend decoy guard, ported from client.js (as the Go port has it): decoy routes, canary keys and honey
//! records, local-only. A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request
//! presenting one of YOUR canary keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls
//! `record_read` when it reads one of YOUR honey records. Nothing is ever sent anywhere.

use crate::jsutil::{atob, js_len, js_trim};
use crate::rules::{header_of, path_only};
use crate::sha256::sha256_hex;
use crate::spec::{compile, spec};
use crate::{source_key, Info};
use regex::Regex;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// A path no real user ever visits.
#[derive(Clone, Debug)]
pub struct DecoyRoute {
    pub decoy_id: String,
    pub path: String,
}

/// A planted key, given as the sha256 hex of its value (`canary_sha256`), never the value itself.
#[derive(Clone, Debug)]
pub struct Canary {
    pub decoy_id: String,
    pub sha256: String,
}

/// A row no real user ever reads.
#[derive(Clone, Debug)]
pub struct HoneyRecord {
    pub decoy_id: String,
    pub reference: String,
}

/// Options for `DecoyGuard::new`.
#[derive(Clone, Default)]
pub struct DecoyOptions {
    pub routes: Vec<DecoyRoute>,
    pub canaries: Vec<Canary>,
    pub records: Vec<HoneyRecord>,
    /// default: authorization, x-api-key (lower case)
    pub credential_headers: Option<Vec<String>>,
    /// how long `report` blocks a source in this decoy guard (default 0 = never; at most a day)
    pub block_seconds: f64,
    pub now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
}

/// A decoy touch: kind is "route" or "canary".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyHit {
    pub decoy_id: String,
    pub kind: &'static str,
    /// the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie)
    pub basic: bool,
}

/// Your decoys. Safe for concurrent use.
pub struct DecoyGuard {
    routes: HashMap<String, String>,
    canaries: HashMap<String, String>,
    records: HashMap<String, String>,
    cred: Vec<String>,
    block_ms: f64,
    now: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
    blocked: Mutex<HashMap<String, f64>>,
}

/// The sha256 hex of a value: use it once to turn a planted canary value into the hash you configure.
pub fn canary_sha256(value: &str) -> String {
    sha256_hex(value.as_bytes())
}

fn wall_ms() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0)
}

struct CredRes {
    bearer: Regex,
    basic: Regex,
}

fn cred_res() -> &'static CredRes {
    static C: OnceLock<CredRes> = OnceLock::new();
    C.get_or_init(|| {
        let ws = r"[\x09-\x0d \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]";
        CredRes {
            bearer: compile(&format!(r"^((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN])){}+([^\n\r\x{{2028}}\x{{2029}}]+)$", ws)),
            basic: compile(&format!(r"^[bB][aA][sS][iI][cC]{}+([A-Za-z0-9+/=]+)$", ws)),
        }
    })
}

/// The key in one credential header value: a bearer / token value, both halves of basic, or the value.
fn credential(v: &str) -> Vec<String> {
    if v.is_empty() || js_len(v) > 4096 {
        return Vec::new();
    }
    let r = cred_res();
    if let Some(m) = r.bearer.captures(v) {
        return vec![js_trim(m.get(2).map(|x| x.as_str()).unwrap_or("")).to_string()];
    }
    if let Some(m) = r.basic.captures(v) {
        return match atob(m.get(1).map(|x| x.as_str()).unwrap_or("")) {
            Some(t) => {
                let mut parts = t.splitn(2, ':');
                let a = parts.next().unwrap_or("").to_string();
                let b = parts.next().unwrap_or("").to_string();
                vec![a, b]
            }
            None => Vec::new(),
        };
    }
    vec![js_trim(v).to_string()]
}

impl DecoyGuard {
    pub fn new(o: DecoyOptions) -> DecoyGuard {
        let bs = if o.block_seconds.is_nan() { 0.0 } else { o.block_seconds };
        DecoyGuard {
            routes: o.routes.into_iter().map(|r| (r.path, r.decoy_id)).collect(),
            canaries: o.canaries.into_iter().map(|c| (c.sha256.to_lowercase(), c.decoy_id)).collect(),
            records: o.records.into_iter().map(|r| (r.reference, r.decoy_id)).collect(),
            cred: o.credential_headers.unwrap_or_else(|| spec().credential_headers.clone()),
            block_ms: bs.min(spec().decoy_block_seconds_max).max(0.0) * 1000.0,
            now: o.now,
            blocked: Mutex::new(HashMap::new()),
        }
    }

    fn now(&self) -> f64 {
        match &self.now {
            Some(f) => f(),
            None => wall_ms(),
        }
    }

    /// The decoy id of a honey record reference, or None.
    pub(crate) fn record_of(&self, reference: &str) -> Option<String> {
        self.records.get(reference).filter(|id| !id.is_empty()).cloned()
    }

    /// A decoy touch in one request (a decoy route, or a canary key in a credential header), or None.
    pub fn inspect(&self, info: &Info) -> Option<DecoyHit> {
        let p = path_only(&info.url);
        let mut r = self.routes.get(&p);
        if r.is_none() && p.len() > 1 && p.ends_with('/') {
            r = self.routes.get(&p[..p.len() - 1]);
        }
        // each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
        let c = crate::reporter::cut_raw_params(&p);
        if r.is_none() && c != p {
            r = self.routes.get(&c);
            if r.is_none() && c.len() > 1 && c.ends_with('/') {
                r = self.routes.get(&c[..c.len() - 1]);
            }
        }
        if let Some(id) = r {
            return Some(DecoyHit { decoy_id: id.clone(), kind: "route", basic: false });
        }
        if !self.canaries.is_empty() {
            let r = cred_res();
            for n in &self.cred {
                let n = n.to_lowercase();
                let mut vals: Vec<&str> = vec![header_of(&info.headers, &n)];
                vals.extend(info.raw_headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(&n)).map(|(_, v)| v.as_str()));
                for v in vals {
                    let basic = !v.is_empty() && js_len(v) <= 4096 && !r.bearer.is_match(v) && r.basic.is_match(v);
                    for c in credential(v) {
                        if c.is_empty() {
                            continue;
                        }
                        if let Some(id) = self.canaries.get(&canary_sha256(&c)) {
                            return Some(DecoyHit { decoy_id: id.clone(), kind: "canary", basic });
                        }
                    }
                }
            }
        }
        None
    }

    /// Whether `report` blocked ip in this decoy guard (block_seconds).
    pub fn is_blocked(&self, ip: &str) -> bool {
        let k = source_key(ip);
        if k.is_empty() || self.block_ms == 0.0 {
            return false;
        }
        let now = self.now();
        let mut b = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
        match b.get(&k) {
            None => false,
            Some(&until) if until <= now => {
                b.remove(&k);
                false
            }
            Some(_) => true,
        }
    }

    /// Records one touch: it blocks the source locally (block_seconds). Nothing is sent. A full table drops expired
    /// blocks, then the ones that end soonest; it is never wiped.
    pub fn report(&self, _decoy_id: &str, info: &Info) -> i32 {
        let k = source_key(&info.ip);
        if !k.is_empty() && self.block_ms > 0.0 {
            let now = self.now();
            let mut b = self.blocked.lock().unwrap_or_else(|e| e.into_inner());
            if !b.contains_key(&k) && b.len() >= spec().block_table_max {
                b.retain(|_, u| *u > now);
                if b.len() >= spec().block_table_max {
                    if let Some(soonest) = b.iter().min_by(|x, y| x.1.total_cmp(y.1)).map(|(k, _)| k.clone()) {
                        b.remove(&soonest);
                    }
                }
            }
            b.insert(k, now + self.block_ms);
        }
        0
    }

    /// Call it when your code reads a row; true (and a touch) when reference is one of your honey records.
    pub fn record_read(&self, reference: &str, info: &Info) -> bool {
        match self.records.get(reference) {
            Some(id) if !id.is_empty() => {
                let id = id.clone();
                self.report(&id, info);
                true
            }
            _ => false,
        }
    }
}
