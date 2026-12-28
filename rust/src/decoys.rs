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

/// WHERE a canary was planted (operator config, never read from a request), so a hit says where the value was stolen
/// from. A closed list, exactly as client.js has it: anything else is refused when the decoy guard is built
/// (docs/CANARY-LOCATIONS.md). avad.rs keeps its own copy (AVAD_PLACEMENTS); a test keeps the copies equal.
pub const CANARY_LOCATIONS: [&str; 8] = ["env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"];

/// The list entry equal to `s` (so a stored location is always one of the list's own strings), or None.
pub(crate) fn listed_location(s: &str) -> Option<&'static str> {
    CANARY_LOCATIONS.iter().copied().find(|l| *l == s)
}

/// A planted key, given as the sha256 hex of its value (`canary_sha256`), never the value itself.
/// `location` (optional): where it was planted, one of `CANARY_LOCATIONS`; None = no location (as before).
#[derive(Clone, Debug, Default)]
pub struct Canary {
    pub decoy_id: String,
    pub sha256: String,
    pub location: Option<String>,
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecoyHit {
    pub decoy_id: String,
    pub kind: &'static str,
    /// the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie)
    pub basic: bool,
    /// a canary configured with a location: where it was planted (one of `CANARY_LOCATIONS`); None otherwise
    pub location: Option<&'static str>,
    /// a canary: the configured header that presented it, ASCII lower-case (client.js inspect() `header`); None for a
    /// route. Pass it on to the decoy reporter (xdefend-console `DecoyTouch::presented`).
    pub header: Option<String>,
    /// a canary: how it was presented, "bearer" | "token" | "basic" | "plain" (client.js `scheme`); None for a route
    pub scheme: Option<&'static str>,
}

/// Headers a cross-site page can make a browser send without a preflight the app allows (cookies, the CORS-safelisted
/// request headers): client.js BROWSER_SENDABLE.
const BROWSER_SENDABLE: [&str; 5] = ["cookie", "accept", "accept-language", "content-language", "content-type"];

/// How strongly a canary match proves a scripted use (client.js presentationRank): 0 = a header a browser cannot send on
/// its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie / CORS-safelisted header.
/// The lowest rank wins; a tie keeps the first match in credential_headers order.
fn presentation_rank(scheme: &str, header: &str) -> u8 {
    if scheme == "basic" {
        1
    } else if BROWSER_SENDABLE.contains(&header) {
        2
    } else {
        0
    }
}

/// Your decoys. Safe for concurrent use.
pub struct DecoyGuard {
    routes: HashMap<String, String>,
    /// the routes by their canonical spelling (XD042, canonical_decoy_path)
    canon: HashMap<String, String>,
    canaries: HashMap<String, (String, Option<&'static str>)>,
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
    /// Builds the decoy guard. PANICS on a bad canary location (not on `CANARY_LOCATIONS`, wrong case or empty) or on
    /// one sha256 given two different locations: a typo stops the app at start-up, never at request time. Use
    /// `try_new` to get the error instead.
    pub fn new(o: DecoyOptions) -> DecoyGuard {
        DecoyGuard::try_new(o).unwrap_or_else(|e| panic!("{}", e))
    }

    /// `new` that returns the config error (a bad canary location, one value with two locations) instead of panicking.
    pub fn try_new(o: DecoyOptions) -> Result<DecoyGuard, String> {
        for r in &o.routes {
            refuse_non_canonical_route(&r.path)?;
        }
        let bs = if o.block_seconds.is_nan() { 0.0 } else { o.block_seconds };
        // sha256 -> (decoyId, location). Refused HERE, at config time: a location not on the list, and the same sha256
        // given two different locations (None counts as one: a hit would be ambiguous). Same sha256 + same location is fine.
        let mut canaries: HashMap<String, (String, Option<&'static str>)> = HashMap::new();
        for c in o.canaries {
            let key = c.sha256.to_lowercase();
            let location = match c.location.as_deref() {
                None => None,
                Some(l) => match listed_location(l) {
                    Some(x) => Some(x),
                    None => {
                        return Err(format!(
                            "decoy guard: canary {} location {} is not one of {} (leave it out for no location)",
                            crate::json::JsValue::Str(c.decoy_id.clone()).to_json(),
                            crate::json::JsValue::Str(l.to_string()).to_json(),
                            CANARY_LOCATIONS.join(", ")
                        ))
                    }
                },
            };
            if let Some((_, prev)) = canaries.get(&key) {
                if *prev != location {
                    return Err(format!(
                        "decoy guard: canary sha256 {}... is given two different locations ({}, {}): mint one value per location (mint_canaries)",
                        key.chars().take(12).collect::<String>(),
                        prev.unwrap_or("none"),
                        location.unwrap_or("none")
                    ));
                }
            }
            canaries.insert(key, (c.decoy_id, location));
        }
        Ok(DecoyGuard {
            canon: o.routes.iter().map(|r| (canonical_decoy_path(&r.path), r.decoy_id.clone())).collect(),
            routes: o.routes.into_iter().map(|r| (r.path, r.decoy_id)).collect(),
            canaries,
            records: o.records.into_iter().map(|r| (r.reference, r.decoy_id)).collect(),
            cred: o.credential_headers.unwrap_or_else(|| spec().credential_headers.clone()),
            block_ms: bs.min(spec().decoy_block_seconds_max).max(0.0) * 1000.0,
            now: o.now,
            blocked: Mutex::new(HashMap::new()),
        })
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
        // the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
        let k;
        if r.is_none() {
            k = canonical_decoy_path(&p);
            r = self.canon.get(&k);
            if r.is_none() && k.len() > 1 && k.ends_with('/') {
                r = self.canon.get(&k[..k.len() - 1]);
            }
        }
        if let Some(id) = r {
            return Some(DecoyHit { decoy_id: id.clone(), kind: "route", ..Default::default() });
        }
        if !self.canaries.is_empty() {
            let r = cred_res();
            // every presented credential is checked and the strongest match is reported (presentation_rank), so a canary
            // also sent in a header a browser cannot send on its own (x-api-key, Bearer) is never reported as its cookie /
            // Basic copy; a tie keeps the first match
            let mut best: Option<DecoyHit> = None;
            let mut best_rank = 3u8;
            for n in &self.cred {
                let header = n.to_ascii_lowercase();
                let n = n.to_lowercase();
                let mut vals: Vec<&str> = vec![header_of(&info.headers, &n)];
                vals.extend(info.raw_headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(&n)).map(|(_, v)| v.as_str()));
                for v in vals {
                    if v.is_empty() || js_len(v) > 4096 {
                        continue;
                    }
                    let scheme: &'static str = match r.bearer.captures(v) {
                        Some(m) if m.get(1).is_some_and(|x| x.as_str().eq_ignore_ascii_case("token")) => "token",
                        Some(_) => "bearer",
                        None if r.basic.is_match(v) => "basic",
                        None => "plain",
                    };
                    let basic = scheme == "basic";
                    for c in credential(v) {
                        if c.is_empty() {
                            continue;
                        }
                        if let Some((id, location)) = self.canaries.get(&canary_sha256(&c)) {
                            let rank = presentation_rank(scheme, &header);
                            if rank < best_rank {
                                // location only when one was configured: an existing config gets exactly today's hit
                                best = Some(DecoyHit { decoy_id: id.clone(), kind: "canary", basic, location: *location, header: Some(header.clone()), scheme: Some(scheme) });
                                best_rank = rank;
                            }
                        }
                    }
                }
            }
            if best.is_some() {
                return best;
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

/// Real vendor key shapes a canary must never imitate (secret scanners and push protection act on them); the same list
/// as client.js VENDOR_KEY_PREFIXES.
#[cfg(feature = "mint")]
const VENDOR_KEY_PREFIXES: [&str; 32] = ["sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_", "sg.", "sq0", "dop_v1_", "hf_"];
#[cfg(feature = "mint")]
const B62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Options for `mint_canaries`. `prefix` is REQUIRED (no default: a default shape would be public): 2-16 characters, a
/// letter first, then letters, digits, `_` or `-`, never a real vendor key shape. `id_prefix` default "canary-";
/// `length` (random characters after the prefix) default 32, 16 to 128.
#[derive(Clone, Debug, Default)]
pub struct MintOptions {
    pub prefix: Option<String>,
    pub id_prefix: Option<String>,
    pub length: Option<usize>,
}

/// One value to plant: put `value` in `location`, then throw it away (it is shown once; the guard never stores it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantedCanary {
    pub decoy_id: String,
    pub location: String,
    pub value: String,
}

/// `plant` (the values, shown once) and `canaries` (decoy_id, sha256, location: what you give `DecoyOptions`).
#[derive(Clone, Debug)]
pub struct MintedCanaries {
    pub plant: Vec<PlantedCanary>,
    pub canaries: Vec<Canary>,
}

#[cfg(feature = "mint")]
fn prefix_ok(p: &str) -> bool {
    // full-string check by hand (no regex anchoring to get wrong): ^[A-Za-z][A-Za-z0-9_-]{1,15}$
    let b = p.as_bytes();
    (2..=16).contains(&b.len()) && b[0].is_ascii_alphabetic() && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// Mint one DISTINCT canary per location (so one hit names one location), once, in a setup script, never on the
/// request path. Base62 characters from the OS CSPRNG (getrandom) with rejection sampling (bytes >= 248 drawn again).
/// Needs the `mint` feature.
#[cfg(feature = "mint")]
pub fn mint_canaries(locations: &[&str], opts: &MintOptions) -> Result<MintedCanaries, String> {
    if locations.is_empty() {
        return Err("mint_canaries: locations must be a non-empty array".into());
    }
    let prefix = match opts.prefix.as_deref() {
        Some(p) if prefix_ok(p) => p,
        _ => return Err("mint_canaries: opts.prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)".into()),
    };
    let lower = prefix.to_ascii_lowercase();
    if let Some(v) = VENDOR_KEY_PREFIXES.iter().find(|v| lower.starts_with(*v)) {
        return Err(format!("mint_canaries: prefix {} looks like a real vendor key ({}); use a prefix of your own", crate::json::JsValue::Str(prefix.to_string()).to_json(), v));
    }
    let id_prefix = opts.id_prefix.clone().unwrap_or_else(|| "canary-".into());
    let len = opts.length.unwrap_or(32);
    if !(16..=128).contains(&len) {
        return Err("mint_canaries: length must be an integer from 16 to 128".into());
    }
    let mut seen: Vec<&str> = Vec::new();
    let (mut plant, mut canaries) = (Vec::new(), Vec::new());
    for &location in locations {
        let loc = match listed_location(location) {
            Some(l) => l,
            None => return Err(format!("mint_canaries: location {} is not one of {}", crate::json::JsValue::Str(location.to_string()).to_json(), CANARY_LOCATIONS.join(", "))),
        };
        if seen.contains(&loc) {
            return Err(format!("mint_canaries: location {} is listed twice (one canary per location)", loc));
        }
        seen.push(loc);
        let mut value = String::with_capacity(prefix.len() + len);
        value.push_str(prefix);
        let mut buf = vec![0u8; len];
        while value.len() < prefix.len() + len {
            getrandom::getrandom(&mut buf).map_err(|e| format!("mint_canaries: no OS randomness: {}", e))?;
            for &b in &buf {
                // 62 does not divide 256: bytes >= 248 are drawn again (no modulo bias)
                if b < 248 && value.len() < prefix.len() + len {
                    value.push(B62[(b % 62) as usize] as char);
                }
            }
        }
        let decoy_id = format!("{}{}", id_prefix, loc);
        canaries.push(Canary { decoy_id: decoy_id.clone(), sha256: canary_sha256(&value), location: Some(loc.to_string()) });
        plant.push(PlantedCanary { decoy_id, location: loc.to_string(), value });
    }
    Ok(MintedCanaries { plant, canaries })
}

/// XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
/// replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the first RAW ';'
/// (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "." segments, ".."
/// pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "." or "..".
/// %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept.
/// XD042B: a decoy route whose canonical form is not the route itself is refused at config time: the canonical lookup
/// would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and message in all 8 ports
/// and the front door (conformance/decoy-path-cases.json routeChecks).
fn refuse_non_canonical_route(r: &str) -> Result<(), String> {
    // XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
    if r == "/" {
        return Err(r#"decoy guard: route "/" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as "/admin-old""#.to_string());
    }
    let c = canonical_decoy_path(r);
    if c == r {
        return Ok(());
    }
    let q = |v: &str| crate::json::JsValue::Str(v.to_string()).to_json();
    Err(format!(
        "decoy guard: route {} is not a plain path: it resolves to {} (dot segments, ';' parameters, repeated '/' and %XX of unreserved characters are resolved before matching), so requests to {} would be trapped; configure the resolved path itself",
        q(r),
        q(&c),
        q(&c)
    ))
}

pub fn canonical_decoy_path(p: &str) -> String {
    if !p.starts_with('/') {
        return p.to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut trailing = false;
    for raw in p.split('/').skip(1) {
        let raw = raw.split(';').next().unwrap_or("");
        let seg = decode_unreserved_escapes(raw);
        if seg.is_empty() || seg == "." {
            trailing = true;
            continue;
        }
        if seg == ".." {
            out.pop();
            trailing = true;
            continue;
        }
        out.push(seg);
        trailing = false;
    }
    let mut c = format!("/{}", out.join("/"));
    if trailing && !out.is_empty() {
        c.push('/');
    }
    c
}

fn decode_unreserved_escapes(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut start = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = (b[i + 1] as char).to_digit(16);
            let l = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                let v = (h * 16 + l) as u8;
                if v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~') {
                    out.push_str(&s[start..i]);
                    out.push(v as char);
                    start = i + 3;
                }
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[start..]);
    out
}
