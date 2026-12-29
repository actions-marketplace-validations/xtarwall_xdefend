//! AVAD: a PURE mapper, ported from avad.js, from one guard `Event` to an AVAD event, the open agent-defence spec's
//! wire format (github.com/xtarwall/agent-defence-spec, DRAFT 0.2, wire identifier "avad/0.2", section 4.1). No new
//! dependency, no network code, no I/O; the guard never calls it. Every port gives the answers in
//! conformance/avad-cases.json (generated from avad.js): the required fields (spec, id, time as
//! YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind + identity.hash +
//! identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind and a key id,
//! else dropped), no query string, every copied string made inert (controls, line/paragraph separators and
//! text-direction characters removed, then capped by code points), and signals outside the closed list prefixed
//! "x-xtarwall." (class "context"; x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is near-certain).

use crate::feeds::{iso, Event};
use crate::json::JsValue;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

/// The wire identifier every AVAD event carries.
pub const AVAD_SPEC: &str = "avad/0.2";
const CAP_PATH: usize = 512;
const CAP_UA: usize = 256;
const CAP_METHOD: usize = 16;
const CAP_IP: usize = 64;
const CAP_COUNTRY: usize = 8;
const CAP_LABEL: usize = 128;

/// An identity as an already-KEYED hash (AVAD 0.2 section 4.2): `hash` = HMAC-SHA-256 in 64 lower-case hex,
/// `hash_key_id` = your name for the secret that made it, `kind` = what the value was ("user", "session", "api_key").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvadIdentity {
    pub kind: String,
    pub hash: String,
    pub hash_key_id: String,
}

/// `id` pins the event id (a UUID; anything else is ignored and a random one is made); `identity` wins over the event's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvadOptions {
    pub id: Option<String>,
    pub identity: Option<AvadIdentity>,
}

fn drop_char(c: char) -> bool {
    let r = c as u32;
    r <= 0x1f || (0x7f..=0x9f).contains(&r) || r == 0x061c || r == 0x200e || r == 0x200f || r == 0x2028 || r == 0x2029 || (0x202a..=0x202e).contains(&r) || (0x2066..=0x2069).contains(&r)
}

/// Make one copied string inert (AVAD section 4.1): control, line-break and text-direction characters removed, then
/// capped by code points.
pub fn avad_inert(s: &str, cap: usize) -> String {
    s.chars().filter(|c| !drop_char(*c)).take(cap).collect()
}

pub(crate) fn is_keyed_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

fn s(v: &str) -> JsValue {
    JsValue::Str(v.to_string())
}

fn identity_block(id: Option<&AvadIdentity>) -> Option<JsValue> {
    let id = id?;
    if !is_keyed_hash(&id.hash) {
        return None;
    }
    let (kind, key) = (avad_inert(&id.kind, CAP_LABEL), avad_inert(&id.hash_key_id, CAP_LABEL));
    if kind.is_empty() || key.is_empty() {
        return None;
    }
    Some(JsValue::Obj(vec![("kind".into(), JsValue::Str(kind)), ("hash".into(), s(&id.hash)), ("hash_key_id".into(), JsValue::Str(key))]))
}

fn signal(ev: &Event) -> (String, &'static str, Option<(String, String)>) {
    match ev.kind.as_str() {
        "decoy_hit" => {
            let mut id = avad_inert(ev.ref_id.as_deref().unwrap_or(""), CAP_LABEL);
            if id.is_empty() {
                id = "unknown".into();
            }
            match ev.decoy_kind.as_deref() {
                Some(k @ ("route" | "canary" | "honey")) => {
                    let sig = match k { "route" => "decoy.route_touched", "canary" => "decoy.canary_used", _ => "decoy.honey_read" };
                    (sig.into(), "near_certain", Some((k.to_string(), id)))
                }
                _ => ("x-xtarwall.decoy_touched".into(), "near_certain", Some(("unknown".into(), id))),
            }
        }
        "rule_match" => ("rule.signature_match".into(), "context", None),
        "response_tripwire" => {
            if (ev.action == "observed" || ev.action == "blocked") && ev.reason.is_none() {
                ("decoy.marker_in_response".into(), "near_certain", Some(("marker".into(), "response-tripwire".into())))
            } else {
                ("x-xtarwall.response_unscanned".into(), "context", None)
            }
        }
        "slam_blocked" => ("x-xtarwall.slam_blocked".into(), "context", None),
        "identity_denied" => ("x-xtarwall.identity_denied".into(), "context", None),
        // an action the guard started (AVAD 0.2 section 6, level 2/3): response.<action>, class response
        "response" if AVAD_RESPONSES.contains(&ev.action.as_str()) => (format!("response.{}", ev.action), "response", None),
        "response" => {
            let a: String = avad_inert(&ev.action, CAP_LABEL).chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_').collect();
            (format!("x-xtarwall.response_{}", if a.is_empty() { "unknown" } else { &a }), "context", None)
        }
        other => {
            let t: String = avad_inert(other, CAP_LABEL).chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_').collect();
            (format!("x-xtarwall.{}", if t.is_empty() { "unknown" } else { &t }), "context", None)
        }
    }
}

/// The closed section 6 response list (AVAD 0.2). An action outside it goes out as x-xtarwall.response_<name> (class
/// context), never as a spec response it is not.
pub const AVAD_RESPONSES: [&str; 8] = ["session_kill", "key_rotate", "component_isolate", "identity_quarantine", "serve_decoys", "path_slam", "request_refuse", "source_refuse"];

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A random-looking version-4 UUID from the standard library's per-process random hasher keys plus a counter and the
/// clock (no new dependency). Unique per event; it is an event id, never a secret.
fn uuid4() -> String {
    let mut bytes = [0u8; 16];
    for half in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        bytes[half * 8..half * 8 + 8].copy_from_slice(&h.finish().to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let x: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}-{}-{}-{}-{}", &x[0..8], &x[8..12], &x[12..16], &x[16..20], &x[20..32])
}

/// One guard `Event` -> one AVAD 0.2 event (serialise it with `.to_json()`).
/// one segment of the exported path cut at its first ';' or '%3B' (any case), as avad.js avadPath does
fn cut_param(seg: &str) -> &str {
    let b = seg.as_bytes();
    for i in 0..b.len() {
        if b[i] == b';' || (b[i] == b'%' && i + 2 < b.len() && b[i + 1] == b'3' && (b[i + 2] == b'b' || b[i + 2] == b'B')) {
            return &seg[..i];
        }
    }
    seg
}

/// Where a canary was planted, exported as the spec's optional `decoy.placement` (§4.1) on a canary event that names
/// one; any other value is dropped. The same closed list as decoys.rs CANARY_LOCATIONS (a test keeps them equal).
pub const AVAD_PLACEMENTS: [&str; 8] = ["env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"];

pub fn to_avad(ev: &Event, opts: &AvadOptions) -> JsValue {
    let (sig, class, decoy) = signal(ev);
    let id = match opts.id.as_deref() {
        Some(i) if is_uuid(i) => i.to_ascii_lowercase(),
        _ => uuid4(),
    };
    let ms = if ev.timestamp.is_finite() { ev.timestamp } else { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as f64).unwrap_or(0.0) };
    let mut out = vec![("spec".to_string(), s(AVAD_SPEC)), ("id".into(), JsValue::Str(id)), ("time".into(), JsValue::Str(iso(ms))), ("signal".into(), JsValue::Str(sig)), ("class".into(), s(class))];
    if let Some(b) = identity_block(opts.identity.as_ref().or(ev.identity.as_ref())) {
        out.push(("identity".into(), b));
    }
    if let Some((k, i)) = decoy {
        let mut d = vec![("kind".to_string(), JsValue::Str(k.clone())), ("id".into(), JsValue::Str(i))];
        // decoy.placement only for a canary whose location is on the closed list; absent otherwise (never null)
        if k == "canary" {
            if let Some(l) = ev.decoy_location.as_deref().filter(|l| AVAD_PLACEMENTS.contains(l)) {
                d.push(("placement".into(), JsValue::Str(l.to_string())));
            }
        }
        out.push(("decoy".into(), JsValue::Obj(d)));
    }
    if class == "response" {
        // action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
        // action.expires (optional) when the action has a time limit
        let mut act = vec![("taken".to_string(), s(&ev.action)), ("mode".into(), s("auto"))];
        if let Some(x) = ev.expires.filter(|x| x.is_finite()) {
            act.push(("expires".into(), JsValue::Str(iso(x))));
        }
        out.push(("action".into(), JsValue::Obj(act)));
    }
    // the raw-cut report_path wins (no path parameter); either way each segment is cut at its first ';' or '%3B'
    let from = ev.report_path.as_deref().unwrap_or(&ev.path);
    let raw_path = from.split(['?', '#']).next().unwrap_or("");
    let cut: Vec<&str> = raw_path.split('/').map(cut_param).collect();
    let mut path = avad_inert(&cut.join("/"), CAP_PATH);
    if path.is_empty() {
        path = "/".into();
    }
    let method = avad_inert(&ev.method, CAP_METHOD).to_ascii_uppercase();
    let mut http = Vec::new();
    if !method.is_empty() {
        http.push(("method".to_string(), JsValue::Str(method)));
    }
    http.push(("path".into(), JsValue::Str(path)));
    out.push(("http".into(), JsValue::Obj(http)));
    let mut src = Vec::new();
    let ip = avad_inert(ev.ip.as_deref().unwrap_or(""), CAP_IP);
    if !ip.is_empty() {
        src.push(("ip".to_string(), JsValue::Str(ip)));
    }
    if let Some(a) = ev.asn {
        src.push(("asn".into(), JsValue::Num(a as f64)));
    }
    let c = avad_inert(ev.country.as_deref().unwrap_or(""), CAP_COUNTRY);
    if !c.is_empty() {
        src.push(("country".into(), JsValue::Str(c)));
    }
    let ua = avad_inert(ev.user_agent.as_deref().unwrap_or(""), CAP_UA);
    if !ua.is_empty() {
        src.push(("user_agent".into(), JsValue::Str(ua)));
    }
    if !src.is_empty() {
        out.push(("source".into(), JsValue::Obj(src)));
    }
    JsValue::Obj(out)
}

/// An AVAD identity block: `hash` = hash_identity(secret, value), `hash_key_id` = key_id (YOUR name for the secret:
/// rotate the secret, change the key id; never derive it from the secret). Same answer as identity.js's avadIdentity.
pub fn avad_identity(kind: &str, value: &str, secret: &str, key_id: &str) -> Result<AvadIdentity, String> {
    if kind.is_empty() || key_id.is_empty() {
        return Err("avad_identity: kind and key_id must be non-empty".into());
    }
    let hash = crate::identity::hash_identity(secret, value).map_err(|e| format!("{:?}", e))?;
    Ok(AvadIdentity { kind: kind.into(), hash, hash_key_id: key_id.into() })
}
