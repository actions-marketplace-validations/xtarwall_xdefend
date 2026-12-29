//! Feeds: PURE formatters that map one guard event (what your `on_event` callback gets) into the shapes a SIEM, SOAR or
//! log pipeline reads: OCSF 1.10.0 Detection Finding, ECS (Elastic Common Schema) and a flat Sentinel-style row. No
//! I/O and no network code: these functions only shape a value. Shipping it is your app's own job, with its own
//! client, outside the guard. The output is identical to the JavaScript core's feeds.js (key order included); turn it
//! into JSON text with `JsValue::to_json`.
//!
//! ```
//! let mut ev = xdefend::Event::new("rule_match", "blocked");
//! ev.rule_id = Some("sql.union".into());
//! ev.method = "POST".into();
//! ev.path = "/api/pay".into();
//! ev.timestamp = 1700000000000.0;
//! let row = xdefend::to_siem_event(&ev, &xdefend::FeedOptions::default()).to_json();
//! assert!(row.starts_with(r#"{"TimeGenerated":"2023-11-14T22:13:20.000Z","Tool":"XDefend""#));
//! ```

use crate::json::JsValue;

/// One security event the guard hands `on_event`: PII-light, never a body and never a query string. A field that is
/// `None` is absent (JavaScript null / undefined); `Some("")` is an empty string, and the formatters keep the two apart
/// exactly as feeds.js does.
///
/// `Event` is `#[non_exhaustive]`: more fields may land in a minor release without breaking your build. Outside this
/// crate, build one with `Event::new(kind, action)` (or `Event::default()`) and set the pub fields; a struct literal,
/// even with `..Default::default()`, does not compile:
///
/// ```compile_fail,E0639
/// let _ = xdefend::Event { kind: "rule_match".into(), ..Default::default() };
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct Event {
    /// "rule_match", "decoy_hit", "identity_denied", "response_tripwire", "response" (an action the guard took after a
    /// near-certain trigger; its hook succeeded) or "slam_blocked"
    pub kind: String,
    /// "observed" or "blocked"; "not_scannable" for a response_tripwire body that could not be scanned; on a "response"
    /// event the action taken ("session_kill", "key_rotate", "component_isolate", "identity_quarantine")
    pub action: String,
    /// the matched rule id (rule_match); None otherwise
    pub rule_id: Option<String>,
    /// the decoy id (decoy_hit); None otherwise
    pub ref_id: Option<String>,
    /// upper case
    pub method: String,
    /// the path, no query string, printable ASCII only, at most 512 characters
    pub path: String,
    /// the source IP; None when the guard had none
    pub ip: Option<String>,
    /// from `Info::asn`, when your app filled it
    pub asn: Option<u32>,
    /// from `Info::country`, when your app filled it
    pub country: Option<String>,
    /// the User-Agent header, at most 512 UTF-16 units
    pub user_agent: Option<String>,
    /// milliseconds since the epoch, from the guard's clock
    pub timestamp: f64,
    /// a not_scannable response_tripwire event only: why the body was not (fully) scanned ("encoding", "charset",
    /// "partial", "offload", "upgrade", "unscanned"); None otherwise. describe_feed_event also knows the other ports'
    /// reasons ("async", "file", "stream", "buffer") so one feed reads the same for every runtime
    pub reason: Option<String>,
    /// a decoy_hit only: which kind of decoy was touched ("route", "canary" or "honey"); None otherwise
    pub decoy_kind: Option<String>,
    /// a canary decoy_hit configured with a location only: where the canary was planted (one of `CANARY_LOCATIONS`;
    /// JSON name decoyLocation); None otherwise. `to_avad` exports it as decoy.placement.
    pub decoy_location: Option<String>,
    /// set only when the RAW request target carried a path parameter (a raw or encoded ';'): the path cut from the raw
    /// target exactly as the Reporter gets it ("/a;token=x%2FS3CR3T/.env" is "/a/.env"). `path` keeps the decoded
    /// request path; `to_avad` exports this one when it is set.
    pub report_path: Option<String>,
    /// set only when `Options::event_identity` returned a well-formed keyed identity for this request (decoy, rule,
    /// slam and identity events; never a response tripwire). Read by `to_avad` (AVAD 0.2 section 4.2).
    pub identity: Option<crate::avad::AvadIdentity>,
    /// a "response" event for an action with a time limit (identity_quarantine) only: when the guard lets go (ms since
    /// the epoch); None otherwise. `to_avad` exports it as action.expires, the feeds as the response expiry. (New in the
    /// next minor release; `Event` is `#[non_exhaustive]`, so adding it breaks no build.)
    pub expires: Option<f64>,
}

impl Event {
    /// An event of this kind and action, every other field empty (`None`, `""`, timestamp 0): set the pub fields you
    /// need. The way to build one outside this crate, since `Event` is `#[non_exhaustive]`.
    pub fn new(kind: impl Into<String>, action: impl Into<String>) -> Event {
        Event { kind: kind.into(), action: action.into(), ..Default::default() }
    }
}

/// The product stamped on the output; each None keeps the default (XDefend / Xtarwall / the repository URL).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Product {
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub url: Option<String>,
    pub version: Option<String>,
}

/// Options for the formatters (feeds.js `opts`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeedOptions {
    pub product: Option<Product>,
    /// wins over `product.version`
    pub product_version: Option<String>,
    /// OCSF resources uid prefix and `unmapped.repo`
    pub repo_id: Option<String>,
}

/// The columns of `to_siem_event`, in order (add, never rename).
pub const SIEM_COLUMNS: [&str; 15] = [
    "TimeGenerated", "Tool", "ToolVersion", "Type", "Action", "RuleId", "Ref", "Severity", "Method", "Path", "SourceIp", "Asn", "Country", "UserAgent", "Message",
];

/// "high" for a decoy or slam hit, "medium" for a block, "low" otherwise. A response_tripwire event: "high" for a refused
/// leak, "medium" for a recorded one (observe), "info" for not_scannable (no marker was found: a configuration warning).
pub fn feed_severity(ev: &Event) -> &'static str {
    // "response": an action the guard took (AVAD 0.2 section 6 owner alert)
    if ev.kind == "response" || ev.kind == "decoy_hit" || ev.kind == "slam_blocked" {
        "high"
    } else if ev.kind == "response_tripwire" {
        match ev.action.as_str() {
            "not_scannable" => "info",
            "blocked" => "high",
            _ => "medium",
        }
    } else if ev.action == "blocked" {
        "medium"
    } else {
        "low"
    }
}

fn sev_id(s: &str) -> f64 {
    match s {
        "high" => 4.0,
        "medium" => 3.0,
        "info" => 1.0,
        _ => 2.0,
    }
}

fn sev_name(s: &str) -> &'static str {
    match s {
        "high" => "High",
        "medium" => "Medium",
        "info" => "Informational",
        _ => "Low",
    }
}

/// JS truthiness of an optional string: Some and non-empty.
fn truthy(o: &Option<String>) -> Option<&str> {
    o.as_deref().filter(|s| !s.is_empty())
}

fn or<'a>(s: &'a str, d: &'a str) -> &'a str {
    if s.is_empty() {
        d
    } else {
        s
    }
}

/// A short, body-free sentence describing the event.
pub fn describe_feed_event(ev: &Event) -> String {
    let wh = format!("{} {}", or(&ev.method, "?"), or(&ev.path, "/"));
    if ev.kind == "response" {
        let act = response_action(ev);
        let text = match act.as_str() {
            "session_kill" => ": ended the session",
            "key_rotate" => ": rotated the exposed key",
            "component_isolate" => ": isolated the component",
            "identity_quarantine" => ": quarantined the identity",
            _ => "",
        };
        let until = response_expires(ev).map(|x| format!(" until {}", iso(x))).unwrap_or_default();
        return format!("Took response action {}{}{} ({}).", act, text, until, wh);
    }
    if ev.kind == "decoy_hit" {
        return format!("Blocked a request that touched decoy {} ({}).", ev.ref_id.as_deref().unwrap_or("?"), wh);
    }
    if ev.kind == "slam_blocked" {
        let rule = truthy(&ev.rule_id).map(|r| format!(" (rule {})", r)).unwrap_or_default();
        return format!("Blocked a request to a path Xtarwall proved for your organisation{} ({}).", rule, wh);
    }
    if ev.kind == "response_tripwire" {
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("charset") {
            return format!("Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("partial") {
            return format!("Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("offload") {
            return format!("Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("upgrade") {
            return format!("Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("encoding") {
            return format!("Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("unscanned") {
            return format!("Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("async") {
            return format!("Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("file") {
            return format!("Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("stream") {
            return format!("Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned ({}).", wh);
        }
        if ev.action == "not_scannable" && ev.reason.as_deref() == Some("buffer") {
            return format!("Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned ({}).", wh);
        }
        if ev.action == "not_scannable" {
            return format!("Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u{2014} check the guard's mounting ({}).", wh);
        }
        let verb = if ev.action == "blocked" { "Refused an outgoing response carrying" } else { "Recorded an outgoing response carrying" };
        return format!("{} {} planted marker(s) ({}).", verb, ev.ref_id.as_deref().unwrap_or("?"), wh);
    }
    let blocked = ev.action == "blocked";
    let verb = if blocked { "Blocked a request matching" } else { "Recorded a match for" };
    format!("{} rule {} ({}, {} mode).", verb, ev.rule_id.as_deref().unwrap_or("?"), wh, if blocked { "block" } else { "observe" })
}

// ---- response events ----------------------------------------------------------------------------------------------

/// the action name with everything outside A-Z a-z 0-9 _ . : - dropped, at most 64 characters, "?" when nothing is left
fn response_action(ev: &Event) -> String {
    let a: String = ev.action.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-')).take(64).collect();
    if a.is_empty() {
        "?".into()
    } else {
        a
    }
}

/// a time in years 1970-9999 (0 .. 253402300799999 ms, the plain ISO form every port writes the same)
fn response_expires(ev: &Event) -> Option<f64> {
    ev.expires.filter(|x| x.is_finite() && (0.0..=253402300799999.0).contains(x))
}

/// the keyed identity hash on a response event (64 lower-case hex only), else None; kind / hash_key_id when non-empty
fn response_identity(ev: &Event) -> Option<JsValue> {
    let i = ev.identity.as_ref().filter(|i| crate::avad::is_keyed_hash(&i.hash))?;
    let mut out = Vec::new();
    if !i.kind.is_empty() {
        out.push(("kind", s(&i.kind)));
    }
    out.push(("hash", s(&i.hash)));
    if !i.hash_key_id.is_empty() {
        out.push(("hash_key_id", s(&i.hash_key_id)));
    }
    Some(obj(out))
}

fn is_alert(ev: &Event) -> bool {
    ev.action == "blocked" || ev.kind == "response"
}

fn ms(ev: &Event) -> f64 {
    if ev.timestamp.is_finite() {
        ev.timestamp
    } else {
        crate::wall_ms().trunc()
    }
}

/// new Date(ms).toISOString()
pub(crate) fn iso(ms: f64) -> String {
    let t = ms.trunc().clamp(-8.64e15, 8.64e15) as i64;
    let (days, rem) = (t.div_euclid(86_400_000), t.rem_euclid(86_400_000));
    // civil_from_days (H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let year = if (0..=9999).contains(&y) { format!("{:04}", y) } else if y < 0 { format!("-{:06}", -y) } else { format!("+{:06}", y) };
    format!("{}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", year, m, d, rem / 3_600_000, rem / 60_000 % 60, rem / 1000 % 60, rem % 1000)
}

struct Pr {
    name: String,
    vendor: String,
    url: String,
    version: Option<String>,
}

fn product(o: &FeedOptions) -> Pr {
    let p = o.product.clone().unwrap_or_default();
    Pr {
        name: p.name.unwrap_or_else(|| "XDefend".into()),
        vendor: p.vendor.unwrap_or_else(|| "Xtarwall".into()),
        url: p.url.unwrap_or_else(|| "https://github.com/xtarwall/xdefend".into()),
        version: o.product_version.clone().or(p.version),
    }
}

fn s(x: &str) -> JsValue {
    JsValue::Str(x.to_string())
}

fn obj(v: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Obj(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// ruleId ?? ref ?? d
fn rule_or_ref<'a>(ev: &'a Event, d: &'a str) -> &'a str {
    ev.rule_id.as_deref().or(ev.ref_id.as_deref()).unwrap_or(d)
}

/// OCSF Detection Finding (class_uid 2004, activity 1 "Create"), schema 1.10.0, the envelope @xtarwall/xwatch writes.
pub fn to_ocsf(ev: &Event, opts: &FeedOptions) -> JsValue {
    let sev = feed_severity(ev);
    let pr = product(opts);
    let t = ms(ev);
    let uid = format!("{}:{}:{}:{}", ev.kind, rule_or_ref(ev, "-"), ev.ip.as_deref().unwrap_or("-"), crate::json::js_number(t));
    let msg = describe_feed_event(ev);
    let mut prod = vec![("name", s(&pr.name)), ("vendor_name", s(&pr.vendor)), ("url_string", s(&pr.url))];
    if let Some(v) = truthy(&pr.version) {
        prod.push(("version", s(v)));
    }
    let mut types = Vec::new();
    for x in [Some(ev.kind.clone()), ev.rule_id.clone()] {
        if let Some(v) = truthy(&x) {
            types.push(s(v));
        }
    }
    let mut evidence = vec![("url", obj(vec![("path", s(&ev.path))]))];
    if truthy(&ev.ip).is_some() || ev.asn.is_some() || truthy(&ev.country).is_some() {
        let mut src = Vec::new();
        if let Some(ip) = truthy(&ev.ip) {
            src.push(("ip", s(ip)));
        }
        if let Some(a) = ev.asn {
            src.push(("autonomous_system", obj(vec![("number", JsValue::Num(a as f64))])));
        }
        if let Some(c) = truthy(&ev.country) {
            src.push(("location", obj(vec![("country", s(c))])));
        }
        evidence.push(("src_endpoint", obj(src)));
    }
    let mut req = vec![("http_method", s(&ev.method)), ("url", obj(vec![("path", s(&ev.path))]))];
    if let Some(ua) = truthy(&ev.user_agent) {
        req.push(("user_agent", s(ua)));
    }
    evidence.push(("http_request", obj(req)));
    let res_name = or(&ev.path, "app");
    let mut unmapped = vec![("type", s(&ev.kind)), ("action", s(&ev.action))];
    if let Some(r) = truthy(&ev.ref_id) {
        unmapped.push(("ref", s(r)));
    }
    if let Some(r) = truthy(&opts.repo_id) {
        unmapped.push(("repo", s(r)));
    }
    if ev.kind == "response" {
        if let Some(x) = response_expires(ev) {
            unmapped.push(("expires", JsValue::Num(x)));
        }
        if let Some(id) = response_identity(ev) {
            unmapped.push(("identity", id));
        }
    }
    obj(vec![
        ("activity_id", JsValue::Num(1.0)),
        ("activity_name", s("Create")),
        ("category_uid", JsValue::Num(2.0)),
        ("category_name", s("Findings")),
        ("class_uid", JsValue::Num(2004.0)),
        ("class_name", s("Detection Finding")),
        ("type_uid", JsValue::Num(200401.0)),
        ("type_name", s("Detection Finding: Create")),
        ("time", JsValue::Num(t)),
        ("severity_id", JsValue::Num(sev_id(sev))),
        ("severity", s(sev_name(sev))),
        ("status_id", JsValue::Num(1.0)),
        ("status", s("New")),
        ("is_alert", JsValue::Bool(is_alert(ev))),
        ("message", s(&msg)),
        ("metadata", obj(vec![("version", s("1.10.0")), ("product", obj(prod)), ("uid", s(&uid)), ("labels", JsValue::Arr(vec![s(&ev.kind), s(&ev.action)]))])),
        (
            "finding_info",
            obj(vec![
                ("uid", s(&uid)),
                ("title", s(&msg)),
                ("desc", s(&msg)),
                ("types", JsValue::Arr(types)),
                (
                    "analytic",
                    obj(vec![("name", s(rule_or_ref(ev, &ev.kind))), ("type_id", JsValue::Num(1.0)), ("type", s("Rule")), ("uid", s(&format!("{}/{}", ev.kind, rule_or_ref(ev, "-"))))]),
                ),
            ]),
        ),
        ("evidences", JsValue::Arr(vec![obj(evidence)])),
        (
            "resources",
            JsValue::Arr(vec![obj(vec![
                ("name", s(res_name)),
                ("uid", s(&format!("{}:{}", opts.repo_id.as_deref().unwrap_or(&pr.name), res_name))),
                ("type", s("application")),
            ])]),
        ),
        ("unmapped", obj(unmapped)),
    ])
}

/// An Elastic Common Schema document: an observer=waf alert (a block) or event (an observe).
pub fn to_ecs(ev: &Event, opts: &FeedOptions) -> JsValue {
    let sev = feed_severity(ev);
    let pr = product(opts);
    let alert = is_alert(ev);
    let mut out = vec![
        ("@timestamp", s(&iso(ms(ev)))),
        ("message", s(&describe_feed_event(ev))),
        (
            "event",
            obj(vec![
                ("kind", s(if alert { "alert" } else { "event" })),
                ("category", JsValue::Arr(vec![s("intrusion_detection")])),
                ("type", JsValue::Arr(vec![s(if alert { "denied" } else { "allowed" })])),
                ("action", s(&ev.kind)),
                ("outcome", s(if alert { "success" } else { "unknown" })),
                ("provider", s("xdefend")),
                ("module", s("xdefend")),
                ("dataset", s("xdefend.guard")),
                ("severity", JsValue::Num(sev_id(sev))),
            ]),
        ),
    ];
    if truthy(&ev.rule_id).is_some() || truthy(&ev.ref_id).is_some() {
        let mut rule = Vec::new();
        if let Some(r) = truthy(&ev.rule_id) {
            rule.push(("id", s(r)));
            rule.push(("name", s(r)));
        }
        if let Some(r) = truthy(&ev.ref_id) {
            rule.push(("uuid", s(r)));
        }
        rule.push(("ruleset", s("xdefend")));
        out.push(("rule", obj(rule)));
    }
    let mut src = Vec::new();
    if let Some(ip) = truthy(&ev.ip) {
        src.push(("ip", s(ip)));
    }
    if let Some(a) = ev.asn {
        src.push(("as", obj(vec![("number", JsValue::Num(a as f64))])));
    }
    if let Some(c) = truthy(&ev.country) {
        src.push(("geo", obj(vec![("country_iso_code", s(c))])));
    }
    out.push(("source", obj(src)));
    out.push(("http", obj(vec![("request", obj(vec![("method", s(&ev.method))]))])));
    out.push(("url", obj(vec![("path", s(&ev.path))])));
    if let Some(ua) = truthy(&ev.user_agent) {
        out.push(("user_agent", obj(vec![("original", s(ua))])));
    }
    let mut observer = vec![("vendor", s(&pr.vendor)), ("product", s(&pr.name)), ("type", s("waf"))];
    if let Some(v) = truthy(&pr.version) {
        observer.push(("version", s(v)));
    }
    out.push(("observer", obj(observer)));
    out.push(("tags", JsValue::Arr(vec![s(&ev.kind), s(&ev.action)])));
    if ev.kind == "response" {
        // its expiry and the keyed identity hash, in XDefend's own ECS field set
        let mut r = vec![("action", s(&response_action(ev)))];
        if let Some(x) = response_expires(ev) {
            r.push(("expires", s(&iso(x))));
        }
        if let Some(id) = response_identity(ev) {
            r.push(("identity", id));
        }
        out.push(("xdefend", obj(vec![("response", obj(r))])));
    }
    obj(out)
}

/// A flat SIEM / webhook row with the columns of `SIEM_COLUMNS` (Sentinel Logs Ingestion, Splunk HEC `event`, a SOAR
/// webhook). Missing values are "".
pub fn to_siem_event(ev: &Event, opts: &FeedOptions) -> JsValue {
    let pr = product(opts);
    let o = |x: &Option<String>| s(x.as_deref().unwrap_or(""));
    obj(vec![
        ("TimeGenerated", s(&iso(ms(ev)))),
        ("Tool", s(&pr.name)),
        ("ToolVersion", o(&pr.version)),
        ("Type", s(&ev.kind)),
        ("Action", s(&ev.action)),
        ("RuleId", o(&ev.rule_id)),
        ("Ref", o(&ev.ref_id)),
        ("Severity", s(sev_name(feed_severity(ev)))),
        ("Method", s(&ev.method)),
        ("Path", s(&ev.path)),
        ("SourceIp", o(&ev.ip)),
        ("Asn", ev.asn.map(|a| JsValue::Num(a as f64)).unwrap_or_else(|| s(""))),
        ("Country", o(&ev.country)),
        ("UserAgent", o(&ev.user_agent)),
        ("Message", s(&describe_feed_event(ev))),
    ])
}
