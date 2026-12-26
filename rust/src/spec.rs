//! rules.json (generated from the JavaScript rules by scripts/export-rules.mjs, embedded here) and the compiled
//! patterns. The regex crate is linear time and has no lookaround or backreferences: the "portable" forms of
//! rules.json are used, and the RE2 routes for the patterns that need them (the code checks live in rules.rs). No
//! pattern is compiled with (?i) (Unicode case folding also folds the long s and the Kelvin sign, where JS without the
//! u flag folds ASCII only), and \b / \B are rewritten to the ASCII word boundary JS uses.

use crate::json::{json_parse, JsValue};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

pub(crate) const RULES_JSON: &str = include_str!("../rules.json");

#[derive(Clone, Copy, Debug)]
pub(crate) struct Clamp {
    pub default: f64,
    pub min: f64,
    pub max: f64,
}

#[derive(Clone, Debug)]
pub(crate) struct RespSpec {
    pub status: u16,
    pub text: String,
    pub retry_after_header: String,
}

pub(crate) struct RuleSpec {
    pub id: String,
    pub family: String,
    pub title: String,
}

pub(crate) struct Spec {
    pub rules: Vec<RuleSpec>,
    pub jwt_header_max: usize,
    pub url_parse_max: usize,
    pub slashless_max: usize,
    pub max_body_default: usize,
    pub max_body_cap: usize,
    pub path_max: usize,
    pub query_max: usize,
    pub metadata_names: Vec<String>,
    pub metadata_v4: Vec<String>,
    pub link_local_v4: String,
    pub metadata_v6: String,
    pub metadata_v6_net: String,
    pub dot_segment_ok: Vec<String>,
    pub host_ignored: Vec<(u32, u32)>,
    pub net_cap: usize,
    pub wide_cap: usize,
    pub body_read_cap: usize,
    pub block_seconds: Clamp,
    pub rl_matches: Clamp,
    pub rl_per_seconds: Clamp,
    pub rl_hold_seconds: Clamp,
    pub proxy_hops: Clamp,
    pub max_sources: Clamp,
    pub blocked: RespSpec,
    pub limited: RespSpec,
    pub decoy_route: RespSpec,
    pub decoy_canary: RespSpec,
    pub content_type: String,
    pub hint_line: String,
    pub hint_observed: String,
    pub hint_blocked: String,
    pub credential_headers: Vec<String>,
    pub decoy_block_seconds_max: f64,
    pub block_table_max: usize,
    pub patterns: HashMap<String, String>,
    pub console_toggles: Vec<String>,
    pub console_block_seconds: Clamp,
}

fn at<'a>(v: &'a JsValue, path: &str) -> &'a JsValue {
    let mut cur = v;
    for k in path.split('.') {
        cur = match cur.get(k) {
            Some(x) => x,
            None => panic!("xdefend: rules.json has no {}", path),
        };
    }
    cur
}

fn num(v: &JsValue, path: &str) -> f64 {
    at(v, path).as_f64().unwrap_or_else(|| panic!("xdefend: rules.json {} is not a number", path))
}

fn text(v: &JsValue, path: &str) -> String {
    at(v, path).as_str().unwrap_or_else(|| panic!("xdefend: rules.json {} is not a string", path)).to_string()
}

fn strings(v: &JsValue, path: &str) -> Vec<String> {
    at(v, path).as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn clamp(v: &JsValue, path: &str) -> Clamp {
    Clamp { default: num(v, &format!("{}.default", path)), min: num(v, &format!("{}.min", path)), max: num(v, &format!("{}.max", path)) }
}

fn resp(v: &JsValue, path: &str) -> RespSpec {
    RespSpec {
        status: num(v, &format!("{}.status", path)) as u16,
        text: text(v, &format!("{}.text", path)),
        retry_after_header: at(v, path).get("retryAfterHeader").and_then(|x| x.as_str()).unwrap_or("").to_string(),
    }
}

fn load() -> Spec {
    let v = json_parse(RULES_JSON).expect("xdefend: rules.json does not parse");
    if text(&v, "format") != "xdefend-rules" || num(&v, "formatVersion") != 1.0 {
        panic!("xdefend: rules.json has a format this version does not read");
    }
    let mut rules: Vec<(f64, RuleSpec)> =
        at(&v, "rules").as_array().expect("xdefend: rules.json rules").iter().map(|r| (num(r, "order"), RuleSpec { id: text(r, "id"), family: text(r, "family"), title: text(r, "title") })).collect();
    rules.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut patterns = HashMap::new();
    for (name, p) in at(&v, "patterns").as_object().expect("xdefend: rules.json patterns") {
        let re2 = matches!(p.get("re2"), Some(JsValue::Bool(true)));
        let src = if re2 { p.get("portable") } else { p.get("re2Portable") };
        if let Some(JsValue::Str(s)) = src {
            patterns.insert(name.clone(), s.clone());
        } else {
            patterns.insert(name.clone(), String::new()); // jwtSegment: no regex (a code check)
        }
    }
    let host_ignored = at(&v, "constants.hostIgnored")
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    let r = r.as_array()?;
                    Some((r.first()?.as_f64()? as u32, r.get(1)?.as_f64()? as u32))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut host_ignored = host_ignored;
    host_ignored.sort();
    Spec {
        rules: rules.into_iter().map(|(_, r)| r).collect(),
        jwt_header_max: num(&v, "constants.jwtHeaderMax") as usize,
        url_parse_max: num(&v, "constants.urlParseMax") as usize,
        slashless_max: num(&v, "constants.slashlessMax") as usize,
        max_body_default: num(&v, "constants.maxBodyDefault") as usize,
        max_body_cap: num(&v, "constants.maxBodyCap") as usize,
        path_max: num(&v, "constants.pathMax") as usize,
        query_max: num(&v, "constants.queryMax") as usize,
        metadata_names: strings(&v, "constants.metadataNames"),
        metadata_v4: strings(&v, "constants.metadataV4"),
        link_local_v4: text(&v, "constants.linkLocalV4"),
        metadata_v6: text(&v, "constants.metadataV6"),
        metadata_v6_net: text(&v, "constants.metadataV6Net"),
        dot_segment_ok: strings(&v, "constants.dotSegmentOk"),
        host_ignored,
        net_cap: num(&v, "guard.netCap") as usize,
        wide_cap: num(&v, "guard.wideCap") as usize,
        body_read_cap: num(&v, "guard.bodyReadCap") as usize,
        block_seconds: clamp(&v, "guard.blockSeconds"),
        rl_matches: clamp(&v, "guard.rateLimit.matches"),
        rl_per_seconds: clamp(&v, "guard.rateLimit.perSeconds"),
        rl_hold_seconds: clamp(&v, "guard.rateLimit.holdSeconds"),
        proxy_hops: clamp(&v, "guard.proxyHops"),
        max_sources: clamp(&v, "guard.maxSources"),
        blocked: resp(&v, "guard.responses.blocked"),
        limited: resp(&v, "guard.responses.limited"),
        decoy_route: resp(&v, "guard.responses.decoyRoute"),
        decoy_canary: resp(&v, "guard.responses.decoyCanary"),
        content_type: text(&v, "guard.responses.contentType"),
        hint_line: text(&v, "hint.line"),
        hint_observed: text(&v, "hint.observed"),
        hint_blocked: text(&v, "hint.blocked"),
        credential_headers: strings(&v, "decoys.credentialHeaders"),
        decoy_block_seconds_max: num(&v, "decoys.blockSecondsMax"),
        block_table_max: num(&v, "decoys.blockTableMax") as usize,
        patterns,
        console_toggles: strings(&v, "constants.consoleToggles"),
        console_block_seconds: clamp(&v, "guard.consoleBlockSeconds"),
    }
}

pub(crate) fn spec() -> &'static Spec {
    static S: OnceLock<Spec> = OnceLock::new();
    S.get_or_init(load)
}

/// The portable dialect read by the regex crate: \b and \B become ASCII word boundaries; everything else (explicit
/// classes, \xHH, literal characters) means the same.
pub(crate) fn rust_regex(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 16);
    let mut in_class = false;
    let mut it = src.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('b') if !in_class => out.push_str("(?-u:\\b)"),
                Some('B') if !in_class => out.push_str("(?-u:\\B)"),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
            continue;
        }
        if c == '[' && !in_class {
            in_class = true;
        } else if c == ']' && in_class {
            in_class = false;
        }
        out.push(c);
    }
    out
}

pub(crate) fn compile(src: &str) -> Regex {
    Regex::new(&rust_regex(src)).unwrap_or_else(|e| panic!("xdefend: pattern does not compile: {}", e))
}

fn pattern(name: &str, anchored: bool) -> Regex {
    let src = spec().patterns.get(name).unwrap_or_else(|| panic!("xdefend: rules.json has no pattern {}", name));
    if src.is_empty() {
        panic!("xdefend: pattern {} has no regex route", name);
    }
    if anchored {
        compile(&format!("^(?:{})", src))
    } else {
        compile(src)
    }
}

pub(crate) struct Pats {
    pub sqli_tautology: Regex,
    pub sqli_union_select: Regex,
    pub sqli_stacked_query: Regex,
    pub sqli_time_delay: Regex,
    pub xss_script_or_js_url: Regex,
    pub bearer_prefix: Regex,
    pub jwt_alg_none: Regex,
    pub money_negative_body: Regex,
    pub money_negative_query: Regex,
    pub scanner_ua: Regex,
    pub traversal: Regex,
    pub overlong: Regex,
    pub metadata_name_text: Regex,
    pub metadata_literal: Regex,
    pub url_start: Regex,
    pub authority_end: Regex,
    pub slashless_end: Regex,
    pub host_parse_hint: Regex,
    pub non_ascii: Regex,
    pub port_tail: Regex,
    pub ws_run: Regex,
    pub json_escape: Regex,
    pub ip_token: Regex,
    pub key_file: Regex,
    pub handler: Regex,
    pub backstop: Regex,
    // the Go port's own helpers
    pub v4_tail: Regex,
    pub ip_re: Regex,
    pub v4_re: Regex,
    pub mapped_re: Regex,
    pub port_end: Regex,
    pub rule_id_clean: Regex,
}

pub(crate) fn pat() -> &'static Pats {
    static P: OnceLock<Pats> = OnceLock::new();
    P.get_or_init(|| {
        if !spec().patterns.contains_key("jwtSegment") {
            panic!("xdefend: rules.json has no pattern jwtSegment");
        }
        Pats {
            sqli_tautology: pattern("sqliTautology", true),
            sqli_union_select: pattern("sqliUnionSelect", false),
            sqli_stacked_query: pattern("sqliStackedQuery", false),
            sqli_time_delay: pattern("sqliTimeDelay", false),
            xss_script_or_js_url: pattern("xssScriptOrJsUrl", false),
            bearer_prefix: pattern("bearerPrefix", false),
            jwt_alg_none: pattern("jwtAlgNone", false),
            money_negative_body: pattern("moneyNegativeBody", false),
            money_negative_query: pattern("moneyNegativeQuery", false),
            scanner_ua: pattern("scannerUa", false),
            traversal: pattern("traversal", false),
            overlong: pattern("overlong", false),
            metadata_name_text: pattern("metadataNameText", false),
            metadata_literal: pattern("metadataLiteral", false),
            url_start: pattern("urlStart", false),
            authority_end: pattern("authorityEnd", false),
            slashless_end: pattern("slashlessEnd", false),
            host_parse_hint: pattern("hostParseHint", false),
            non_ascii: pattern("nonAscii", false),
            port_tail: pattern("portTail", false),
            ws_run: pattern("wsRun", false),
            json_escape: pattern("jsonEscape", false),
            ip_token: pattern("ipToken", false),
            key_file: pattern("keyFile", false),
            handler: pattern("handler", true),
            backstop: pattern("backstop", false),
            v4_tail: compile(r":([0-9]{1,3}(?:\.[0-9]{1,3}){3})$"),
            ip_re: compile(r"^[0-9a-fA-F:.]{2,45}$"),
            v4_re: compile(r"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$"),
            mapped_re: compile(r"^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$"),
            port_end: compile(r":[0-9]{1,5}$"),
            rule_id_clean: compile(r"[^0-9A-Za-z_.:-]"),
        }
    })
}
