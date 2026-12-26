//! The XDefend request rules, ported from rules.js through the Go port. Every number, set, pattern and answer comes
//! from the embedded rules.json; this file implements the named procedures of rules.js and gives the same answers as
//! the JavaScript guard on conformance/cases.json.

use crate::host::{bare_hit, embedded_hit, has_prefix_fold, host_hit, split_any, strip_host_ignored, whatwg_authority_host, whatwg_path_search};
use crate::json::{json_parse, json_stringify, walk_strings, JsValue};
use crate::jsutil::{atob, js_len, js_slice, lenient_decode, utf8_text};
use crate::spec::{pat, spec};
use crate::{Body, Info, View};

/// One request rule, in match order.
pub(crate) struct Rule {
    pub id: String,
    #[allow(dead_code)]
    pub family: String,
    #[allow(dead_code)]
    pub title: String,
    pub test: fn(&Ctx) -> bool,
}

fn rule_test(id: &str) -> Option<fn(&Ctx) -> bool> {
    let f: fn(&Ctx) -> bool = match id {
        "probe.secret-file" => |c| secret_path(&c.path),
        "sqli.tautology" => |c| sqli_tautology(&c.pq()),
        "sqli.union-select" => |c| pat().sqli_union_select.is_match(&c.pq()),
        "sqli.stacked-query" => |c| pat().sqli_stacked_query.is_match(&c.pq()),
        "sqli.time-delay" => |c| pat().sqli_time_delay.is_match(&c.pq()),
        "traversal.parent-dir" => |c| {
            let t = &pat().traversal;
            t.is_match(&travel_view(&c.path)) || c.params.iter().any(|p| t.is_match(&travel_view(p.v.as_deref().unwrap_or(&p.k))))
        },
        "ssrf.metadata-host" => |c| bare_hit(&format!("{} {}", c.pq(), c.body)) || ssrf_hit(c),
        "xss.script-tag" => |c| pat().xss_script_or_js_url.is_match(&c.query) || c.parts.iter().any(|x| xss_unit(x)) || c.params.iter().any(|p| xss_unit(&p.k) || p.v.as_deref().is_some_and(xss_unit)),
        "authz.jwt-alg-none" => jwt_alg_none,
        "encoding.overlong" => |c| c.malformed,
        "money.negative-amount" => |c| pat().money_negative_body.is_match(&c.body) || pat().money_negative_query.is_match(&c.query),
        "probe.scanner-ua" => |c| pat().scanner_ua.is_match(c.header("user-agent")),
        _ => return None,
    };
    Some(f)
}

/// Every rule, in match order (the first rule that matches decides).
pub(crate) fn all_rules() -> &'static [Rule] {
    static R: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let mut out = Vec::new();
        let mut missing = Vec::new();
        for r in &spec().rules {
            match rule_test(&r.id) {
                Some(t) => out.push(Rule { id: r.id.clone(), family: r.family.clone(), title: r.title.clone(), test: t }),
                None => missing.push(r.id.clone()),
            }
        }
        if !missing.is_empty() {
            panic!("xdefend: rules.json names rules this version does not implement: {}", missing.join(", "));
        }
        out
    })
}

fn is_word_byte(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// sqliTautology through its RE2 route: the re2Portable form anchored at EVERY ' of the text; a hit when group 1 ==
/// group 3, group 5 equals group 2 ignoring ASCII case, and the character after group 5 is not a word character.
pub(crate) fn sqli_tautology(s: &str) -> bool {
    let re = &pat().sqli_tautology;
    let b = s.as_bytes();
    for (i, _) in s.match_indices('\'') {
        if let Some(m) = re.captures(&s[i..]) {
            let g = |k: usize| m.get(k).map(|x| x.as_str()).unwrap_or("");
            let end = i + m.get(5).map(|x| x.end()).unwrap_or(0);
            let (g2, g5) = (g(2), g(5));
            if g(1) == g(3) && g2.is_ascii() && g5.is_ascii() && g5.eq_ignore_ascii_case(g2) && (end >= b.len() || !is_word_byte(b[end])) {
                return true;
            }
        }
    }
    false
}

// ---- the SSRF rule ---------------------------------------------------------------------------------------------

const MARK: &str = "\u{FFFF}";
const QUOTE: &str = "\u{FFFE}";

fn hex16(h: &str) -> u32 {
    u32::from_str_radix(h, 16).unwrap_or(0)
}

/// Every JSON escape of a body text undone in one pass (rules.js JSON_ESC): \" becomes QUOTE, an escape that cannot
/// be undone becomes MARK; a \uD8xx\uDCxx pair becomes its character, a lone surrogate U+FFFD.
fn undo_escapes(body: &str) -> String {
    struct M {
        s: usize,
        e: usize,
        hex: Option<(usize, usize)>,
        simple: Option<usize>,
    }
    let ms: Vec<M> = pat()
        .json_escape
        .captures_iter(body)
        .filter_map(|c| {
            let m0 = c.get(0)?;
            Some(M { s: m0.start(), e: m0.end(), hex: c.get(1).map(|x| (x.start(), x.end())), simple: c.get(2).map(|x| x.start()) })
        })
        .collect();
    if ms.is_empty() {
        return body.to_string();
    }
    let mut b = String::with_capacity(body.len());
    let mut last = 0;
    let mut k = 0;
    while k < ms.len() {
        let m = &ms[k];
        b.push_str(&body[last..m.s]);
        last = m.e;
        if let Some((hs, he)) = m.hex {
            let v = hex16(&body[hs..he]);
            if (0xD800..0xDC00).contains(&v) && k + 1 < ms.len() && ms[k + 1].s == m.e {
                if let Some((ls, le)) = ms[k + 1].hex {
                    let lo = hex16(&body[ls..le]);
                    if (0xDC00..0xE000).contains(&lo) {
                        b.push(char::from_u32(0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00)).unwrap_or('\u{FFFD}'));
                        k += 1;
                        last = ms[k].e;
                        k += 1;
                        continue;
                    }
                }
            }
            if v == 0x22 {
                b.push_str(QUOTE);
            } else {
                b.push(char::from_u32(v).unwrap_or('\u{FFFD}'));
            }
        } else if let Some(p) = m.simple {
            match body.as_bytes()[p] {
                b'"' => b.push_str(QUOTE),
                b'\\' => b.push('\\'),
                b'/' => b.push('/'),
                b'b' => b.push('\u{8}'),
                b'f' => b.push('\u{c}'),
                b'n' => b.push('\n'),
                b'r' => b.push('\r'),
                b't' => b.push('\t'),
                _ => {}
            }
        } else {
            b.push_str(MARK);
        }
        k += 1;
    }
    b.push_str(&body[last..]);
    b
}

fn ssrf_units(c: &Ctx) -> Vec<String> {
    let mut units = vec![c.path.clone()];
    for p in &c.params {
        units.push(p.k.clone());
        if let Some(v) = &p.v {
            units.push(v.clone());
        }
    }
    if let Some(o) = &c.body_obj {
        walk_strings(o, &mut units);
        return units;
    }
    if c.body.is_empty() {
        return units;
    }
    if let Some(doc) = json_parse(&c.body) {
        walk_strings(&doc, &mut units);
        return units;
    }
    let t = undo_escapes(&c.body);
    for raw in t.split('"') {
        let piece = if raw.contains(QUOTE) { raw.replace(QUOTE, "\"") } else { raw.to_string() };
        units.push(piece.clone());
        if piece.contains('%') {
            units.push(lenient_decode(&piece));
        }
        if piece.contains('&') {
            for part in piece.split('&') {
                units.push(part.to_string());
                if part.contains('%') {
                    units.push(lenient_decode(part));
                }
            }
        }
    }
    units
}

fn mark_in_url(u: &str) -> bool {
    pat().ws_run.split(u).any(|run| match run.rfind(MARK) {
        Some(m) if m > 0 => pat().url_start.is_match(&run[..m]),
        _ => false,
    })
}

fn drop_crlf_tab(s: &str) -> String {
    s.chars().filter(|&c| !matches!(c, '\t' | '\n' | '\r')).collect()
}

fn ssrf_hit(c: &Ctx) -> bool {
    let p = pat();
    let sp = spec();
    let mut parses = 0usize;
    for raw in ssrf_units(c) {
        if bare_hit(&raw) {
            return true;
        }
        if js_len(&raw) < 3 || !raw.contains([':', '/', '\\']) {
            continue;
        }
        let u = drop_crlf_tab(&raw);
        if u.contains(MARK) && mark_in_url(&u) {
            return true;
        }
        let ub = u.as_bytes();
        for m in p.url_start.find_iter(&u) {
            let from = m.end();
            let mut to = u.len();
            let lastc = ub[m.end() - 1];
            if lastc == b'/' || lastc == b'\\' {
                if let Some(e) = p.authority_end.find(&u[from..]) {
                    to = from + e.start();
                }
            } else {
                if let Some(e) = p.slashless_end.find(&u[from..]) {
                    to = from + e.start();
                }
                if js_len(&u[from..to]) > sp.slashless_max {
                    return true;
                }
            }
            let authority = strip_host_ignored(&u[from..to]);
            let host = match authority.rfind('@') {
                Some(at) => &authority[at + 1..],
                None => &authority[..],
            };
            if !p.host_parse_hint.is_match(host) && !p.non_ascii.is_match(host) {
                continue;
            }
            parses += 1;
            if parses > sp.url_parse_max {
                return true;
            }
            match whatwg_authority_host(&authority) {
                None => {
                    if !host.starts_with('[') {
                        let mut hh = host;
                        if let Some(loc) = p.port_tail.find(hh) {
                            hh = &hh[..loc.start()];
                        }
                        if embedded_hit(&hh.to_lowercase()) {
                            return true;
                        }
                    }
                }
                Some(h) => {
                    let h = h.to_lowercase();
                    let h = h.strip_suffix('.').unwrap_or(&h);
                    if host_hit(h) || embedded_hit(h) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

// ---- the secret-file, traversal and XSS rules -----------------------------------------------------------------------

fn secret_path(p: &str) -> bool {
    let mut vs = vec![p.to_string()];
    let twice = lenient_decode(p);
    if twice != p {
        vs.push(twice);
    }
    let ok = &spec().dot_segment_ok;
    for v in &vs {
        for seg in split_any(v, "/\\") {
            if seg.starts_with('.') && !ok.iter().any(|x| *x == seg.to_lowercase()) {
                return true;
            }
            if pat().key_file.is_match(seg) {
                return true;
            }
        }
    }
    false
}

fn travel_view(v: &str) -> String {
    let d = lenient_decode(v).replace('\\', "/");
    let segs: Vec<&str> = d.split('/').collect();
    let out: Vec<&str> = segs.iter().enumerate().filter(|(i, x)| (!x.is_empty() && **x != ".") || *i == 0).map(|(_, x)| *x).collect();
    out.join("/")
}

fn is_alpha_at(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(|c| c.is_ascii_alphabetic())
}

fn is_tag_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0C | b'\r')
}

fn handler_at(s: &str, i: usize) -> bool {
    s.get(i..).is_some_and(|t| pat().handler.is_match(t))
}

/// The one-pass tag tokenizer of rules.js (HTML spec tag states).
fn has_event_handler(s: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum St {
        Text,
        TagName,
        BeforeName,
        Name,
        AfterName,
        BeforeValue,
        Dq,
        Sq,
        Unquoted,
        AfterQuoted,
        SelfClosing,
    }
    let b = s.as_bytes();
    let (mut st, mut i, n) = (St::Text, 0usize, b.len());
    while i < n {
        let ch = b[i];
        match st {
            St::Text => {
                if ch == b'<' && is_alpha_at(b, i + 1) {
                    st = St::TagName;
                    i += 2;
                    continue;
                }
            }
            St::TagName => {
                if is_tag_space(ch) {
                    st = St::BeforeName;
                } else if ch == b'/' {
                    st = St::SelfClosing;
                } else if ch == b'>' {
                    st = St::Text;
                }
            }
            St::BeforeName => {
                if is_tag_space(ch) {
                } else if ch == b'/' || ch == b'>' {
                    st = St::AfterName;
                    continue;
                } else {
                    if handler_at(s, i) {
                        return true;
                    }
                    st = St::Name;
                }
            }
            St::Name => {
                if is_tag_space(ch) || ch == b'/' || ch == b'>' {
                    st = St::AfterName;
                    continue;
                }
                if ch == b'=' {
                    st = St::BeforeValue;
                }
            }
            St::AfterName => {
                if is_tag_space(ch) {
                } else if ch == b'/' {
                    st = St::SelfClosing;
                } else if ch == b'=' {
                    st = St::BeforeValue;
                } else if ch == b'>' {
                    st = St::Text;
                } else {
                    if handler_at(s, i) {
                        return true;
                    }
                    st = St::Name;
                }
            }
            St::BeforeValue => {
                if !is_tag_space(ch) {
                    st = match ch {
                        b'"' => St::Dq,
                        b'\'' => St::Sq,
                        b'>' => St::Text,
                        _ => St::Unquoted,
                    };
                }
            }
            St::Dq => {
                if ch == b'"' {
                    st = St::AfterQuoted;
                }
            }
            St::Sq => {
                if ch == b'\'' {
                    st = St::AfterQuoted;
                }
            }
            St::Unquoted => {
                if is_tag_space(ch) {
                    st = St::BeforeName;
                } else if ch == b'>' {
                    st = St::Text;
                }
            }
            St::AfterQuoted => {
                if is_tag_space(ch) {
                    st = St::BeforeName;
                } else if ch == b'/' {
                    st = St::SelfClosing;
                } else if ch == b'>' {
                    st = St::Text;
                } else {
                    st = St::BeforeName;
                    continue;
                }
            }
            St::SelfClosing => {
                if ch == b'>' {
                    st = St::Text;
                } else {
                    st = St::BeforeName;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

fn find_byte(b: &[u8], from: usize, c: u8) -> Option<usize> {
    b.get(from..)?.iter().position(|&x| x == c).map(|p| p + from)
}

fn handler_backstop(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = match find_byte(b, 0, b'<') {
        Some(i) => i,
        None => return false,
    };
    loop {
        if !is_alpha_at(b, i + 1) {
            match find_byte(b, i + 1, b'<') {
                Some(j) => {
                    i = j;
                    continue;
                }
                None => return false,
            }
        }
        let end = find_byte(b, i, b'>');
        let piece = match end {
            Some(e) => &s[i..e],
            None => &s[i..],
        };
        if pat().backstop.is_match(piece) {
            return true;
        }
        let e = match end {
            Some(e) => e,
            None => return false,
        };
        match find_byte(b, e + 1, b'<') {
            Some(j) => i = j,
            None => return false,
        }
    }
}

fn xss_unit(s: &str) -> bool {
    s.contains('<') && (has_event_handler(s) || handler_backstop(s))
}

fn is_jwt_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'/' | b'=' | b'-')
}

fn jwt_alg_none(c: &Ctx) -> bool {
    let a = c.header("authorization");
    let m = match pat().bearer_prefix.find(a) {
        Some(m) if m.start() == 0 => m,
        _ => return false,
    };
    let ab = a.as_bytes();
    let start = m.end();
    let max = spec().jwt_header_max;
    let mut end = start;
    while end < ab.len() && end - start <= max && is_jwt_char(ab[end]) {
        end += 1;
    }
    let seg = &a[start..end];
    if js_len(&a[..start]) as i64 - 6 + seg.len() as i64 > max as i64 {
        return true;
    }
    let m1 = seg.replace('=', "");
    if m1.len() < 2 || end >= ab.len() || ab[end] != b'.' {
        return false;
    }
    let pad = &"==="[(m1.len() + 3) % 4..];
    let b64 = format!("{}{}", m1.replace('-', "+").replace('_', "/"), pad);
    let text = match atob(&b64) {
        Some(t) => t,
        None => return false,
    };
    if pat().jwt_alg_none.is_match(&text) {
        return true;
    }
    match json_parse(&text) {
        Some(h @ JsValue::Obj(_)) => h.get("alg").and_then(|x| x.as_str()).is_some_and(|s| s.to_lowercase() == "none"),
        _ => false,
    }
}

// ---- the request context ------------------------------------------------------------------------------------------

pub(crate) struct Param {
    pub k: String,
    pub v: Option<String>,
}

pub(crate) struct Ctx<'a> {
    pub path: String,
    pub query: String,
    pub params: Vec<Param>,
    pub parts: Vec<String>,
    pub malformed: bool,
    pub headers: &'a [(String, String)],
    pub body: String,
    pub body_obj: Option<JsValue>,
}

impl<'a> Ctx<'a> {
    fn pq(&self) -> String {
        format!("{} {}", self.path, self.query)
    }
    pub(crate) fn header(&self, name: &str) -> &str {
        header_of(self.headers, name)
    }
}

/// headers[name] (names in lower case): the first value; "" when missing.
pub(crate) fn header_of<'h>(h: &'h [(String, String)], name: &str) -> &'h str {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn parsed_body(v: JsValue, max_body: usize) -> (String, Option<JsValue>) {
    match v {
        JsValue::Obj(_) | JsValue::Arr(_) => (js_slice(&json_stringify(&v), max_body), Some(v)),
        JsValue::Str(ref s) => (js_slice(s, max_body), None),
        _ => (String::new(), None),
    }
}

/// Info.body as the body text and, for a parsed object or array, the value the SSRF rule walks.
fn normalize_body(b: &Body, max_body: usize) -> (String, Option<JsValue>) {
    match b {
        Body::None | Body::Views(_) => (String::new(), None),
        Body::Text(s) => (js_slice(s, max_body), None),
        Body::Bytes(x) => (js_slice(&utf8_text(x), max_body), None),
        Body::Json(t) => match json_parse(t) {
            Some(v) => parsed_body(v, max_body),
            None => (js_slice(t, max_body), None),
        },
        Body::Value(v) if too_deep(v) => (String::new(), None), // JSON.stringify throws: no body text (JS)
        Body::Value(v) => parsed_body(v.clone(), max_body),
    }
}

/// A parsed value deeper than JSON.parse reads (10,000): JSON.stringify would throw in JS, so it is not read as text.
pub(crate) fn too_deep(v: &JsValue) -> bool {
    let mut stack = vec![(v, 1usize)];
    while let Some((x, d)) = stack.pop() {
        if d > 10_000 {
            return true;
        }
        match x {
            JsValue::Arr(a) => stack.extend(a.iter().map(|y| (y, d + 1))),
            JsValue::Obj(o) => stack.extend(o.iter().map(|(_, y)| (y, d + 1))),
            _ => {}
        }
    }
    false
}

/// rules.js requestContext truncated: the body handed to decide was cut at max_body, or could not be read as text at
/// all (a value too deep to stringify).
pub(crate) fn body_truncated(b: &Body, max_body: usize) -> bool {
    let max = clamp_max_body(max_body);
    let full = |v: &JsValue| match v {
        JsValue::Obj(_) | JsValue::Arr(_) => js_len(&json_stringify(v)) > max,
        JsValue::Str(s) => js_len(s) > max,
        _ => false,
    };
    match b {
        Body::None | Body::Views(_) => false,
        Body::Text(s) => js_len(s) > max,
        Body::Bytes(x) => js_len(&utf8_text(x)) > max,
        Body::Json(t) => match json_parse(t) {
            Some(v) => full(&v),
            None => js_len(t) > max,
        },
        Body::Value(v) => too_deep(v) || full(v),
    }
}

pub(crate) fn clamp_max_body(mb: usize) -> usize {
    let s = spec();
    let mb = if mb == 0 { s.max_body_default } else { mb };
    mb.min(s.max_body_cap)
}

fn dec_param(x: &str) -> String {
    lenient_decode(&x.replace('+', " "))
}

pub(crate) fn is_absolute_target(s: &str) -> bool {
    has_prefix_fold(s, "http://") || has_prefix_fold(s, "https://")
}

/// pathname + search of an absolute-form target; where the WHATWG parser rejects the host, the text after the
/// authority (what the server routes by), never "/".
pub(crate) fn absolute_path_search(raw: &str) -> String {
    if let Some(p) = whatwg_path_search(raw) {
        return p;
    }
    let rest = match raw.find("://") {
        Some(i) => &raw[i + 3..],
        None => raw,
    };
    let rest = rest.trim_start_matches('/');
    match rest.find(['/', '?', '#', '\\']) {
        None => "/".into(),
        Some(i) if matches!(rest.as_bytes()[i], b'?' | b'#') => format!("/{}", &rest[i..]),
        Some(i) => rest[i..].to_string(),
    }
}

pub(crate) fn path_only(url: &str) -> String {
    let s = if url.is_empty() { "/" } else { url };
    let p = if is_absolute_target(s) {
        let p = absolute_path_search(s);
        match p.find(['?', '#']) {
            Some(i) => p[..i].to_string(),
            None => p,
        }
    } else {
        match s.find(['?', '#']) {
            Some(i) => s[..i].to_string(),
            None => s.to_string(),
        }
    };
    if p.is_empty() {
        "/".into()
    } else {
        p
    }
}

/// The context the rules read (rules.js requestContext). Never panics on odd input.
pub(crate) fn new_ctx<'a>(info: &'a Info, inspect_body: bool, max_body: usize) -> Ctx<'a> {
    let max_body = clamp_max_body(max_body);
    let sp = spec();
    let mut raw = if info.url.is_empty() { "/".to_string() } else { info.url.clone() };
    if is_absolute_target(&raw) {
        raw = absolute_path_search(&raw);
    }
    if let Some(h) = raw.find('#') {
        raw.truncate(h);
    }
    let (raw_path, raw_query) = match raw.find('?') {
        Some(q) => (raw[..q].to_string(), raw[q + 1..].to_string()),
        None => (raw.clone(), String::new()),
    };
    let raw_path = js_slice(&raw_path, sp.path_max);
    let raw_query = js_slice(&raw_query, sp.query_max);
    let (body, body_obj) = if inspect_body { normalize_body(&info.body, max_body) } else { (String::new(), None) };
    let mut c = Ctx { path: String::new(), query: String::new(), params: Vec::new(), parts: Vec::new(), malformed: false, headers: &info.headers, body, body_obj };
    let mut q: Vec<String> = Vec::new();
    if !raw_query.is_empty() {
        for p in raw_query.split('&') {
            match p.find('=') {
                Some(i) => {
                    let (k, v) = (dec_param(&p[..i]), dec_param(&p[i + 1..]));
                    q.push(format!("{}={}", k, v));
                    c.parts.push(dec_param(p));
                    c.params.push(Param { k, v: Some(v) });
                }
                None => {
                    let k = dec_param(p);
                    q.push(k.clone());
                    c.params.push(Param { k, v: None });
                }
            }
        }
    }
    c.path = lenient_decode(&raw_path);
    if c.path.is_empty() {
        c.path = "/".into();
    }
    c.query = q.join("&");
    c.malformed = pat().overlong.is_match(&raw_path) || pat().overlong.is_match(&raw_query);
    c
}

/// A body view as the rules read it, never cut at max_body (a view is already bounded by max_read).
pub(crate) fn set_view(c: &mut Ctx, v: &View) {
    match v {
        View::Text(s) => {
            c.body = s.clone();
            c.body_obj = None;
        }
        View::Doc(d) => {
            c.body = json_stringify(d);
            c.body_obj = Some(d.clone());
        }
    }
}

pub(crate) fn match_rules(c: &Ctx, rules: &[&'static Rule]) -> Option<&'static Rule> {
    rules.iter().copied().find(|r| (r.test)(c))
}
