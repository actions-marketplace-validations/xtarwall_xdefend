//! JSON values in JS order: JSON.parse (JS key order, a repeated key keeps its first place and its last value, a lone
//! surrogate escape as U+FFFD, numbers as f64 with overflow to Infinity, no depth limit below 10,000) and
//! JSON.stringify with JS number output. Iterative: a deep document never grows the stack.

use std::collections::HashMap;

/// A parsed JSON value. An object keeps JS property order: keys that are array indexes first (ascending), then the
/// other keys in the order they were first written.
#[derive(Debug, PartialEq)]
pub enum JsValue {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsValue>),
    Obj(Vec<(String, JsValue)>),
}

/// Dropped without recursion: a 10,000-deep document from a request body must never overflow the thread's stack (a
/// stack overflow aborts the whole process, which no catch_unwind can stop).
impl Drop for JsValue {
    fn drop(&mut self) {
        let mut stack: Vec<JsValue> = match self {
            JsValue::Arr(a) if a.iter().any(JsValue::is_container) => std::mem::take(a),
            JsValue::Obj(o) if o.iter().any(|(_, v)| v.is_container()) => std::mem::take(o).into_iter().map(|(_, v)| v).collect(),
            _ => return,
        };
        while let Some(mut v) = stack.pop() {
            match &mut v {
                JsValue::Arr(a) => stack.append(a),
                JsValue::Obj(o) => stack.extend(std::mem::take(o).into_iter().map(|(_, v)| v)),
                _ => {}
            }
            // v is a leaf or an emptied container here: its own drop returns at once
        }
    }
}

/// Cloned without recursion (see Drop).
impl Clone for JsValue {
    fn clone(&self) -> JsValue {
        enum Frame<'a> {
            Arr(std::slice::Iter<'a, JsValue>, Vec<JsValue>),
            Obj(std::slice::Iter<'a, (String, JsValue)>, Vec<(String, JsValue)>, String),
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut cur: &JsValue = self;
        loop {
            let mut done: Option<JsValue> = match cur {
                JsValue::Null => Some(JsValue::Null),
                JsValue::Bool(b) => Some(JsValue::Bool(*b)),
                JsValue::Num(n) => Some(JsValue::Num(*n)),
                JsValue::Str(s) => Some(JsValue::Str(s.clone())),
                JsValue::Arr(a) => {
                    stack.push(Frame::Arr(a.iter(), Vec::with_capacity(a.len())));
                    None
                }
                JsValue::Obj(o) => {
                    stack.push(Frame::Obj(o.iter(), Vec::with_capacity(o.len()), String::new()));
                    None
                }
            };
            loop {
                let top = match stack.last_mut() {
                    Some(t) => t,
                    None => return done.unwrap_or(JsValue::Null),
                };
                if let Some(v) = done.take() {
                    match &mut *top {
                        Frame::Arr(_, out) => out.push(v),
                        Frame::Obj(_, out, k) => out.push((std::mem::take(k), v)),
                    }
                }
                let next = match &mut *top {
                    Frame::Arr(it, _) => it.next(),
                    Frame::Obj(it, _, k) => it.next().map(|(kk, v)| {
                        *k = kk.clone();
                        v
                    }),
                };
                if let Some(n) = next {
                    cur = n;
                    break;
                }
                done = Some(match stack.pop() {
                    Some(Frame::Arr(_, out)) => JsValue::Arr(out),
                    Some(Frame::Obj(_, out, _)) => JsValue::Obj(out),
                    None => JsValue::Null,
                });
            }
        }
    }
}

impl JsValue {
    /// obj[k]. A parsed object holds each key once: the parser keeps the LAST duplicate (as JSON.parse does).
    pub fn get(&self, k: &str) -> Option<&JsValue> {
        match self {
            JsValue::Obj(p) => p.iter().find(|(key, _)| key == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsValue::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsValue::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&Vec<JsValue>> {
        match self {
            JsValue::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&Vec<(String, JsValue)>> {
        match self {
            JsValue::Obj(o) => Some(o),
            _ => None,
        }
    }
    pub fn is_container(&self) -> bool {
        matches!(self, JsValue::Arr(_) | JsValue::Obj(_))
    }
}

fn is_array_index(k: &str) -> bool {
    if k.is_empty() || k.len() > 10 {
        return false;
    }
    if k == "0" {
        return true;
    }
    let b = k.as_bytes();
    if !(b'1'..=b'9').contains(&b[0]) || !b.iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    k.parse::<u64>().map(|n| n < 4_294_967_295).unwrap_or(false)
}

/// An object under construction (JSON.parse's rules, plus `add` for repeated form keys).
#[derive(Default)]
pub(crate) struct ObjBuilder {
    idx: HashMap<String, usize>,
    props: Vec<(String, JsValue)>,
}

impl ObjBuilder {
    pub(crate) fn has(&self, k: &str) -> bool {
        self.idx.contains_key(k)
    }
    pub(crate) fn set(&mut self, k: String, v: JsValue) {
        if let Some(&i) = self.idx.get(&k) {
            self.props[i].1 = v;
            return;
        }
        self.idx.insert(k.clone(), self.props.len());
        self.props.push((k, v));
    }
    /// add sets k, turning a repeated key into an array of its values (express.urlencoded()).
    pub(crate) fn add(&mut self, k: String, v: JsValue) {
        if let Some(&i) = self.idx.get(&k) {
            let mut old = std::mem::replace(&mut self.props[i].1, JsValue::Null);
            if let JsValue::Arr(a) = &mut old {
                a.push(v);
                self.props[i].1 = old;
            } else {
                self.props[i].1 = JsValue::Arr(vec![old, v]);
            }
            return;
        }
        self.set(k, v);
    }
    pub(crate) fn done(self) -> JsValue {
        let (mut ix, rest): (Vec<_>, Vec<_>) = self.props.into_iter().partition(|(k, _)| is_array_index(k));
        if ix.is_empty() {
            return JsValue::Obj(rest);
        }
        ix.sort_by_key(|(k, _)| k.parse::<u64>().unwrap_or(0));
        ix.extend(rest);
        JsValue::Obj(ix)
    }
}

const MAX_DEPTH: usize = 10_000;

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn hex4(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i + 4)?;
    let mut v = 0u32;
    for &c in s {
        v = v << 4 | (c as char).to_digit(16)?;
    }
    Some(v)
}

/// A JSON string starting at b[i] == '"': its value and the index after the closing quote.
fn parse_string(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let c = *b.get(i)?;
        match c {
            b'"' => {
                let s = String::from_utf8(out).ok()?;
                return Some((s, i + 1));
            }
            b'\\' => {
                let e = *b.get(i + 1)?;
                i += 2;
                let ch: u32 = match e {
                    b'"' => 0x22,
                    b'\\' => 0x5C,
                    b'/' => 0x2F,
                    b'b' => 0x08,
                    b'f' => 0x0C,
                    b'n' => 0x0A,
                    b'r' => 0x0D,
                    b't' => 0x09,
                    b'u' => {
                        let v = hex4(b, i)?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&v) && b.get(i) == Some(&b'\\') && b.get(i + 1) == Some(&b'u') {
                            if let Some(lo) = hex4(b, i + 2) {
                                if (0xDC00..0xE000).contains(&lo) {
                                    i += 6;
                                    0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    0xFFFD
                                }
                            } else {
                                0xFFFD
                            }
                        } else if (0xD800..0xE000).contains(&v) {
                            0xFFFD
                        } else {
                            v
                        }
                    }
                    _ => return None,
                };
                let ch = char::from_u32(ch).unwrap_or('\u{FFFD}');
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            0x00..=0x1F => return None,
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
}

fn parse_number(b: &[u8], start: usize) -> Option<(f64, usize)> {
    let mut i = start;
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(c) if c.is_ascii_digit() => {
            while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
            }
        }
        _ => return None,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
    }
    if matches!(b.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        if !b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        while b.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
    }
    let s = std::str::from_utf8(&b[start..i]).ok()?;
    s.parse::<f64>().ok().map(|v| (v, i))
}

enum Frame {
    Arr(Vec<JsValue>),
    Obj(ObjBuilder, String),
}

/// One JSON value starting at b[i] (after optional whitespace): the value and the index after it.
fn parse_value(b: &[u8], mut i: usize) -> Option<(JsValue, usize)> {
    let mut stack: Vec<Frame> = Vec::new();
    loop {
        i = skip_ws(b, i);
        let mut val = match *b.get(i)? {
            b'{' => {
                i = skip_ws(b, i + 1);
                if b.get(i) == Some(&b'}') {
                    i += 1;
                    JsValue::Obj(Vec::new())
                } else {
                    let (k, ni) = parse_string(b, i)?;
                    i = skip_ws(b, ni);
                    if b.get(i) != Some(&b':') {
                        return None;
                    }
                    i += 1;
                    stack.push(Frame::Obj(ObjBuilder::default(), k));
                    if stack.len() > MAX_DEPTH {
                        return None;
                    }
                    continue;
                }
            }
            b'[' => {
                i = skip_ws(b, i + 1);
                if b.get(i) == Some(&b']') {
                    i += 1;
                    JsValue::Arr(Vec::new())
                } else {
                    stack.push(Frame::Arr(Vec::new()));
                    if stack.len() > MAX_DEPTH {
                        return None;
                    }
                    continue;
                }
            }
            b'"' => {
                let (s, ni) = parse_string(b, i)?;
                i = ni;
                JsValue::Str(s)
            }
            b't' if b[i..].starts_with(b"true") => {
                i += 4;
                JsValue::Bool(true)
            }
            b'f' if b[i..].starts_with(b"false") => {
                i += 5;
                JsValue::Bool(false)
            }
            b'n' if b[i..].starts_with(b"null") => {
                i += 4;
                JsValue::Null
            }
            _ => {
                let (n, ni) = parse_number(b, i)?;
                i = ni;
                JsValue::Num(n)
            }
        };
        // a whole value: hand it to its parents, closing every one that ends here
        loop {
            match stack.last_mut() {
                None => return Some((val, i)),
                Some(Frame::Arr(items)) => {
                    items.push(val);
                    i = skip_ws(b, i);
                    match b.get(i) {
                        Some(b',') => {
                            i += 1;
                            break;
                        }
                        Some(b']') => {
                            i += 1;
                            match stack.pop() {
                                Some(Frame::Arr(items)) => val = JsValue::Arr(items),
                                _ => return None,
                            }
                        }
                        _ => return None,
                    }
                }
                Some(Frame::Obj(o, key)) => {
                    o.set(std::mem::take(key), val);
                    i = skip_ws(b, i);
                    match b.get(i) {
                        Some(b',') => {
                            i = skip_ws(b, i + 1);
                            let (k, ni) = parse_string(b, i)?;
                            i = skip_ws(b, ni);
                            if b.get(i) != Some(&b':') {
                                return None;
                            }
                            i += 1;
                            *key = k;
                            break;
                        }
                        Some(b'}') => {
                            i += 1;
                            match stack.pop() {
                                Some(Frame::Obj(o, _)) => val = o.done(),
                                _ => return None,
                            }
                        }
                        _ => return None,
                    }
                }
            }
        }
    }
}

/// JSON.parse: the value, or None where JSON.parse throws.
pub fn json_parse(s: &str) -> Option<JsValue> {
    let b = s.as_bytes();
    let (v, i) = parse_value(b, 0)?;
    if skip_ws(b, i) != b.len() {
        return None;
    }
    Some(v)
}

/// The first JSON object or array in t when bytes follow it, as Go's json.Decoder reads it; None else.
pub(crate) fn first_value(t: &str) -> Option<JsValue> {
    let b = t.as_bytes();
    let i = skip_ws(b, 0);
    if !matches!(b.get(i), Some(b'{') | Some(b'[')) {
        return None;
    }
    let (v, _) = parse_value(b, i)?;
    if v.is_container() {
        Some(v)
    } else {
        None
    }
}

/// Number.prototype.toString for JSON.stringify (NaN and the infinities are written null).
pub(crate) fn js_number(x: f64) -> String {
    if x.is_nan() || x.is_infinite() {
        return "null".into();
    }
    if x == 0.0 {
        return "0".into();
    }
    let (sign, x) = if x < 0.0 { ("-", -x) } else { ("", x) };
    let e = format!("{:e}", x); // the shortest digits that read back exactly: d.ddde<exp>
    let (mant, exp) = match e.split_once('e') {
        Some((m, ex)) => (m.to_string(), ex.parse::<i64>().unwrap_or(0)),
        None => (e.clone(), 0),
    };
    let mut digits = mant.replacen('.', "", 1);
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = digits.len() as i64;
    let n = exp + 1;
    if k <= n && n <= 21 {
        return format!("{}{}{}", sign, digits, "0".repeat((n - k) as usize));
    }
    if 0 < n && n <= 21 {
        return format!("{}{}.{}", sign, &digits[..n as usize], &digits[n as usize..]);
    }
    if -6 < n && n <= 0 {
        return format!("{}0.{}{}", sign, "0".repeat((-n) as usize), digits);
    }
    let ee = n - 1;
    let es = if ee < 0 { format!("-{}", -ee) } else { format!("+{}", ee) };
    if k == 1 {
        return format!("{}{}e{}", sign, digits, es);
    }
    format!("{}{}.{}e{}", sign, &digits[..1], &digits[1..], es)
}

fn js_quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl JsValue {
    /// The value as JSON text, exactly as JavaScript's JSON.stringify writes it (no spaces, JS number output). Use it to
    /// serialise what `to_ocsf`, `to_ecs` and `to_siem_event` return before your own code ships it.
    pub fn to_json(&self) -> String {
        json_stringify(self)
    }

    /// JSON.parse: the value, or None where JavaScript's JSON.parse throws (JS key order, a repeated key keeps its first
    /// place and its last value, numbers as f64). Iterative: a deep document never grows the stack.
    pub fn parse(text: &str) -> Option<JsValue> {
        json_parse(text)
    }

    /// JSON.stringify (no spaces, JS number output); the same as `to_json`.
    pub fn stringify(&self) -> String {
        json_stringify(self)
    }
}

/// JSON.stringify(v) (no spaces). Iterative.
pub fn json_stringify(v: &JsValue) -> String {
    enum Step<'a> {
        Val(&'a JsValue),
        Lit(&'static str),
        Key(&'a str),
    }
    let mut out = String::new();
    let mut todo = vec![Step::Val(v)];
    while let Some(s) = todo.pop() {
        match s {
            Step::Lit(l) => out.push_str(l),
            Step::Key(k) => {
                js_quote(&mut out, k);
                out.push(':');
            }
            Step::Val(v) => match v {
                JsValue::Null => out.push_str("null"),
                JsValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
                JsValue::Num(n) => out.push_str(&js_number(*n)),
                JsValue::Str(s) => js_quote(&mut out, s),
                JsValue::Arr(a) => {
                    out.push('[');
                    todo.push(Step::Lit("]"));
                    for (i, e) in a.iter().enumerate().rev() {
                        todo.push(Step::Val(e));
                        if i > 0 {
                            todo.push(Step::Lit(","));
                        }
                    }
                }
                JsValue::Obj(o) => {
                    out.push('{');
                    todo.push(Step::Lit("}"));
                    for (i, (k, e)) in o.iter().enumerate().rev() {
                        todo.push(Step::Val(e));
                        todo.push(Step::Key(k));
                        if i > 0 {
                            todo.push(Step::Lit(","));
                        }
                    }
                }
            },
        }
    }
    out
}

/// Every string of a value (keys and values, depth first, as rules.js walks it) appended to units.
pub(crate) fn walk_strings(root: &JsValue, units: &mut Vec<String>) {
    let mut stack = vec![root];
    while let Some(v) = stack.pop() {
        match v {
            JsValue::Str(s) => units.push(s.clone()),
            JsValue::Arr(a) => {
                for x in a.iter().rev() {
                    stack.push(x);
                }
            }
            JsValue::Obj(o) => {
                // Go walks keys in order, pushing each value (popped in reverse after all keys)
                for (k, x) in o {
                    units.push(k.clone());
                    stack.push(x);
                }
            }
            _ => {}
        }
    }
}
