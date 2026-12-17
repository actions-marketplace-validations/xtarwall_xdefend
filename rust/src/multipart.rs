//! multipart/*: one strict streaming scanner, the same as go/multipart.go and python/xdefend/adapters.py (never a
//! framework's parser, which reads some bodies differently). A part is a file only when the guard's reading AND the
//! app framework's own reading (multer for axum, actix-multipart for actix-web) agree on its name and on file vs
//! field; any disagreement makes the body uninspectable (fail closed). The app still gets the original bytes.

use crate::body::{binary_texts, body_views_of, declared_charsets, one_text, qp_decode, res, sniff, Kind, ViewSet, MAX_PARTS, PART_HEADER_MAX, SNIFF_BYTES};
use crate::json::{JsValue, ObjBuilder};
use crate::jsutil::{lenient_decode, py_space, utf8_text};
use crate::spec::compile;
use crate::View;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

/// How the app's framework reads a part's Content-Disposition: (field name, is a file). None when it would refuse it.
pub type PartReader = fn(&[u8]) -> Option<(Option<String>, bool)>;

struct CdRes {
    head: Regex,
    param: Regex,
    rfc2231: Regex,
}

fn cd_res() -> &'static CdRes {
    static R: OnceLock<CdRes> = OnceLock::new();
    R.get_or_init(|| CdRes {
        head: compile(r"(?i)^[ \t]*form-data[ \t]*"),
        param: compile("^;[ \\t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \\t]*=[ \\t]*(?:\"([^\"\\\\]*)\"|([!#$%&'*+.^_`|~0-9A-Za-z-]+))[ \\t]*"),
        rfc2231: compile(r"^(?i:utf-8|us-ascii)'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_`|~-]|%[0-9A-Fa-f]{2})*$"),
    })
}

/// (name, is_file) from a part's Content-Disposition; None when it is not plain form-data every framework reads the
/// same way (a backslash or quote inside a quoted value, a repeated parameter, no name, stray text).
fn disposition(v: &str) -> Option<(String, bool)> {
    let r = cd_res();
    let m = r.head.find(v)?;
    let mut pos = m.end();
    let mut params: HashMap<String, String> = HashMap::new();
    while pos < v.len() {
        let c = r.param.captures(&v[pos..])?;
        let k = c.get(1)?.as_str().to_lowercase();
        if params.contains_key(&k) {
            return None;
        }
        let val = c.get(2).or_else(|| c.get(3)).map(|x| x.as_str()).unwrap_or("");
        params.insert(k, val.to_string());
        pos += c.get(0)?.end();
    }
    let name = params.get("name")?.clone();
    if let Some(f) = params.get("filename*") {
        if !rfc2231_clean(f) {
            return None; // a filename* the readers may decode differently (or not at all): fail closed
        }
    }
    let mut n = 0;
    let mut is_file = true;
    for k in ["filename", "filename*"] {
        if let Some(f) = params.get(k) {
            n += 1;
            is_file = is_file && file_name(f);
        }
    }
    Some((name, n > 0 && is_file))
}

/// The filename* shape matches AND its %XX bytes decode strictly in the declared charset (utf-8 or us-ascii).
fn rfc2231_clean(v: &str) -> bool {
    if !cd_res().rfc2231.is_match(v) {
        return false;
    }
    let parts: Vec<&str> = v.splitn(3, '\'').collect();
    if parts.len() != 3 {
        return false;
    }
    let val = parts[2].as_bytes();
    let mut raw = Vec::with_capacity(val.len());
    let mut k = 0;
    while k < val.len() {
        if val[k] == b'%' && k + 3 <= val.len() {
            let h = std::str::from_utf8(&val[k + 1..k + 3]).unwrap_or("");
            raw.push(u8::from_str_radix(h, 16).unwrap_or(0));
            k += 3;
        } else {
            raw.push(val[k]);
            k += 1;
        }
    }
    if parts[0].eq_ignore_ascii_case("us-ascii") {
        return raw.iter().all(|&c| c < 0x80);
    }
    std::str::from_utf8(&raw).is_ok()
}

fn html_unescape(s: &str) -> String {
    // the entities Django's sanitize_file_name may meet in a name: numeric ones and the common named ones
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let end = tail.find(';').filter(|&e| e <= 12);
        let ent = end.map(|e| &tail[1..e]);
        let rep: Option<String> = ent.and_then(|e| {
            if let Some(h) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
                u32::from_str_radix(h, 16).ok().and_then(char::from_u32).map(String::from)
            } else if let Some(d) = e.strip_prefix('#') {
                d.parse::<u32>().ok().and_then(char::from_u32).map(String::from)
            } else {
                match e {
                    "amp" => Some("&".into()),
                    "lt" => Some("<".into()),
                    "gt" => Some(">".into()),
                    "quot" => Some("\"".into()),
                    "apos" => Some("'".into()),
                    "sol" => Some("/".into()),
                    "bsol" => Some("\\".into()),
                    "period" => Some(".".into()),
                    _ => None,
                }
            }
        });
        match (rep, end) {
            (Some(r), Some(e)) => {
                out.push_str(&r);
                rest = &tail[e + 1..];
            }
            _ => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Whether Django keeps a file name (sanitize_file_name: html-unescaped, the last path piece, printable characters
/// only; "", "." and ".." are not names). A part is a file only when every filename parameter gives one.
fn file_name(v: &str) -> bool {
    let v = match v.find("''") {
        Some(i) => lenient_decode(&v[i + 2..]),
        None => v.to_string(),
    };
    let v = html_unescape(&v).replace('\\', "/");
    let v = match v.rfind('/') {
        Some(i) => v[i + 1..].to_string(),
        None => v,
    };
    let v: String = v.chars().filter(|c| !c.is_control() && !matches!(*c as u32, 0xAD | 0x2028 | 0x2029 | 0xFEFF | 0x200B..=0x200F | 0x2060..=0x2064)).collect();
    let v = v.trim_matches(py_space);
    !v.is_empty() && v != "." && v != ".."
}

struct Part {
    name: String,
    cte: String,
    ct: String,
    file: bool,
    over: bool,
    raw: Vec<u8>,
}

struct Field {
    name: String,
    texts: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum St {
    Start,
    Headers,
    Body,
    Epilogue,
    After,
}

/// Feed the whole body in order, then `result`. Bounded like any body: at most 2 * max bytes of the current part are
/// kept, and at most max bytes IN ALL (text fields and text-looking files) are inspected; past that the body is
/// "too-large". Real binary file parts are neither inspected nor counted (max_upload bounds them).
pub(crate) struct Scan {
    d: Vec<u8>,
    max: usize,
    limit: usize,
    pub seen: usize,
    declared: Vec<String>,
    buf: Vec<u8>,
    state: St,
    bad: bool,
    too_large: bool,
    // a part the guard could not fully inspect (opaque binary); strict_uploads turns this into body.unscanned
    unscanned: bool,
    fields: Vec<Field>,
    docs: ViewSet,
    used: usize,
    nfields: usize,
    nfiles: usize,
    part: Option<Part>,
    reader: Option<PartReader>,
}

pub(crate) enum Start {
    None,
    Bad,
    Scan(Box<Scan>),
}

/// `;boundary=` without its value: whether a boundary parameter is present at all (and how many of them), so a
/// boundary that is present but unparsable is told apart from one that is simply absent.
fn boundary_present() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| compile(r"(?i);[ \t\n\r\f\v]*boundary[ \t\n\r\f\v]*="))
}

/// A scanner for this Content-Type (reached only for a multipart/* type). None when it names no boundary at all (read
/// like any body). Bad when a boundary parameter is present but the guard cannot read it exactly as the app's parser
/// would -- empty, unterminated, longer than the 200-char cap (so the regex would truncate it), trailed by junk a
/// parser would split on, or two of them -- such a body is uninspectable (Rules.md rule 11), never a plain body.
pub(crate) fn start(content_type: &str, max: usize, limit: usize, reader: Option<PartReader>) -> Start {
    let present = boundary_present().find_iter(content_type).count();
    if present == 0 {
        return Start::None; // no boundary parameter at all: read like any body
    }
    let found: Vec<_> = res().boundary.captures_iter(content_type).collect();
    if found.len() != 1 || present != 1 {
        return Start::Bad; // a boundary present but unparsable, or two boundaries: fail closed
    }
    let whole = found[0].get(0).unwrap();
    let tail = content_type[whole.end()..].trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    if !(tail.is_empty() || tail.starts_with(';')) {
        return Start::Bad; // the value ran past the cap or into junk the parsers would read differently
    }
    let b = found[0].get(1).or_else(|| found[0].get(2)).map(|x| x.as_str()).unwrap_or("");
    let mut d = b"--".to_vec();
    for r in b.chars() {
        d.push(if (r as u32) > 0xff { b'?' } else { r as u32 as u8 }); // latin-1, "?" for anything else
    }
    Start::Scan(Box::new(Scan {
        d,
        max,
        limit,
        seen: 0,
        declared: declared_charsets(content_type),
        buf: Vec::new(),
        state: St::Start,
        bad: false,
        too_large: false,
        unscanned: false,
        fields: Vec::new(),
        docs: ViewSet::default(),
        used: 0,
        nfields: 0,
        nfiles: 0,
        part: None,
        reader,
    }))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

impl Scan {
    pub(crate) fn over_limit(&self) -> bool {
        self.seen > self.limit
    }

    /// Whether the bytes scanned so far are already malformed (uninspectable).
    pub(crate) fn is_bad(&self) -> bool {
        self.bad
    }

    /// Whether a part the guard could not fully inspect (opaque binary) was seen; strict_uploads refuses it.
    pub(crate) fn unscanned(&self) -> bool {
        self.unscanned
    }

    pub(crate) fn feed(&mut self, chunk: &[u8], fin: bool) {
        self.seen += chunk.len();
        if self.bad {
            return;
        }
        self.buf.extend_from_slice(chunk);
        self.run(fin);
        if fin && !self.bad && self.state != St::Epilogue && self.state != St::After {
            self.bad = true; // the body ended inside a part (cut headers, no closing delimiter)
        }
    }

    fn run(&mut self, fin: bool) {
        let n = self.d.len();
        while !self.bad {
            match self.state {
                St::Start => {
                    if self.buf.len() < n + 2 {
                        let k = self.buf.len().min(n);
                        if fin || self.d[..k] != self.buf[..k] {
                            self.bad = true;
                        }
                        return;
                    }
                    if !self.buf.starts_with(&self.d) {
                        self.bad = true; // a preamble: some frameworks skip it, others refuse
                        return;
                    }
                    let after = [self.buf[n], self.buf[n + 1]];
                    self.buf.drain(..n + 2);
                    self.next(after);
                }
                St::Headers => {
                    let i = match find(&self.buf, b"\r\n\r\n") {
                        Some(i) => i,
                        None => {
                            if self.buf.len() > PART_HEADER_MAX || fin {
                                self.bad = true;
                            }
                            return;
                        }
                    };
                    let block = self.buf[..i].to_vec();
                    if !self.headers(&block) {
                        self.bad = true;
                        return;
                    }
                    self.buf.drain(..i + 4);
                    self.state = St::Body;
                }
                St::Body => {
                    let i = match find(&self.buf, &self.d) {
                        Some(i) => i,
                        None => {
                            let keep = n + 2;
                            if self.buf.len() > keep {
                                let cut = self.buf.len() - keep;
                                let head: Vec<u8> = self.buf.drain(..cut).collect();
                                self.content(&head);
                            }
                            return;
                        }
                    };
                    if i < 2 || self.buf[i - 2] != b'\r' || self.buf[i - 1] != b'\n' {
                        self.bad = true; // a delimiter after a bare LF / CR or inside a line: frameworks split differently
                        return;
                    }
                    if self.buf.len() < i + n + 2 {
                        if fin {
                            self.bad = true;
                        }
                        return;
                    }
                    let content = self.buf[..i - 2].to_vec();
                    self.content(&content);
                    self.end_part();
                    let after = [self.buf[i + n], self.buf[i + n + 1]];
                    self.buf.drain(..i + n + 2);
                    self.next(after);
                }
                St::Epilogue => {
                    if self.buf.len() < 2 {
                        if fin && !self.buf.is_empty() {
                            self.bad = true;
                        }
                        return;
                    }
                    if self.buf[0] != b'\r' || self.buf[1] != b'\n' {
                        self.bad = true; // bytes after the closing delimiter that are not a plain epilogue
                        return;
                    }
                    self.buf.drain(..2);
                    self.state = St::After;
                }
                St::After => {
                    // a plain epilogue holds no delimiter (Django keeps parsing after the close)
                    if find(&self.buf, &self.d).is_some() {
                        self.bad = true;
                    }
                    if self.buf.len() > n {
                        let cut = self.buf.len() - n;
                        self.buf.drain(..cut);
                    }
                    return;
                }
            }
        }
    }

    fn next(&mut self, after: [u8; 2]) {
        match &after {
            b"\r\n" => self.state = St::Headers,
            b"--" => self.state = St::Epilogue,
            _ => self.bad = true, // transport padding or anything else after a delimiter
        }
    }

    fn headers(&mut self, block: &[u8]) -> bool {
        // a bare CR or LF anywhere but in a CRLF pair
        let crlf_only = {
            let mut ok = true;
            let mut i = 0;
            while i < block.len() {
                if block[i] == b'\r' {
                    if block.get(i + 1) != Some(&b'\n') {
                        ok = false;
                    }
                    i += 2;
                    continue;
                }
                if block[i] == b'\n' {
                    ok = false;
                }
                i += 1;
            }
            ok
        };
        if !crlf_only {
            return false;
        }
        let mut h: HashMap<String, String> = HashMap::new();
        let mut raw_cd: Vec<u8> = Vec::new();
        for line in split_crlf(block) {
            if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
                return false;
            }
            let i = match line.iter().position(|&c| c == b':') {
                Some(i) => i,
                None => return false,
            };
            let k = crate::jsutil::latin1(&line[..i]).to_lowercase();
            if k.is_empty() || k != k.trim_matches(py_space) || h.contains_key(&k) {
                return false;
            }
            let v = trim_bytes(&line[i + 1..]);
            if k == "content-disposition" {
                raw_cd = v.to_vec();
            }
            h.insert(k, utf8_text(v));
        }
        let (name, is_file) = match disposition(h.get("content-disposition").map(|s| s.as_str()).unwrap_or("")) {
            Some(x) => x,
            None => return false,
        };
        if let Some(reader) = self.reader {
            // the app's framework must read the same name and the same file / field decision
            match reader(&raw_cd) {
                Some((Some(n), f)) if n == name && f == is_file => {}
                _ => return false,
            }
        }
        let cte = h.get("content-transfer-encoding").map(|s| s.trim_matches(py_space).to_lowercase()).unwrap_or_default();
        if !matches!(cte.as_str(), "" | "7bit" | "8bit" | "binary" | "base64" | "quoted-printable") {
            return false;
        }
        if is_file {
            self.nfiles += 1;
        } else {
            self.nfields += 1;
        }
        if self.nfields > MAX_PARTS || self.nfiles > MAX_PARTS {
            return false; // the app refuses the body past its limit
        }
        self.part = Some(Part { name, file: is_file, cte, ct: h.get("content-type").cloned().unwrap_or_default(), over: false, raw: Vec::new() });
        true
    }

    fn content(&mut self, b: &[u8]) {
        let max = self.max;
        let p = match self.part.as_mut() {
            Some(p) if !b.is_empty() => p,
            _ => return,
        };
        let room = (2 * max + 8).saturating_sub(p.raw.len());
        if room > 0 {
            let k = b.len().min(room);
            p.raw.extend_from_slice(&b[..k]);
        }
        if b.len() > room {
            p.over = true;
        }
    }

    fn end_part(&mut self) {
        let p = match self.part.take() {
            Some(p) => p,
            None => return,
        };
        let mut variants: Vec<Vec<u8>> = vec![p.raw.clone()];
        match p.cte.as_str() {
            "base64" => {
                let mut v: Vec<u8> = p.raw.iter().copied().filter(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n')).collect();
                if p.over {
                    v.truncate(v.len() / 4 * 4);
                }
                match base64_std(&v) {
                    Some(dec) => variants = vec![dec, p.raw.clone()],
                    None => {
                        self.bad = true;
                        return;
                    }
                }
            }
            "quoted-printable" => variants = vec![qp_decode(&p.raw), p.raw.clone()],
            _ => {}
        }
        if p.file && !res().text_ct.is_match(p.ct.trim_matches(py_space)) {
            let head = &variants[0][..variants[0].len().min(SNIFF_BYTES)];
            if sniff(head).is_empty() {
                // Binary to the sniff, yet axum's Multipart and actix's MultipartForm read parts by NAME (field.text()
                // decodes any bytes lossily, so even non-UTF-8 is read as text). A part that fits the remaining body
                // budget is inspected as a field of its name; a larger one is a real binary upload, left as before
                // (never inspected, never size-limited). Either way it is an opaque binary part strict_uploads refuses.
                self.unscanned = true; // a scanning blind spot (strict uploads can refuse it)
                let mut texts: Vec<String> = Vec::new();
                for v in &variants {
                    let room = self.max.saturating_sub(self.used);
                    if v.len() > room {
                        continue;
                    }
                    self.used += v.len();
                    for t in binary_texts(v, &p.ct, self.max) {
                        if !texts.contains(&t) {
                            texts.push(t);
                        }
                    }
                }
                if !texts.is_empty() {
                    self.fields.push(Field { name: p.name, texts });
                }
                return;
            }
        }
        if p.over {
            self.too_large = true;
        }
        let mut texts: Vec<String> = Vec::new();
        let mut text_set = ViewSet::default();
        for v in variants {
            // one budget for the whole body: every byte kept for a view (a decoded part AND its raw form) counts
            let room = self.max.saturating_sub(self.used);
            if v.len() > room {
                self.too_large = true;
            }
            if room == 0 {
                break;
            }
            let whole = !p.over && v.len() <= room;
            let v = &v[..v.len().min(room)];
            self.used += v.len();
            if p.file {
                let views = match body_views_of(Kind::Any, v, whole, &p.ct) {
                    Some(x) => x,
                    None => {
                        self.bad = true;
                        return;
                    }
                };
                for x in views {
                    match x {
                        View::Text(t) => text_set.add_text(t),
                        View::Doc(d) => self.docs.add_doc(d),
                    }
                }
                continue;
            }
            let mut labels = vec!["utf-8".to_string()];
            labels.extend(self.declared.iter().cloned());
            labels.extend(declared_charsets(&p.ct));
            match one_text(v, &labels, whole) {
                Some(t) => texts.push(t),
                None => {
                    self.bad = true;
                    return;
                }
            }
        }
        for v in text_set.list {
            if let View::Text(t) = v {
                texts.push(t);
            }
        }
        if !texts.is_empty() {
            self.fields.push(Field { name: p.name, texts });
        }
    }

    /// The views (every value by name, the first and the last value of each name, the parsed JSON files), bad (=
    /// uninspectable) and whether the body was past the budget.
    pub(crate) fn result(&mut self) -> (Vec<View>, bool, bool) {
        if self.bad {
            return (Vec::new(), true, false);
        }
        let mut vs = ViewSet::default();
        if !self.fields.is_empty() {
            let mut all = ObjBuilder::default();
            let mut most = 0;
            for f in &self.fields {
                for t in &f.texts {
                    all.add(f.name.clone(), JsValue::Str(t.clone()));
                }
                most = most.max(f.texts.len());
            }
            vs.add_doc(all.done());
            for vi in 0..most {
                let (mut first, mut last) = (ObjBuilder::default(), ObjBuilder::default());
                for f in &self.fields {
                    let t = f.texts.get(vi).unwrap_or(&f.texts[0]).clone();
                    if !first.has(&f.name) {
                        first.set(f.name.clone(), JsValue::Str(t.clone()));
                    }
                    last.set(f.name.clone(), JsValue::Str(t));
                }
                vs.add_doc(first.done());
                vs.add_doc(last.done());
            }
        }
        let docs: Vec<JsValue> = std::mem::take(&mut self.docs.list).into_iter().filter_map(|v| if let View::Doc(d) = v { Some(d) } else { None }).collect();
        if !docs.is_empty() {
            vs.add_doc(JsValue::Arr(docs)); // every parsed JSON file in one view
        }
        (vs.list, false, self.too_large)
    }
}

fn split_crlf(b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'\r' && b[i + 1] == b'\n' {
            out.push(&b[start..i]);
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    out.push(&b[start..]);
    out
}

fn trim_bytes(b: &[u8]) -> &[u8] {
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let s = b.iter().position(|c| !ws(c)).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !ws(c)).map(|p| p + 1).unwrap_or(s);
    &b[s..e.max(s)]
}

/// Standard base64 with padding, strict (Go's base64.StdEncoding.DecodeString).
fn base64_std(v: &[u8]) -> Option<Vec<u8>> {
    if v.len() % 4 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let mut out = Vec::with_capacity(v.len() / 4 * 3);
    let chunks = v.len() / 4;
    for (ci, c) in v.chunks(4).enumerate() {
        let last = ci + 1 == chunks;
        let pad = c.iter().rev().take_while(|&&x| x == b'=').count();
        if pad > 2 || (pad > 0 && !last) || c[..4 - pad].contains(&b'=') {
            return None;
        }
        let mut n = 0u32;
        for (k, &x) in c.iter().enumerate() {
            n <<= 6;
            if k < 4 - pad {
                n |= val(x)?;
            }
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        // strict: the unused bits of the last character must be zero
        if pad == 1 && n & 0xFF != 0 || pad == 2 && n & 0xFFFF != 0 {
            return None;
        }
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

// ---- the copy of a multipart body the app is replayed from --------------------------------------------------------

const SPOOL_MEM: usize = 1 << 20; // in memory up to 1 MiB, then in a temporary file (removed once the body is closed)
/// Every spool in the process together (memory and disk): past it, a multipart body is read no further and is
/// "too-large", as at max_upload (N concurrent uploads never take N x max_upload of disk without bound).
const SPOOL_BUDGET: usize = 1 << 30;
static SPOOLED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The spooled copy of a multipart body.
pub struct Spool {
    mem: Vec<u8>,
    file: Option<(std::fs::File, std::path::PathBuf)>,
    file_len: u64,
    read_pos: u64,
    no_file: bool,
    held: usize,
}

impl Spool {
    pub(crate) fn new() -> Spool {
        Spool { mem: Vec::new(), file: None, file_len: 0, read_pos: 0, no_file: false, held: 0 }
    }

    fn temp() -> Option<(std::fs::File, std::path::PathBuf)> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        for _ in 0..4 {
            let p = std::env::temp_dir().join(format!("xdefend-{}-{}-{}", std::process::id(), nanos, N.fetch_add(1, Ordering::Relaxed)));
            let mut oo = std::fs::OpenOptions::new();
            oo.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                oo.mode(0o600); // never readable by another user, even for the moment before it is unlinked
            }
            if let Ok(f) = oo.open(&p) {
                #[cfg(unix)]
                let _ = std::fs::remove_file(&p); // gone from the directory now; the open handle keeps the data
                return Some((f, p));
            }
        }
        None
    }

    /// Whether every spool in the process together is past SPOOL_BUDGET.
    pub(crate) fn over_budget(&self) -> bool {
        SPOOLED.load(std::sync::atomic::Ordering::Relaxed) > SPOOL_BUDGET
    }

    pub(crate) fn write(&mut self, p: &[u8]) {
        use std::io::Write;
        self.held += p.len();
        SPOOLED.fetch_add(p.len(), std::sync::atomic::Ordering::Relaxed);
        if self.file.is_none() && !self.no_file && self.mem.len() + p.len() > SPOOL_MEM {
            match Self::temp() {
                None => self.no_file = true,
                Some((mut f, path)) => {
                    match f.write_all(&self.mem) {
                        Ok(()) => {
                            self.file_len = self.mem.len() as u64;
                            self.mem.clear();
                        }
                        Err(_) => self.no_file = true,
                    }
                    self.file = Some((f, path));
                }
            }
        }
        if !self.no_file && self.mem.is_empty() {
            if let Some((f, _)) = self.file.as_mut() {
                if f.write_all(p).is_ok() {
                    self.file_len += p.len() as u64;
                    return;
                }
                self.no_file = true;
            }
        }
        self.mem.extend_from_slice(p);
    }

    /// The next piece of the copy (at most 64 KiB), file first, then memory; None at the end.
    pub(crate) fn next_chunk(&mut self) -> Option<std::io::Result<Vec<u8>>> {
        use std::io::{Read, Seek, SeekFrom};
        if self.read_pos < self.file_len {
            if let Some((f, _)) = self.file.as_mut() {
                let want = ((self.file_len - self.read_pos) as usize).min(64 << 10);
                let mut buf = vec![0u8; want];
                let r = f.seek(SeekFrom::Start(self.read_pos)).and_then(|_| f.read_exact(&mut buf));
                return match r {
                    Ok(()) => {
                        self.read_pos += want as u64;
                        Some(Ok(buf))
                    }
                    Err(e) => {
                        self.read_pos = self.file_len;
                        Some(Err(e))
                    }
                };
            }
        }
        if self.mem.is_empty() {
            self.close();
            return None;
        }
        Some(Ok(std::mem::take(&mut self.mem)))
    }

    pub(crate) fn close(&mut self) {
        if let Some((f, path)) = self.file.take() {
            drop(f);
            let _ = std::fs::remove_file(path);
        }
    }

    #[allow(dead_code)]
    pub(crate) fn on_disk(&self) -> bool {
        self.file.is_some()
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        SPOOLED.fetch_sub(self.held, std::sync::atomic::Ordering::Relaxed);
        self.held = 0;
        self.close();
    }
}

/// How multer (axum's Multipart) reads a Content-Disposition: its `extract_from`, ported verbatim (a case-sensitive
/// substring search; `filename*=` ends the search with no file name; a value that is not UTF-8 is no value).
#[cfg_attr(not(feature = "tower"), allow(dead_code))]
pub(crate) fn multer_reader(header: &[u8]) -> Option<(Option<String>, bool)> {
    fn ws(c: u8) -> bool {
        c.is_ascii_whitespace()
    }
    fn trim_start(b: &[u8]) -> &[u8] {
        let k = b.iter().position(|&c| !ws(c)).unwrap_or(b.len());
        &b[k..]
    }
    fn then(b: &[u8], ch: u8) -> Option<&[u8]> {
        let t = trim_start(b);
        if t.first() == Some(&ch) {
            Some(&t[1..])
        } else {
            None
        }
    }
    fn extract(mut header: &[u8], prefix: &[u8]) -> Option<String> {
        while let Some(i) = find(header, prefix) {
            let suffix = &header[i + prefix.len()..];
            if i > 0 && !(ws(header[i - 1]) || header[i - 1] == b';') {
                header = suffix;
                continue;
            }
            let rest = then(suffix, b'=')?;
            let (bytes, escaped) = if let Some(rest) = then(rest, b'"') {
                let mut k = rest.iter().position(|&c| c == b'"')?;
                let mut escaped = false;
                while k > 0 && rest[k - 1] == b'\\' {
                    escaped = true;
                    k = k + 1 + rest[k + 1..].iter().position(|&c| c == b'"')?;
                }
                (&rest[..k], escaped)
            } else {
                let rest = trim_start(rest);
                let j = rest.iter().position(|&c| c == b';' || c == b' ').unwrap_or(rest.len());
                (&rest[..j], false)
            };
            let s = std::str::from_utf8(bytes).ok()?;
            return Some(if escaped { s.replace("\\\"", "\"") } else { s.to_string() });
        }
        None
    }
    Some((extract(header, b"name"), extract(header, b"filename").is_some()))
}

/// The real multer (axum's Multipart) against the port in multer_reader, so a multer release that reads
/// Content-Disposition differently fails here instead of drifting silently.
#[cfg(test)]
mod multer_drift {
    use super::multer_reader;

    #[test]
    fn the_port_reads_content_disposition_as_multer_does() {
        let corpus: &[&str] = &[
            "form-data; name=\"a\"",
            "form-data; name=\"a\"; filename=\"f.bin\"",
            "form-data; name=a; filename=f.bin",
            "form-data; filename=\"f\"; name=\"a\"",
            "form-data; name=\"a\"; filename*=UTF-8''f.bin",
            "form-data; name=\"a\"; filename*=UTF-8''f.bin; filename=\"g\"",
            "form-data; name=\"a\"; FILENAME=\"f\"",
            "form-data; NAME=\"a\"",
            "form-data;name=\"a\";filename=\"f\"",
            "form-data; name=\"a\\\"b\"; filename=\"x\\\"y\"",
            "form-data; xname=\"a\"; name=\"b\"",
            "form-data; name=\"a\"; xfilename=\"f\"",
            "form-data; name=\"a\" ; filename = \"f\"",
            "form-data;\tname=\"a\"",
            "form-data; name=\"a\"; filename=\"\"",
            "attachment; name=\"a\"; filename=\"f\"",
            "form-data; name=\"a\"; filename=f g",
            "form-data; name=\"\"",
            "form-data",
        ];
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let mut compared = 0;
        for cd in corpus {
            let body = format!("--XB\r\nContent-Disposition: {}\r\n\r\nv\r\n--XB--\r\n", cd);
            let got = rt.block_on(async move {
                let s = futures_util::stream::once(async move { Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(body)) });
                let mut m = multer::Multipart::new(s, "XB");
                match m.next_field().await {
                    Ok(Some(f)) => Some((f.name().map(String::from), f.file_name().is_some())),
                    _ => None,
                }
            });
            if let Some(got) = got {
                compared += 1;
                assert_eq!(multer_reader(cd.as_bytes()), Some(got), "{}", cd);
            }
        }
        assert!(compared >= corpus.len() - 2, "multer read only {} of {} parts", compared, corpus.len());
    }
}
