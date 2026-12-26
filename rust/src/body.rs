//! The shared body policy (python/xdefend/adapters.py and go/body.go, held by conformance/http-cases.json): every
//! reading ("view") an app may take of a body, each checked whole and on its own, never joined to another and cut.

use crate::inflate::inflate;
use crate::json::{first_value, json_parse, json_stringify, JsValue, ObjBuilder};
use crate::jsutil::{lenient_decode, py_space, utf8_text};
use crate::spec::compile;
use crate::View;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub(crate) const MAX_PARTS: usize = 1000;
pub(crate) const SNIFF_BYTES: usize = 4096;
pub(crate) const PART_HEADER_MAX: usize = 16384;
const MAX_CHARSETS: usize = 4;
const TOO_MANY_CHARSETS: &str = "x-xdefend-too-many-charsets";

pub(crate) struct BodyRes {
    json_ct: Regex,
    form_ct: Regex,
    multipart_ct: Regex,
    binary_ct: Regex,
    pub text_ct: Regex,
    charset: Regex,
    pub boundary: Regex,
    high_escape: Regex,
    ctl: Regex,
}

pub(crate) fn res() -> &'static BodyRes {
    static R: OnceLock<BodyRes> = OnceLock::new();
    R.get_or_init(|| BodyRes {
        json_ct: compile(r"(?i)^application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b"),
        form_ct: compile(r"(?i)^application/x-www-form-urlencoded\b"),
        multipart_ct: compile(r"(?i)^multipart/"),
        binary_ct: compile(r"(?i)^(?:(?:image|audio|video|font|model)/|application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b)"),
        text_ct: compile(r"(?i)^(?:text/|application/(?:[!#$&^_.+0-9a-z-]*\+)?(?:json|xml)\b|application/x-www-form-urlencoded\b)"),
        charset: compile(r#"(?i);[ \t\n\r\f\v]*charset[ \t\n\r\f\v]*=[ \t\n\r\f\v]*"?([^"; \t\n\r\f\v]*)"#),
        boundary: compile(r#"(?i);[ \t\n\r\f\v]*boundary[ \t\n\r\f\v]*=[ \t\n\r\f\v]*(?:"([^"]{1,200})"|([^"; \t\n\r\f\v]{1,200}))"#),
        high_escape: compile(r"%[89a-fA-F][0-9a-fA-F]"),
        ctl: compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]"),
    })
}

/// Views in order, without empty or repeated ones.
#[derive(Default)]
pub(crate) struct ViewSet {
    pub list: Vec<View>,
    seen: HashSet<String>,
}

impl ViewSet {
    pub(crate) fn add_text(&mut self, s: String) {
        if s.is_empty() {
            return;
        }
        if self.seen.insert(format!("s{}", s)) {
            self.list.push(View::Text(s));
        }
    }
    pub(crate) fn add_doc(&mut self, v: JsValue) {
        if !v.is_container() {
            return;
        }
        if self.seen.insert(format!("j{}", json_stringify(&v))) {
            self.list.push(View::Doc(v));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Binary,
    Json,
    Form,
    Multipart,
    Any,
}

pub(crate) fn body_kind(content_type: &str) -> Kind {
    let ct = content_type.trim();
    let r = res();
    if r.binary_ct.is_match(ct) {
        Kind::Binary
    } else if r.json_ct.is_match(ct) {
        Kind::Json
    } else if r.form_ct.is_match(ct) {
        Kind::Form
    } else if r.multipart_ct.is_match(ct) {
        Kind::Multipart
    } else {
        Kind::Any
    }
}

/// The body's kind, the encoding to inflate ("" for none) and "encoding" when it is in a Content-Encoding the guard
/// cannot undo (any but gzip / x-gzip / deflate, and any on a multipart body).
pub(crate) fn body_plan(content_type: &str, content_encoding: &str) -> (Kind, String, &'static str) {
    let kind = body_kind(content_type);
    let e = content_encoding.trim().to_lowercase();
    if e.is_empty() || e == "identity" {
        return (kind, String::new(), "");
    }
    if (e == "gzip" || e == "x-gzip" || e == "deflate") && kind != Kind::Multipart {
        return (kind, e, "");
    }
    (kind, String::new(), "encoding")
}

/// Text that is strictly k=v(&k=v)* (prose is never a form).
fn formish(t: &str) -> bool {
    !t.is_empty()
        && t.split('&').all(|p| match p.find('=') {
            Some(i) => i > 0 && !p.contains(py_space),
            None => false,
        })
}

fn dec_param(x: &str) -> String {
    lenient_decode(&x.replace('+', " "))
}

/// express.urlencoded() (Node querystring): a flat object, a repeated key an array, '+' a space.
pub(crate) fn parse_form(text: &str) -> JsValue {
    let mut o = ObjBuilder::default();
    for piece in text.split('&') {
        if piece.is_empty() {
            continue;
        }
        let (k, v) = match piece.find('=') {
            Some(i) => (&piece[..i], &piece[i + 1..]),
            None => (piece, ""),
        };
        o.add(dec_param(k), JsValue::Str(dec_param(v)));
    }
    o.done()
}

/// A parsed form, then (when a key repeats) the first and the last value of every key.
fn form_views(d: JsValue) -> Vec<JsValue> {
    let props = match &d {
        JsValue::Obj(p) => p.clone(),
        _ => return vec![d],
    };
    let repeated = props.iter().any(|(_, v)| matches!(v, JsValue::Arr(_)));
    let mut out = vec![d];
    if repeated {
        let (mut first, mut last) = (ObjBuilder::default(), ObjBuilder::default());
        for (k, v) in props {
            match &v {
                JsValue::Arr(a) if !a.is_empty() => {
                    first.set(k.clone(), a[0].clone());
                    last.set(k, a[a.len() - 1].clone());
                }
                _ => {
                    first.set(k.clone(), v.clone());
                    last.set(k, v);
                }
            }
        }
        out.push(first.done());
        out.push(last.done());
    }
    out
}

// ---- charsets ---------------------------------------------------------------------------------------------------

fn py_codec(n: &str) -> Option<&'static str> {
    Some(match n {
        "1252" | "cp1252" | "windows_1252" => "cp1252",
        "646" | "ansi_x3.4_1968" | "ansi_x3.4_1986" | "ansi_x3_4_1968" | "ascii" | "cp367" | "csascii" | "ibm367" | "iso646_us" | "iso_646.irv_1991" | "iso_ir_6" | "us" | "us_ascii" => "ascii",
        "8859" | "cp819" | "csisolatin1" | "ibm819" | "iso8859" | "iso8859_1" | "iso_8859_1" | "iso_8859_1_1987" | "iso_ir_100" | "l1" | "latin" | "latin1" | "latin_1" => "iso8859-1",
        "cp65001" | "u8" | "utf" | "utf8" | "utf8_ucs2" | "utf8_ucs4" | "utf_8" => "utf-8",
        "u16" | "utf16" | "utf_16" => "utf-16",
        "u32" | "utf32" | "utf_32" => "utf-32",
        "unicodebigunmarked" | "utf_16_be" | "utf_16be" => "utf-16-be",
        "unicodelittleunmarked" | "utf_16_le" | "utf_16le" => "utf-16-le",
        "utf_32_be" | "utf_32be" => "utf-32-be",
        "utf_32_le" | "utf_32le" => "utf-32-le",
        "utf_8_sig" => "utf-8-sig",
        _ => return None,
    })
}

/// Python's codecs.lookup(label).name for the codecs this port decodes; None otherwise.
pub(crate) fn codec_name(label: &str) -> Option<&'static str> {
    let mut b = String::new();
    let mut punct = false;
    for r in label.to_lowercase().chars() {
        if r.is_alphabetic() || r.is_numeric() || r == '.' {
            if punct && !b.is_empty() {
                b.push('_');
            }
            if r.is_ascii() {
                b.push(r);
            }
            punct = false;
        } else {
            punct = true;
        }
    }
    py_codec(&b).or_else(|| py_codec(&b.replace('.', "_")))
}

fn utf8_family(name: &str) -> bool {
    matches!(name, "utf-8" | "utf-8-sig" | "ascii")
}

/// Every charset parameter, in order, one per codec; [TOO_MANY_CHARSETS] past MAX_CHARSETS.
pub(crate) fn declared_charsets(content_type: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for m in res().charset.captures_iter(content_type) {
        let e = m.get(1).map(|x| x.as_str()).unwrap_or("").trim_matches(py_space).to_lowercase();
        let k = codec_name(&e).map(String::from).unwrap_or_else(|| e.clone());
        if seen.insert(k) {
            out.push(e);
        }
    }
    if out.len() > MAX_CHARSETS {
        return vec![TOO_MANY_CHARSETS.to_string()];
    }
    out
}

/// Python's json.detect_encoding: a BOM, or the NUL pattern of JSON text in UTF-16 / UTF-32.
fn detect_encoding(b: &[u8]) -> &'static str {
    if b.starts_with(&[0, 0, 0xfe, 0xff]) || b.starts_with(&[0xff, 0xfe, 0, 0]) {
        return "utf-32";
    }
    if b.starts_with(&[0xfe, 0xff]) || b.starts_with(&[0xff, 0xfe]) {
        return "utf-16";
    }
    if b.starts_with(&[0xef, 0xbb, 0xbf]) {
        return "utf-8-sig";
    }
    if b.len() >= 4 {
        if b[0] == 0 {
            return if b[1] != 0 { "utf-16-be" } else { "utf-32-be" };
        }
        if b[1] == 0 {
            return if b[2] != 0 || b[3] != 0 { "utf-16-le" } else { "utf-32-le" };
        }
    } else if b.len() == 2 {
        if b[0] == 0 {
            return "utf-16-be";
        }
        if b[1] == 0 {
            return "utf-16-le";
        }
    }
    "utf-8"
}

const CP1252_HIGH: [u32; 32] = [
    0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161,
    0x203A, 0x0153, 0, 0x017E, 0x0178,
];

#[derive(Clone, Copy, PartialEq)]
enum Dec {
    StrictPass,
    Strict,
    Replace,
}

/// data decoded with the codec name (not the utf-8 family); None on an error in a strict mode. final false = an
/// incomplete unit at the end is dropped (an incremental decoder's buffer).
fn decode_as(name: &str, data: &[u8], mode: Dec, fin: bool) -> Option<String> {
    match name {
        "iso8859-1" => Some(data.iter().map(|&c| char::from(c)).collect()),
        "cp1252" => {
            let mut b = String::with_capacity(data.len());
            for &c in data {
                let mut r = c as u32;
                if (0x80..0xa0).contains(&c) {
                    r = CP1252_HIGH[(c - 0x80) as usize];
                    if r == 0 {
                        if mode != Dec::Replace {
                            return None;
                        }
                        r = 0xFFFD;
                    }
                }
                b.push(char::from_u32(r).unwrap_or('\u{FFFD}'));
            }
            Some(b)
        }
        "utf-16" | "utf-16-le" | "utf-16-be" => {
            let mut be = name == "utf-16-be";
            let mut data = data;
            if name == "utf-16" && data.len() >= 2 {
                if data[0] == 0xff && data[1] == 0xfe {
                    data = &data[2..];
                } else if data[0] == 0xfe && data[1] == 0xff {
                    data = &data[2..];
                    be = true;
                } else if !fin {
                    return None;
                }
            }
            let n = data.len() / 2;
            if data.len() % 2 != 0 && fin && mode != Dec::Replace {
                return None;
            }
            let mut u: Vec<u16> = (0..n).map(|i| if be { u16::from_be_bytes([data[2 * i], data[2 * i + 1]]) } else { u16::from_le_bytes([data[2 * i], data[2 * i + 1]]) }).collect();
            if !fin && n > 0 && (0xd800..0xdc00).contains(&u[n - 1]) {
                u.pop();
            }
            if mode == Dec::Strict {
                let mut i = 0;
                while i < u.len() {
                    if (0xd800..0xdc00).contains(&u[i]) && i + 1 < u.len() && (0xdc00..0xe000).contains(&u[i + 1]) {
                        i += 1;
                    } else if (0xd800..0xe000).contains(&u[i]) {
                        return None;
                    }
                    i += 1;
                }
            }
            Some(char::decode_utf16(u).map(|r| r.unwrap_or('\u{FFFD}')).collect())
        }
        "utf-32" | "utf-32-le" | "utf-32-be" => {
            let mut be = name == "utf-32-be";
            let mut data = data;
            if name == "utf-32" && data.len() >= 4 {
                if data.starts_with(&[0xff, 0xfe, 0, 0]) {
                    data = &data[4..];
                } else if data.starts_with(&[0, 0, 0xfe, 0xff]) {
                    data = &data[4..];
                    be = true;
                } else if !fin {
                    return None;
                }
            }
            if data.len() % 4 != 0 && fin && mode != Dec::Replace {
                return None;
            }
            let mut b = String::new();
            for c in data.chunks_exact(4) {
                let cp = if be { u32::from_be_bytes([c[0], c[1], c[2], c[3]]) } else { u32::from_le_bytes([c[0], c[1], c[2], c[3]]) };
                let surrogate = (0xd800..0xe000).contains(&cp);
                let ch = if cp > 0x10ffff || (surrogate && mode == Dec::Strict) {
                    if mode != Dec::Replace {
                        return None;
                    }
                    '\u{FFFD}'
                } else {
                    char::from_u32(cp).unwrap_or('\u{FFFD}') // a passed surrogate is written as U+FFFD
                };
                b.push(ch);
            }
            Some(b)
        }
        _ => None,
    }
}

/// data read with the charset label as the app would (strict when whole, a cut body ends on a unit boundary).
fn decode_text(label: &str, data: &[u8], complete: bool) -> Option<String> {
    let name = codec_name(label)?;
    if utf8_family(name) {
        return Some(utf8_text(data));
    }
    if complete {
        decode_as(name, data, Dec::StrictPass, true)
    } else {
        decode_as(name, data, Dec::Replace, false)
    }
}

/// The text every label reads from data; None when two read differently or one cannot (multipart fields).
pub(crate) fn one_text(data: &[u8], labels: &[String], complete: bool) -> Option<String> {
    if labels.iter().all(|l| matches!(codec_name(l), Some("utf-8") | Some("utf-8-sig"))) {
        return Some(utf8_text(data));
    }
    let mut first: Option<String> = None;
    for l in labels {
        let t = decode_text(l, data, complete)?;
        match &first {
            Some(f) if *f != t => return None,
            _ => first = Some(t),
        }
    }
    first
}

/// Every text an app may read from these bytes: UTF-8 (and UTF-8 without NULs), the encoding json.loads detects,
/// every declared charset. None = uninspectable.
fn text_views(kind: Kind, data: &[u8], complete: bool, content_type: &str) -> Option<Vec<String>> {
    let mut vs = ViewSet::default();
    let u = utf8_text(data);
    if u.contains('\0') {
        let without = u.replace('\0', "");
        vs.add_text(u);
        vs.add_text(without);
    } else {
        vs.add_text(u);
    }
    if kind != Kind::Form {
        let det = detect_encoding(data);
        if !utf8_family(det) {
            vs.add_text(decode_text(det, data, complete)?);
        }
    }
    for e in declared_charsets(content_type) {
        if codec_name(&e).is_some_and(utf8_family) {
            continue;
        }
        let t = decode_text(&e, data, complete)?;
        if kind == Kind::Form && res().high_escape.is_match(&t) {
            return None;
        }
        vs.add_text(t);
    }
    Some(vs.list.into_iter().filter_map(|v| if let View::Text(s) = v { Some(s) } else { None }).collect())
}

/// Every raw text, then (when the body is whole) each text parsed as JSON (or its first JSON value, as a streaming
/// decoder reads it) and as a form. None = uninspectable.
pub(crate) fn body_views_of(kind: Kind, data: &[u8], complete: bool, content_type: &str) -> Option<Vec<View>> {
    let texts = text_views(kind, data, complete, content_type)?;
    let mut vs = ViewSet::default();
    for t in &texts {
        vs.add_text(t.clone());
    }
    if complete {
        for t in &texts {
            match json_parse(t) {
                Some(doc) if doc.is_container() => vs.add_doc(doc),
                Some(JsValue::Null) | None => {
                    if let Some(v) = first_value(t) {
                        vs.add_doc(v);
                    }
                }
                _ => {}
            }
            if kind == Kind::Form || formish(t) {
                for v in form_views(parse_form(t)) {
                    vs.add_doc(v);
                }
            }
        }
    }
    Some(vs.list)
}

/// "json", "text" or "" (binary) for the bytes of a declared-binary body or a file part: BOM-, UTF-16/32- and
/// whitespace-aware (whitespace only is "text": what follows may be JSON).
pub(crate) fn sniff(data: &[u8]) -> &'static str {
    let det = detect_encoding(data);
    if !utf8_family(det) {
        if let Some(t) = decode_as(det, data, Dec::Strict, false) {
            let s = t.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
            if s.is_empty() || s.starts_with(['{', '[', '"']) {
                return "json";
            }
            if !res().ctl.is_match(&t) {
                return "text";
            }
        }
    }
    let d = data.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(data);
    let s: &[u8] = {
        let k = d.iter().position(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n')).unwrap_or(d.len());
        &d[k..]
    };
    if s.is_empty() {
        return "text";
    }
    if matches!(s[0], b'{' | b'[' | b'"') {
        return "json";
    }
    // strict UTF-8, an incomplete sequence at the end allowed (an incremental decoder's buffer)
    let t = match std::str::from_utf8(d) {
        Ok(t) => t,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&d[..e.valid_up_to()]).unwrap_or(""),
        Err(_) => return "",
    };
    if res().ctl.is_match(t) {
        return "";
    }
    "text"
}

/// The views (None = uninspectable) and the unread mark ("too-large" / "encoding") for the first bytes of a body that
/// is not multipart (at most max + 1 of them), and whether they are opaque: real binary bytes (not UTF-8) of a
/// declared binary type, never inspected, so a slammed body-reading rule counts the body unread (as the Go and JVM
/// ports do).
pub(crate) fn body_info(kind: Kind, enc: &str, data: &[u8], complete: bool, content_type: &str, max: usize) -> (Option<Vec<View>>, &'static str, bool) {
    let (v, un, opaque) = body_info_inner(kind, enc, data, complete, content_type, max);
    (v, un, opaque)
}

fn body_info_inner(kind: Kind, enc: &str, data: &[u8], complete: bool, content_type: &str, max: usize) -> (Option<Vec<View>>, &'static str, bool) {
    let mut data = data.to_vec();
    let mut complete = complete;
    if !enc.is_empty() {
        let (out, whole, good) = inflate(&data, enc, max, complete);
        if !good {
            return (Some(Vec::new()), "encoding", false);
        }
        data = out;
        complete = whole;
    }
    complete = complete && data.len() <= max;
    if data.len() > max {
        data.truncate(max);
    }
    let unread = if complete { "" } else { "too-large" };
    if data.is_empty() {
        return (Some(Vec::new()), unread, false);
    }
    let mut kind = kind;
    if kind == Kind::Binary {
        if sniff(&data).is_empty() {
            // Binary to the sniff, yet Content-Type is only a hint: an axum/actix `String` or `Json` extractor still
            // reads a body that decodes as UTF-8 (it rejects invalid UTF-8, so only valid UTF-8 is a real exposure).
            // Inspect that text; real binary (invalid UTF-8) stays exempt and is never size-limited.
            let text = match std::str::from_utf8(&data) {
                Ok(t) => t,
                // an incomplete sequence only at the end (the buffer cut at max): the valid prefix is read
                Err(e) if e.error_len().is_none() => std::str::from_utf8(&data[..e.valid_up_to()]).unwrap_or(""),
                Err(_) => return (Some(Vec::new()), "", true),
            };
            if text.is_empty() {
                return (Some(Vec::new()), "", true);
            }
            return (Some(vec![View::Text(text.to_string())]), unread, false);
        }
        kind = Kind::Any;
    }
    if kind == Kind::Multipart {
        kind = Kind::Any; // no boundary: read like any body
    }
    (body_views_of(kind, &data, complete, content_type), unread, false)
}

/// Every text an app could make of bytes the sniff calls binary: lossy UTF-8 (what multer's field.text() and
/// String::from_utf8_lossy give; also without NULs), the BOM / UTF-16 / UTF-32 reading and each declared charset, all
/// with replacement characters (multer decodes by the part's charset, never failing). Leading controls and
/// whitespace are cut first (a URL parser drops them, so padding never pushes a value out of view), then each text is
/// cut to max bytes. Empty when nothing but such padding is there.
pub(crate) fn binary_texts(data: &[u8], content_type: &str, max: usize) -> Vec<String> {
    let mut vs = ViewSet::default();
    let mut add = |t: &str| {
        let t = t.trim_start_matches(|c: char| c <= ' ' || c.is_control() || c.is_whitespace());
        let mut k = t.len().min(max);
        while !t.is_char_boundary(k) {
            k -= 1;
        }
        vs.add_text(t[..k].to_string());
    };
    let u = String::from_utf8_lossy(data);
    add(&u);
    if u.contains('\0') {
        add(&u.replace('\0', ""));
    }
    let det = detect_encoding(data);
    if !utf8_family(det) {
        if let Some(t) = decode_as(det, data, Dec::Replace, true) {
            add(&t);
        }
    }
    for e in declared_charsets(content_type) {
        if let Some(n) = codec_name(&e) {
            if !utf8_family(n) {
                if let Some(t) = decode_as(n, data, Dec::Replace, true) {
                    add(&t);
                }
            }
        }
    }
    vs.list.into_iter().filter_map(|v| if let View::Text(s) = v { Some(s) } else { None }).collect()
}

/// Python's binascii.a2b_qp (quopri.decodestring): lenient, a bad '=' is kept.
pub(crate) fn qp_decode(inp: &[u8]) -> Vec<u8> {
    use crate::jsutil::{hex_val, is_hex};
    let mut out = Vec::with_capacity(inp.len());
    let mut i = 0;
    while i < inp.len() {
        let c = inp[i];
        if c != b'=' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        if i >= inp.len() {
            break;
        }
        if inp[i] == b'\n' || inp[i] == b'\r' {
            if inp[i] != b'\n' {
                while i < inp.len() && inp[i] != b'\n' {
                    i += 1;
                }
            }
            if i < inp.len() {
                i += 1;
            }
        } else if inp[i] == b'=' {
            out.push(b'=');
            i += 1;
        } else if i + 1 < inp.len() && is_hex(inp[i]) && is_hex(inp[i + 1]) {
            out.push(hex_val(inp[i]) << 4 | hex_val(inp[i + 1]));
            i += 2;
        } else {
            out.push(b'=');
        }
    }
    out
}
