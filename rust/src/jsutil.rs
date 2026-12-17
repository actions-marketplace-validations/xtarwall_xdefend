//! JavaScript behaviour the rules depend on (see rules/README.md): lengths in UTF-16 code units, the WHATWG UTF-8
//! decoder, lenient percent decoding, String.prototype.trim and forgiving base64 (atob). Strings stay Rust UTF-8
//! strings; a lone surrogate (which JS can hold and Rust cannot) is written as U+FFFD, as the Go port does.

/// The length JavaScript reports: an astral character counts 2.
pub(crate) fn js_len(s: &str) -> usize {
    s.chars().map(|c| if (c as u32) > 0xFFFF { 2 } else { 1 }).sum()
}

/// s.slice(0, n) in UTF-16 code units. A pair cut in two leaves a lone high surrogate in JS; Rust writes U+FFFD.
pub(crate) fn js_slice(s: &str, n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    if s.len() <= n {
        return s.to_string();
    }
    let mut units = 0usize;
    for (i, c) in s.char_indices() {
        let w = if (c as u32) > 0xFFFF { 2 } else { 1 };
        if units + w > n {
            if w == 2 && units + 1 == n {
                let mut out = s[..i].to_string();
                out.push('\u{FFFD}');
                return out;
            }
            return s[..i].to_string();
        }
        units += w;
    }
    s.to_string()
}

/// The WHATWG UTF-8 decoder: each maximal invalid subpart becomes U+FFFD (Rust's lossy decoding does the same).
pub(crate) fn utf8_decode(b: &[u8], strip_bom: bool) -> String {
    let b = if strip_bom && b.starts_with(&[0xEF, 0xBB, 0xBF]) { &b[3..] } else { b };
    String::from_utf8_lossy(b).into_owned()
}

/// TextDecoder("utf-8").decode(b): a leading BOM dropped, invalid bytes as U+FFFD.
pub(crate) fn utf8_text(b: &[u8]) -> String {
    utf8_decode(b, true)
}

pub(crate) fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

pub(crate) fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c.wrapping_sub(b'A').wrapping_add(10),
    }
}

/// Decodes every run of valid %XX as UTF-8 (TextDecoder, per run); anything else stays literal.
pub(crate) fn lenient_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && is_hex(b[i + 1]) && is_hex(b[i + 2]) {
            let mut run = Vec::new();
            while i + 2 < b.len() && b[i] == b'%' && is_hex(b[i + 1]) && is_hex(b[i + 2]) {
                run.push(hex_val(b[i + 1]) << 4 | hex_val(b[i + 2]));
                i += 3;
            }
            out.extend_from_slice(utf8_text(&run).as_bytes());
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    // every piece pushed is valid UTF-8 (literal bytes are copied whole, runs are decoded)
    String::from_utf8_lossy(&out).into_owned()
}

/// JS \s and the characters String.prototype.trim removes.
pub(crate) fn is_js_space(c: char) -> bool {
    matches!(c as u32, 0x09..=0x0D | 0x20 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000 | 0xFEFF)
}

pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// Python's str.isspace (the \s of a str pattern), as the Go port's pySpace.
pub(crate) fn py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c as u32, 0x1C..=0x1F)
}

fn b64val(c: u8) -> i32 {
    match c {
        b'A'..=b'Z' => (c - b'A') as i32,
        b'a'..=b'z' => (c - b'a') as i32 + 26,
        b'0'..=b'9' => (c - b'0') as i32 + 52,
        b'+' => 62,
        b'/' => 63,
        _ => -1,
    }
}

/// window.atob: the bytes as a Latin-1 string; None where atob throws.
pub(crate) fn atob(s: &str) -> Option<String> {
    let mut t: Vec<u8> = s.bytes().filter(|c| !matches!(c, b'\t' | b'\n' | 0x0C | b'\r' | b' ')).collect();
    if t.len() % 4 == 0 {
        if t.ends_with(b"==") {
            t.truncate(t.len() - 2);
        } else if t.ends_with(b"=") {
            t.truncate(t.len() - 1);
        }
    }
    if t.len() % 4 == 1 {
        return None;
    }
    let mut out = String::with_capacity(t.len());
    let (mut buf, mut bits) = (0i32, 0i32);
    for c in t {
        let v = b64val(c);
        if v < 0 {
            return None;
        }
        buf = (buf << 6 | v) & 0xFF_FFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(char::from(((buf >> bits) & 0xFF) as u8));
        }
    }
    Some(out)
}

/// Latin-1: one char per byte (how Node reads header bytes).
pub(crate) fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}
