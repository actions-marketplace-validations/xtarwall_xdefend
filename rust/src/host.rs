//! IPv4 / IPv6 parsing (rules.js parseV4, parseV6), the metadata-host checks, and the WHATWG URL host parser (what
//! new URL("http://" + authority + "/").hostname gives, or None where it throws). Host mapping: UTS 46 as the Go and
//! Python ports approximate it (NFKC, lower case, NFKC), from the generated idna_table.rs.

use crate::idna_table::{IDNA_BAD, IDNA_MAP, IDNA_MARKS};
use crate::jsutil::{hex_val, is_hex, js_len, utf8_decode};
use crate::spec::{pat, spec};
use std::sync::OnceLock;

pub(crate) fn in_ranges(t: &[(u32, u32)], r: u32) -> bool {
    let i = t.partition_point(|&(_, hi)| hi < r);
    i < t.len() && t[i].0 <= r
}

pub(crate) fn all_in(s: &str, set: &str) -> bool {
    s.bytes().all(|c| set.as_bytes().contains(&c))
}

const DEC: &str = "0123456789";
const HEX_ALL: &str = "0123456789abcdefABCDEF";

/// IPv4 read the way URL parsers and inet_aton do; the 32-bit value or -1.
pub fn parse_v4(s: &str) -> i64 {
    let s = s.strip_suffix('.').unwrap_or(s);
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return -1;
    }
    let mut n: Vec<i64> = Vec::with_capacity(4);
    for p in &parts {
        let b = p.as_bytes();
        if b.len() >= 2 && b.len() <= 10 && (b[..2] == *b"0x" || b[..2] == *b"0X") && all_in(&p[2..], HEX_ALL) {
            n.push(if p.len() > 2 { i64::from_str_radix(&p[2..], 16).unwrap_or(0) } else { 0 });
        } else if b.len() >= 2 && b.len() <= 12 && b[0] == b'0' && all_in(&p[1..], "01234567") {
            n.push(i64::from_str_radix(p, 8).unwrap_or(0));
        } else if *p == "0" || (!b.is_empty() && b.len() <= 10 && (b'1'..=b'9').contains(&b[0]) && all_in(p, DEC)) {
            n.push(p.parse::<i64>().unwrap_or(0));
        } else {
            return -1;
        }
    }
    let last = match n.pop() {
        Some(x) => x,
        None => return -1,
    };
    if n.iter().any(|&x| x > 255) {
        return -1;
    }
    if last >= 1i64 << (8 * (4 - n.len())) {
        return -1;
    }
    let mut sum = 0i64;
    for (i, x) in n.iter().enumerate() {
        sum += x << (8 * (3 - i));
    }
    sum + last
}

fn is_hex_group(g: &str) -> bool {
    !g.is_empty() && g.len() <= 4 && all_in(g, HEX_ALL)
}

pub(crate) fn split_non_empty<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split(sep).collect()
    }
}

/// An IPv6 address (brackets and a zone id allowed, a dotted IPv4 tail too) as 8 numbers, or None.
pub fn parse_v6(s: &str) -> Option<[i64; 8]> {
    let mut s = s.to_string();
    if s.len() >= 2 && s.starts_with('[') && s.ends_with(']') {
        s = s[1..s.len() - 1].to_string();
    }
    if let Some(z) = s.find('%') {
        s.truncate(z);
    }
    if js_len(&s) > 45 || !s.contains(':') {
        return None;
    }
    if let Some(c) = pat().v4_tail.captures(&s) {
        let (m0, g1) = (c.get(0)?, c.get(1)?);
        let mut v = [0i64; 4];
        for (i, x) in g1.as_str().split('.').enumerate().take(4) {
            v[i] = x.parse::<i64>().unwrap_or(0);
            if v[i] > 255 {
                return None;
            }
        }
        s = format!("{}{:x}:{:x}", &s[..m0.start() + 1], v[0] << 8 | v[1], v[2] << 8 | v[3]);
    }
    let halves: Vec<&str> = s.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let head = split_non_empty(halves[0], ":");
    let groups: Vec<&str> = if halves.len() == 2 {
        let rest = split_non_empty(halves[1], ":");
        if head.len() + rest.len() > 7 {
            return None;
        }
        let mut g = head.clone();
        for _ in 0..(8 - head.len() - rest.len()) {
            g.push("0");
        }
        g.extend(rest);
        g
    } else {
        head
    };
    if groups.len() != 8 {
        return None;
    }
    let mut out = [0i64; 8];
    for (i, g) in groups.iter().enumerate() {
        if !is_hex_group(g) {
            return None;
        }
        out[i] = i64::from_str_radix(g, 16).ok()?;
    }
    Some(out)
}

struct Hosts {
    metadata_names: Vec<String>,
    metadata_v4: Vec<i64>,
    link_base: i64,
    link_size: i64,
    metadata_v6: Option<[i64; 8]>,
    metadata_v6_net: [i64; 8],
    metadata_v6_bits: usize,
}

fn hosts() -> &'static Hosts {
    static H: OnceLock<Hosts> = OnceLock::new();
    H.get_or_init(|| {
        let c = spec();
        let (ab0, ab1) = c.link_local_v4.split_once('/').expect("xdefend: linkLocalV4");
        let bits: u32 = ab1.parse().expect("xdefend: linkLocalV4 bits");
        let (nb0, nb1) = c.metadata_v6_net.split_once('/').expect("xdefend: metadataV6Net");
        Hosts {
            metadata_names: c.metadata_names.clone(),
            metadata_v4: c.metadata_v4.iter().map(|a| parse_v4(a)).collect(),
            link_base: parse_v4(ab0),
            link_size: 1i64 << (32 - bits),
            metadata_v6: parse_v6(&c.metadata_v6),
            metadata_v6_net: parse_v6(nb0).expect("xdefend: metadataV6Net"),
            metadata_v6_bits: nb1.parse().expect("xdefend: metadataV6Net bits"),
        }
    })
}

fn metadata_v4(v: i64) -> bool {
    hosts().metadata_v4.contains(&v)
}

fn v4_hit(v: i64) -> bool {
    let h = hosts();
    v >= 0 && ((v >= h.link_base && v < h.link_base + h.link_size) || metadata_v4(v))
}

fn embedded_v4(g: &[i64; 8]) -> i64 {
    let zero = |a: usize, b: usize| g[a..b].iter().all(|&x| x == 0);
    let v4 = g[6] * 65536 + g[7];
    if (zero(0, 5) && g[5] == 0xFFFF) || (zero(0, 4) && g[4] == 0xFFFF && g[5] == 0) || zero(0, 6) || (g[0] == 0x64 && g[1] == 0xFF9B && zero(2, 6)) {
        return v4;
    }
    -1
}

fn in_v6_net(g: &[i64; 8]) -> bool {
    let h = hosts();
    let mut bit = 0;
    while bit < h.metadata_v6_bits {
        let take = (h.metadata_v6_bits - bit).min(16);
        let i = bit / 16;
        let mask = (0xFFFFi64 << (16 - take)) & 0xFFFF;
        if g[i] & mask != h.metadata_v6_net[i] & mask {
            return false;
        }
        bit += 16;
    }
    true
}

pub(crate) fn host_hit(h: &str) -> bool {
    if hosts().metadata_names.iter().any(|n| n == h) {
        return true;
    }
    if h.starts_with('[') {
        return match parse_v6(h) {
            None => false,
            Some(g) => in_v6_net(&g) || v4_hit(embedded_v4(&g)),
        };
    }
    v4_hit(parse_v4(h))
}

fn is_dec_octet(s: &str) -> bool {
    s == "0" || (!s.is_empty() && s.len() <= 3 && (b'1'..=b'9').contains(&s.as_bytes()[0]) && all_in(s, DEC))
}

/// s split at every byte in seps (as JS split(/[.-]/)).
pub(crate) fn split_any<'a>(s: &'a str, seps: &str) -> Vec<&'a str> {
    s.split(|c: char| seps.contains(c)).collect()
}

pub(crate) fn embedded_hit(h: &str) -> bool {
    if h.is_empty() || h.starts_with('[') {
        return false;
    }
    let labels = split_any(h, ".-");
    let mut run = 0;
    for (i, lab) in labels.iter().enumerate() {
        if is_dec_octet(lab) && lab.parse::<i64>().unwrap_or(999) <= 255 {
            run += 1;
        } else {
            run = 0;
        }
        if run >= 4 {
            let n = |s: &str| s.parse::<i64>().unwrap_or(0);
            let v = ((n(labels[i - 3]) * 256 + n(labels[i - 2])) * 256 + n(labels[i - 1])) * 256 + n(lab);
            if v4_hit(v) {
                return true;
            }
        }
    }
    for label in h.split('.') {
        if js_len(label) > 45 || (!label.contains("--") && label.split('-').count() < 8) {
            continue;
        }
        if label.is_empty() || !all_in(label, "0123456789abcdef-") {
            continue;
        }
        if let Some(g) = parse_v6(&label.replace('-', ":")) {
            if in_v6_net(&g) || v4_hit(embedded_v4(&g)) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn bare_hit(u: &str) -> bool {
    let p = pat();
    if p.metadata_name_text.is_match(u) || p.metadata_literal.is_match(u) {
        return true;
    }
    for m in p.ip_token.find_iter(u) {
        let mut t = m.as_str();
        if !t.bytes().any(|c| c.is_ascii_digit()) {
            continue;
        }
        if t.starts_with('[') {
            t = match t.find(']') {
                Some(e) if e > 0 => &t[1..e],
                _ => &t[1..],
            };
        }
        if t.matches(':').count() >= 2 {
            let g = match parse_v6(t) {
                Some(g) => g,
                None => continue,
            };
            if Some(g) == hosts().metadata_v6 {
                return true;
            }
            let v4 = embedded_v4(&g);
            if v4 >= 0 && metadata_v4(v4) {
                return true;
            }
            continue;
        }
        let mut t = t.trim_start_matches([':', '.']);
        if let Some(m) = p.port_end.find(t) {
            t = &t[..m.start()];
        }
        if t.contains(':') || (!t.contains('.') && !(t.len() >= 2 && t[..2].eq_ignore_ascii_case("0x"))) {
            continue;
        }
        let v4 = parse_v4(t);
        if v4 >= 0 && metadata_v4(v4) {
            return true;
        }
    }
    false
}

// ---- the WHATWG URL host parser ----------------------------------------------------------------------------------

const FORBIDDEN_DOMAIN: &[u8] = b" #%/:<>?@[\\]^|\x7f";

/// constants.hostIgnored: the code points a URL host drops.
pub(crate) fn strip_host_ignored(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let t = &spec().host_ignored;
    s.chars().filter(|&c| !in_ranges(t, c as u32)).collect()
}

fn idna_map(c: char) -> Option<&'static str> {
    IDNA_MAP.binary_search_by_key(&(c as u32), |&(k, _)| k).ok().map(|i| IDNA_MAP[i].1)
}

/// The UTS 46 mapping as the Go port applies it: hostIgnored dropped, NFKC + lower case per code point, the
/// ideographic and fullwidth full stops as '.'.
fn map_host(s: &str) -> String {
    let ign = &spec().host_ignored;
    let mut b = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            b.push(c.to_ascii_lowercase());
            continue;
        }
        if in_ranges(ign, c as u32) {
            continue;
        }
        let mut one = [0u8; 4];
        let m: &str = match idna_map(c) {
            Some(m) => m,
            None => c.encode_utf8(&mut one),
        };
        for x in m.chars() {
            b.push(if matches!(x, '\u{3002}' | '\u{FF0E}' | '\u{FF61}') { '.' } else { x });
        }
    }
    b
}

fn domain_to_ascii(domain: &str) -> Option<String> {
    let s = map_host(domain);
    let mut out: Vec<String> = Vec::new();
    for label in s.split('.') {
        if label.is_ascii() {
            out.push(label.to_string());
            continue;
        }
        let rs: Vec<char> = label.chars().collect();
        if rs.iter().any(|&r| (r as u32) > 0x7F && in_ranges(IDNA_BAD, r as u32)) {
            return None;
        }
        if in_ranges(IDNA_MARKS, *rs.first()? as u32) {
            return None;
        }
        out.push(format!("xn--{}", punycode_encode(&rs)?));
    }
    Some(out.join("."))
}

/// RFC 3492 encoding (the Python "punycode" codec).
fn punycode_encode(input: &[char]) -> Option<String> {
    const BASE: i64 = 36;
    const TMIN: i64 = 1;
    const TMAX: i64 = 26;
    const SKEW: i64 = 38;
    const DAMP: i64 = 700;
    let mut out: Vec<u8> = input.iter().filter(|c| c.is_ascii()).map(|&c| c as u8).collect();
    let b = out.len() as i64;
    let mut h = b;
    if b > 0 {
        out.push(b'-');
    }
    let (mut n, mut delta, mut bias) = (128i64, 0i64, 72i64);
    let digit = |d: i64| -> u8 {
        if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }
    };
    let adapt = |mut delta: i64, num_points: i64, first: bool| -> i64 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + SKEW)
    };
    let len = input.len() as i64;
    while h < len {
        let m = input.iter().map(|&c| c as i64).filter(|&r| r >= n).min()?;
        if (m - n) * (h + 1) > (1i64 << 30) {
            return None;
        }
        delta += (m - n) * (h + 1);
        n = m;
        for &c in input {
            let r = c as i64;
            if r < n {
                delta += 1;
            }
            if r == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = (k - bias).clamp(TMIN, TMAX);
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    String::from_utf8(out).ok()
}

fn has_hex_prefix(s: &str) -> bool {
    s.len() >= 2 && (s.starts_with("0x") || s.starts_with("0X"))
}

fn ends_in_number(s: &str) -> bool {
    let mut parts: Vec<&str> = s.split('.').collect();
    if parts.last() == Some(&"") {
        if parts.len() == 1 {
            return false;
        }
        parts.pop();
    }
    let last = parts.last().copied().unwrap_or("");
    if !last.is_empty() && all_in(last, DEC) {
        return true;
    }
    has_hex_prefix(last) && all_in(&last[2..], HEX_ALL)
}

fn whatwg_v4(s: &str) -> Option<i64> {
    let mut parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.len() > 4 {
        return None;
    }
    let mut nums: Vec<i64> = Vec::with_capacity(4);
    for p in parts {
        if p.is_empty() {
            return None;
        }
        let (digits, radix, set) = if has_hex_prefix(p) {
            (&p[2..], 16, HEX_ALL)
        } else if p.len() >= 2 && p.starts_with('0') {
            (&p[1..], 8, "01234567")
        } else {
            (p, 10, DEC)
        };
        if digits.is_empty() {
            nums.push(0);
            continue;
        }
        if !all_in(digits, set) {
            return None;
        }
        let v = match u64::from_str_radix(digits, radix) {
            Ok(v) if v <= 1u64 << 40 => v as i64,
            _ => 1i64 << 40, // too large for any part: fails below
        };
        nums.push(v);
    }
    let last = *nums.last()?;
    let k = nums.len();
    if nums[..k - 1].iter().any(|&x| x > 255) {
        return None;
    }
    if last >= 1i64 << (8 * (5 - k)) {
        return None;
    }
    let mut sum = 0i64;
    for (i, x) in nums[..k - 1].iter().enumerate() {
        sum += x << (8 * (3 - i));
    }
    Some(sum + last)
}

/// The WHATWG IPv6 parser: 8 numbers, or None.
fn whatwg_v6(s: &[u8]) -> Option<[i64; 8]> {
    let mut a = [0i64; 8];
    let (mut piece, mut compress, mut i, n) = (0usize, -1i64, 0usize, s.len());
    if i < n && s[i] == b':' {
        if i + 1 >= n || s[i + 1] != b':' {
            return None;
        }
        i += 2;
        piece += 1;
        compress = piece as i64;
    }
    while i < n {
        if piece == 8 {
            return None;
        }
        if s[i] == b':' {
            if compress >= 0 {
                return None;
            }
            i += 1;
            piece += 1;
            compress = piece as i64;
            continue;
        }
        let (mut value, mut length) = (0i64, 0usize);
        while length < 4 && i < n && is_hex(s[i]) {
            value = value * 16 + hex_val(s[i]) as i64;
            i += 1;
            length += 1;
        }
        if i < n && s[i] == b'.' {
            if length == 0 {
                return None;
            }
            i -= length;
            if piece > 6 {
                return None;
            }
            let mut seen = 0;
            while i < n {
                let mut v4: i64 = -1;
                if seen > 0 {
                    if s[i] == b'.' && seen < 4 {
                        i += 1;
                    } else {
                        return None;
                    }
                }
                if i >= n || !s[i].is_ascii_digit() {
                    return None;
                }
                while i < n && s[i].is_ascii_digit() {
                    let num = (s[i] - b'0') as i64;
                    if v4 < 0 {
                        v4 = num;
                    } else if v4 == 0 {
                        return None;
                    } else {
                        v4 = v4 * 10 + num;
                    }
                    if v4 > 255 {
                        return None;
                    }
                    i += 1;
                }
                if piece > 7 {
                    return None;
                }
                a[piece] = a[piece] * 0x100 + v4;
                seen += 1;
                if seen == 2 || seen == 4 {
                    piece += 1;
                }
            }
            if seen != 4 {
                return None;
            }
            break;
        } else if i < n && s[i] == b':' {
            i += 1;
            if i >= n {
                return None;
            }
        } else if i < n {
            return None;
        }
        a[piece] = value;
        piece += 1;
    }
    if compress >= 0 {
        let compress = compress as usize;
        let mut swaps = piece as i64 - compress as i64;
        piece = 7;
        while piece != 0 && swaps > 0 {
            a.swap(piece, compress + swaps as usize - 1);
            piece -= 1;
            swaps -= 1;
        }
    } else if piece != 8 {
        return None;
    }
    Some(a)
}

fn serialize_v6(a: &[i64; 8]) -> String {
    let (mut best, mut best_len, mut cur, mut cur_len) = (-1i64, 1usize, -1i64, 0usize);
    for i in 0..=8 {
        if i < 8 && a[i] == 0 {
            if cur < 0 {
                cur = i as i64;
                cur_len = 0;
            }
            cur_len += 1;
        } else {
            if cur >= 0 && cur_len > best_len {
                best = cur;
                best_len = cur_len;
            }
            cur = -1;
        }
    }
    let mut b = String::from("[");
    let mut i = 0usize;
    while i < 8 {
        if i as i64 == best {
            b.push_str(if i == 0 { "::" } else { ":" });
            i += best_len;
            continue;
        }
        b.push_str(&format!("{:x}", a[i]));
        if i < 7 {
            b.push(':');
        }
        i += 1;
    }
    b.push(']');
    b
}

/// The WHATWG percent-decode of s's bytes, then UTF-8 decode (without BOM) with replacement.
fn percent_decode_utf8(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && is_hex(b[i + 1]) && is_hex(b[i + 2]) {
            out.push(hex_val(b[i + 1]) << 4 | hex_val(b[i + 2]));
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    utf8_decode(&out, false)
}

/// The host part of an authority (no user-info, no port) as WHATWG serializes it; None on failure.
fn whatwg_host(host: &str) -> Option<String> {
    if host.starts_with('[') {
        if !host.ends_with(']') || host.len() < 2 {
            return None;
        }
        return whatwg_v6(&host.as_bytes()[1..host.len() - 1]).map(|a| serialize_v6(&a));
    }
    if host.is_empty() {
        return None;
    }
    let ascii = domain_to_ascii(&percent_decode_utf8(host))?;
    if ascii.is_empty() {
        return None;
    }
    if ascii.bytes().any(|c| c < 0x20 || FORBIDDEN_DOMAIN.contains(&c)) {
        return None;
    }
    if ends_in_number(&ascii) {
        let v = whatwg_v4(&ascii)?;
        return Some(format!("{}.{}.{}.{}", v >> 24 & 255, v >> 16 & 255, v >> 8 & 255, v & 255));
    }
    Some(ascii)
}

/// new URL("http://" + authority + "/").hostname, or None where it throws.
pub fn whatwg_authority_host(authority: &str) -> Option<String> {
    let rest = match authority.rfind('@') {
        Some(at) => {
            let r = &authority[at + 1..];
            if r.is_empty() {
                return None;
            }
            r
        }
        None => authority,
    };
    let rb = rest.as_bytes();
    let (mut inside, mut cut) = (false, rb.len());
    for (i, &c) in rb.iter().enumerate() {
        match c {
            b'[' => inside = true,
            b']' => inside = false,
            b':' if !inside => cut = i,
            _ => {}
        }
        if cut != rb.len() {
            break;
        }
    }
    let host = &rest[..cut];
    let port = if cut < rest.len() { &rest[cut + 1..] } else { "" };
    if host.is_empty() {
        return None;
    }
    if !port.is_empty() {
        if !all_in(port, DEC) {
            return None;
        }
        let p = port.trim_start_matches('0');
        if p.len() > 5 || format!("0{}", p).parse::<u32>().unwrap_or(u32::MAX) > 65535 {
            return None;
        }
    }
    whatwg_host(host)
}

// ---- absolute URLs: what new URL(raw).pathname + .search give --------------------------------------------------------

const PATH_ENCODE: &[u8] = b" \"#<>?`{}";
const QUERY_ENCODE: &[u8] = b" \"#<>'";

fn pct_encode(s: &str, extra: &[u8]) -> String {
    let mut b = String::with_capacity(s.len());
    for c in s.chars() {
        let r = c as u32;
        if r < 0x20 || r > 0x7E || (r < 0x80 && extra.contains(&(r as u8))) {
            let mut buf = [0u8; 4];
            for x in c.encode_utf8(&mut buf).bytes() {
                b.push_str(&format!("%{:02X}", x));
            }
            continue;
        }
        b.push(c);
    }
    b
}

/// s starts with the lower-case ASCII prefix p, ignoring ASCII case only.
pub(crate) fn has_prefix_fold(s: &str, p: &str) -> bool {
    s.len() >= p.len() && s.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
}

/// pathname + search of an http(s) URL; None where new URL(raw) throws.
pub(crate) fn whatwg_path_search(raw: &str) -> Option<String> {
    let s: String = raw.trim_matches(|c: char| (c as u32) <= 0x20).chars().filter(|&c| !matches!(c, '\t' | '\n' | '\r')).collect();
    let s = if has_prefix_fold(&s, "http:") {
        &s[5..]
    } else if has_prefix_fold(&s, "https:") {
        &s[6..]
    } else {
        return None;
    };
    let s = s.trim_start_matches(['/', '\\']);
    let end = s.find(['/', '\\', '?', '#']).unwrap_or(s.len());
    whatwg_authority_host(&s[..end])?;
    let mut s = &s[end..];
    if let Some(h) = s.find('#') {
        s = &s[..h];
    }
    let (mut path_str, query, has_query) = match s.find('?') {
        Some(q) => (&s[..q], &s[q + 1..], true),
        None => (s, "", false),
    };
    if path_str.starts_with('/') || path_str.starts_with('\\') {
        path_str = &path_str[1..];
    }
    let pieces = split_any(path_str, "/\\");
    let mut path: Vec<String> = Vec::new();
    let count = pieces.len();
    for (k, piece) in pieces.into_iter().enumerate() {
        let last = k == count - 1;
        match piece.to_lowercase().as_str() {
            ".." | ".%2e" | "%2e." | "%2e%2e" => {
                path.pop();
                if last {
                    path.push(String::new());
                }
            }
            "." | "%2e" => {
                if last {
                    path.push(String::new());
                }
            }
            _ => path.push(pct_encode(piece, PATH_ENCODE)),
        }
    }
    let search = if has_query && !query.is_empty() { format!("?{}", pct_encode(query, QUERY_ENCODE)) } else { String::new() };
    Some(format!("/{}{}", path.join("/"), search))
}
