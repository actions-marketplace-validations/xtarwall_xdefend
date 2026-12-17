//! gzip / zlib / raw DEFLATE (RFC 1952, 1950, 1951) with a bounded output, written here so the core needs no
//! compression dependency. Semantics of the Go port's inflate: at most max bytes (a zip bomb stops there), one gzip
//! member, no trailing bytes, checksums checked.

#[derive(Debug, PartialEq)]
enum Err {
    Truncated,
    Corrupt,
}

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    bit: u64,
    n: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, k: u32) -> Result<u32, Err> {
        while self.n < k {
            let b = *self.d.get(self.pos).ok_or(Err::Truncated)?;
            self.pos += 1;
            self.bit |= (b as u64) << self.n;
            self.n += 8;
        }
        let v = (self.bit & ((1u64 << k) - 1)) as u32;
        self.bit >>= k;
        self.n -= k;
        Ok(v)
    }
    fn align(&mut self) {
        self.bit = 0;
        self.n = 0;
    }
}

struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

fn huff(lengths: &[u8]) -> Result<Huff, Err> {
    let mut count = [0u16; 16];
    for &l in lengths {
        count[l as usize] += 1;
    }
    let mut left: i32 = 1;
    for len in 1..16 {
        left <<= 1;
        left -= count[len] as i32;
        if left < 0 {
            return Err(Err::Corrupt); // over-subscribed
        }
    }
    let mut offs = [0u16; 16];
    for len in 1..15 {
        offs[len + 1] = offs[len] + count[len];
    }
    let mut symbol = vec![0u16; lengths.len()];
    for (sym, &l) in lengths.iter().enumerate() {
        if l != 0 {
            symbol[offs[l as usize] as usize] = sym as u16;
            offs[l as usize] += 1;
        }
    }
    Ok(Huff { count, symbol })
}

fn decode(b: &mut Bits, h: &Huff) -> Result<u16, Err> {
    let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
    for len in 1..16 {
        code |= b.need(1)? as i32;
        let count = h.count[len] as i32;
        if code - count < first {
            return h.symbol.get((index + (code - first)) as usize).copied().ok_or(Err::Corrupt);
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    Err(Err::Corrupt)
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// Inflates a raw DEFLATE stream into out until it ends (Ok(true)) or out holds more than cap bytes (Ok(false)).
fn inflate_raw(b: &mut Bits, out: &mut Vec<u8>, cap: usize) -> Result<bool, Err> {
    loop {
        let last = b.need(1)?;
        let typ = b.need(2)?;
        match typ {
            0 => {
                b.align();
                let h = b.d.get(b.pos..b.pos + 4).ok_or(Err::Truncated)?;
                let len = u16::from_le_bytes([h[0], h[1]]);
                let nlen = u16::from_le_bytes([h[2], h[3]]);
                if len != !nlen {
                    return Err(Err::Corrupt);
                }
                b.pos += 4;
                let len = len as usize;
                let avail = b.d.len().saturating_sub(b.pos);
                let take = len.min(avail).min(cap + 1 - out.len().min(cap + 1));
                out.extend_from_slice(&b.d[b.pos..b.pos + take]);
                b.pos += take;
                if out.len() > cap {
                    return Ok(false);
                }
                if take < len {
                    return Err(Err::Truncated);
                }
            }
            1 | 2 => {
                let (lit, dist) = if typ == 1 {
                    let mut l = [0u8; 288];
                    for (i, x) in l.iter_mut().enumerate() {
                        *x = match i {
                            0..=143 => 8,
                            144..=255 => 9,
                            256..=279 => 7,
                            _ => 8,
                        };
                    }
                    (huff(&l)?, huff(&[5u8; 30])?)
                } else {
                    let nlen = b.need(5)? as usize + 257;
                    let ndist = b.need(5)? as usize + 1;
                    let ncode = b.need(4)? as usize + 4;
                    if nlen > 286 || ndist > 30 {
                        return Err(Err::Corrupt);
                    }
                    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                    let mut cl = [0u8; 19];
                    for &o in ORDER.iter().take(ncode) {
                        cl[o] = b.need(3)? as u8;
                    }
                    let lencode = huff(&cl)?;
                    let mut lengths = vec![0u8; nlen + ndist];
                    let mut i = 0;
                    while i < nlen + ndist {
                        let sym = decode(b, &lencode)?;
                        if sym < 16 {
                            lengths[i] = sym as u8;
                            i += 1;
                            continue;
                        }
                        let (val, rep) = match sym {
                            16 => {
                                if i == 0 {
                                    return Err(Err::Corrupt);
                                }
                                (lengths[i - 1], 3 + b.need(2)? as usize)
                            }
                            17 => (0, 3 + b.need(3)? as usize),
                            _ => (0, 11 + b.need(7)? as usize),
                        };
                        if i + rep > nlen + ndist {
                            return Err(Err::Corrupt);
                        }
                        for _ in 0..rep {
                            lengths[i] = val;
                            i += 1;
                        }
                    }
                    if lengths[256] == 0 {
                        return Err(Err::Corrupt);
                    }
                    (huff(&lengths[..nlen])?, huff(&lengths[nlen..])?)
                };
                loop {
                    let sym = decode(b, &lit)?;
                    if sym < 256 {
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let s = (sym - 257) as usize;
                        if s >= 29 {
                            return Err(Err::Corrupt);
                        }
                        let len = LBASE[s] as usize + b.need(LEXT[s] as u32)? as usize;
                        let ds = decode(b, &dist)? as usize;
                        if ds >= 30 {
                            return Err(Err::Corrupt);
                        }
                        let d = DBASE[ds] as usize + b.need(DEXT[ds] as u32)? as usize;
                        if d > out.len() {
                            return Err(Err::Corrupt);
                        }
                        for _ in 0..len {
                            let c = out[out.len() - d];
                            out.push(c);
                        }
                    }
                    if out.len() > cap {
                        return Ok(false);
                    }
                }
            }
            _ => return Err(Err::Corrupt),
        }
        if last == 1 {
            b.align();
            return Ok(true);
        }
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &x in data {
        c ^= x as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}

enum Head {
    Ok(usize),
    Cut,
    Bad,
}

fn gzip_head(d: &[u8]) -> Head {
    if d.len() < 10 {
        return if d.len() >= 2 && (d[0] != 0x1f || d[1] != 0x8b) || (d.len() == 1 && d[0] != 0x1f) { Head::Bad } else { Head::Cut };
    }
    if d[0] != 0x1f || d[1] != 0x8b || d[2] != 8 || d[3] & 0xE0 != 0 {
        return Head::Bad;
    }
    let flg = d[3];
    let mut p = 10;
    if flg & 4 != 0 {
        let x = match d.get(p..p + 2) {
            Some(x) => u16::from_le_bytes([x[0], x[1]]) as usize,
            None => return Head::Cut,
        };
        p += 2 + x;
        if p > d.len() {
            return Head::Cut;
        }
    }
    for f in [8u8, 16u8] {
        if flg & f != 0 {
            match d.get(p..).and_then(|r| r.iter().position(|&c| c == 0)) {
                Some(z) => p += z + 1,
                None => return Head::Cut,
            }
        }
    }
    if flg & 2 != 0 {
        let x = match d.get(p..p + 2) {
            Some(x) => u16::from_le_bytes([x[0], x[1]]) as u32,
            None => return Head::Cut,
        };
        if crc32(&d[..p]) & 0xFFFF != x {
            return Head::Bad;
        }
        p += 2;
    }
    Head::Ok(p)
}

/// A gzip / deflate body, at most max bytes, and whether that is all of it: (out, whole, ok). ok is false when the
/// bytes do not inflate, or hold more than one gzip member or trailing bytes (the app may read those).
pub(crate) fn inflate(raw: &[u8], enc: &str, max: usize, complete: bool) -> (Vec<u8>, bool, bool) {
    let gz = matches!(enc, "gzip" | "x-gzip");
    if !gz && enc != "deflate" {
        return (Vec::new(), false, false);
    }
    let start = if gz {
        match gzip_head(raw) {
            Head::Ok(p) => p,
            Head::Cut => return (Vec::new(), false, !complete),
            Head::Bad => return (Vec::new(), false, false),
        }
    } else {
        if raw.len() < 2 {
            return (Vec::new(), false, !complete);
        }
        let (cmf, flg) = (raw[0] as u32, raw[1] as u32);
        if cmf & 0x0F != 8 || (cmf >> 4) > 7 || (cmf * 256 + flg) % 31 != 0 || flg & 0x20 != 0 {
            return (Vec::new(), false, false);
        }
        2
    };
    let mut b = Bits { d: raw, pos: start, bit: 0, n: 0 };
    let mut out = Vec::new();
    let res = inflate_raw(&mut b, &mut out, max);
    match res {
        Ok(false) => {
            out.truncate(max);
            (out, false, true)
        }
        Err(Err::Truncated) => {
            if complete {
                (Vec::new(), false, false)
            } else {
                (out, false, true)
            }
        }
        Err(Err::Corrupt) => (Vec::new(), false, false),
        Ok(true) => {
            let tail = if gz { 8 } else { 4 };
            let t = match raw.get(b.pos..b.pos + tail) {
                Some(t) => t,
                None => return if complete { (Vec::new(), false, false) } else { (out, false, true) },
            };
            let good = if gz {
                u32::from_le_bytes([t[0], t[1], t[2], t[3]]) == crc32(&out) && u32::from_le_bytes([t[4], t[5], t[6], t[7]]) == out.len() as u32
            } else {
                u32::from_be_bytes([t[0], t[1], t[2], t[3]]) == adler32(&out)
            };
            if !good {
                return (Vec::new(), false, false);
            }
            if !complete {
                return (out, false, true);
            }
            if b.pos + tail < raw.len() {
                return (Vec::new(), false, false); // a second member or trailing bytes
            }
            (out, true, true)
        }
    }
}
