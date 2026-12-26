//! RESPONSE TRIPWIRE (opt-in, default OFF; `Options::response_tripwire`), ported from guard.js through the Go port: the
//! tower layer inspects the OUTGOING response for operator-planted honey-markers (a canary API key, a secret-file
//! sentinel). Block mode refuses a response that carries one (403 Forbidden text/plain, the original body dropped and
//! every header the app set removed) so a data dump never leaves the app; observe mode delivers the body unchanged and
//! records a `response_tripwire` event. Same limits as the JS guard (conformance/tripwire-cases.json): each marker 8-512
//! characters counted as JS counts them (UTF-16 code units), at most 256 distinct, the first `max_scan` bytes (default
//! 65536, clamped to [256, 262144]) decoded as UTF-8 (and, for a windows-1252 / ISO-8859-1 or UTF-16 charset named in
//! Content-Type, decoded from that charset too). FAIL OPEN: an error in the tripwire delivers the original response
//! (`on_error` told).
//!
//! Never silent (conformance expectStrict): a response with a Content-Encoding other than identity is delivered
//! unscanned with a `not_scannable` event EVERY time (`on_error` is warned once per guard); a body in a charset the crate
//! cannot decode is still scanned as UTF-8 (a hit is refused / observed) and, when clean and not empty, gets a
//! `not_scannable` event, as does a clean 206 / Content-Range partial body; a block-mode text/event-stream goes live and is still counted up to `max_scan` (a delivered marker is
//! recorded as "observed"); observe mode records as soon as `max_scan` bytes passed, else at the end of the body, on a
//! body error, or when the body is dropped (a client that disconnects early cannot skip it). In block mode the inner
//! service sees the request without Range / If-Range / Accept-Charset and with Accept-Encoding: identity, so the body it
//! writes is whole and scannable (and no charset parameter in Accept).
//!
//! A body that starts with a byte-order mark (UTF-8, UTF-16LE/BE, UTF-32LE/BE) is also decoded in the encoding the BOM
//! names, whatever charset the response declares (browsers let the BOM win). A response with a non-empty offload header
//! (X-Accel-Redirect, X-Sendfile, X-LiteSpeed-Location, X-Lighttpd-Send-File) hands a file to the front server that the
//! guard never sees: it gets a not_scannable event (reason "offload"), and the body the guard holds is still scanned (a
//! block-mode hit is refused). Every not_scannable event carries `Event::reason`: "encoding", "charset", "partial",
//! "offload", "upgrade" (a 101) or "unscanned" (a layer or adapter that cannot see the response); `on_error` is warned
//! once per guard per reason.

use crate::{Info, XDefend};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

/// The response tripwire's settings (`Options::response_tripwire`). None, or an empty `markers` list, = off.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResponseTripwire {
    /// opaque strings that must never leave the app (each 8-512 characters as JS counts them, at most 256 distinct).
    /// Empty = off; a non-empty list with no usable marker PANICS at `XDefend::new` (a typo'd list would silently leave
    /// the tripwire off).
    pub markers: Vec<String>,
    /// response bytes scanned (default 65536, clamped to [256, 262144], a fraction floored); a marker beyond is not seen
    pub max_scan: Option<f64>,
    /// None / "open" / "closed"; any other value panics at `XDefend::new`. Accepted for parity with the JS option; the
    /// crate never waits on a timer (as the Go port and the JS express() adapter), so it has no effect here.
    pub on_timeout: Option<String>,
}

pub(crate) const MARKER_MIN: usize = 8;
pub(crate) const MARKER_MAX: usize = 512;
pub(crate) const MARKER_COUNT: usize = 256;
const MAX_SCAN: crate::spec::Clamp = crate::spec::Clamp { default: 65536.0, min: 256.0, max: 262144.0 };

pub(crate) struct TripConfig {
    pub markers: Vec<String>,
    pub max_scan: usize,
}

/// guard.js order: on_timeout checked first, then the markers; panics where guard.js throws; None = off.
pub(crate) fn parse(rt: Option<&ResponseTripwire>) -> Option<TripConfig> {
    let rt = rt?;
    match rt.on_timeout.as_deref() {
        None | Some("open") | Some("closed") => {}
        Some(t) => panic!("live guard: responseTripwire.onTimeout must be \"open\" or \"closed\" (got {:?})", t.chars().take(30).collect::<String>()),
    }
    if rt.markers.is_empty() {
        return None;
    }
    let mut keep: Vec<String> = Vec::new();
    for m in &rt.markers {
        if keep.len() >= MARKER_COUNT {
            break;
        }
        let n = m.encode_utf16().count();
        if n >= MARKER_MIN && n <= MARKER_MAX && !keep.contains(m) {
            keep.push(m.clone());
        }
    }
    if keep.is_empty() {
        panic!("live guard: responseTripwire.markers had no usable marker (each must be a string of 8-512 characters)");
    }
    Some(TripConfig { markers: keep, max_scan: crate::clamp_opt(rt.max_scan, MAX_SCAN).floor() as usize })
}

/// The charset a response body is scanned in, besides UTF-8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Charset {
    Utf8,
    /// windows-1252 (WHATWG decodes every ISO-8859-1 / Latin-1 label as windows-1252, so a browser shows it so)
    Win1252,
    Utf16Le,
    Utf16Be,
    /// a UTF-16 label other than an explicit "utf-16le" ("utf-16", "unicode", "ucs-2", ...): read both little- and
    /// big-endian (a BOM-less "utf-16" body is big-endian per RFC 2781; WHATWG reads it little-endian), as guard.js
    Utf16Both,
}

/// The charset named in a Content-Type: Ok(Utf8) when none (or UTF-8 / ASCII), Err(name) for one the crate cannot decode.
pub(crate) fn charset_of(ct: &str) -> Result<Charset, String> {
    for p in ct.split(';').skip(1) {
        let (k, v) = match p.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        if !k.trim().eq_ignore_ascii_case("charset") {
            continue;
        }
        let v = v.trim().trim_matches('"').trim().to_ascii_lowercase();
        return match v.as_str() {
            "" | "utf-8" | "utf8" | "unicode-1-1-utf-8" | "us-ascii" | "ascii" => Ok(Charset::Utf8),
            "windows-1252" | "cp1252" | "x-cp1252" | "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "iso-ir-100" | "latin1" | "latin-1" | "l1" | "cp819" | "ibm819" => Ok(Charset::Win1252),
            // an explicit utf-16le is read little-endian only; every other UTF-16LE label both ways (guard.js); a
            // byte-order mark overrides either
            "utf-16le" => Ok(Charset::Utf16Le),
            "utf-16" | "unicode" | "ucs-2" | "csunicode" | "iso-10646-ucs-2" | "unicodefeff" => Ok(Charset::Utf16Both),
            "utf-16be" | "unicodefffe" => Ok(Charset::Utf16Be),
            _ => Err(v.chars().take(40).collect()),
        };
    }
    Ok(Charset::Utf8)
}

const W1252: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

fn decode(b: &[u8], cs: Charset) -> Vec<String> {
    match cs {
        Charset::Utf8 => Vec::new(),
        Charset::Utf16Both => vec![decode1(b, Charset::Utf16Le), decode1(b, Charset::Utf16Be)],
        _ => vec![decode1(b, cs)],
    }
}

fn decode1(b: &[u8], cs: Charset) -> String {
    match cs {
        Charset::Utf8 | Charset::Utf16Both => String::from_utf8_lossy(b).into_owned(),
        Charset::Win1252 => b.iter().map(|&c| if (0x80..0xA0).contains(&c) { char::from_u32(W1252[(c - 0x80) as usize] as u32).unwrap_or('\u{FFFD}') } else { c as char }).collect(),
        Charset::Utf16Le | Charset::Utf16Be => {
            let (mut le, mut b) = (cs == Charset::Utf16Le, b);
            if b.len() >= 2 && (b[..2] == [0xFF, 0xFE] || b[..2] == [0xFE, 0xFF]) {
                le = b[0] == 0xFF;
                b = &b[2..];
            }
            let units: Vec<u16> = b
                .chunks(2)
                .map(|p| {
                    if p.len() == 2 {
                        if le {
                            u16::from_le_bytes([p[0], p[1]])
                        } else {
                            u16::from_be_bytes([p[0], p[1]])
                        }
                    } else {
                        0xFFFD
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
    }
}

/// The body's reading in the encoding a leading byte-order mark names, None for no BOM (or a UTF-8 BOM, which the
/// UTF-8 reading already covers). UTF-32 is checked first: FF FE 00 00 also starts like UTF-16LE.
fn bom_reading(b: &[u8]) -> Option<String> {
    if b.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || b.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        let le = b[0] == 0xFF;
        return Some(
            b[4..]
                .chunks(4)
                .map(|p| {
                    if p.len() < 4 {
                        return '\u{FFFD}';
                    }
                    let u = if le { u32::from_le_bytes([p[0], p[1], p[2], p[3]]) } else { u32::from_be_bytes([p[0], p[1], p[2], p[3]]) };
                    char::from_u32(u).unwrap_or('\u{FFFD}')
                })
                .collect(),
        );
    }
    if b.starts_with(&[0xFF, 0xFE]) {
        return Some(decode1(b, Charset::Utf16Le)); // decode1 reads the BOM and skips it
    }
    if b.starts_with(&[0xFE, 0xFF]) {
        return Some(decode1(b, Charset::Utf16Be));
    }
    None
}

/// How many distinct markers appear in the first `cap` bytes, decoded as UTF-8 (an invalid or cut sequence is
/// U+FFFD, as the WHATWG decoder does), for another charset decoded from it as well, and in the encoding a leading BOM
/// names (whatever the declared charset).
fn count(buf: &[u8], cap: usize, markers: &[String], cs: Charset) -> usize {
    let head = &buf[..buf.len().min(cap)];
    let text = String::from_utf8_lossy(head);
    let mut alt = decode(head, cs);
    if let Some(b) = bom_reading(head) {
        alt.push(b);
    }
    markers.iter().filter(|m| text.contains(m.as_str()) || alt.iter().any(|a| a.contains(m.as_str()))).count()
}

/// The response headers that hand the body to the front server (nginx, Apache, LiteSpeed, lighttpd).
#[cfg_attr(not(any(feature = "tower", feature = "actix")), allow(dead_code))]
pub(crate) const OFFLOAD: [&str; 4] = ["x-accel-redirect", "x-sendfile", "x-litespeed-location", "x-lighttpd-send-file"];

/// An Accept header without any charset parameter (guard.js tripStripAcceptCharset): media ranges and their parameters
/// parsed quoted-string aware, every parameter NAMED charset dropped, the rest re-serialised; if "charset" still appears
/// anywhere the result is `*/*`.
pub fn strip_accept_charset(acc: &str) -> String {
    let mut ranges: Vec<String> = Vec::new();
    for r in split_unquoted(acc, ',') {
        let mut parts = split_unquoted(&r, ';').into_iter().map(|p| p.trim().to_string());
        let media = match parts.next() {
            Some(m) if !m.is_empty() => m,
            _ => continue,
        };
        let mut out = vec![media];
        out.extend(parts.filter(|p| !p.is_empty() && !p.split('=').next().unwrap_or("").trim().eq_ignore_ascii_case("charset")));
        ranges.push(out.join(";"));
    }
    let out = ranges.join(", ");
    if out.is_empty() || out.to_ascii_lowercase().contains("charset") {
        "*/*".to_string()
    } else {
        out
    }
}

fn split_unquoted(s: &str, sep: char) -> Vec<String> {
    let (mut out, mut cur, mut q, mut esc) = (Vec::new(), String::new(), false, false);
    for ch in s.chars() {
        if q {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                q = false;
            }
            continue;
        }
        if ch == '"' {
            q = true;
            cur.push(ch);
        } else if ch == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

/// The Content-Encoding that makes a body unscannable (lower case), None for none / identity.
pub(crate) fn encoded_as<'a>(values: impl Iterator<Item = &'a [u8]>) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        for p in String::from_utf8_lossy(v).split(',') {
            let p = p.trim().to_ascii_lowercase();
            if !p.is_empty() && p != "identity" {
                out.push(p);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join(", ").chars().take(40).collect())
    }
}

/// text/event-stream (a block-mode stream that goes live, still counted)
pub(crate) fn event_stream(ct: &str) -> bool {
    let t = ct.trim_start();
    t.len() >= 17 && t[..17].eq_ignore_ascii_case("text/event-stream") && !t[17..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
}

impl XDefend {
    pub(crate) fn trip_cap(&self) -> usize {
        self.trip.as_ref().map(|t| t.max_scan).unwrap_or(0)
    }

    /// the marker count of a held or counted head; FAIL OPEN: a panic counts 0 (on_error told)
    pub(crate) fn trip_count(&self, buf: &[u8], cs: Charset) -> usize {
        let t = match &self.trip {
            Some(t) => t,
            None => return 0,
        };
        match catch_unwind(AssertUnwindSafe(|| count(buf, t.max_scan, &t.markers, cs))) {
            Ok(n) => n,
            Err(_) => {
                self.on_error("xdefend: response tripwire: panic while scanning (the response was delivered)");
                0
            }
        }
    }

    /// a response_tripwire event: action "blocked" or "observed", ref = the count of distinct markers found
    pub(crate) fn trip_event(&self, info: &Info, action: &str, n: usize) {
        self.emit(|| self.build_event("response_tripwire", action, None, Some(&n.to_string()), info));
        // as guard.js emitTripTasks: the reporter gets it too, with the minimal rule-match fields (never a marker or
        // body); not_scannable stays local
        self.report("response.tripwire", action, info);
    }

    /// a response passed (partly) unscanned: a not_scannable event (no ref, `reason` set) EVERY time; `warning` goes to
    /// on_error once per guard per reason (a mounting mistake should not flood the error log, but no response passes
    /// silently)
    pub(crate) fn trip_not_scannable(&self, info: &Info, reason: &'static str, warning: &str) {
        let first = match self.trip_warned.lock() {
            Ok(mut w) => w.insert(reason),
            Err(p) => p.into_inner().insert(reason),
        };
        if first {
            self.on_error(warning);
        }
        self.emit(|| {
            let mut e = self.build_event("response_tripwire", "not_scannable", None, None, info);
            e.reason = Some(reason.to_string());
            e
        });
    }
}

pub(crate) fn charset_warning(name: &str) -> String {
    format!("response tripwire: a response declares the charset {}, which cannot be decoded here; only its UTF-8 reading was scanned (each such response gets a not_scannable event)", name)
}

pub(crate) fn partial_warning() -> String {
    "response tripwire: a 206 / Content-Range partial response was delivered with only the part seen scanned (a marker may be split across ranges; each such response gets a not_scannable event)"
        .to_string()
}

#[cfg_attr(not(any(feature = "tower", feature = "actix")), allow(dead_code))]
pub(crate) fn offload_warning() -> String {
    "response tripwire: a response carried an offload header (X-Accel-Redirect / X-Sendfile / X-LiteSpeed-Location / X-Lighttpd-Send-File): the front server sends a file the guard never sees (each such response gets a not_scannable event)".to_string()
}

pub(crate) fn not_scannable_warning(why: &str) -> String {
    format!("response tripwire: a response was not scanned ({}); mount your compression middleware OUTSIDE (wrapping) the guard so it scans the plaintext body, and send text in UTF-8 (each such response gets a not_scannable event)", why)
}

/// Counts a live body's first max_scan bytes and records a delivered marker once ("observed"): as soon as the window
/// is full, else at the end, on an error, or when dropped (a client disconnect drops the body).
pub(crate) struct Counter {
    g: Arc<XDefend>,
    info: Info,
    cs: Charset,
    buf: Vec<u8>,
    reported: bool,
    /// a clean, non-empty body still gets a not_scannable event with this reason and warning (an undecodable charset,
    /// read as UTF-8 only; a 206 / Content-Range partial body)
    flag: Option<(&'static str, String)>,
}

impl Counter {
    pub(crate) fn new(g: Arc<XDefend>, info: Info, cs: Charset, flag: Option<(&'static str, String)>) -> Counter {
        Counter { g, info, cs, buf: Vec::new(), reported: false, flag }
    }

    pub(crate) fn note(&mut self, d: &[u8]) {
        if self.reported {
            return;
        }
        let cap = self.g.trip_cap();
        let room = cap.saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&d[..d.len().min(room)]);
        if self.buf.len() >= cap {
            self.report();
        }
    }

    pub(crate) fn report(&mut self) {
        if self.reported {
            return;
        }
        self.reported = true;
        let n = self.g.trip_count(&self.buf, self.cs);
        if n > 0 {
            self.g.trip_event(&self.info, "observed", n);
        } else if !self.buf.is_empty() {
            if let Some((r, w)) = self.flag.take() {
                self.g.trip_not_scannable(&self.info, r, &w);
            }
        }
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        self.report();
    }
}

#[cfg(feature = "tower")]
pub use tower_body::{ResponseBody, TripBody};

#[cfg(feature = "tower")]
pub(crate) use tower_body::respond;

#[cfg(feature = "tower")]
mod tower_body {
    use super::{charset_of, charset_warning, encoded_as, event_stream, not_scannable_warning, offload_warning, partial_warning, Counter, OFFLOAD};
    use crate::{Info, XDefend};
    use bytes::Bytes;
    use http::{HeaderValue, Response, StatusCode};
    use http_body::{Body as HttpBody, Frame, SizeHint};
    use http_body_util::BodyExt;
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    type BoxError = Box<dyn std::error::Error + Send + Sync>;

    /// A response body type `XDefendTripLayer` (`XDefendLayer::tripwire()`) can answer with: the guard's own text answer,
    /// and the app's body re-wrapped around a `TripBody` that scans it. Implemented for axum's `Body` (feature `axum`)
    /// and http-body-util's `BoxBody` / `UnsyncBoxBody` with `Bytes` data; implement it for your own boxed body type.
    pub trait ResponseBody: HttpBody<Data = Bytes> + Send + Sized + 'static {
        /// the guard's own answer (403 / 404 / 401 / 429 text)
        fn from_text(text: String) -> Self;
        /// the app's body, scanned by the response tripwire
        fn from_trip(body: TripBody<Self>) -> Self;
    }

    #[cfg(feature = "axum")]
    impl ResponseBody for axum::body::Body {
        fn from_text(text: String) -> Self {
            axum::body::Body::from(text)
        }
        fn from_trip(body: TripBody<Self>) -> Self {
            axum::body::Body::new(body)
        }
    }

    impl<E: Into<BoxError> + Send + Sync + 'static> ResponseBody for http_body_util::combinators::BoxBody<Bytes, E> {
        fn from_text(text: String) -> Self {
            http_body_util::Full::new(Bytes::from(text)).map_err(|e: std::convert::Infallible| match e {}).boxed()
        }
        fn from_trip(body: TripBody<Self>) -> Self {
            http_body_util::combinators::BoxBody::new(body)
        }
    }

    impl<E: Into<BoxError> + Send + 'static> ResponseBody for http_body_util::combinators::UnsyncBoxBody<Bytes, E> {
        fn from_text(text: String) -> Self {
            http_body_util::Full::new(Bytes::from(text)).map_err(|e: std::convert::Infallible| match e {}).boxed_unsync()
        }
        fn from_trip(body: TripBody<Self>) -> Self {
            http_body_util::combinators::UnsyncBoxBody::new(body)
        }
    }

    /// The app's response body under the response tripwire: the frames held for the scan first (block mode), then the
    /// rest of the stream, its first max_scan bytes counted where a delivered marker must still be recorded.
    pub struct TripBody<B: HttpBody> {
        held: VecDeque<Frame<Bytes>>,
        err: Option<B::Error>,
        rest: Option<Pin<Box<B>>>,
        /// the original size hint (held + rest), as the app's body gave it before any frame was read
        hint: Option<SizeHint>,
        sent: u64,
        counter: Option<Counter>,
    }

    // no field is ever pinned in place: the inner body lives in its own Pin<Box<_>>
    impl<B: HttpBody> Unpin for TripBody<B> {}

    impl<B: HttpBody<Data = Bytes>> TripBody<B> {
        fn report(&mut self) {
            if let Some(c) = self.counter.as_mut() {
                c.report();
            }
        }
    }

    impl<B: HttpBody<Data = Bytes>> HttpBody for TripBody<B> {
        type Data = Bytes;
        type Error = B::Error;

        fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
            let this = self.get_mut();
            if let Some(f) = this.held.pop_front() {
                this.sent += f.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                return Poll::Ready(Some(Ok(f)));
            }
            if let Some(e) = this.err.take() {
                return Poll::Ready(Some(Err(e)));
            }
            let r = match this.rest.as_mut() {
                Some(r) => r,
                None => {
                    this.report();
                    return Poll::Ready(None);
                }
            };
            match r.as_mut().poll_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(f))) => {
                    if let Some(d) = f.data_ref() {
                        this.sent += d.len() as u64;
                        if let Some(c) = this.counter.as_mut() {
                            c.note(d);
                        }
                    }
                    Poll::Ready(Some(Ok(f)))
                }
                Poll::Ready(Some(Err(e))) => {
                    this.rest = None;
                    this.report();
                    Poll::Ready(Some(Err(e)))
                }
                Poll::Ready(None) => {
                    this.rest = None;
                    this.report();
                    Poll::Ready(None)
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.held.is_empty() && self.err.is_none() && self.rest.as_ref().map_or(true, |r| r.is_end_stream())
        }

        fn size_hint(&self) -> SizeHint {
            match &self.hint {
                Some(h) => match h.exact() {
                    Some(e) => SizeHint::with_exact(e.saturating_sub(self.sent)),
                    None => {
                        let mut out = SizeHint::new();
                        let lower = h.lower().saturating_sub(self.sent);
                        out.set_lower(lower);
                        if let Some(u) = h.upper() {
                            out.set_upper(u.saturating_sub(self.sent).max(lower));
                        }
                        out
                    }
                },
                None => self.rest.as_ref().map(|r| r.size_hint()).unwrap_or_else(|| SizeHint::with_exact(0)),
            }
        }
    }

    fn header_text(h: &http::HeaderMap, name: http::header::HeaderName) -> String {
        h.get_all(name).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect::<Vec<_>>().join(", ")
    }

    /// The tripwire over one response of the inner service (`info` = the request, for the event).
    pub(crate) async fn respond<R: ResponseBody>(g: Arc<XDefend>, info: Info, block: bool, res: Response<R>) -> Response<R> {
        if res.status() == StatusCode::SWITCHING_PROTOCOLS {
            // an upgrade (WebSocket): what follows is the upgraded connection, never this body
            g.trip_not_scannable(&info, "upgrade", &not_scannable_warning("an upgraded connection"));
            return res;
        }
        if let Some(enc) = encoded_as(res.headers().get_all(http::header::CONTENT_ENCODING).iter().map(|v| v.as_bytes())) {
            g.trip_not_scannable(&info, "encoding", &not_scannable_warning(&format!("{}-encoded", enc)));
            return res;
        }
        let ct = header_text(res.headers(), http::header::CONTENT_TYPE);
        // an undecodable charset is still scanned as UTF-8 (a hit is refused / observed); a clean, non-empty body then
        // gets a not_scannable event, as does a clean 206 / Content-Range partial body (guard.js)
        let (cs, flag) = match charset_of(&ct) {
            Ok(cs) => (cs, None),
            Err(name) => (super::Charset::Utf8, Some(("charset", charset_warning(&name)))),
        };
        let partial = res.status() == StatusCode::PARTIAL_CONTENT || res.headers().contains_key(http::header::CONTENT_RANGE);
        let flag = flag.or_else(|| partial.then(|| ("partial", partial_warning())));
        // an offload header (non-empty): the file the front server sends is never seen, so one not_scannable "offload"
        // event (instead of a charset / partial one) unless a marker in the body the guard holds gets it refused
        let offload = OFFLOAD.iter().any(|h| res.headers().get_all(*h).iter().any(|v| !String::from_utf8_lossy(v.as_bytes()).trim().is_empty()));
        let (parts, body) = res.into_parts();
        let mut body = Box::pin(body);
        if !block || event_stream(&ct) {
            // observe mode, or a block-mode event stream (live): delivered as it comes, its first max_scan bytes counted
            let flag = if offload {
                g.trip_not_scannable(&info, "offload", &offload_warning());
                None
            } else {
                flag
            };
            let t = TripBody { held: VecDeque::new(), err: None, rest: Some(body), hint: None, sent: 0, counter: Some(Counter::new(g, info, cs, flag)) };
            return Response::from_parts(parts, R::from_trip(t));
        }
        // block mode: hold the frames until max_scan body bytes or the end (a trailer frame is held, never counted), then
        // refuse or release them. A single frame that crosses max_scan is held whole (it is already in memory) and the
        // rest of the stream is never held.
        let hint = body.size_hint();
        let cap = g.trip_cap();
        let (mut held, mut buf, mut err) = (VecDeque::new(), Vec::new(), None);
        let mut ended = false;
        while buf.len() < cap {
            match body.frame().await {
                None => {
                    ended = true;
                    break;
                }
                Some(Ok(f)) => {
                    if let Some(d) = f.data_ref() {
                        let room = cap - buf.len();
                        buf.extend_from_slice(&d[..d.len().min(room)]);
                    }
                    held.push_back(f);
                }
                Some(Err(e)) => {
                    // the app's body failed: what is held is still scanned first (a hit is refused); a clean head is
                    // delivered, then the error
                    err = Some(e);
                    ended = true;
                    break;
                }
            }
        }
        let n = g.trip_count(&buf, cs);
        if n > 0 {
            drop(body);
            drop(held);
            g.trip_event(&info, "blocked", n);
            let sp = crate::spec::spec();
            let mut r = Response::new(R::from_text(sp.blocked.text.clone()));
            *r.status_mut() = StatusCode::from_u16(sp.blocked.status).unwrap_or(StatusCode::FORBIDDEN);
            *r.version_mut() = parts.version;
            if let Ok(v) = HeaderValue::from_str(&sp.content_type) {
                r.headers_mut().insert(http::header::CONTENT_TYPE, v);
            }
            return r;
        }
        if offload {
            g.trip_not_scannable(&info, "offload", &offload_warning());
        } else if let Some((r, w)) = flag {
            if !buf.is_empty() {
                g.trip_not_scannable(&info, r, &w);
            }
        }
        let rest = if ended { None } else { Some(body) };
        Response::from_parts(parts, R::from_trip(TripBody { held, err, rest, hint: Some(hint), sent: 0, counter: None }))
    }
}
