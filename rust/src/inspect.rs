//! The framework-neutral middleware: what an adapter (tower, actix-web) reads from a request and hands the guard.
//! It reads the RAW request target (never a path the server already decoded), the headers (a repeated header joined
//! as Node joins it, every raw value kept for the decoy canary check), the source IP and, with body inspection on,
//! the body, by the shared body policy (go/middleware.go): every body is read whatever its Content-Type, up to
//! max_read bytes, and the guard runs once per VIEW of it, each view whole; a multipart body is scanned strictly, up
//! to max_upload bytes, spooled (memory up to 1 MiB, then a temporary file) and replayed. A body the guard could not
//! read whole is "too-large" (413 in block mode) or "encoding" (415); one it cannot read the way the app would is
//! uninspectable (403 in block mode). The app always gets every byte read, followed by the rest of the stream.

use crate::body::{body_info, body_plan, Kind};
use crate::jsutil::latin1;
use crate::multipart::{start, PartReader, Scan, Spool, Start};
use crate::spec::{pat, spec};
use crate::{Body, BodyViews, Decision, Info, Mode, Response, XDefend, UNSCANNED_ID};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

/// What an adapter knows about a request before its body.
#[derive(Clone, Debug, Default)]
pub struct RequestHead {
    pub method: String,
    /// the raw path and query as the server read them (still percent-encoded)
    pub target: String,
    /// every header in order (repeats kept), names in lower case, raw value bytes
    pub headers: Vec<(String, Vec<u8>)>,
    /// the peer address of the connection ("" when unknown)
    pub peer: String,
    /// the source IP your own function gave (overrides the peer and proxy_hops)
    pub ip: Option<String>,
    /// false when the request carries no body at all
    pub has_body: bool,
}

/// What the guard saw, put in the request extensions for your handler.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// the rule that matched (also in observe mode)
    pub rule: Option<String>,
    /// "too-large" or "encoding" when the body could not be read whole
    pub unread: Option<String>,
    pub mode: Mode,
    /// true when the guard had no source IP for this request: nothing is counted or blocked for it (rate limiting
    /// and decoy blocking are off for this request; see the README for axum's ConnectInfo)
    pub ip_unknown: bool,
}

/// Node's http module: a repeated header in this list keeps its FIRST value; cookie is joined with "; ", set-cookie
/// stays a list, every other repeated header is joined with ", ".
const FIRST_ONLY: &[&str] = &[
    "age",
    "authorization",
    "content-length",
    "content-type",
    "etag",
    "expires",
    "from",
    "host",
    "if-modified-since",
    "if-unmodified-since",
    "last-modified",
    "location",
    "max-forwards",
    "proxy-authorization",
    "referer",
    "retry-after",
    "server",
    "user-agent",
];

pub(crate) fn node_headers(raw: &[(String, String)]) -> Vec<(String, String)> {
    let mut names: Vec<&str> = Vec::new();
    for (k, _) in raw {
        if !names.contains(&k.as_str()) {
            names.push(k);
        }
    }
    let mut out = Vec::new();
    for n in names {
        let vs: Vec<&str> = raw.iter().filter(|(k, _)| k == n).map(|(_, v)| v.as_str()).collect();
        if vs.len() <= 1 || n == "set-cookie" {
            for v in vs {
                out.push((n.to_string(), v.to_string()));
            }
        } else if FIRST_ONLY.contains(&n) {
            out.push((n.to_string(), vs[0].to_string()));
        } else if n == "cookie" {
            out.push((n.to_string(), vs.join("; ")));
        } else {
            out.push((n.to_string(), vs.join(", ")));
        }
    }
    out
}

enum Reading {
    None,
    Plain { kind: Kind, enc: String, ct: String, buf: Vec<u8> },
    Multipart { scan: Box<Scan>, over: bool },
}

/// The bytes an adapter hands the app before the rest of the stream: the spooled multipart copy, or the chunks read.
pub struct Replay {
    pub(crate) chunks: VecDeque<Vec<u8>>,
    pub(crate) spool: Option<Spool>,
}

impl Replay {
    /// The next piece, spool first; None at the end.
    pub fn next_chunk(&mut self) -> Option<std::io::Result<Vec<u8>>> {
        if let Some(sp) = self.spool.as_mut() {
            match sp.next_chunk() {
                Some(x) => return Some(x),
                None => self.spool = None,
            }
        }
        self.chunks.pop_front().map(Ok)
    }
}

/// One request on its way through the guard: built from the head, fed the body, finished with a decision.
pub struct Inspection {
    guard: Arc<XDefend>,
    info: Info,
    reading: Reading,
    unread: &'static str,
    uninspectable: bool,
    failed: bool,
    /// the declared Content-Length (None: none, or not a number)
    content_length: Option<u64>,
    /// the request declared a body (has_body and a Content-Length that is not 0)
    declared: bool,
    /// fail_closed_unknown_length on (AUTO-SEC-W11D2 3): no body stream reached the guard (an earlier layer drained it and
    /// handed on an ended body) although the request shows one: a Content-Length over 0, or a Content-Type with no length
    drained: bool,
    replay: Replay,
}

fn ip_from(g: &XDefend, peer: &str, xff: &str) -> String {
    if g.proxy_hops > 0 {
        let parts: Vec<&str> = xff.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
        if parts.len() >= g.proxy_hops {
            let ip = parts[parts.len() - g.proxy_hops];
            if pat().ip_re.is_match(ip) {
                return ip.to_string();
            }
        }
    }
    peer.to_string()
}

impl Inspection {
    /// Starts inspecting a request. `reader` is how the app's framework reads a multipart part (None: the guard's
    /// own reading only).
    pub fn new(guard: Arc<XDefend>, head: RequestHead, reader: Option<PartReader>) -> Inspection {
        let mut ins = Inspection {
            guard: guard.clone(),
            info: Info::default(),
            reading: Reading::None,
            unread: "",
            uninspectable: false,
            failed: false,
            content_length: None,
            declared: false,
            drained: false,
            replay: Replay { chunks: VecDeque::new(), spool: None },
        };
        let r = catch_unwind(AssertUnwindSafe(|| ins.plan(head, reader)));
        if r.is_err() {
            ins.fail("xdefend: middleware: panic while reading the request head");
        }
        ins
    }

    fn fail(&mut self, msg: &str) {
        self.failed = true;
        self.guard.on_error(msg);
    }

    fn plan(&mut self, head: RequestHead, reader: Option<PartReader>) {
        let g = self.guard.clone();
        let raw: Vec<(String, String)> = head.headers.iter().map(|(k, v)| (k.to_lowercase(), latin1(v))).collect();
        let values = |n: &str| raw.iter().filter(|(k, _)| k == n).map(|(_, v)| v.clone()).collect::<Vec<_>>();
        let xff = values("x-forwarded-for").join(", ");
        self.info = Info {
            method: head.method.clone(),
            url: if head.target.is_empty() { "/".into() } else { head.target.clone() },
            headers: node_headers(&raw),
            raw_headers: raw.clone(),
            ip: match &head.ip {
                Some(ip) => ip.clone(),
                None => ip_from(&g, &head.peer, &xff),
            },
            body: Body::None,
            asn: None,
            country: None,
        };
        if self.info.ip.is_empty() {
            g.no_ip();
        }
        let content_length: Option<u64> = values("content-length").first().and_then(|v| v.trim().parse().ok());
        self.content_length = content_length;
        if !g.inspect_body || !head.has_body || content_length == Some(0) {
            // fail_closed_unknown_length on (default off): an ended body with a Content-Length over 0, or with no length
            // header at all and a Content-Type, was consumed before the guard (unread for a slammed body rule); a request
            // with neither has no body
            if g.inspect_body && !head.has_body && g.fail_closed_unknown_length {
                let some = |n: &str| values(n).iter().any(|v| !v.trim_matches([' ', '\t']).is_empty());
                self.drained = content_length.is_some_and(|n| n > 0) || (!some("content-length") && !some("transfer-encoding") && some("content-type"));
            }
            return;
        }
        self.declared = true;
        let cts = values("content-type");
        if cts.len() > 1 {
            self.uninspectable = true; // two Content-Type values: the frameworks may read either one
        }
        let ct = cts.first().cloned().unwrap_or_default();
        let (kind, enc, unread) = body_plan(&ct, &values("content-encoding").join(", "));
        if !unread.is_empty() {
            self.unread = unread;
            return;
        }
        if kind == Kind::Multipart {
            match start(&ct, g.max_read, g.max_upload, reader) {
                Start::Bad => self.uninspectable = true,
                Start::None => self.reading = Reading::Plain { kind: Kind::Any, enc: String::new(), ct, buf: Vec::new() },
                Start::Scan(_) if content_length.is_some_and(|n| n > g.max_upload as u64) => {
                    // never read or spooled; hard size cap. Strict + body.too-large off still fails closed so an
                    // un-scanned over-cap body is not released (F5 sibling).
                    self.unread = if g.strict_uploads && !g.too_large_on && g.unscanned_on { "unscanned" } else { "too-large" };
                }
                Start::Scan(scan) => {
                    self.replay.spool = Some(Spool::new());
                    self.reading = Reading::Multipart { scan, over: false };
                }
            }
            return;
        }
        if kind != Kind::Binary && content_length.is_some_and(|n| n > g.max_read as u64) && g.too_large_on && g.mode() == Mode::Block {
            self.unread = "too-large"; // answered without reading it
            return;
        }
        self.reading = Reading::Plain { kind, enc, ct, buf: Vec::new() };
    }

    /// fail_closed_unknown_length on (default off): the adapter KNOWS an earlier layer took the body before the guard
    /// (actix: Payload::None on HTTP/2, where actix-http always hands a payload; tower: an ended body whose size hint does
    /// not prove 0 bytes, as a drained hyper Incoming passed on). Unread for a slammed body rule unless the request
    /// declares Content-Length: 0; the header evidence is not needed (W13B, list 57).
    #[cfg(any(feature = "actix", feature = "tower"))]
    pub(crate) fn body_taken_upstream(&mut self) {
        if self.guard.inspect_body && self.guard.fail_closed_unknown_length && self.content_length != Some(0) && !self.wants_body() {
            self.drained = true;
        }
    }

    /// Whether the guard wants to read the body.
    pub fn wants_body(&self) -> bool {
        !matches!(self.reading, Reading::None)
    }

    /// One piece of the body, in order. Every byte is kept for the app. Returns whether the guard wants more.
    pub fn feed(&mut self, chunk: &[u8]) -> bool {
        let max = self.guard.max_read;
        match &mut self.reading {
            Reading::None => {
                self.replay.chunks.push_back(chunk.to_vec());
                false
            }
            Reading::Plain { buf, .. } => {
                self.replay.chunks.push_back(chunk.to_vec());
                let room = (max + 1).saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
                buf.len() <= max
            }
            Reading::Multipart { scan, over } => {
                if let Some(sp) = self.replay.spool.as_mut() {
                    sp.write(chunk);
                    if sp.over_budget() {
                        // every spool in the process together is past its budget: stop here, like max_upload
                        *over = true;
                        return false;
                    }
                }
                if !self.failed {
                    let r = catch_unwind(AssertUnwindSafe(|| scan.feed(chunk, false)));
                    if r.is_err() {
                        self.failed = true;
                        self.guard.on_error("xdefend: multipart: panic");
                        return false;
                    }
                }
                if scan.over_limit() {
                    *over = true;
                    return false;
                }
                true
            }
        }
    }

    /// TARPIT (contain on): the wait for this request's `Decision::tarpit` answer, as a future that owns what it needs
    /// (drop the Inspection first; dropping the future ends the wait and frees its slot).
    #[cfg(any(feature = "tower", feature = "actix"))]
    pub fn tarpit_wait(&self) -> impl std::future::Future<Output = bool> + Send + 'static {
        let p = self.guard.tarpit_permit(&self.info.ip);
        async move {
            match p {
                Some(p) => crate::contain_sleep(p).await,
                None => false,
            }
        }
    }

    /// The decision, once the body is read: `ended` = the stream ended (read whole), `read_error` = it failed.
    /// Fails open: a panic inside the guard lets the request through.
    pub fn finish(&mut self, ended: bool, read_error: bool) -> (Decision, Report) {
        let mode = self.guard.mode();
        let ip_unknown = self.info.ip.is_empty();
        if self.failed {
            return (Decision::default(), Report { mode, ip_unknown, ..Default::default() });
        }
        match catch_unwind(AssertUnwindSafe(|| self.decide(ended, read_error))) {
            Ok(x) => x,
            Err(_) => {
                self.guard.on_error("xdefend: middleware: panic");
                (Decision::default(), Report { mode, ip_unknown, ..Default::default() })
            }
        }
    }

    fn decide(&mut self, ended: bool, read_error: bool) -> (Decision, Report) {
        let g = self.guard.clone();
        if read_error {
            g.on_error("xdefend: the request body failed while the guard read it");
        }
        let mut views = BodyViews { views: Vec::new(), uninspectable: self.uninspectable, unread: self.drained };
        let mut unread = self.unread;
        // a body shorter than its known Content-Length was never fully scanned (XD035C/D)
        let short = |n: u64| ended && !read_error && self.content_length.is_some_and(|cl| n < cl);
        match &mut self.reading {
            Reading::None => {}
            Reading::Plain { kind, enc, ct, buf } => {
                let whole = ended && !read_error && buf.len() <= g.max_read;
                let (v, un, opaque) = body_info(*kind, enc, buf, whole, ct, g.max_read);
                match v {
                    Some(v) => views.views = v,
                    None => views.uninspectable = true,
                }
                unread = un;
                // an opaque binary body, a read error, a declared body that gave no bytes, or one shorter than its
                // Content-Length: unscanned, so a slammed body-reading rule refuses it (never a strict-uploads refusal)
                let n = buf.len() as u64;
                views.unread = opaque || read_error || (buf.is_empty() && self.declared) || (whole && short(n));
            }
            Reading::Multipart { scan, over } => {
                if *over {
                    unread = "too-large"; // the guard stopped at max_upload; the rest goes to the handler uninspected
                                          // a body already malformed in the bytes read stays uninspectable (fail closed wins over the size
                                          // mark, which an operator may turn off)
                    views.uninspectable |= scan.is_bad();
                    // strict + body.too-large off: the un-scanned remainder still fails closed as body.unscanned (F5 sibling)
                    if g.strict_uploads && !views.uninspectable && !g.too_large_on && g.unscanned_on {
                        unread = "unscanned";
                    }
                } else {
                    scan.feed(&[], true);
                    // a failed read, or a body shorter than its Content-Length: unscanned for a slammed body rule
                    views.unread = read_error || (scan.seen as u64) == 0 && self.declared || short(scan.seen as u64);
                    if scan.seen > 0 {
                        let unscanned = scan.unscanned();
                        views.unread |= unscanned;
                        let (v, bad, too_large) = scan.result();
                        views.views = v;
                        views.uninspectable |= bad;
                        // strict uploads, enabled-aware so the downstream gate cannot drop the block (F5). A part the
                        // guard could not fully inspect — an opaque binary part (unscanned) OR a scanned field past the
                        // read budget (too_large, within max_upload) — fails closed as body.unscanned (403) when that
                        // rule is on; when it is off the too-large signal keeps its own answer, so disabling
                        // body.unscanned loses no too-large block. Outside strict mode the too-large outcome is unchanged.
                        if g.strict_uploads && !views.uninspectable && (unscanned || too_large) {
                            if g.unscanned_on {
                                unread = "unscanned";
                            } else if too_large {
                                unread = "too-large";
                            }
                        } else if too_large {
                            unread = "too-large";
                        }
                    }
                }
            }
        }
        if unread == "too-large" && !g.too_large_on || unread == "encoding" && !g.encoding_on || unread == "unscanned" && !g.unscanned_on {
            unread = "";
            views.unread = true; // a slammed body-reading rule still refuses it (decide)
        }
        if views.uninspectable && !g.uninspect_on {
            // a body the guard cannot read the way the app would is unread for a slammed body-reading rule
            views.unread = true;
        }
        if !views.views.is_empty() || views.uninspectable || views.unread {
            self.info.body = Body::Views(views);
        }
        let (mut d, forced_body) = g.decide_full(&self.info);
        // body.unscanned reaches on_event only when the guard itself answered nothing earlier (no decoy, blocked or held
        // source, identity deny or rule): one request = one event
        if d.respond.is_none() && d.rule.is_none() && unread == "unscanned" {
            let action = if g.mode() == Mode::Block || forced_body { "blocked" } else { "observed" };
            g.emit(|| g.build_event("rule_match", action, Some(UNSCANNED_ID), None, &self.info));
            g.report(UNSCANNED_ID, action, &self.info);
        }
        // after every rule and view; a slammed body-reading rule (forced_body) answers as block mode does in observe
        // mode too
        if d.respond.is_none() && !unread.is_empty() && (g.mode() == Mode::Block || forced_body) {
            // after every rule and view
            d.respond = Some(if unread == "encoding" {
                Response { status: 415, text: "Unsupported Media Type".into(), headers: Vec::new() }
            } else if unread == "unscanned" {
                // 403 Forbidden, matching body.uninspectable (an un-inspectable part)
                Response { status: 403, text: "Forbidden".into(), headers: Vec::new() }
            } else {
                Response { status: 413, text: "Payload Too Large".into(), headers: Vec::new() }
            });
        }
        let report = Report { rule: d.rule.clone(), unread: if unread.is_empty() { None } else { Some(unread.to_string()) }, mode: g.mode(), ip_unknown: self.info.ip.is_empty() };
        (d, report)
    }

    /// The bytes read so far, for the app (spooled multipart copy, or the chunks); hand it on before the rest.
    /// the request as an event reads it (no body): for the response tripwire's events
    pub(crate) fn event_info(&self) -> Info {
        let i = &self.info;
        Info {
            method: i.method.clone(),
            url: i.url.clone(),
            headers: i.headers.clone(),
            raw_headers: i.raw_headers.clone(),
            ip: i.ip.clone(),
            body: Body::None,
            asn: i.asn,
            country: i.country.clone(),
        }
    }

    pub fn into_replay(mut self) -> Replay {
        std::mem::replace(&mut self.replay, Replay { chunks: VecDeque::new(), spool: None })
    }

    /// The content type of the guard's own answers.
    pub fn content_type() -> &'static str {
        &spec().content_type
    }
}
