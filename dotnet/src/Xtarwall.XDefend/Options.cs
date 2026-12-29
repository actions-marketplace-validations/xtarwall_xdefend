#nullable disable
using System;
using System.Collections.Generic;
using System.Threading;

namespace Xtarwall.XDefend;

/// <summary>
/// Options for <see cref="XDefend.Create(Options)"/>. Every setting is optional; <c>new Options()</c> is observe mode with
/// every default (the JavaScript defaults, from rules.json).
/// </summary>
public sealed class Options
{
    // global:: because the method Mode(...) hides the enum's name in expressions inside this class
    internal global::Xtarwall.XDefend.Mode mode = global::Xtarwall.XDefend.Mode.Observe;
    internal bool allowBlock = true;
    internal readonly List<string> disable = new List<string>();
    internal DecoyGuard decoys;
    internal bool contain;
    internal global::Xtarwall.XDefend.Trap trap;
    internal IReporter reporter;
    internal double? blockSeconds;
    internal bool rateLimitOff;
    internal double? rlMatches, rlPerSeconds, rlHoldSeconds;
    internal bool inspectBody = true;
    internal int maxBody;
    internal int maxRead;
    internal int maxUpload;
    internal int proxyHops;
    internal int maxSources;
    internal bool strictUploads;
    internal bool failClosedUnknownLength;
    internal double bodyReadSeconds = 300;
    internal double minBodyRate = 240; // bytes/second, matching Kestrel's own MinRequestBodyDataRate default
    internal double bodyRateGraceSeconds = 5;
    internal bool hints = true;
    internal Func<double> now;
    internal Action<Exception> onError;
    internal Func<object, string> ipOf;
    internal Action<Event> onEvent;
    internal Func<Info, CancellationToken, IReadOnlyList<string>> identityOf;
    internal Func<Info, object> eventIdentity;
    internal IEnumerable<string> denyList;
    internal IdentityList identityList;
    internal double? quarantine;
    internal Func<Info, AvadIdentity> quarantineIdentity;
    internal double? identityTimeoutMs;
    internal bool tripSet;
    internal IEnumerable<string> tripMarkers;
    internal double? tripMaxScan;
    internal string tripOnTimeout;

    /// <summary>Observe (default) or Block.</summary>
    public Options Mode(global::Xtarwall.XDefend.Mode m) { mode = m; return this; }

    /// <summary>false = never block, whatever mode says.</summary>
    public Options AllowBlock(bool b) { allowBlock = b; return this; }

    /// <summary>Rule ids that are switched off (also "body.too-large", "body.encoding", "body.uninspectable").</summary>
    public Options Disable(params string[] ids) { if (ids != null) disable.AddRange(ids); return this; }

    /// <summary>Your decoy routes and canary keys: a touch answers 404 / 401 and, in block mode, blocks the source.</summary>
    public Options Decoys(DecoyGuard d) { decoys = d; return this; }

    /// <summary>CONTAIN (opt-in, default false): with mode Block (AllowBlock not false) and <see cref="Trap(Xtarwall.XDefend.Trap)"/>,
    /// the guard calls your own contain hooks on a high-confidence signal (see <see cref="Xtarwall.XDefend.Trap"/>).</summary>
    public Options Contain(bool b) { contain = b; return this; }

    /// <summary>Your contain hooks and the tarpit (used only with Contain(true) and mode Block).</summary>
    public Options Trap(Xtarwall.XDefend.Trap t) { trap = t; return this; }

    /// <summary>
    /// The console plug-in (optional, default null = local-only): an <see cref="IReporter"/>, yours or the one from the
    /// separate NuGet package Xtarwall.XDefend.Console (not published yet), the ONLY code of XDefend for .NET that talks to
    /// the network. Each rule match is handed to it as a minimal <see cref="ReportInfo"/>; it applies the console's VERIFIED
    /// answers (mode, the console toggles, blocks, and the slam list when <c>Trap.Slam(true)</c> is on). Its calls never
    /// sit in the request path. One reporter per guard (<see cref="XDefend.Create(Options)"/> throws when it is already
    /// attached).
    /// </summary>
    public Options Reporter(IReporter r) { reporter = r; return this; }

    /// <summary>How long a decoy toucher is blocked (default 600, 0..86400).</summary>
    public Options BlockSeconds(double s) { blockSeconds = s; return this; }

    /// <summary>A source that matches <paramref name="matches"/> rules within <paramref name="perSeconds"/> is held (429) for <paramref name="holdSeconds"/> (10, 60, 60).</summary>
    public Options RateLimit(double matches, double perSeconds, double holdSeconds)
    {
        rateLimitOff = false;
        rlMatches = matches;
        rlPerSeconds = perSeconds;
        rlHoldSeconds = holdSeconds;
        return this;
    }

    /// <summary>Sets only some rate-limit numbers (null = the default).</summary>
    public Options RateLimit(double? matches, double? perSeconds, double? holdSeconds)
    {
        rateLimitOff = false;
        rlMatches = matches;
        rlPerSeconds = perSeconds;
        rlHoldSeconds = holdSeconds;
        return this;
    }

    /// <summary>Turns the rate limit off.</summary>
    public Options RateLimitOff() { rateLimitOff = true; return this; }

    /// <summary>false = never read bodies.</summary>
    public Options InspectBody(bool b) { inspectBody = b; return this; }

    /// <summary>Body characters the text rules read (default 16384, at most 65536).</summary>
    public Options MaxBody(int n) { maxBody = n; return this; }

    /// <summary>Bytes the adapters read from a body that is not multipart (default 102400; at most 64 MiB); past it 413 in block mode.</summary>
    public Options MaxRead(int n) { maxRead = n; return this; }

    /// <summary>Bytes the adapters read (and spool for your app) from a multipart body (default 25 MiB); past it 413 in block mode.</summary>
    public Options MaxUpload(int n) { maxUpload = n; return this; }

    /// <summary>How many proxies YOU run in front of the app: X-Forwarded-For is then read that many entries from the RIGHT.</summary>
    public Options ProxyHops(int n) { proxyHops = n; return this; }

    /// <summary>Your own source-IP function for the adapters (gets the framework's request object; overrides ProxyHops).</summary>
    public Options IpOf(Func<object, string> f) { ipOf = f; return this; }

    /// <summary>The size of the block and rate-limit tables (default 50000, 100..1000000).</summary>
    public Options MaxSources(int n) { maxSources = n; return this; }

    /// <summary>
    /// Strict uploads (default false): when a multipart body holds a part the guard cannot fully inspect (opaque binary
    /// bytes it does not decode), refuse it in block mode (403, rule body.unscanned) instead of letting the upload
    /// through. Default off: such a part passes un-scanned and uploads keep working. Does nothing when InspectBody is off.
    /// </summary>
    public Options StrictUploads(bool b) { strictUploads = b; return this; }

    /// <summary>
    /// Fail closed on an unknown length (default false, 0.1.10 item 21): while a slammed body-reading rule is active, a
    /// request body whose length nothing declares (a Transfer-Encoding header, even with a Content-Length; a
    /// Content-Length that is not plain ASCII digits; or a non-empty body with neither header, as HTTP/2 can send) is
    /// treated as not read whole (403, rule body.unscanned): code that ran before the guard may have consumed part of it.
    /// </summary>
    public Options FailClosedUnknownLength(bool b) { failClosedUnknownLength = b; return this; }

    /// <summary>
    /// Block mode, ASP.NET middleware: the longest the guard waits for the next bytes of the body it inspects (default
    /// 300 seconds; 0 = no limit beyond Kestrel's own minimum data rate). Every chunk restarts it, so a slow but steady
    /// upload is never cut; a body that stalls is answered 408. The read is asynchronous, so a waiting client holds no
    /// thread either way.
    /// </summary>
    public Options BodyReadSeconds(double seconds) { bodyReadSeconds = seconds; return this; }

    /// <summary>
    /// Block mode, ASP.NET middleware: the minimum average data rate (bytes/second) the body it inspects must keep, over
    /// the whole read, never reset. This is the total bound that <see cref="BodyReadSeconds"/> (an idle limit, reset by
    /// every chunk) cannot give: a client that dribbles one byte just inside each idle window forever is cut here. Default
    /// 240 (Kestrel's own <c>MinRequestBodyDataRate</c> default), so a legitimate slow-but-steady upload is never cut;
    /// 0 = off. A warm-up of <see cref="BodyRateGraceSeconds"/> passes before the rate is enforced.
    /// </summary>
    public Options MinBodyRate(double bytesPerSecond) { minBodyRate = bytesPerSecond; return this; }

    /// <summary>The warm-up before <see cref="MinBodyRate"/> is enforced (default 5 seconds), so a short slow start is not cut.</summary>
    public Options BodyRateGraceSeconds(double seconds) { bodyRateGraceSeconds = seconds; return this; }

    /// <summary>false = never print the one-time hint line.</summary>
    public Options Hints(bool b) { hints = b; return this; }

    /// <summary>The clock in milliseconds (tests).</summary>
    public Options Now(Func<double> clock) { now = clock; return this; }

    /// <summary>Told about errors the guard swallowed (it always fails open).</summary>
    public Options OnError(Action<Exception> f) { onError = f; return this; }

    /// <summary>
    /// A LOCAL sink called once for each security-relevant event the guard produces (a rule_match, a decoy_hit or an
    /// identity_denied) with only the minimal, PII-light fields of an <see cref="Event"/> (no request body, no query
    /// string). It never leaves the process: shape an event for a SIEM / SOAR with the pure <see cref="Feeds"/> formatters
    /// and ship it with your own client, outside the guard. Keep it fast; a throw is caught and handed to
    /// <see cref="OnError"/> and can never change the guard's answer. Default off (null): nothing happens, zero overhead.
    /// It is called on request threads and may be called concurrently.
    /// </summary>
    public Options OnEvent(Action<Event> f) { onEvent = f; return this; }

    /// <summary>
    /// The identity deny-list helper (opt-in, default OFF): given one request's <see cref="Info"/>, return the
    /// already-opaque identity token(s) for it (a session token, a user token, an API-key token), hashed with
    /// <see cref="Identity.HashIdentity"/> in the SAME form <see cref="DenyList"/> holds. OFF unless BOTH this and a
    /// non-empty deny-list are set. Keep it LOCAL and fast (an in-memory or cached lookup). A throw or a timeout fails
    /// OPEN: the request falls through to the ordinary rules and <see cref="OnError"/> is told. The guard does no crypto
    /// and never sees a raw identity; the Info it receives is a snapshot without the body.
    /// <para>
    /// How it runs: on a bounded worker thread (at most 64 at once), raced against <see cref="IdentityTimeoutMs"/>. On a
    /// timeout the token is cancelled; honour it so the worker ends and its slot comes back. When every worker is busy it
    /// runs INLINE on the request thread with no timeout, so a request flood can never skip the deny-list.
    /// </para>
    /// <para>
    /// For a header that can be sent more than once (an X-Api-Key, a cookie), read <see cref="Info.HeaderValues(string)"/>
    /// and return a token for EVERY value: <see cref="Info.Headers"/> holds the joined form ("A, B").
    /// </para>
    /// </summary>
    public Options IdentityOf(Func<Info, CancellationToken, IReadOnlyList<string>> f) { identityOf = f; return this; }

    /// <summary>
    /// eventIdentity (opt-in, default OFF; open agent-defence spec AVAD 0.2 section 4.2): return the request's identity as
    /// an already-KEYED hash, an <see cref="AvadIdentity"/> (for example
    /// <c>Identity.AvadIdentity("session", value, secret, "k2026-12")</c>), or null. The guard does no crypto and never sees
    /// a raw identity: it checks the shape and attaches it to OnEvent events (decoy, rule, identity; never response
    /// tripwires) as <see cref="Event.Identity"/>, for <see cref="Avad.ToAvad"/>. It is called synchronously, only when
    /// OnEvent is set, while the event is built (after the decision). A throw, or anything that is not a well-formed
    /// <see cref="AvadIdentity"/> (a Task, a ValueTask, an IAsyncEnumerable, a dictionary, a raw string), means no identity
    /// on that event and <see cref="OnError"/> told once; the event is still delivered and nothing is ever awaited.
    /// Unrelated to the identity deny-list (<see cref="IdentityOf(Func{Info, CancellationToken, IReadOnlyList{string}})"/> +
    /// <see cref="DenyList"/>), which stays OFF.
    /// </summary>
    public Options EventIdentity(Func<Info, object> f) { eventIdentity = f; return this; }

    /// <summary><see cref="IdentityOf(Func{Info, CancellationToken, IReadOnlyList{string}})"/> without the cancellation token.</summary>
    public Options IdentityOf(Func<Info, IReadOnlyList<string>> f)
    {
        identityOf = f == null ? null : (i, _) => f(i);
        return this;
    }

    /// <summary>
    /// The opaque identity tokens that are denied (a snapshot taken when the guard is built). OFF unless an IdentityOf is
    /// also set and this yields at least one non-empty token. A non-empty list that yields no usable token throws when the
    /// guard is built; an absent or empty one is the default-OFF state.
    /// </summary>
    public Options DenyList(IEnumerable<string> tokens) { denyList = tokens; return this; }

    /// <summary>SHARED IDENTITY LIST (opt-in, default OFF): the SAME <see cref="Xtarwall.XDefend.IdentityList"/> handed to
    /// every guard you run, so an identity one guard caught (or your console ordered) is refused by the others. Read
    /// through <see cref="IdentityOf(Func{Info, IReadOnlyList{string}})"/> exactly like <see cref="DenyList"/> (opaque
    /// tokens only); an error inside the list fails open (OnError told).</summary>
    public Options IdentityList(IdentityList list) { identityList = list; return this; }

    /// <summary>QUARANTINE (opt-in, default OFF; AVAD 0.2 section 6 identity_quarantine): with Quarantine(true) (3600 s) or
    /// Quarantine(seconds) (1..604800; the list caps it at its MaxTtlSeconds), an IdentityList, a QuarantineIdentity and the
    /// app's OWN mode Block (AllowBlock not false), the keyed identity hash of the request that ITSELF touched a decoy route,
    /// presented a canary or read a honey record goes on the shared list, with the same browser checks evict uses. A console
    /// that switches the mode to block never switches quarantine on. Without an IdentityList or a QuarantineIdentity the guard
    /// refuses to build.</summary>
    public Options Quarantine(bool on) { quarantine = on ? 3600 : (double?)null; return this; }

    /// <summary><see cref="Quarantine(bool)"/> for <paramref name="seconds"/> (1..604800; NaN = 3600).</summary>
    public Options Quarantine(double seconds) { quarantine = seconds; return this; }

    /// <summary>The keyed hash of a credential your server VERIFIED and the client has to hold (the session token or API key
    /// value, hashed with Identity.HashIdentity), for quarantine only. Never an id the client can name (EventIdentity may hash
    /// a client-sent, unverified id for telemetry and is never used to quarantine), else one anonymous decoy touch gets a
    /// named user refused. Synchronous; a throw or a value that is not a well-formed keyed hash = nothing quarantined
    /// (OnError told). Header names in Info.Headers are lower case.</summary>
    public Options QuarantineIdentity(Func<Info, AvadIdentity> f) { quarantineIdentity = f; return this; }

    /// <summary>How long IdentityOf may run on the request path (default 50 ms, clamped to 1..5000); a timeout fails OPEN.</summary>
    public Options IdentityTimeoutMs(double ms) { identityTimeoutMs = ms; return this; }

    /// <summary>
    /// RESPONSE TRIPWIRE (opt-in, default OFF): the middleware scans each outgoing response for these planted markers
    /// (opaque strings that must never leave the app, each 8-512 characters, at most 256 distinct). Block mode answers
    /// 403 instead of a response that carries one; observe mode records a <c>response_tripwire</c> event (never a marker
    /// or a body byte). <paramref name="maxScan"/>: response bytes scanned (default 65536, clamped to [256, 262144]).
    /// <paramref name="onTimeout"/>: null / "open" / "closed", accepted for parity with the JS option (the middleware
    /// never waits on a timer, so it has no effect). <see cref="XDefend.Create(Options)"/> throws on an onTimeout other
    /// than those, or a non-empty list with no usable marker; null or an empty list = off.
    /// </summary>
    public Options ResponseTripwire(IEnumerable<string> markers, double? maxScan = null, string onTimeout = null)
    {
        tripSet = true;
        tripMarkers = markers;
        tripMaxScan = maxScan;
        tripOnTimeout = onTimeout;
        return this;
    }
}
