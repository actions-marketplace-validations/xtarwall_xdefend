#nullable disable
using System;
using System.Collections.Generic;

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
    internal double bodyReadSeconds = 300;
    internal double minBodyRate = 240; // bytes/second, matching Kestrel's own MinRequestBodyDataRate default
    internal double bodyRateGraceSeconds = 5;
    internal bool hints = true;
    internal Func<double> now;
    internal Action<Exception> onError;
    internal Func<object, string> ipOf;

    /// <summary>Observe (default) or Block.</summary>
    public Options Mode(global::Xtarwall.XDefend.Mode m) { mode = m; return this; }

    /// <summary>false = never block, whatever mode says.</summary>
    public Options AllowBlock(bool b) { allowBlock = b; return this; }

    /// <summary>Rule ids that are switched off (also "body.too-large", "body.encoding", "body.uninspectable").</summary>
    public Options Disable(params string[] ids) { if (ids != null) disable.AddRange(ids); return this; }

    /// <summary>Your decoy routes and canary keys: a touch answers 404 / 401 and, in block mode, blocks the source.</summary>
    public Options Decoys(DecoyGuard d) { decoys = d; return this; }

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
}
