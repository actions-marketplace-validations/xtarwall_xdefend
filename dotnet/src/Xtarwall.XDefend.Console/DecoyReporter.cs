#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Xtarwall.XDefend.Console;

/// <summary>Settings for <see cref="DecoyReporter"/>: ReportUrl, OrgId and TripKey are required (from the decoy mint response).</summary>
public sealed class DecoySettings
{
    /// <summary>https://...; plain http only to localhost, 127.0.0.1 or [::1]. No user-info.</summary>
    public string ReportUrl { get; set; }
    /// <summary>your org's UUID</summary>
    public string OrgId { get; set; }
    /// <summary>base64url (unpadded accepted), at least 32 bytes; keep it on your server</summary>
    public string TripKey { get; set; }
    /// <summary>per attempt, one deadline over the whole exchange (default 5000, 100..30000)</summary>
    public double? TimeoutMs { get; set; }
    /// <summary>repeats of one (decoy, source key) within this are not sent again (default 5000, 0..60000; 0 = every touch)</summary>
    public double? CoalesceMs { get; set; }
    /// <summary>retries of a 429 / 5xx / unreachable report within 20 s (default 4, 0..4)</summary>
    public int? MaxRetries { get; set; }
    /// <summary>the clock in milliseconds (tests)</summary>
    public Func<double> Now { get; set; }
    /// <summary>told about reports not accepted and (once a second, with a count, off the request path) touches dropped at a cap</summary>
    public Action<Exception> OnError { get; set; }
    /// <summary>your own HTTP stack, or a fake (tests); default <see cref="HttpTransport"/></summary>
    public ITransport Transport { get; set; }
}

/// <summary>What a decoy touch report carries: the minimal source of the request. <see cref="Url"/> is the RAW request
/// target (path and query as the server saw them); when you only have an already-decoded path, leave Url empty and set
/// <see cref="Path"/> (everything from its first ';' is then cut).
/// <para>The optional request verdict (the report's <c>request</c> object, console.js requestMeta): <see cref="FetchSite"/>
/// / <see cref="FetchMode"/> are the request's raw Sec-Fetch-Site / Sec-Fetch-Mode values, <see cref="PresentedHeader"/> /
/// <see cref="PresentedScheme"/> the header and scheme that presented a canary (<see cref="DecoyGuard.Hit.Header"/> /
/// <see cref="DecoyGuard.Hit.Scheme"/>; a route hit or a honey-record read has none). Only known values are sent, trimmed
/// and ASCII lower-cased; the scheme only with a header.</para></summary>
public sealed class DecoyTouch
{
    public string Ip { get; set; } = "";
    /// <summary>0 = unknown</summary>
    public int Asn { get; set; }
    public string Country { get; set; } = "";
    public string UserAgent { get; set; } = "";
    public string Method { get; set; } = "";
    public string Url { get; set; } = "";
    public string Path { get; set; } = "";
    /// <summary>the request's Sec-Fetch-Site header as sent (null = absent)</summary>
    public string FetchSite { get; set; }
    /// <summary>the request's Sec-Fetch-Mode header as sent (null = absent)</summary>
    public string FetchMode { get; set; }
    /// <summary>a canary hit: the header that presented it (null = not a canary hit)</summary>
    public string PresentedHeader { get; set; }
    /// <summary>a canary hit: "bearer" | "token" | "basic" | "plain" (sent only with <see cref="PresentedHeader"/>)</summary>
    public string PresentedScheme { get; set; }

    private static readonly HashSet<string> FETCH_SITES = new HashSet<string>(StringComparer.Ordinal) { "cross-site", "same-site", "same-origin", "none" };
    private static readonly HashSet<string> FETCH_MODES = new HashSet<string>(StringComparer.Ordinal) { "cors", "navigate", "no-cors", "same-origin", "websocket" };
    private static readonly HashSet<string> PRESENTED_SCHEMES = new HashSet<string>(StringComparer.Ordinal) { "basic", "bearer", "token", "plain" };

    /// <summary>JS String.prototype.trim's whitespace</summary>
    private static bool jsSpace(char c) => (c >= '\u0009' && c <= '\u000d') || c == ' ' || c == '\u00a0' || c == '\u1680' || (c >= '\u2000' && c <= '\u200a')
        || c == '\u2028' || c == '\u2029' || c == '\u202f' || c == '\u205f' || c == '\u3000' || c == '\ufeff';

    /// <summary>trimmed (JS trim) and ASCII lower-cased; "" for null</summary>
    private static string lowerTrim(string v)
    {
        if (v == null) return "";
        int a = 0, b = v.Length;
        while (a < b && jsSpace(v[a])) a++;
        while (b > a && jsSpace(v[b - 1])) b--;
        char[] o = v.ToCharArray(a, b - a);
        for (int i = 0; i < o.Length; i++) if (o[i] >= 'A' && o[i] <= 'Z') o[i] = (char)(o[i] + 32);
        return new string(o);
    }

    /// <summary>the trip's optional <c>request</c> object exactly as console.js requestMeta builds it (the console refuses an
    /// unknown key or value): fetchSite, fetchMode, presentedHeader (^[a-z0-9-]{1,64}$), presentedScheme (only with
    /// presentedHeader); null when nothing is left (the key is then left out)</summary>
    internal List<KeyValuePair<string, object>> RequestMeta()
    {
        string site = lowerTrim(FetchSite), mode = lowerTrim(FetchMode), ph = lowerTrim(PresentedHeader), sc = lowerTrim(PresentedScheme);
        var m = Wire.Obj();
        bool any = false;
        if (FETCH_SITES.Contains(site)) { m.Put("fetchSite", site); any = true; }
        if (FETCH_MODES.Contains(mode)) { m.Put("fetchMode", mode); any = true; }
        if (ph.Length >= 1 && ph.Length <= 64 && ph.All(ch => (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'))
        {
            m.Put("presentedHeader", ph);
            any = true;
            if (PRESENTED_SCHEMES.Contains(sc)) m.Put("presentedScheme", sc);
        }
        return any ? m : null;
    }

    internal string ReportPath()
    {
        if (!string.IsNullOrEmpty(Url)) return XDefend.ReportPath(Url);
        string p = string.IsNullOrEmpty(Path) ? "/" : Path;
        int semi = p.IndexOf(';');
        if (semi >= 0) p = p.Substring(0, semi);
        return XDefend.ReportPath(p.Length == 0 ? "/" : p);
    }
}

/// <summary>
/// Reports decoy touches to the console (console.js createDecoyReporter, python / rust xdefend-console DecoyReporter):
/// each touch becomes a signed report (decoy id, a trip id, time, IP / ASN / country / user agent / method / path
/// without query or ;params; never a body) POSTed to the report URL, signed with the RAW trip key
/// (<c>x-xtarwall-signature: t=..,v1=..</c>). <see cref="Trip(string, DecoyTouch)"/> returns at once.
/// <list type="bullet">
/// <item>Repeats of one (decoy, source key) within CoalesceMs are not sent again (at most 5,000 pairs in that window, 312
/// from one IPv4 /24 or IPv6 /48 and 500 from one /16 or /32; a source that is not an IP is never coalesced). A touch past
/// a full window table is sent uncoalesced, rate-bounded: 2 a second (burst 4) per network, 50 a second in all, and a
/// 10 a second reserve for a quiet network's first touch.</item>
/// <item>Outstanding reports (queued, in flight or retrying): at most 256, 16 from one /24 | /48 and 25 from one /16 |
/// /32 (every non-IP source one bucket), the last 16 slots only for a network with none open.</item>
/// <item>Each report is retried at most 4 times within 20 s (backoff 1..8 s, Retry-After honoured, 0-250 ms jitter; at
/// most 100 waiting to retry), re-signed each attempt with the same trip id.</item>
/// <item>A touch dropped at any cap is counted and reaches OnError at most once a second, never from Trip.</item>
/// </list>
/// </summary>
public sealed class DecoyReporter
{
    /// <summary>"t=&lt;unix seconds&gt;,v1=&lt;hex HMAC-SHA256(trip key, '&lt;t&gt;.&lt;body&gt;')&gt;" on decoy reports</summary>
    public const string SIGNATURE_HEADER = "x-xtarwall-signature";
    internal const int MAX_SOURCES = 5000, NET_SHARE = MAX_SOURCES / 16, WIDE_SHARE = 500;
    internal const int MAX_OUTSTANDING = 256, NET_OPEN = MAX_OUTSTANDING / 16, WIDE_OPEN = MAX_OUTSTANDING / 10, QUIET_SLOTS = 16;
    internal const int MAX_WAITING = 100, UNCOALESCED_NETS = 1024;
    internal const double RETRY_BUDGET_MS = 20000, RETRY_MAX_WAIT_MS = 8000;
    // touches sent without a window: token buckets (rate per second, burst) per /24 | /48, per /16 | /32 (checked first:
    // rotating /24s or /48s inside one wide network share it), in all, and a reserve for a quiet network's first touch (no
    // window, none open, no recent uncoalesced touch, in its /24 | /48 AND its /16 | /32) once the global bucket is empty,
    // of which one /16 | /32 takes at most U_QUIET_WIDE (a paced wide network stays quiet but cannot drain the reserve;
    // W11B-3). console.js uncoalescedOk.
    private static readonly double[] U_NET = { 2, 4 }, U_WIDE = { 10, 20 }, U_ALL = { 50, 50 }, U_QUIET = { 10, 10 }, U_QUIET_WIDE = { 1, 1 };

    private static readonly string[] DROP_WHY = { "too many reports outstanding", "too many reports outstanding from one network",
        "too many reports outstanding from one wide network", "too many reports waiting to retry",
        "too many uncoalesced reports from one network", "too many uncoalesced reports",
        "too many uncoalesced reports from one wide network" };

    private readonly string url, org;
    private readonly byte[] key;
    private readonly TimeSpan timeout;
    private readonly double coalesceMs;
    private readonly int maxRetries;
    private readonly Func<double> clock;
    private readonly Action<Exception> userOnErr;
    private readonly ITransport transport;
    /// <summary>multiplies the retry waits (tests)</summary>
    internal volatile float delayScale = 1;

    private readonly object mu = new object();
    private double lastNow;
    private int waiting, open, running;
    private readonly Dictionary<string, Win> wins = new Dictionary<string, Win>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> winNet = new Dictionary<string, int>(StringComparer.Ordinal), winWide = new Dictionary<string, int>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> openNet = new Dictionary<string, int>(StringComparer.Ordinal), openWide = new Dictionary<string, int>(StringComparer.Ordinal);
    private double nextSweep = double.NegativeInfinity;
    private long gen;
    private readonly long[] drops = new long[7];
    private bool dropTimer;
    private readonly Bucket allB = new Bucket { tokens = U_ALL[1], at = double.NegativeInfinity };
    private readonly Bucket quietB = new Bucket { tokens = U_QUIET[1], at = double.NegativeInfinity };
    private readonly Dictionary<string, Bucket> netB = new Dictionary<string, Bucket>(StringComparer.Ordinal);
    private readonly Dictionary<string, Bucket> wideB = new Dictionary<string, Bucket>(StringComparer.Ordinal);
    private readonly Dictionary<string, Bucket> quietWideB = new Dictionary<string, Bucket>(StringComparer.Ordinal);

    private sealed class Win
    {
        internal double until;
        internal string net, wide;
        internal long gen;
    }

    private sealed class Bucket
    {
        internal double tokens, at;
    }

    private sealed class Job
    {
        internal byte[] body;
        internal string net, wide, key;
        internal long win = -1;
        internal volatile bool sent;
    }

    /// <summary>Throws ArgumentException on bad settings.</summary>
    public DecoyReporter(DecoySettings s)
    {
        if (s == null) throw new ArgumentException("decoy reporter: settings are required");
        url = Wire.CheckUrl(s.ReportUrl, "decoy reporter", "ReportUrl");
        if (s.OrgId == null || !Wire.UUID.IsMatch(s.OrgId)) throw new ArgumentException("decoy reporter: OrgId must be a UUID");
        byte[] k = Wire.DecodeKey(s.TripKey);
        if (k == null || k.Length < 32) throw new ArgumentException("decoy reporter: TripKey is required (base64url, at least 32 bytes, from the mint response)");
        org = s.OrgId;
        key = k;
        timeout = TimeSpan.FromMilliseconds(Wire.Clamp(s.TimeoutMs, 5000, 100, 30000));
        coalesceMs = Wire.Clamp(s.CoalesceMs, 5000, 0, 60000);
        maxRetries = Math.Max(0, Math.Min(s.MaxRetries ?? 4, 4));
        clock = s.Now ?? Wire.WallMs;
        userOnErr = s.OnError;
        transport = s.Transport ?? new HttpTransport(timeout);
    }

    private double now()
    {
        double v;
        try { v = clock(); } catch (Exception) { v = double.NaN; }
        if (!double.IsNaN(v) && !double.IsInfinity(v)) lastNow = v;
        return lastNow;
    }

    private void onError(Exception e)
    {
        if (userOnErr == null) return;
        try { userOnErr(e); }
        catch (Exception) { /* never reaches the sender */ }
    }

    private static int get(Dictionary<string, int> m, string k) => m.TryGetValue(k, out int n) ? n : 0;
    private static void inc(Dictionary<string, int> m, string k) => m[k] = get(m, k) + 1;
    private static void dec(Dictionary<string, int> m, string k)
    {
        int n = get(m, k) - 1;
        if (n <= 0) m.Remove(k);
        else m[k] = n;
    }

    private static double refill(Bucket b, double[] rb, double t)
    {
        if (t > b.at)
        {
            b.tokens = double.IsNegativeInfinity(b.at) ? rb[1] : Math.Min(rb[1], b.tokens + (t - b.at) / 1000.0 * rb[0]);
            b.at = t;
        }
        return b.tokens;
    }

    /// <summary>Reports one touch of a <c>decoy_hit</c> event (its Ref is the decoy id; its Path is the decoded path, so
    /// everything from its first ';' is cut); anything else is ignored.</summary>
    public void Trip(Event e)
    {
        if (e == null || e.Type != "decoy_hit") return;
        // every decoy_hit carries the allowlisted Fetch-Metadata (Event.FetchSite / FetchMode); a canary hit also the header +
        // scheme that presented it (Event.PresentedHeader / PresentedScheme)
        Trip(e.Ref, new DecoyTouch
        {
            Ip = e.Ip, Asn = e.Asn, Country = e.Country, UserAgent = e.UserAgent, Method = e.Method, Path = e.Path,
            FetchSite = e.FetchSite.Length != 0 ? e.FetchSite : null, FetchMode = e.FetchMode.Length != 0 ? e.FetchMode : null,
            PresentedHeader = e.PresentedHeader.Length != 0 ? e.PresentedHeader : null,
            PresentedScheme = e.PresentedScheme.Length != 0 ? e.PresentedScheme : null,
        });
    }

    /// <summary>Reports one touch (signed) in the background; returns at once (never calls OnError on this thread).</summary>
    public void Trip(string decoyId, DecoyTouch touch)
    {
        string id = decoyId ?? "";
        DecoyTouch tc = touch ?? new DecoyTouch();
        List<string> keys = XDefend.SourceKeys(tc.Ip ?? "");
        if (keys != null && keys.Count < 3) keys = null;
        string net = keys != null ? keys[1] : "-", wide = keys != null ? keys[2] : "-"; // every non-IP source one bucket
        string k = keys != null && coalesceMs > 0 ? id.Length + ":" + id + "|" + keys[0] : null; // a non-IP source is never coalesced
        long win = -1;
        double t;
        lock (mu)
        {
            t = now();
            if (t >= nextSweep) sweepLocked(t);
            if (k != null && wins.TryGetValue(k, out Win w0))
            {
                if (t < w0.until) return; // a repeat inside the window: the console already has this source's touch of this decoy
                forgetLocked(k, w0.gen);
            }
            if (open >= MAX_OUTSTANDING) { dropLocked(0); return; }
            // the last slots are kept for a network with none open: a flood cannot take every slot from a quiet network
            if (open >= MAX_OUTSTANDING - QUIET_SLOTS && get(openNet, net) > 0) { dropLocked(0); return; }
            if (get(openNet, net) >= NET_OPEN) { dropLocked(1); return; }
            if (get(openWide, wide) >= WIDE_OPEN) { dropLocked(2); return; }
            if (k != null)
            {
                if (!room(net, wide)) sweepLocked(t);
                // the window table (or this network's share of it) full: sent without coalescing (a flood cannot hide a
                // new source's first touch), rate-bounded per network and in all, with a quiet reserve
                if (room(net, wide))
                {
                    gen++;
                    wins[k] = new Win { until = t + coalesceMs, net = net, wide = wide, gen = gen };
                    inc(winNet, net);
                    inc(winWide, wide);
                    win = gen;
                }
                else if (!uncoalescedOk(net, wide, t)) return;
            }
            open++;
            inc(openNet, net);
            inc(openWide, wide);
        }
        var job = new Job { net = net, wide = wide, key = win >= 0 ? k : null, win = win };
        try
        {
            var src = new ConsoleReporter.Src(tc.Ip, tc.Asn, tc.Country, tc.UserAgent, tc.Method, tc.ReportPath());
            var m = Wire.Obj();
            m.Put("v", 1);
            m.Put("orgId", org);
            m.Put("decoyId", id);
            m.Put("tripId", Wire.Uuid4());
            m.Put("observedAt", Wire.Iso(t));
            m.Put("source", src.Json(false));
            // the request's Fetch-Metadata and, for a canary, the header + scheme that presented it (left out when empty)
            List<KeyValuePair<string, object>> meta = tc.RequestMeta();
            if (meta != null) m.Put("request", meta);
            job.body = Wire.Write(m);
        }
        catch (Exception e)
        {
            finish(job);
            go(0, () => { onError(e); return Task.CompletedTask; });
            return;
        }
        go(0, () => step(job, 0, 0));
    }

    private bool room(string net, string wide) => wins.Count < MAX_SOURCES && get(winNet, net) < NET_SHARE && get(winWide, wide) < WIDE_SHARE;

    /// <summary>(mu held) a touch without a window: may it go out now? (takes the tokens only when every check passes;
    /// console.js uncoalescedOk)</summary>
    private bool uncoalescedOk(string net, string wide, double t)
    {
        // quiet only when its wide network is quiet too: rotating /48s (or /24s) inside one /32 (or /16) are not quiet
        bool quiet = quietIn(netB, U_NET, openNet, winNet, net, t) && quietIn(wideB, U_WIDE, openWide, winWide, wide, t);
        Bucket wb = bucketOf(wideB, U_WIDE, wide, t);
        if (refill(wb, U_WIDE, t) < 1) { dropLocked(6); return false; }
        Bucket nb = bucketOf(netB, U_NET, net, t);
        if (refill(nb, U_NET, t) < 1) { dropLocked(4); return false; }
        if (refill(allB, U_ALL, t) >= 1) allB.tokens -= 1;
        else if (quiet && refill(quietB, U_QUIET, t) >= 1)
        {
            // the reserve's share per wide network: a paced /16 | /32 stays quiet (its wide bucket refills between touches)
            Bucket qb = bucketOf(quietWideB, U_QUIET_WIDE, wide, t);
            if (refill(qb, U_QUIET_WIDE, t) < 1) { dropLocked(5); return false; }
            quietB.tokens -= 1;
            qb.tokens -= 1;
        }
        else { dropLocked(5); return false; }
        nb.tokens -= 1;
        wb.tokens -= 1;
        return true;
    }

    /// <summary>(mu held) no window, none open and no recent uncoalesced touch in this network (m: its bucket map; its own
    /// entry, never the overflow bucket)</summary>
    private static bool quietIn(Dictionary<string, Bucket> m, double[] rb, Dictionary<string, int> openM, Dictionary<string, int> winM, string net, double t) =>
        get(openM, net) == 0 && get(winM, net) == 0 && (!m.TryGetValue(net, out Bucket known) || refill(known, rb, t) >= rb[1]);

    /// <summary>(mu held) a network's bucket in m (the overflow bucket "*" past 1,024 networks; a full one is forgotten first)</summary>
    private static Bucket bucketOf(Dictionary<string, Bucket> m, double[] rb, string net, double t)
    {
        if (m.TryGetValue(net, out Bucket b)) return b;
        if (m.Count >= UNCOALESCED_NETS)
            foreach (string full in m.Where(kv => refill(kv.Value, rb, t) >= rb[1]).Select(kv => kv.Key).ToList()) m.Remove(full);
        string k = m.Count >= UNCOALESCED_NETS ? "*" : net;
        if (!m.TryGetValue(k, out b)) m[k] = b = new Bucket { tokens = rb[1], at = t };
        return b;
    }

    private void forgetLocked(string k, long g)
    {
        if (!wins.TryGetValue(k, out Win w) || w.gen != g) return;
        wins.Remove(k);
        dec(winNet, w.net);
        dec(winWide, w.wide);
    }

    private void sweepLocked(double t)
    {
        if (wins.Count != 0)
            foreach (var kv in wins.Where(kv => t >= kv.Value.until).ToList()) forgetLocked(kv.Key, kv.Value.gen);
        nextSweep = t + Math.Max(coalesceMs / 2, 100);
    }

    /// <summary>(mu held) counts one drop; the first of a quiet spell arms one report a second later, off the request path</summary>
    private void dropLocked(int why)
    {
        drops[why]++;
        if (dropTimer) return;
        dropTimer = true;
        running++;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(1000).ConfigureAwait(false);
                long[] d;
                lock (mu)
                {
                    d = (long[])drops.Clone();
                    Array.Clear(drops, 0, drops.Length);
                    dropTimer = false;
                }
                for (int i = 0; i < d.Length; i++) if (d[i] > 0) onError(new InvalidOperationException("decoy reporter: " + DROP_WHY[i] + "; " + d[i] + " dropped"));
            }
            finally { lock (mu) running--; }
        });
    }

    private void go(double delayMs, Func<Task> f)
    {
        lock (mu) running++;
        int d = (int)Math.Max(0, Math.Min(int.MaxValue - 1, Math.Ceiling(delayMs)));
        _ = Task.Run(async () =>
        {
            try
            {
                if (d > 0) await Task.Delay(d).ConfigureAwait(false);
                await f().ConfigureAwait(false);
            }
            catch (Exception e) { onError(new InvalidOperationException("decoy reporter: " + e.Message, e)); }
            finally { lock (mu) running--; }
        });
    }

    /// <summary>one attempt, signed afresh (a new t), same body and trip id: (status, retry-after ms or -1)</summary>
    private async Task<(int, double)> attempt(byte[] body)
    {
        long t;
        lock (mu) t = (long)Math.Floor(now() / 1000);
        var h = new List<KeyValuePair<string, string>>
        {
            new KeyValuePair<string, string>("content-type", "application/json"),
            new KeyValuePair<string, string>(SIGNATURE_HEADER, "t=" + t.ToString(CultureInfo.InvariantCulture) + ",v1=" + Wire.Sign(key, t, body)),
        };
        try
        {
            TransportReply r = await TransportDeadline.PostAsync(transport, url, h, body, timeout, 0).ConfigureAwait(false);
            if (r == null) return (0, -1);
            double ra = -1;
            string v = r.First("retry-after");
            if (v != null && double.TryParse(v.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double sec) && sec >= 0 && !double.IsInfinity(sec)) ra = sec * 1000;
            return (r.Status, ra);
        }
        catch (Exception e)
        {
            onError(new InvalidOperationException("decoy reporter: " + e.GetType().Name + ": " + e.Message));
            return (0, -1);
        }
    }

    private void finish(Job job)
    {
        lock (mu)
        {
            open--;
            dec(openNet, job.net);
            dec(openWide, job.wide);
            if (job.key != null && !job.sent) forgetLocked(job.key, job.win); // an unreachable / dropped report frees its pair
        }
    }

    private async Task step(Job job, int i, double spent)
    {
        (int status, double ra) = await attempt(job.body).ConfigureAwait(false);
        bool retry = Wire.Retryable(status);
        if (!retry) job.sent = true; // an answer (accepted or refused) keeps the (decoy, source) window
        if (retry && i < maxRetries)
        {
            double backoff = Math.Min(1000 * Math.Pow(2, i), RETRY_MAX_WAIT_MS);
            double wait = Math.Min(Math.Max(ra < 0 ? 0 : ra, backoff) + Wire.Random(250), RETRY_MAX_WAIT_MS + 250);
            if (spent + wait <= RETRY_BUDGET_MS)
            {
                bool ok;
                lock (mu)
                {
                    ok = waiting < MAX_WAITING;
                    if (ok) waiting++;
                    else dropLocked(3);
                }
                if (ok)
                {
                    go(wait * delayScale, () =>
                    {
                        lock (mu) waiting--;
                        return step(job, i + 1, spent + wait);
                    });
                    return;
                }
            }
        }
        if (retry) onError(new InvalidOperationException("decoy reporter: report not accepted (status " + status + ")"));
        finish(job);
    }

    /// <summary>waits at most timeoutMs for every report still outstanding (not for the once-a-second drop report); tests</summary>
    internal bool Settle(long timeoutMs)
    {
        long end = Environment.TickCount64 + Math.Max(0, timeoutMs);
        while (true)
        {
            lock (mu) if (open == 0 && running == (dropTimer ? 1 : 0)) return true;
            if (Environment.TickCount64 > end) return false;
            Thread.Sleep(1);
        }
    }

    /// <summary>waits at most timeoutMs for every report still queued, in flight or waiting to retry; true when nothing is left</summary>
    public bool Drain(long timeoutMs)
    {
        long end = Environment.TickCount64 + Math.Max(0, timeoutMs);
        while (true)
        {
            lock (mu) if (open == 0 && running == 0) return true;
            if (Environment.TickCount64 > end) return false;
            Thread.Sleep(5);
        }
    }
}
