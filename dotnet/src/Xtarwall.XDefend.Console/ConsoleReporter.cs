#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Xtarwall.XDefend.Console;

/// <summary>Settings for <see cref="ConsoleReporter"/>: ConsoleUrl, OrgId and TripKey are required.</summary>
public sealed class ConsoleSettings
{
    /// <summary>https://your console; plain http only to localhost, 127.0.0.1 or [::1] (development). No user-info.</summary>
    public string ConsoleUrl { get; set; }
    /// <summary>your org's UUID (from the console)</summary>
    public string OrgId { get; set; }
    /// <summary>base64url (unpadded accepted), at least 32 bytes (from the console); keep it on your server</summary>
    public string TripKey { get; set; }
    /// <summary>how often a pull is started from the guard's per-request tick (default 30, 0 = never, max 3600)</summary>
    public double? PullSeconds { get; set; }
    /// <summary>per call, one deadline over the whole exchange (default 3000, 100..30000)</summary>
    public double? TimeoutMs { get; set; }
    /// <summary>POSTs at once, events, trap events and pulls together (default 16, 1..256); one slot is kept for the pull</summary>
    public int MaxInFlight { get; set; }
    /// <summary>repeats of one (rule, action, source) within this ride along as a count (default 5000, 0..60000)</summary>
    public double? CoalesceMs { get; set; }
    /// <summary>the clock in milliseconds (tests); default the wall clock</summary>
    public Func<double> Now { get; set; }
    /// <summary>told about every report refused or dropped, every answer that failed and drops at a cap (once a second,
    /// off the request path); default the guard's OnError</summary>
    public Action<Exception> OnError { get; set; }
    /// <summary>your own HTTP stack, or a fake (tests); default <see cref="HttpTransport"/>: no proxy, no redirect</summary>
    public ITransport Transport { get; set; }
}

/// <summary>
/// The Xtarwall console plug-in for the XDefend .NET guard, ported from console/console.js, go/console and jvm/console:
/// the ONLY code of XDefend for .NET that talks to the network, in its own package (Xtarwall.XDefend.Console) so the guard
/// (Xtarwall.XDefend) has no network code at all.
/// <code>
/// var console = new ConsoleReporter(new ConsoleSettings { ConsoleUrl = url, OrgId = org, TripKey = key });
/// var guard = XDefend.Create(new Options().Reporter(console));
/// </code>
/// <list type="bullet">
/// <item>each rule match becomes a minimal signed event POSTed to &lt;console&gt;/api/defend/event;</item>
/// <item>every PullSeconds (default 30; 0 = never) a signed pull is POSTed to &lt;console&gt;/api/defend/pull, started
/// from the guard's per-request tick;</item>
/// <item>an answer (on any 200) is handed to the guard ONLY when its one signature header verifies over the exact body,
/// inside +-300 s, with the key derived from your trip key, it names your org and it is at most 1 MB declared and read;
/// each field it carries (mode, disable, block with blockSeconds, slam) applies only when not older than the newest
/// answer that carried that field (a pull answer with an older field asks for one early re-pull in 1 s);</item>
/// <item>each slam action becomes a signed trap event POSTed to &lt;console&gt;/api/defend/trap (256 waiting, 3 retries
/// with the same event id);</item>
/// <item>never in the request path: every call only queues async work, at most MaxInFlight POSTs run at once (events and
/// trap events share MaxInFlight - 1 in one FIFO with slot hand-off; the pull keeps the last slot), repeats of one (rule,
/// action, source key) within CoalesceMs ride along as one count (5,000 sources, 312 per IPv4 /24 or IPv6 /48, 500 per
/// /16 or /32, every non-IP source one bucket), one batch of an entry in flight, a 429 / 5xx / unreachable console
/// retried 3 times (2, 4, 8 s) with the same event id, count and time; drops at a cap reach OnError once a second.</item>
/// </list>
/// It never contacts anyone but the console URL you configure. Safe for concurrent use; one reporter per guard.
/// </summary>
public sealed class ConsoleReporter : IReporter, ITrapReporter
{
    /// <summary>the live-defense key is HMAC-SHA256(trip key, this)</summary>
    public const string DEFEND_KEY_CONTEXT = "dh-defend-v1";
    /// <summary>"t=&lt;unix seconds&gt;,v1=&lt;hex HMAC-SHA256(key, '&lt;t&gt;.&lt;body&gt;')&gt;" on events, pulls, traps and answers</summary>
    public const string SIGNATURE_HEADER = "x-xtarwall-defend-signature";
    /// <summary>an answer signed further than this from now is refused</summary>
    public const int TOLERANCE_SECONDS = 300;
    /// <summary>an answer body larger than this (declared or actual) is refused, never read past it</summary>
    public const int MAX_ANSWER = 1000000;

    internal const int MAX_SOURCES = 5000, MAX_PER_NETWORK = 312, MAX_PER_WIDE = 500, MAX_TRAPS = 256;
    internal const int EVENT_RETRIES = 3, TRAP_RETRIES = 3, TRAP_COUNT_LIMIT = 100000;
    internal const int IP_MAX = 64, COUNTRY_MAX = 8, UA_MAX = 512, METHOD_MAX = 16, PATH_MAX = 512;
    private static readonly string[] FIELDS = { "mode", "disable", "block", "slam", "rising" };

    private readonly string org;
    private readonly byte[] key;
    private readonly string eventUrl, pullUrl, trapUrl;
    private readonly double pullMs, coalesceMs;
    private readonly TimeSpan timeout;
    private readonly int maxInFlight, evCap;
    private readonly ITransport transport;
    private readonly Func<double> clock;
    private readonly Action<Exception> userOnErr;
    /// <summary>multiplies the retry waits (tests shrink it; the waits themselves are the JS ones)</summary>
    internal volatile float delayScale = 1;

    private readonly object mu = new object();
    private double lastNow;
    private ReporterSink sink;
    private readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> perNet = new Dictionary<string, int>(StringComparer.Ordinal), perWide = new Dictionary<string, int>(StringComparer.Ordinal);
    private int inFlight;                                              // events and trap events in flight (at most evCap)
    private readonly LinkedList<Func<Task>> waitQ = new LinkedList<Func<Task>>(); // FIFO waiting for a slot; a finishing POST hands its slot over
    private readonly int[] drops = new int[4];
    private bool dropTimer;
    private double lastPull = double.NegativeInfinity;
    private bool pulling;
    private int traps;
    private int running; // tasks and timers that have not finished (drain)
    private bool repulled, earlyNext; // one early re-pull per pull cycle after a stale pull answer
    private readonly object answerMu = new object();
    private readonly Dictionary<string, long> newest = new Dictionary<string, long>(StringComparer.Ordinal);

    internal sealed class Entry
    {
        internal readonly string k, net, wide, ruleId, action;
        internal readonly Src info;
        internal int pending;
        internal Batch retry;     // a batch that failed with a retryable status: re-sent as it was (same id, count, time)
        internal int retries;     // failed attempts of the current batch (reset after a send the console answered)
        internal bool timer;
        internal bool waiting;    // queued in waitQ for a slot (no timer is armed meanwhile)
        internal int sending;     // POSTs of it in flight: never closed meanwhile
        internal double notBefore, sentAt, firstAt;

        internal Entry(string k, string net, string wide, string ruleId, string action, Src info)
        {
            this.k = k; this.net = net; this.wide = wide; this.ruleId = ruleId; this.action = action; this.info = info;
        }
    }

    /// <summary>one event POST: its id stays the same on every retry, so a send that timed out but landed is counted once</summary>
    internal sealed class Batch
    {
        internal readonly string id;
        internal readonly int n;
        internal readonly double first;
        internal bool sent;

        internal Batch(string id, int n, double first) { this.id = id; this.n = n; this.first = first; }
    }

    /// <summary>the minimal request a report carries, every string cut (ip 64, country 8, user agent 512, method 16, path 512)</summary>
    internal sealed class Src
    {
        internal readonly string ip, country, userAgent, method, path;
        internal readonly int asn;

        internal Src(string ip, int asn, string country, string userAgent, string method, string path)
        {
            this.ip = Wire.Cut(ip, IP_MAX);
            this.asn = asn;
            this.country = Wire.Cut(country, COUNTRY_MAX);
            this.userAgent = Wire.Cut(userAgent, UA_MAX);
            this.method = Wire.Cut(method, METHOD_MAX);
            this.path = Wire.Cut(path, PATH_MAX);
        }

        /// <summary>an empty field (and ASN 0) is left out, as JS leaves undefined out; path is kept unless pathOptional
        /// (a trap's empty path: JS cut("") is undefined)</summary>
        internal List<KeyValuePair<string, object>> Json(bool pathOptional)
        {
            var m = Wire.Obj();
            if (ip.Length != 0) m.Put("ip", ip);
            if (asn != 0) m.Put("asn", asn);
            if (country.Length != 0) m.Put("country", country);
            if (userAgent.Length != 0) m.Put("userAgent", userAgent);
            if (method.Length != 0) m.Put("method", method);
            if (!pathOptional || path.Length != 0) m.Put("path", path);
            return m;
        }
    }

    /// <summary>A console reporter; it contacts nothing until the guard hands it work. Throws ArgumentException on bad settings.</summary>
    public ConsoleReporter(ConsoleSettings s)
    {
        if (s == null) throw new ArgumentException("console reporter: settings are required");
        string b = Wire.CheckUrl(s.ConsoleUrl, "console reporter", "ConsoleUrl");
        if (s.OrgId == null || !Wire.UUID.IsMatch(s.OrgId)) throw new ArgumentException("console reporter: OrgId must be a UUID");
        byte[] trip = Wire.DecodeKey(s.TripKey);
        if (trip == null || trip.Length < 32)
            throw new ArgumentException("console reporter: TripKey must be at least 32 bytes (base64url, from the console)");
        org = s.OrgId;
        key = Wire.Hmac(trip, Encoding.ASCII.GetBytes(DEFEND_KEY_CONTEXT));
        eventUrl = b + "/api/defend/event";
        pullUrl = b + "/api/defend/pull";
        trapUrl = b + "/api/defend/trap";
        pullMs = Wire.Clamp(s.PullSeconds, 30, 0, 3600) * 1000;
        coalesceMs = Wire.Clamp(s.CoalesceMs, 5000, 0, 60000);
        timeout = TimeSpan.FromMilliseconds(Wire.Clamp(s.TimeoutMs, 3000, 100, 30000));
        maxInFlight = Math.Max(1, Math.Min(s.MaxInFlight == 0 ? 16 : s.MaxInFlight, 256));
        evCap = Math.Max(1, maxInFlight - 1);
        clock = s.Now ?? Wire.WallMs;
        userOnErr = s.OnError;
        transport = s.Transport ?? new HttpTransport(timeout);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------

    /// <summary>the clock (mu held): a value that is not finite keeps the last one</summary>
    private double now()
    {
        double v;
        try { v = clock(); } catch (Exception) { v = double.NaN; }
        if (!double.IsNaN(v) && !double.IsInfinity(v)) lastNow = v;
        return lastNow;
    }

    private double stamp() { lock (mu) return now(); }

    private void onError(Exception e)
    {
        Action<Exception> f = userOnErr;
        ReporterSink s;
        lock (mu) s = sink;
        try
        {
            if (f != null) f(e);
            else s?.OnError(e);
        }
        catch (Exception)
        {
            // the operator's OnError never reaches the reporter's tasks
        }
    }

    private static InvalidOperationException err(string m) => new InvalidOperationException("console reporter: " + m);

    /// <summary>runs f off the calling thread, counted for drain; a throw reaches OnError, never the process</summary>
    private void goRun(Func<Task> f)
    {
        lock (mu) running++;
        _ = Task.Run(() => runCounted(f));
    }

    /// <summary>runs f after ms, counted for drain from now on</summary>
    private void after(double ms, Func<Task> f)
    {
        lock (mu) running++;
        int d = (int)Math.Max(0, Math.Min(int.MaxValue - 1, Math.Ceiling(ms)));
        _ = Task.Run(async () =>
        {
            if (d > 0) await Task.Delay(d).ConfigureAwait(false);
            await runCounted(f).ConfigureAwait(false);
        });
    }

    private async Task runCounted(Func<Task> f)
    {
        try { await f().ConfigureAwait(false); }
        catch (Exception e) { onError(err(e.ToString())); }
        finally { lock (mu) running--; }
    }

    // ---- answers ------------------------------------------------------------------------------------------------------

    /// <summary>ApplyAnswer's result: verified and applied (or carrying nothing), and whether a carried field was dropped as older</summary>
    internal const int APPLIED = 1, STALE = 2;

    /// <summary>
    /// Verifies a console answer (exactly one signature header, inside +-300 s, at most 1 MB declared and actual, the HMAC
    /// over the exact body in constant time, JSON, our org) and hands the guard each field not older than the newest answer
    /// that carried it, checked and applied under one lock (the same signed second re-applies).
    /// </summary>
    internal int ApplyAnswer(TransportReply r) => ApplyAnswer(r, false);

    /// <summary>ApplyAnswer; pull = the answer to a pull (a verified pull answer without "rising" carries rising: [], no rules; W13U-x5)</summary>
    internal int ApplyAnswer(TransportReply r, bool pull)
    {
        if (r == null || r.Body == null) return 0;
        var vals = r.All(SIGNATURE_HEADER);
        if (vals.Count != 1 || vals[0] == null) return 0;
        Match m = Wire.SIG.Match(vals[0]);
        if (!m.Success) return 0;
        long t = long.Parse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture);
        if (Math.Abs(stamp() / 1000 - t) > TOLERANCE_SECONDS) return 0;
        string cl = r.First("content-length");
        if (cl != null && long.TryParse(cl.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long declared) && declared > MAX_ANSWER) return 0;
        if (r.Body.Length > MAX_ANSWER) return 0;
        byte[] want = Encoding.ASCII.GetBytes(Wire.Sign(key, t, r.Body));
        if (!CryptographicOperations.FixedTimeEquals(want, Encoding.ASCII.GetBytes(m.Groups[2].Value))) return 0;
        object parsed;
        try { parsed = Wire.Parse(r.Body); }
        catch (Wire.NotJson) { return 0; }
        if (!(parsed is Dictionary<string, object> j)) return 0;
        if (!(j.TryGetValue("orgId", out object o) && o is string os && os == org)) return 0;
        if (pull && !j.ContainsKey("rising")) j["rising"] = new List<object>(); // W13U-x5: a verified PULL answer without "rising" = no rising rules
        ReporterSink s;
        lock (mu) s = sink;
        lock (answerMu)
        {
            var ans = new Dictionary<string, object>(StringComparer.Ordinal);
            int carried = 0;
            bool stale = false;
            foreach (string k in FIELDS)
            {
                if (!j.ContainsKey(k)) continue;
                carried++;
                if (newest.TryGetValue(k, out long n) && t < n)
                {
                    stale = true;
                    continue;
                }
                newest[k] = t;
                ans[k] = j[k];
                if (k == "block" && j.ContainsKey("blockSeconds")) ans["blockSeconds"] = j["blockSeconds"];
            }
            if (ans.Count != 0 && s != null) s.Apply(ans);
            return (ans.Count != 0 || carried == 0 ? APPLIED : 0) | (stale ? STALE : 0);
        }
    }

    /// <summary>one signed POST; its status (0 = unreachable / timed out). Never throws. A pull's onAnswer gets STALE.</summary>
    private async Task<int> post(string url, List<KeyValuePair<string, object>> v, Action<int> onAnswer)
    {
        try
        {
            byte[] body = Wire.Write(v);
            long t = (long)Math.Floor(stamp() / 1000);
            var h = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("content-type", "application/json"),
                new KeyValuePair<string, string>(SIGNATURE_HEADER, "t=" + t.ToString(CultureInfo.InvariantCulture) + ",v1=" + Wire.Sign(key, t, body)),
            };
            TransportReply r = await TransportDeadline.PostAsync(transport, url, h, body, timeout, MAX_ANSWER).ConfigureAwait(false);
            if (r == null) return 0;
            if (r.Status == 200 && r.Body != null)
            {
                int a = ApplyAnswer(r, onAnswer != null); // only the pull passes onAnswer
                if (a != 0) onAnswer?.Invoke(a);
            }
            return r.Status;
        }
        catch (Exception e)
        {
            onError(err(e.GetType().Name + ": " + e.Message));
            return 0;
        }
    }

    // ---- events (coalesced per rule, action and source network key) ----------------------------------------------------

    /// <summary>One match: the first of a (rule, action, source) is sent at once, repeats within CoalesceMs ride along as a count.</summary>
    public void Event(string ruleId, string action, ReportInfo info)
    {
        if (ruleId == null || action == null) return;
        Src src = info == null ? new Src("", 0, "", "", "", "/") : new Src(info.Ip, info.Asn, info.Country, info.UserAgent, info.Method, info.Path);
        string sk = "-", nw = "-", wd = "-"; // every non-IP source shares one bucket in both tiers
        List<string> keys = XDefend.SourceKeys(src.ip);
        if (keys != null && keys.Count == 3)
        {
            sk = keys[0];
            nw = keys[1];
            wd = keys[2];
        }
        string k = ruleId + "|" + action + "|" + sk;
        Entry e;
        lock (mu)
        {
            if (!entries.TryGetValue(k, out e))
            {
                if (entries.Count >= MAX_SOURCES) { dropLocked(0); return; }
                if (get(perNet, nw) >= MAX_PER_NETWORK) { dropLocked(1); return; }
                if (get(perWide, wd) >= MAX_PER_WIDE) { dropLocked(3); return; }
                double t = now();
                // created claimed (sending 1: its first batch), its timer flag set until that send is done
                var ne = new Entry(k, nw, wd, ruleId, action, src) { timer = true, sending = 1, sentAt = t, firstAt = t };
                entries[k] = ne;
                inc(perNet, nw);
                inc(perWide, wd);
                goRun(async () =>
                {
                    await send(ne, new Batch(Wire.Uuid4(), 1, t)).ConfigureAwait(false);
                    lock (mu) ne.timer = false;
                    schedule(ne, 0); // closes the entry (or flushes what came in meanwhile) after coalesceMs
                });
                return;
            }
            e.pending++;
        }
        schedule(e, 0);
    }

    private static int get(Dictionary<string, int> m, string k) => m.TryGetValue(k, out int n) ? n : 0;

    private static void inc(Dictionary<string, int> m, string k) => m[k] = get(m, k) + 1;

    private static void dec(Dictionary<string, int> m, string k)
    {
        int n = get(m, k) - 1;
        if (n <= 0) m.Remove(k);
        else m[k] = n;
    }

    /// <summary>arms e's timer; nothing while e is sending or waiting for a slot (one batch of an entry in flight at a time)</summary>
    private void schedule(Entry e, double minMs)
    {
        double wait;
        lock (mu)
        {
            if (e.timer || e.waiting || e.sending > 0) return;
            double t = now();
            wait = Math.Max(Math.Max(minMs * delayScale, e.sentAt + coalesceMs - t), Math.Max(e.notBefore - t, 0));
            e.timer = true;
        }
        after(wait, () =>
        {
            lock (mu) e.timer = false;
            return flush(e);
        });
    }

    private async Task flush(Entry e)
    {
        Batch b;
        lock (mu)
        {
            if (e.sending > 0 || e.waiting) return;
            if (e.pending <= 0 && e.retry == null)
            {
                if (entries.TryGetValue(e.k, out Entry cur) && cur == e)
                {
                    entries.Remove(e.k);
                    dec(perNet, e.net);
                    dec(perWide, e.wide);
                }
                return;
            }
            double t = now();
            if (t < e.notBefore)
            {
                b = null; // a timer armed before a failed send fired early: keep the retry backoff
            }
            else
            {
                b = takeLocked(e, t);
                e.sending++; // claimed in the step that took b
            }
        }
        if (b != null) await send(e, b).ConfigureAwait(false);
        schedule(e, 0);
    }

    /// <summary>(mu held) the next batch of e: the failed one as it was, else what is pending as a new batch (a new id)</summary>
    private static Batch takeLocked(Entry e, double t)
    {
        if (e.retry != null)
        {
            Batch r = e.retry;
            e.retry = null;
            e.sentAt = t;
            return r;
        }
        var b = new Batch(Wire.Uuid4(), e.pending, t);
        e.pending = 0;
        e.sentAt = t;
        e.firstAt = t;
        return b;
    }

    /// <summary>posts batch b of e when a slot is free; with every slot taken its matches wait in e (and e once in the
    /// FIFO) until a finishing POST hands its slot over. The caller claimed e; a batch that cannot get a slot unclaims it.</summary>
    private Task send(Entry e, Batch b)
    {
        lock (mu)
        {
            if (inFlight >= evCap)
            {
                e.sending--;
                if (b.sent) e.retry = b;    // a retry waits as it was (same id, count, time)
                else e.pending += b.n;      // never posted: its matches wait and form the next batch
                if (!e.waiting)
                {
                    e.waiting = true;
                    waitQ.AddLast(() => sendHeld(e));
                }
                return Task.CompletedTask;
            }
            inFlight++;
        }
        return postEvent(e, b);
    }

    /// <summary>runs with a slot handed over by release: sends what e collected while it waited, or passes the slot on</summary>
    private async Task sendHeld(Entry e)
    {
        Batch b;
        lock (mu)
        {
            e.waiting = false;
            double t = now();
            if ((e.pending <= 0 && e.retry == null) || t < e.notBefore) b = null;
            else
            {
                b = takeLocked(e, t);
                e.sending++;
            }
        }
        if (b == null)
        {
            release();
            schedule(e, 0);
            return;
        }
        await postEvent(e, b).ConfigureAwait(false);
        schedule(e, 0);
    }

    /// <summary>takes a slot for one POST, or queues f (run holding the slot when one is released); front = the FIFO head</summary>
    private bool acquire(Func<Task> f, bool front)
    {
        lock (mu)
        {
            if (inFlight < evCap)
            {
                inFlight++;
                return true;
            }
            if (front) waitQ.AddFirst(f);
            else waitQ.AddLast(f);
            return false;
        }
    }

    /// <summary>ends one POST: its slot goes straight to the oldest waiting work, or back to the pool</summary>
    private void release()
    {
        Func<Task> f;
        lock (mu)
        {
            if (waitQ.Count == 0)
            {
                inFlight--;
                return;
            }
            f = waitQ.First.Value;
            waitQ.RemoveFirst();
            running++; // counted for drain before the lock is let go
        }
        _ = Task.Run(() => runCounted(f));
    }

    /// <summary>posts batch b of e holding a slot, then releases it; a retryable failure re-sends b as it was after 2 / 4 / 8 s</summary>
    private async Task postEvent(Entry e, Batch b)
    {
        var body = Wire.Obj();
        body.Put("v", 1);
        body.Put("orgId", org);
        body.Put("eventId", b.id);
        body.Put("ruleId", e.ruleId);
        body.Put("action", e.action);
        body.Put("count", b.n);
        body.Put("observedAt", Wire.Iso(b.first));
        body.Put("source", e.info.Json(false));
        int status = await post(eventUrl, body, null).ConfigureAwait(false);
        release();
        // the end of the send and its retry bookkeeping are one locked step: no other batch of e can start between them
        if (Wire.Retryable(status))
        {
            bool retry;
            lock (mu)
            {
                e.sending--;
                e.retries++;
                retry = e.retries <= EVENT_RETRIES;
                if (retry)
                {
                    b.sent = true;
                    e.retry = b;
                    e.notBefore = now() + 1000 * Math.Pow(2, e.retries) * delayScale;
                }
                else e.retries = 0; // the next batch starts with its own 3 retries
            }
            if (retry) schedule(e, 0);
            else onError(err("event not accepted (status " + status + "); " + b.n + " dropped"));
        }
        else
        {
            lock (mu)
            {
                e.sending--;
                e.retries = 0; // answered: the next batch gets its own 3 retries
            }
            if (status != 200) onError(err("event refused (status " + status + ")"));
        }
    }

    // ---- pulls --------------------------------------------------------------------------------------------------------

    private void maybePull()
    {
        if (pullMs == 0) return;
        lock (mu)
        {
            if (pulling || now() - lastPull < pullMs) return;
            lastPull = now();
            pulling = true;
            if (earlyNext) earlyNext = false; // this is the early re-pull: its own stale answer asks for none
            else repulled = false;            // a regular cycle may ask for one early re-pull again
        }
        // the pull carries policy updates: it never waits behind events or trap events an attacker can fill the queue
        // with. With MaxInFlight > 1 it has its own slot (async: a stalled event POST holds no thread the pull needs);
        // with 1 it takes the shared slot or the head of the FIFO.
        bool reserved = maxInFlight > 1;
        Func<Task> pull = async () =>
        {
            try
            {
                var body = Wire.Obj();
                body.Put("v", 1);
                body.Put("orgId", org);
                body.Put("kind", "pull");
                await post(pullUrl, body, onPullAnswer).ConfigureAwait(false);
            }
            finally
            {
                if (!reserved) release();
                lock (mu) pulling = false;
            }
        };
        goRun(() => reserved || acquire(pull, true) ? pull() : Task.CompletedTask);
    }

    /// <summary>a pull answer with a field older than the newest applied makes the next pull due in 1 s, once per pull cycle</summary>
    private void onPullAnswer(int a)
    {
        if ((a & STALE) == 0) return;
        lock (mu)
        {
            if (repulled) return;
            repulled = true;
            earlyNext = true;
            lastPull = Math.Min(lastPull, now() - pullMs + Math.Min(1000, pullMs));
        }
    }

    /// <summary>called by the guard on each request: starts a pull when one is due</summary>
    public void Tick() { maybePull(); }

    /// <summary>pulls now, whatever PullSeconds says (a pull already running counts; PullSeconds 0 = never, as JS)</summary>
    public void Pull()
    {
        if (pullMs == 0) return;
        lock (mu) lastPull = double.NegativeInfinity;
        maybePull();
    }

    // ---- trap events (slam) -------------------------------------------------------------------------------------------

    /// <summary>one signed slam event (rule_slammed / slam_blocked), the same event id on every retry; queues only</summary>
    public void Trap(string kind, TrapInfo info)
    {
        if (kind != "rule_slammed" && kind != "slam_blocked") return;
        double t;
        lock (mu)
        {
            if (traps >= MAX_TRAPS)
            {
                dropLocked(2);
                return;
            }
            traps++;
            t = now();
        }
        try
        {
            TrapInfo i = info ?? new TrapInfo("", 0, "", "", "", "", "", 1);
            var src = new Src(i.Ip, i.Asn, i.Country, i.UserAgent, i.Method, i.Path);
            var body = Wire.Obj();
            body.Put("v", 1);
            body.Put("orgId", org);
            body.Put("eventId", Wire.Uuid4());
            body.Put("kind", kind);
            // the core's "" (no one slam proved it: an unreadable target) is JS null; a rule-only rule_slammed's "" path
            // is left out (JS cut("") is undefined)
            body.Put("ref", Wire.UUID.IsMatch(i.Ref) ? i.Ref : null);
            body.Put("count", Math.Max(1, Math.Min(i.Count, TRAP_COUNT_LIMIT)));
            body.Put("observedAt", Wire.Iso(t));
            body.Put("source", src.Json(true));
            goRun(() => trapAttempt(body, 0));
        }
        catch (Exception e)
        {
            lock (mu) traps--;
            onError(err(e.Message));
        }
    }

    private Task trapAttempt(List<KeyValuePair<string, object>> body, int i)
    {
        if (!acquire(() => trapPost(body, i), false)) return Task.CompletedTask; // a slot like every event
        return trapPost(body, i);
    }

    /// <summary>posts one trap event holding a slot; a retryable failure tries again later (a new slot each time)</summary>
    private async Task trapPost(List<KeyValuePair<string, object>> body, int i)
    {
        int status = await post(trapUrl, body, null).ConfigureAwait(false);
        release();
        if (Wire.Retryable(status) && i < TRAP_RETRIES)
        {
            after(1000 * Math.Pow(2, i) * delayScale, () => trapAttempt(body, i + 1));
            return;
        }
        if (Wire.Retryable(status)) onError(err("trap event not accepted; dropped"));
        else if (status != 200) onError(err("trap event refused (status " + status + ")"));
        lock (mu) traps--;
    }

    private static readonly string[] DROP_WHY = { "too many distinct sources waiting", "too many sources waiting from one network",
        "too many trap events waiting", "too many sources waiting from one wide network" };

    /// <summary>(mu held) counts one drop; the first of a quiet spell arms one report a second later (never on the request thread)</summary>
    private void dropLocked(int why)
    {
        drops[why]++;
        if (dropTimer) return;
        dropTimer = true;
        running++;
        _ = Task.Run(async () =>
        {
            await Task.Delay(1000).ConfigureAwait(false);
            await runCounted(() => { reportDrops(); return Task.CompletedTask; }).ConfigureAwait(false);
        });
    }

    private void reportDrops()
    {
        int[] d;
        lock (mu)
        {
            d = (int[])drops.Clone();
            Array.Clear(drops, 0, drops.Length);
            dropTimer = false;
        }
        for (int w = 0; w < d.Length; w++) if (d[w] > 0) onError(err(DROP_WHY[w] + "; " + d[w] + " events dropped"));
    }

    // ---- wiring -------------------------------------------------------------------------------------------------------

    /// <summary>called once by the guard it is passed to; a second guard is refused (one reporter per guard)</summary>
    public void Attach(ReporterSink s)
    {
        if (s == null) throw new ArgumentException("console reporter: Attach needs a sink");
        lock (mu)
        {
            if (sink != null) throw new InvalidOperationException("console reporter: already attached to a guard (create one ConsoleReporter per guard)");
            sink = s;
        }
    }

    /// <summary>waits at most timeoutMs for every report still queued, waiting to retry or in flight; true when nothing is left</summary>
    public bool Drain(long timeoutMs)
    {
        long end = Environment.TickCount64 + Math.Max(0, timeoutMs);
        while (true)
        {
            bool busy;
            lock (mu) busy = entries.Count != 0 || inFlight > 0 || waitQ.Count != 0 || pulling || traps > 0 || running > 0;
            if (!busy) return true;
            if (Environment.TickCount64 > end) return false;
            Thread.Sleep(5);
        }
    }
}
