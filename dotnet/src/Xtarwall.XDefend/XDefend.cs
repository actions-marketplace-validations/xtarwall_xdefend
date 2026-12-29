#nullable disable
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Xtarwall.XDefend;

/// <summary>
/// The XDefend in-app guard for .NET, ported from guard.js through the JVM port. This library has NO network code: it
/// is local-only by default; with <see cref="Options.Reporter"/> (the console plug-in: yours, or the separate NuGet package
/// Xtarwall.XDefend.Console once it ships, the only code that talks to the network) matches are reported and the console's VERIFIED
/// answers applied (mode, console toggles, blocks, slams). Every request is checked in your own process against the rules of rules.json. In observe mode (the
/// default) a match lets the request through and records the rule; in block mode it is answered 403, a source that keeps
/// matching gets 429 for a while, and a source that touched one of your decoys gets 403 for blockSeconds. Any error
/// inside the guard lets the request through (fail open; OnError is told). Without a reporter nothing ever leaves the
/// process. Safe for concurrent use.
/// </summary>
/// <example><code>
/// XDefend guard = XDefend.Create(new Options().Mode(Mode.Block));
/// Decision d = guard.Decide(Info.Of("GET", "/.env?x=1").Ip("203.0.113.5"));
/// if (d.Respond != null) { ... answer d.Respond.Status ... }
/// </code></example>
public sealed partial class XDefend
{
    // NOTE: inside this class the public property Rules hides the static class Rules in expressions, so those
    // references are written global::Xtarwall.XDefend.Rules (type positions such as Rules.Rule are unaffected).

    internal static readonly string CONTENT_TYPE;
    internal static readonly Response BLOCKED, DECOY_ROUTE, DECOY_CANARY;
    internal static readonly int LIMITED_STATUS;
    internal static readonly string LIMITED_TEXT, RETRY_AFTER;
    internal static readonly int NET_CAP, WIDE_CAP, BODY_READ_CAP;
    internal static readonly double[] BLOCK_SECONDS, RL_MATCHES, RL_PER, RL_HOLD, PROXY_HOPS, MAX_SOURCES;
    internal static readonly string HINT_LINE, HINT_OBSERVED, HINT_BLOCKED;
    internal const int DEFAULT_MAX_UPLOAD = 25 << 20;
    internal static readonly Response PAYLOAD_TOO_LARGE = new Response(413, "Payload Too Large", null);
    internal static readonly Response UNSUPPORTED_ENCODING = new Response(415, "Unsupported Media Type", null);
    internal static readonly Response REQUEST_TIMEOUT = new Response(408, "Request Timeout", null);
    internal const string TOO_LARGE = "body.too-large", ENCODING = "body.encoding", UNINSPECTABLE = "body.uninspectable";
    internal const string UNSCANNED = "body.unscanned";

    private const RegexOptions RX = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    static XDefend()
    {
        Js.JsObject g = Spec.at("guard"), r = Spec.obj(g.get("responses")), rl = Spec.obj(g.get("rateLimit"));
        CONTENT_TYPE = Spec.str(r.get("contentType"));
        BLOCKED = resp(r, "blocked");
        DECOY_ROUTE = resp(r, "decoyRoute");
        DECOY_CANARY = resp(r, "decoyCanary");
        Js.JsObject lim = Spec.obj(r.get("limited"));
        LIMITED_STATUS = Spec.num(lim.get("status"));
        LIMITED_TEXT = Spec.str(lim.get("text"));
        RETRY_AFTER = Spec.str(lim.get("retryAfterHeader"));
        NET_CAP = Spec.num(g.get("netCap"));
        WIDE_CAP = Spec.num(g.get("wideCap"));
        BODY_READ_CAP = Spec.num(g.get("bodyReadCap"));
        BLOCK_SECONDS = Spec.clamp(g, "blockSeconds");
        RL_MATCHES = Spec.clamp(rl, "matches");
        RL_PER = Spec.clamp(rl, "perSeconds");
        RL_HOLD = Spec.clamp(rl, "holdSeconds");
        PROXY_HOPS = Spec.clamp(g, "proxyHops");
        MAX_SOURCES = Spec.clamp(g, "maxSources");
        Js.JsObject h = Spec.at("hint");
        HINT_LINE = Spec.str(h.get("line"));
        HINT_OBSERVED = Spec.str(h.get("observed"));
        HINT_BLOCKED = Spec.str(h.get("blocked"));
        if (global::Xtarwall.XDefend.Rules.ALL.Count == 0) throw new InvalidOperationException("xdefend: no rules");
    }

    private static Response resp(Js.JsObject r, string name)
    {
        Js.JsObject o = Spec.obj(r.get(name));
        return new Response(Spec.num(o.get("status")), Spec.str(o.get("text")), null);
    }

    internal static readonly Rules.Rule UNINSPECTABLE_RULE = new Rules.Rule(UNINSPECTABLE, "evasion",
            "a body the guard cannot read the way the app would (a charset that reads two ways or that this port cannot decode, a multipart body the frameworks read differently)", c => false);

    // ---- options in force --------------------------------------------------------------------------------------------

    internal readonly Mode localMode;
    internal readonly bool allowBlock, hints, inspectBody, rlOn, tooLargeOn, encodingOn, uninspectOn, unscannedOn, strictUploads, failClosedUnknownLength;
    internal readonly List<Rules.Rule> rules = new List<Rules.Rule>();
    internal readonly DecoyGuard decoys;
    /// <summary>contain hooks (null = off) and the contain tarpit (null = off); see <see cref="Trap"/></summary>
    internal readonly Contain.Hooks contain;
    internal readonly Contain.Tarpit tarpit;
    internal readonly double blockMs, rlMatches, rlPerMs, rlHoldMs, maxSources;
    internal readonly int maxBody, maxRead, maxUpload, proxyHops;
    internal readonly double bodyReadMs;
    internal readonly double minBodyRate, bodyGraceMs;
    internal readonly Func<double> clock;
    internal readonly Action<Exception> onErr;
    internal readonly Func<object, string> ipOf;

    // ---- the local event sink and the identity deny-list (opt-in, default OFF) ---------------------------------------

    /// <summary>deny-set membership is tested during iteration, short-circuiting on the first hit, bounded by this many
    /// EXAMINED values (an intentional DoS bound, a silent short-circuit, never fail-closed). guard.js IDENTITY_SCAN_CAP.</summary>
    internal const int IDENTITY_SCAN_CAP = 1024;
    /// <summary>identityOf runs bounded by this many ms (default 50, min 1, max 5000). guard.js IDENTITY_TIMEOUT_MS.</summary>
    internal static readonly double[] IDENTITY_TIMEOUT = { 50, 1, 5000 };
    /// <summary>.NET-only bound (as the JVM and Python ports): how many identity workers may be in flight at once.</summary>
    internal const int IDENTITY_THREAD_SLOTS = 64;

    internal readonly Action<Event> onEvent;
    internal readonly Func<Info, CancellationToken, IReadOnlyList<string>> identityOf;
    /// <summary>AVAD 0.2 eventIdentity (opt-in, default OFF; <see cref="Options.EventIdentity"/>)</summary>
    internal readonly Func<Info, object> eventIdentity;
    internal readonly HashSet<string> denySet;
    /// <summary>the shared identity list (opt-in), read through identityOf like the deny-set; null = none</summary>
    internal readonly IdentityList identityList;
    /// <summary>QUARANTINE (opt-in): seconds on the list (0 = off), on only in the app's own block mode with allowBlock</summary>
    internal readonly double quarantineSeconds;
    internal readonly bool quarantineOn;
    internal readonly Func<Info, AvadIdentity> quarantineIdentity;
    internal readonly bool identityDeny;
    internal readonly double identityTimeoutMs;
    internal readonly SemaphoreSlim identitySlots;
    /// <summary>tests only: runs just before an identity worker thread starts (a throw here is a start failure)</summary>
    internal Action identityBeforeStart;

    // ---- tables (guarded by sync) ------------------------------------------------------------------------------------

    private readonly object sync = new object();
    private double lastNow;
    private readonly Dictionary<string, double> blocked = new Dictionary<string, double>();
    private readonly JavaHeap bheap = new JavaHeap();
    private readonly Linked<double> holds = new Linked<double>();
    private readonly Linked<Window> counts = new Linked<Window>();
    private readonly Dictionary<string, Linked<bool>> nets = new Dictionary<string, Linked<bool>>();
    private double bucketT, bucketAt;

    private sealed class Window
    {
        internal double ws, prev, cur;
        internal readonly string[] nets;

        internal Window(double ws, string a, string b) { this.ws = ws; nets = new string[] { a, b }; }
    }

    private XDefend(Options o)
    {
        localMode = o.mode == Mode.Block ? Mode.Block : Mode.Observe;
        allowBlock = o.allowBlock;
        hints = o.hints;
        decoys = o.decoys;
        blockMs = clamp(o.blockSeconds, BLOCK_SECONDS) * 1000;
        inspectBody = o.inspectBody;
        maxBody = o.maxBody;
        proxyHops = (int)clampInt(o.proxyHops, PROXY_HOPS);
        maxSources = clampInt(o.maxSources, MAX_SOURCES);
        HashSet<string> off = new HashSet<string>(o.disable, StringComparer.Ordinal);
        tooLargeOn = !off.Contains(TOO_LARGE);
        encodingOn = !off.Contains(ENCODING);
        uninspectOn = !off.Contains(UNINSPECTABLE);
        unscannedOn = !off.Contains(UNSCANNED);
        strictUploads = o.strictUploads;
        failClosedUnknownLength = o.failClosedUnknownLength;
        foreach (Rules.Rule r in global::Xtarwall.XDefend.Rules.ALL) if (!off.Contains(r.id)) rules.Add(r);
        rlOn = !o.rateLimitOff;
        bodyReadMs = o.bodyReadSeconds < 0 || double.IsNaN(o.bodyReadSeconds) ? 0 : o.bodyReadSeconds * 1000;
        minBodyRate = o.minBodyRate < 0 || double.IsNaN(o.minBodyRate) ? 0 : o.minBodyRate;
        bodyGraceMs = (o.bodyRateGraceSeconds < 0 || double.IsNaN(o.bodyRateGraceSeconds) ? 5 : o.bodyRateGraceSeconds) * 1000;
        rlMatches = clamp(o.rlMatches, RL_MATCHES);
        rlPerMs = clamp(o.rlPerSeconds, RL_PER) * 1000;
        rlHoldMs = clamp(o.rlHoldSeconds, RL_HOLD) * 1000;
        maxRead = o.maxRead <= 0 ? BODY_READ_CAP : Math.Min(o.maxRead, 64 << 20);
        maxUpload = o.maxUpload <= 0 ? DEFAULT_MAX_UPLOAD : o.maxUpload;
        clock = o.now != null ? o.now : () => (double)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        onErr = o.onError;
        // CONTAIN (opt-in): needs Contain(true), mode Block and AllowBlock not false; else configured hooks are reported off
        if (o.trap != null)
        {
            bool on = o.contain && localMode == Mode.Block && allowBlock;
            if (o.trap.Wants && !on)
                OnError(new InvalidOperationException("live guard: contain hooks / tarpit are configured but off (they need Contain(true), mode Block and AllowBlock not false); nothing will be called"));
            else if (on)
            {
                // slot age (the 600 s reclaim) on a monotonic clock (Stopwatch): a wall-clock step never frees running
                // slots early; an injected Now (tests, a simulated clock) is used for it too
                contain = new Contain.Hooks(o.trap, OnError, stamp, o.now != null ? stamp : (Func<double>)Contain.MonoMs);
                if (o.trap.tarpit) tarpit = new Contain.Tarpit(o.trap.tarpitDelayMs, o.trap.tarpitMaxConcurrent);
            }
        }
        ipOf = o.ipOf;
        onEvent = o.onEvent;
        // IDENTITY DENY-LIST (opt-in, default OFF): OFF unless BOTH an identityOf and a non-empty denyList are given.
        identityOf = o.identityOf;
        eventIdentity = o.eventIdentity; // AVAD 0.2: opt-in, default OFF; unrelated to the deny-list below
        HashSet<string> deny = null;
        if (o.denyList != null)
        {
            int seen = 0;
            deny = new HashSet<string>(StringComparer.Ordinal);
            foreach (string x in o.denyList)
            {
                seen++;
                if (!string.IsNullOrEmpty(x)) deny.Add(x);
            }
            // fail LOUD on a misconfigured list; an absent or empty one is the default-OFF state
            if (seen > 0 && deny.Count == 0)
                throw new ArgumentException("live guard: denyList must be a list of non-empty strings (received a non-empty list with no valid string tokens)");
        }
        denySet = deny;
        // SHARED IDENTITY LIST (opt-in, default OFF): the SAME list handed to every guard you run, read through identityOf
        // exactly like denyList. QUARANTINE (opt-in, default OFF): needs the list, QuarantineIdentity (its OWN hook, never
        // EventIdentity) and the app's OWN mode Block with allowBlock; a console never switches it on.
        identityList = o.identityList;
        double qs = 0;
        if (o.quarantine != null) qs = double.IsNaN(o.quarantine.Value) ? 3600 : Math.Min(604_800, Math.Max(1, Math.Floor(o.quarantine.Value)));
        if (qs > 0 && identityList == null) throw new ArgumentException("live guard: quarantine needs an IdentityList (new IdentityList())");
        if (qs > 0 && o.quarantineIdentity == null) throw new ArgumentException("live guard: quarantine needs QuarantineIdentity (the keyed hash of a server-verified credential; EventIdentity is never used to quarantine)");
        quarantineSeconds = qs;
        quarantineIdentity = o.quarantineIdentity;
        quarantineOn = qs > 0 && localMode == Mode.Block && allowBlock;
        if (qs > 0 && !quarantineOn) OnError(new InvalidOperationException("live guard: quarantine is configured but off (it needs mode Block and AllowBlock not false); nothing will be quarantined"));
        identityDeny = identityOf != null && ((denySet != null && denySet.Count != 0) || identityList != null);
        identityTimeoutMs = clamp(o.identityTimeoutMs, IDENTITY_TIMEOUT);
        identitySlots = identityDeny ? new SemaphoreSlim(IDENTITY_THREAD_SLOTS, IDENTITY_THREAD_SLOTS) : null;
        // RESPONSE TRIPWIRE (opt-in, default OFF): throws on a misconfigured option (as guard.js does)
        trip = TripConfig.Parse(o);
        // the console side (Options.Reporter, Trap.Slam): still no network code here
        slamOn = o.trap != null && o.trap.slam;
        slamCase = o.trap != null && o.trap.caseSensitivePaths;
        reporter = o.reporter;
        trapper = o.reporter as ITrapReporter;
        // the reporter gets the only way to apply an answer, once, here; it is never exposed on the guard
        if (reporter != null) reporter.Attach(new ReporterSink(applySafely, OnError));
    }

    /// <summary>the response tripwire in force (the ASP.NET Core middleware drives it), null when off</summary>
    internal readonly TripConfig trip;

    // ---- the local event sink (opt-in) -------------------------------------------------------------------------------

    /// <summary>the guard's clock for an event timestamp (now() mutates lastNow, guarded by sync)</summary>
    private double stamp()
    {
        lock (sync) return now();
    }

    /// <summary>the one path shape every event carries: leading slash, every byte outside ! .. ~ dropped, cut to 512, "/" when empty</summary>
    internal static string eventPath(string p)
    {
        if (p == null || !p.StartsWith("/", StringComparison.Ordinal)) p = "/";
        var b = new System.Text.StringBuilder(Math.Min(p.Length, 512));
        foreach (char ch in p)
        {
            if (ch < '!' || ch > '~') continue;
            b.Append(ch);
            if (b.Length == 512) break;
        }
        return b.Length == 0 ? "/" : b.ToString();
    }

    /// <summary>
    /// Hands one event to the local OnEvent sink (if set). With no sink, build is never called (zero overhead). Building
    /// the event and calling the sink are both inside this catch: a throw goes to OnError and can never flip a decision.
    /// </summary>
    internal void emit(Func<Event> build)
    {
        if (onEvent == null) return;
        try
        {
            onEvent(build());
        }
        catch (Exception e)
        {
            OnError(e);
        }
    }

    /// <summary>the one event builder: method, path (no query) and user-agent from one body-free parse; ip/asn/country from Info</summary>
    internal Event buildEvent(string type, string action, string ruleId, string @ref, Info info)
    {
        string method, path, ua;
        Rules.Ctx c;
        try
        {
            c = global::Xtarwall.XDefend.Rules.context(info, false, maxBody);
        }
        catch (Exception)
        {
            c = null;
        }
        if (c != null)
        {
            method = c.method;
            path = eventPath(c.path);
            ua = Event.Cut(c.header("user-agent"), 512);
        }
        else
        {
            method = string.IsNullOrEmpty(info.method) ? "GET" : info.method.ToUpperInvariant();
            path = "/";
            ua = info.headers.TryGetValue("user-agent", out string h) && h != null ? Event.Cut(h, 512) : "";
        }
        // Event's constructor replaces any lone surrogate with U+FFFD, so every string is valid for a JSON encoder. An
        // unknown ip is null (JS undefined), so the OCSF uid reads "-" as feeds.js does.
        Event ev = new Event(type, action, ruleId, @ref, method, path, string.IsNullOrEmpty(info.ip) ? null : info.ip, info.asn, info.country, ua, stamp());
        // AVAD 0.2: a path parameter in the RAW target (';jsessionid=', '%3Btoken='): add reportPath, cut from the raw target
        // before decoding as the reporter gets it, so Avad.ToAvad never exports the decoded path (which keeps it); ""
        // otherwise. Any failure here FAILS CLOSED to "/", never to the decoded path.
        string rp;
        try
        {
            string raw = SlamCore.rawPath(info.url);
            rp = SlamCore.cutRawParams(raw) == raw ? "" : reportPath(info.url);
        }
        catch (Exception)
        {
            rp = "/";
        }
        // a response event never carries the telemetry EventIdentity (it may hash an unverified, client-sent id): it names
        // only the verified identity its action used (AUTO-SEC-W13M 22), and is built without calling app code
        AvadIdentity id = eventIdentity != null && type != "response_tripwire" && type != "response" ? identityForEvent(info) : null;
        return rp.Length == 0 && id == null ? ev : ev.WithAvad("", rp, id);
    }

    /// <summary>buildEvent plus the decoy kind ("route", "canary", "honey") of a decoy_hit</summary>
    internal Event buildEvent(string type, string action, string ruleId, string @ref, Info info, string decoyKind)
    {
        Event e = buildEvent(type, action, ruleId, @ref, info);
        return string.IsNullOrEmpty(decoyKind) ? e : e.WithAvad(decoyKind, e.ReportPath, e.Identity);
    }

    /// <summary>
    /// eventIdentity(info) when it returns a well-formed <see cref="AvadIdentity"/>, else null. A throw, or any other
    /// answer (a Task, a ValueTask, an IAsyncEnumerable, a dictionary, a string, a malformed identity), gives no identity
    /// and tells OnError once; null is "no identity", not an error. Nothing is awaited, enumerated or blocked on, and the
    /// whole call and shape check sit inside the catch, so a hostile answer can never drop the event.
    /// </summary>
    private AvadIdentity identityForEvent(Info info)
    {
        try
        {
            object r = eventIdentity(info);
            if (r == null) return null;
            if (r is AvadIdentity a && a.WellFormed()) return new AvadIdentity(a.Kind, a.Hash, a.HashKeyId);
            // a Task's fault is observed (never awaited) so it cannot surface later as an unobserved task exception
            if (r is Task t) t.ContinueWith(static x => _ = x.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            OnError(new ArgumentException("live guard: eventIdentity must return an AvadIdentity(kind, hash, hashKeyId) with hash = 64 lower-case hex (a keyed HMAC-SHA-256), synchronously; no identity on this event"));
            return null;
        }
        catch (Exception e)
        {
            OnError(e);
            return null;
        }
    }

    // ---- the identity deny-list (opt-in) -----------------------------------------------------------------------------

    /// <summary>
    /// Whether any token is on the deny-set: tested during iteration, first hit wins, at most IDENTITY_SCAN_CAP values
    /// examined (null / empty ones count toward the cap). Tokens are compared whole.
    /// </summary>
    /// <summary>identityHit against the deny-set and the shared identity list (an error in the list fails open)</summary>
    internal static bool identityHit(IReadOnlyList<string> tokens, Func<string, bool> listed)
    {
        if (tokens == null) return false;
        int end = Math.Min(tokens.Count, IDENTITY_SCAN_CAP);
        for (int i = 0; i < end; i++)
        {
            string t = tokens[i];
            if (!string.IsNullOrEmpty(t) && listed(t)) return true;
        }
        return false;
    }

    private bool listed(string t)
    {
        if (denySet != null && denySet.Contains(t)) return true;
        if (identityList == null) return false;
        try
        {
            return identityList.Has(t);
        }
        catch (Exception e)
        {
            OnError(e);
            return false;
        }
    }

    internal static bool identityHit(IReadOnlyList<string> tokens, HashSet<string> deny)
    {
        if (tokens == null) return false;
        int end = Math.Min(tokens.Count, IDENTITY_SCAN_CAP);
        for (int i = 0; i < end; i++)
        {
            string t = tokens[i];
            if (!string.IsNullOrEmpty(t) && deny.Contains(t)) return true;
        }
        return false;
    }

    private sealed class IdentityRun
    {
        internal readonly ManualResetEventSlim done = new ManualResetEventSlim(false);
        internal bool hit;
        internal Exception error;
        private int released;
        private readonly SemaphoreSlim slots;

        internal IdentityRun(SemaphoreSlim s) { slots = s; }

        /// <summary>gives the slot back exactly once, whoever calls it first</summary>
        internal void release()
        {
            if (Interlocked.Exchange(ref released, 1) == 0) slots.Release();
        }
    }

    /// <summary>
    /// Runs identityOf bounded by identityTimeoutMs on a bounded worker thread and reports whether a returned token is
    /// denied. A throw, a timeout or a start failure fails OPEN (false, OnError told). When every slot is busy identityOf
    /// runs INLINE (no timer) so load never switches the deny-list off. A started worker releases its slot in its own
    /// finally; a start failure releases it here; a timeout cancels the worker's token. Each release happens exactly once.
    /// </summary>
    internal bool identityDeniedToken(Info info)
    {
        Info ci = info.copyWithoutBody(); // a snapshot: a worker still running after the timeout reads its own copy
        if (!identitySlots.Wait(0))
        {
            try
            {
                return identityHit(identityOf(ci, CancellationToken.None), listed);
            }
            catch (Exception e)
            {
                OnError(e);
                return false;
            }
        }
        var run = new IdentityRun(identitySlots);
        var cts = new CancellationTokenSource();
        CancellationToken token = cts.Token;
        try
        {
            var worker = new Thread(() =>
            {
                try
                {
                    if (!token.IsCancellationRequested) run.hit = identityHit(identityOf(ci, token), listed);
                }
                catch (Exception e)
                {
                    run.error = e;
                }
                finally
                {
                    run.release();
                    run.done.Set();
                }
            });
            worker.IsBackground = true;
            worker.Name = "xdefend-identity";
            identityBeforeStart?.Invoke();
            worker.Start();
        }
        catch (Exception e)
        {
            run.release(); // a start failure must give the slot back, or the deny-list fails open forever
            OnError(e);
            return false;
        }
        if (!run.done.Wait(TimeSpan.FromMilliseconds(identityTimeoutMs)))
        {
            try
            {
                _ = cts.CancelAsync(); // callbacks run off the request thread; the worker frees its slot when it ends
            }
            catch (Exception)
            {
                // cancelling never touches the request
            }
            OnError(new TimeoutException("live guard: identityOf timed out after " + ((long)identityTimeoutMs).ToString(CultureInfo.InvariantCulture) + "ms"));
            return false;
        }
        if (run.error != null)
        {
            OnError(run.error);
            return false;
        }
        return run.hit;
    }

    /// <summary>A guard. It never contacts anything itself: there is no network code in this library (a reporter may).</summary>
    public static XDefend Create(Options o) { return new XDefend(o == null ? new Options() : o); }

    /// <summary>An observe-mode guard with every default.</summary>
    public static XDefend Create() { return Create(new Options()); }

    private static double clamp(double? v, double[] c)
    {
        if (v == null || double.IsNaN(v.Value) || double.IsInfinity(v.Value)) return c[0];
        return Math.Max(c[1], Math.Min(v.Value, c[2]));
    }

    private static double clampInt(int v, double[] c) { return v == 0 ? c[0] : Math.Max(c[1], Math.Min(v, c[2])); }

    /// <summary>The mode in force: Observe when AllowBlock is false, else the mode of the last verified console answer
    /// (with a reporter), else the mode option.</summary>
    public Mode Mode
    {
        get
        {
            if (!allowBlock) return global::Xtarwall.XDefend.Mode.Observe;
            Mode? m = cstate.mode;
            return m ?? localMode;
        }
    }

    /// <summary>The ids of the rules in force, in match order.</summary>
    public IReadOnlyList<string> Rules
    {
        get
        {
            List<string> @out = new List<string>();
            foreach (Rules.Rule r in rules) @out.Add(r.id);
            return @out;
        }
    }

    /// <summary>The id of every rule this version knows, in match order.</summary>
    public static IReadOnlyList<string> RuleIds()
    {
        List<string> @out = new List<string>();
        foreach (Rules.Rule r in global::Xtarwall.XDefend.Rules.ALL) @out.Add(r.id);
        return @out.AsReadOnly();
    }

    /// <summary>The version of the JavaScript rules this library carries (rules.json xdefendVersion).</summary>
    public static string RulesVersion => Spec.str(Spec.ROOT.get("xdefendVersion"));

    /// <summary>hands an error to Options.OnError (an adapter's own failure included); never throws</summary>
    public void OnError(Exception e)
    {
        if (onErr == null) return;
        try
        {
            onErr(e);
        }
        catch (Exception)
        {
            // a broken OnError never touches the request
        }
    }

    private double now()
    {
        double v = clock();
        if (!double.IsNaN(v) && !double.IsInfinity(v)) lastNow = v;
        return lastNow;
    }

    // ---- source keys -------------------------------------------------------------------------------------------------

    internal static readonly Regex IP_RE = new Regex(@"^[0-9a-fA-F:.]{2,45}\z", RX, Regex.InfiniteMatchTimeout);
    internal static readonly Regex V4_RE = new Regex(@"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z", RX, Regex.InfiniteMatchTimeout);
    internal static readonly Regex MAPPED_RE = new Regex(@"^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z", RX, Regex.InfiniteMatchTimeout);

    private static List<string> v4Keys(string s)
    {
        string[] o = s.Split('.');
        List<string> k = new List<string>();
        k.Add(s);
        k.Add(o[0] + "." + o[1] + "." + o[2] + ".0/24");
        k.Add(o[0] + "." + o[1] + ".0.0/16");
        return k;
    }

    private static string hex(int v) { return Convert.ToString(v, 16); }

    private static string dec(int v) { return v.ToString(CultureInfo.InvariantCulture); }

    /// <summary>The source key of an IP and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32; null when ip is not an address.</summary>
    public static List<string> SourceKeys(string ip)
    {
        if (ip == null || !IP_RE.IsMatch(ip)) return null;
        string s = Js.asciiLower(ip);
        if (s.IndexOf(':') < 0) return V4_RE.IsMatch(s) ? v4Keys(s) : null;
        Match m = MAPPED_RE.Match(s);
        if (m.Success) return v4Keys(m.Groups[1].Value);
        string v = s;
        Match d = Hosts.V4_TAIL.Match(v);
        if (d.Success)
        {
            string[] o = d.Groups[1].Value.Split('.');
            int a = Hosts.atoi(o[0]), b = Hosts.atoi(o[1]), c = Hosts.atoi(o[2]), e = Hosts.atoi(o[3]);
            v = v.Substring(0, d.Index + 1) + hex(a << 8 | b) + ":" + hex(c << 8 | e);
        }
        List<string> halves = Js.split(v, "::");
        if (halves.Count > 2) return null;
        List<string> head = Hosts.splitNonEmpty(halves[0], ":");
        List<string> groups = head;
        if (halves.Count == 2)
        {
            List<string> rest = Hosts.splitNonEmpty(halves[1], ":");
            groups = new List<string>(head);
            for (int i = 0; i < 8 - head.Count - rest.Count; i++) groups.Add("0");
            groups.AddRange(rest);
        }
        if (groups.Count != 8) return null;
        foreach (string gr in groups) if (gr.Length < 1 || gr.Length > 4 || !Js.allIn(gr, "0123456789abcdef")) return null;
        bool mapped = true;
        for (int i = 0; i < 6; i++)
        {
            string gr = groups[i];
            if (i < 5 && Js.trimSet(gr, "0").Length != 0) mapped = false;
            if (i == 5 && gr != "ffff") mapped = false;
        }
        if (mapped)
        {
            int a = Convert.ToInt32(groups[6], 16), b = Convert.ToInt32(groups[7], 16);
            return v4Keys(dec(a >> 8) + "." + dec(a & 255) + "." + dec(b >> 8) + "." + dec(b & 255));
        }
        string[] g = new string[8];
        for (int i = 0; i < 8; i++) g[i] = hex(Convert.ToInt32(groups[i], 16));
        List<string> k = new List<string>();
        k.Add(g[0] + ":" + g[1] + ":" + g[2] + ":" + g[3] + "::/64");
        k.Add(g[0] + ":" + g[1] + ":" + g[2] + "::/48");
        k.Add(g[0] + ":" + g[1] + "::/32");
        return k;
    }

    internal static string sourceKey(string ip)
    {
        List<string> k = SourceKeys(ip);
        return k == null ? "" : k[0];
    }

    // ---- the one-time hint -------------------------------------------------------------------------------------------

    /// <summary>0 until the hint line was printed once in this process (Java's AtomicBoolean HINTED)</summary>
    internal static int HINTED;
    internal static volatile TextWriter hintOut = Console.Error;
    internal static readonly Regex RULE_ID_CHARS = new Regex(@"[^0-9A-Za-z_.:\-]", RX, Regex.InfiniteMatchTimeout);

    internal static void hintOnce(string ruleId, bool blocking)
    {
        if (Interlocked.CompareExchange(ref HINTED, 1, 0) != 0) return;
        try
        {
            string id = RULE_ID_CHARS.Replace(ruleId, "");
            if (id.Length > 64) id = id.Substring(0, 64);
            string what = (blocking ? HINT_BLOCKED : HINT_OBSERVED).Replace("{id}", id);
            hintOut.WriteLine(HINT_LINE.Replace("{what}", what).Replace("{off}", "new Options().Hints(false)"));
        }
        catch (Exception)
        {
            // a broken stderr never touches the request
        }
    }

    // ---- block table and rate limit (callers hold the lock) ----------------------------------------------------------

    private bool blockRoom(string k, double until)
    {
        if (blocked.ContainsKey(k) || blocked.Count < maxSources) return true;
        double t = now();
        while (!bheap.isEmpty())
        {
            HeapNode top = bheap.peek();
            if (!blocked.TryGetValue(top.key, out double u) || u != top.until)
            {
                bheap.poll();
                continue;
            }
            if (top.until <= t || top.until < until)
            {
                bheap.poll();
                blocked.Remove(top.key);
                return true;
            }
            return false;
        }
        return false;
    }

    private void blockIp(string ip, double ms)
    {
        if (!addBlock(ip, ms)) OnError(new InvalidOperationException("live guard: block table full of longer blocks; block not added"));
    }

    /// <summary>false = refused (the table is full of longer blocks); not an address or no time = nothing to do (true)</summary>
    private bool addBlock(string ip, double ms)
    {
        string k = sourceKey(ip);
        if (k.Length == 0 || ms <= 0) return true;
        double until = now() + ms;
        if (blocked.TryGetValue(k, out double u) && u >= until) return true;
        if (!blockRoom(k, until)) return false;
        blocked[k] = until;
        bheap.add(new HeapNode(until, k));
        if (bheap.size() > 4 * blocked.Count + 1024)
        {
            bheap.clear();
            foreach (var e in blocked) bheap.add(new HeapNode(e.Value, e.Key));
        }
        return true;
    }

    private bool isBlockedLocked(string ip)
    {
        string k = sourceKey(ip);
        if (k.Length == 0) return false;
        if (!blocked.TryGetValue(k, out double u)) return false;
        if (u <= now())
        {
            blocked.Remove(k);
            return false;
        }
        return true;
    }

    /// <summary>Whether ip's source is blocked (a decoy toucher, in block mode).</summary>
    public bool IsBlocked(string ip)
    {
        lock (sync) return isBlockedLocked(ip);
    }

    /// <summary>Whether ip's source is held by the rate limit (answered 429).</summary>
    public bool IsHeld(string ip)
    {
        lock (sync)
        {
            string k = sourceKey(ip);
            if (k.Length == 0) return false;
            return holds.tryGet(k, out double h) && h > now();
        }
    }

    private void purgeHolds(double t)
    {
        while (holds.tryFirst(out string k, out double v))
        {
            if (v > t) return;
            holds.remove(k);
        }
    }

    private void uncount(string k)
    {
        if (!counts.remove(k, out Window w)) return;
        foreach (string p in w.nets)
        {
            if (!nets.TryGetValue(p, out var s)) continue;
            s.remove(k);
            if (s.size() == 0) nets.Remove(p);
        }
    }

    private double refill(double t)
    {
        if (bucketAt == 0)
        {
            bucketT = rlMatches;
            bucketAt = t;
        }
        if (t > bucketAt)
        {
            bucketT = Math.Min(rlMatches, bucketT + ((t - bucketAt) * rlMatches) / rlPerMs);
            bucketAt = t;
        }
        return bucketT;
    }

    private void noteMatch(string ip)
    {
        List<string> keys = SourceKeys(ip);
        if (!rlOn || keys == null) return;
        double t = now();
        string k = keys[0];
        purgeHolds(t);
        if (holds.tryGet(k, out double h))
        {
            if (h > t) return;
            holds.remove(k);
        }
        counts.tryGet(k, out Window w);
        if (w != null)
        {
            counts.toEnd(k);
            foreach (string p in w.nets)
            {
                if (nets.TryGetValue(p, out var s)) s.toEnd(k);
            }
        }
        else
        {
            for (int i = 1; i <= 2; i++)
            {
                int capN = i == 2 ? WIDE_CAP : NET_CAP;
                if (nets.TryGetValue(keys[i], out var s) && s.size() >= capN)
                {
                    string old = s.first();
                    if (old != null) uncount(old);
                }
            }
            if (counts.size() + holds.size() >= maxSources)
            {
                if (counts.size() == 0)
                {
                    refill(t);
                    bucketT = Math.Max(0, bucketT - 1);
                    return;
                }
                uncount(counts.first());
            }
            w = new Window(t, keys[1], keys[2]);
            counts.put(k, w);
            foreach (string p in w.nets)
            {
                if (!nets.TryGetValue(p, out var s))
                {
                    s = new Linked<bool>();
                    nets[p] = s;
                }
                s.put(k, true);
            }
        }
        double d = t - w.ws;
        if (d >= 2 * rlPerMs)
        {
            w.prev = 0;
            w.cur = 0;
            w.ws = t;
        }
        else if (d >= rlPerMs)
        {
            w.prev = w.cur;
            w.cur = 0;
            w.ws = w.ws + rlPerMs;
        }
        w.cur++;
        double inside = Math.Min(1, Math.Max(0, 1 - (t - w.ws) / rlPerMs));
        if (w.prev * inside + w.cur >= rlMatches)
        {
            uncount(k);
            holds.remove(k);
            holds.put(k, t + rlHoldMs);
        }
    }

    private double limitedFor(string ip)
    {
        if (!rlOn) return 0;
        string k = sourceKey(ip);
        if (k.Length == 0) return 0;
        double t = now();
        if (holds.tryGet(k, out double h))
        {
            if (h > t) return h - t;
            holds.remove(k);
        }
        if (counts.containsKey(k)) return 0;
        if (holds.size() < maxSources) return 0;
        purgeHolds(t);
        if (holds.size() < maxSources) return 0;
        double tokens = refill(t);
        if (tokens < 1) return Math.Ceiling(((1 - tokens) * rlPerMs) / rlMatches);
        return 0;
    }

    /// <summary>The sizes of the block and rate-limit tables: blocked, held, counting, networks, heap nodes, overflow tokens.</summary>
    public IReadOnlyDictionary<string, double> Sources
    {
        get
        {
            lock (sync)
            {
                var m = new Dictionary<string, double>();
                m["blocked"] = blocked.Count;
                m["held"] = holds.size();
                m["counting"] = counts.size();
                m["networks"] = nets.Count;
                m["heapNodes"] = bheap.size();
                m["overflowTokens"] = bucketT;
                return new ReadOnlyDictionary<string, double>(m);
            }
        }
    }

    // ---- decide ------------------------------------------------------------------------------------------------------

    /// <summary>the body views an adapter hands decide: each checked whole and on its own; uninspectable = read the wrong way</summary>
    internal sealed class BodyViews
    {
        internal readonly List<object> views;
        internal readonly bool uninspectable;

        internal BodyViews(IEnumerable<object> views, bool uninspectable)
        {
            this.views = views == null ? new List<object>() : new List<object>(views);
            this.uninspectable = uninspectable;
        }
    }

    /// <summary>CONTAIN for one high-confidence signal (block mode, contain on): rotate (a mapped canary), isolate (a
    /// mapped decoy), evict (a verified identity); each on its own task. A canary always rotates; it isolates / evicts
    /// only for a same-origin script request, or a request with no browser marks and no ambient browser credentials (no
    /// Cookie; the canary not in Basic credentials). A route hit or a honey read acts only on a same-origin script
    /// request. Never throws, never changes the answer.</summary>
    internal void ContainFor(string reason, Info info, string decoyId, string kind, bool basic)
    {
        Contain.Hooks c = contain;
        if (c == null || Mode != Mode.Block || string.IsNullOrEmpty(decoyId)) return;
        var calls = new List<Contain.Call>();
        try
        {
            var ctx = new Trap.Context(reason, Contain.Cap(decoyId, 256), Contain.Cap(info.ip, 64), Contain.Cap(info.method, 16), Contain.PathOf(info.url), stamp());
            bool canary = kind == "canary";
            if (canary && c.keys.TryGetValue(decoyId, out string keyRef) && c.Take("rotate", keyRef))
            {
                // the rotate is marked in flight HERE, before Identify runs app code; the finally below always starts it
                Event rotated = ResponseBase(info, "key_rotate");
                calls.Add(new Contain.Call("rotate", keyRef, ct => c.trap.onRotate(keyRef, ctx, ct), () => EmitResponse(rotated, null, null)));
            }
            var hs = info.headers;
            if (Contain.SameOriginScript(hs) || (canary && !basic && !Contain.Present(hs, "cookie") && !Contain.BrowserMarked(hs)))
            {
                c.comps.TryGetValue(decoyId, out string comp);
                bool wantIsolate = comp != null && (kind != "route" || c.routeIsolate.Contains(decoyId));
                if (wantIsolate || c.Has("evict"))
                {
                    if (c.trap.identify == null)
                    {
                        if (canary && wantIsolate && c.Take("isolate", comp)) IsolateCall(calls, c, comp, ctx, info);
                    }
                    else
                    {
                        Trap.Id id = c.Identity(info);
                        bool known = id != null;
                        if (wantIsolate && (canary || known) && c.Take("isolate", comp)) IsolateCall(calls, c, comp, ctx, info);
                        if (known)
                        {
                            string k = Contain.IdentityKey(id.SessionId, id.UserId);
                            if (c.Take("evict", k))
                            {
                                Event evicted = ResponseBase(info, "session_kill");
                                calls.Add(new Contain.Call("evict", k, ct => c.trap.onEvict(id, ctx, ct), () => EmitResponse(evicted, null, null)));
                            }
                        }
                    }
                }
            }
        }
        catch (Exception e)
        {
            OnError(e); // never changes the answer
        }
        finally
        {
            c.Run(calls); // every call taken (a rotate's in-flight mark included) is started or released
        }
    }

    void IsolateCall(List<Contain.Call> calls, Contain.Hooks c, string comp, Trap.Context ctx, Info info)
    {
        Event isolated = ResponseBase(info, "component_isolate");
        calls.Add(new Contain.Call("isolate", comp, ct => c.trap.onIsolate(comp, ctx, ct), () => EmitResponse(isolated, null, null)));
    }

    /// <summary>ON THE REQUEST THREAD: one AVAD response event (type "response", taken = the section 6 action) with this
    /// request's method, path, user-agent and reportPath, built now, because the contain hook runs later on its own task,
    /// when Kestrel may have pooled and reused the HttpContext (AUTO-SEC-W13M 21). Null when no OnEvent sink is set
    /// (nothing allocated) or the build failed (OnError told). Never throws.</summary>
    internal Event ResponseBase(Info info, string taken)
    {
        if (onEvent == null) return null;
        try
        {
            return buildEvent("response", taken, null, null, info);
        }
        catch (Exception e)
        {
            OnError(e);
            return null;
        }
    }

    /// <summary>ANY THREAD: stamps a prebuilt response event with the guard's clock now and hands it to OnEvent; it never
    /// reads Info or the framework request. identity: the verified keyed identity the action used (the token a quarantine
    /// put on the list), else null; never the telemetry EventIdentity (AUTO-SEC-W13M 22)</summary>
    internal void EmitResponse(Event prebuilt, double? expires, AvadIdentity identity)
    {
        if (prebuilt == null) return;
        emit(() => prebuilt.WithTimestamp(stamp()).WithResponse(expires, identity));
    }

    /// <summary>QUARANTINE: the keyed identity hash QuarantineIdentity returns for THIS request on the shared list, after the
    /// same browser checks evict uses. Fails open: a throw, a bad shape or a full list = nothing added (OnError told).</summary>
    internal void QuarantineFor(Info info, string kind, bool basic)
    {
        try
        {
            var h = info.headers;
            bool canary = kind == "canary";
            if (!Contain.SameOriginScript(h) && !(canary && !basic && !Contain.Present(h, "cookie") && !Contain.BrowserMarked(h))) return;
            AvadIdentity r = quarantineIdentity(info);
            if (r == null) return;
            if (!r.WellFormed())
            {
                OnError(new ArgumentException("live guard: QuarantineIdentity must return AvadIdentity(Kind, Hash, HashKeyId) with Hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential); nothing quarantined"));
                return;
            }
            string hash = r.Hash;
            // the hash is valid here, so a refusal means the list is full of live console-order entries (a local catch
            // never evicts one): fail open and say so
            if (!identityList.Add(hash, quarantineSeconds))
            {
                OnError(new InvalidOperationException("live guard: the identity list is full of console-ordered identities; this catch was not quarantined (raise MaxEntries)"));
                return;
            }
            // the event names the exact token put on the list (your one-step release is list.Remove(token)) and when it
            // really comes off (the list caps the lifetime at its MaxTtlSeconds)
            double expires = identityList.ExpiresAt(hash) ?? stamp() + quarantineSeconds * 1000;
            EmitResponse(ResponseBase(info, "identity_quarantine"), expires, new AvadIdentity(r.Kind, hash, r.HashKeyId));
        }
        catch (Exception e)
        {
            OnError(e);
        }
    }

    /// <summary>Your code read a row: when <paramref name="ref"/> is one of the decoy guard's honey records, the reader's
    /// source is blocked (as a decoy hit) and the contain hooks run (when on). info: the reading request (its ip, headers;
    /// attach the HttpContext with <see cref="Info.WithRequest"/> for Identify). Returns the decoy id, or null (not a
    /// honey record). Never throws.</summary>
    public string HoneyRead(string @ref, Info info)
    {
        try
        {
            if (decoys == null || @ref == null) return null;
            if (!decoys.records.TryGetValue(@ref, out string id) || string.IsNullOrEmpty(id)) return null;
            Info i = info ?? Info.Of("GET", "/");
            lock (sync)
            {
                blockIp(i.ip, blockMs);
            }
            emit(() => withFetchMeta(buildEvent("decoy_hit", "blocked", null, id, i, "honey"), i));
            if (Mode == Mode.Block) ContainFor("honey_record", i, id, "record", false);
            if (quarantineOn && Mode == Mode.Block) QuarantineFor(i, "record", false);
            return id;
        }
        catch (Exception e)
        {
            OnError(e);
            return null;
        }
    }

    /// <summary>TARPIT: one bounded async wait before a <see cref="Decision.Tarpit"/> answer; it ends when
    /// <paramref name="aborted"/> is cancelled (pass HttpContext.RequestAborted). At most MaxConcurrent at once and one per
    /// source. false = no wait (tarpit off, no free slot, or that source already waiting). The middleware calls it itself.</summary>
    public Task<bool> TarpitAsync(string source, CancellationToken aborted = default)
    {
        Contain.Tarpit t = tarpit;
        if (t == null) return Task.FromResult(false);
        try
        {
            return t.HoldAsync(source, aborted);
        }
        catch (Exception e)
        {
            OnError(e);
            return Task.FromResult(false);
        }
    }

    /// <summary>whether contain is on, and the hooks' and the tarpit's counters ("hooks" / "tarpit" are null when off)</summary>
    public IReadOnlyDictionary<string, object> ContainStats()
    {
        return new Dictionary<string, object> { ["on"] = contain != null, ["hooks"] = contain?.Stats(), ["tarpit"] = tarpit?.Stats() };
    }

    /// <summary>tests: waits up to ms for every contain hook started so far to end</summary>
    internal bool DrainContain(int ms) => contain == null || contain.Drain(ms);

    /// <summary>
    /// Decides one request. It never throws: an error inside the guard makes the request uninspectable (OnError is told):
    /// 403 in block mode, reported as body.uninspectable in observe mode. It never turns into a silent pass.
    /// </summary>
    public Decision Decide(Info info)
    {
        try
        {
            return decideOrThrow(info);
        }
        catch (Exception e)
        {
            OnError(e);
            return failClosed();
        }
    }

    /// <summary>the decision when the guard itself failed: never a silent pass</summary>
    internal Decision failClosed()
    {
        return new Decision(Mode == Mode.Block && uninspectOn ? BLOCKED : null, UNINSPECTABLE);
    }

    /// <summary>a decoy_hit with the request's Sec-Fetch-Site / Sec-Fetch-Mode (JVM withRequestMeta, console.js requestMeta):
    /// allowlisted on the event, so the decoy reporter can tell a coerced cross-site browser hit from a scripted one</summary>
    private static Event withFetchMeta(Event ev, Info info)
    {
        info.headers.TryGetValue("sec-fetch-site", out string site);
        info.headers.TryGetValue("sec-fetch-mode", out string mode);
        return ev.WithFetchMeta(site, mode);
    }

    private Decision decideOrThrow(Info info)
    {
        IReporter rep = reporter;
        if (rep != null) fire(rep.Tick); // queues a pull when one is due; never waits for it
        bool blocking = Mode == Mode.Block;
        double wait = 0;
        lock (sync)
        {
            // TARPIT (contain on): an already-blocked source's 403 goes out after one bounded wait; no hook fires here
            if (blocking && isBlockedLocked(info.ip)) return new Decision(BLOCKED, null, tarpit != null);
            if (blocking) wait = limitedFor(info.ip);
        }
        if (wait > 0)
        {
            Dictionary<string, string> h = new Dictionary<string, string>();
            h[RETRY_AFTER] = ((long)Math.Ceiling(wait / 1000)).ToString(CultureInfo.InvariantCulture);
            return new Decision(new Response(LIMITED_STATUS, LIMITED_TEXT, h), null);
        }
        if (decoys != null)
        {
            DecoyGuard.Hit hit = null;
            try
            {
                hit = decoys.Inspect(info);
            }
            catch (Exception e)
            {
                OnError(e);
            }
            if (hit != null)
            {
                lock (sync)
                {
                    blockIp(info.ip, blockMs);
                }
                string decoyId = hit.DecoyId, decoyKind = hit.Kind;
                // decoyLocation: a canary only, and only a value on the list (checked again here: nothing else reaches an event)
                string decoyLoc = hit.Kind == "canary" ? DecoyGuard.ListedLocation(hit.Location) : null;
                // a canary: the header + scheme that presented it (client.js presented(info, hit)), for the decoy reporter
                string presentedHeader = hit.Kind == "canary" ? hit.Header : null, presentedScheme = hit.Kind == "canary" ? hit.Scheme : null;
                emit(() =>
                {
                    Event ev = withFetchMeta(buildEvent("decoy_hit", "blocked", null, decoyId, info, decoyKind), info);
                    if (decoyLoc != null) ev = ev.WithDecoyLocation(decoyLoc);
                    if (presentedHeader != null) ev = ev.WithPresented(presentedHeader, presentedScheme);
                    return ev;
                });
                if (blocking) ContainFor(hit.Kind == "route" ? "decoy_route" : "canary_key", info, decoyId, hit.Kind, hit.Basic);
                if (blocking && quarantineOn) QuarantineFor(info, hit.Kind, hit.Basic);
                // TARPIT: decoy routes only, never a canary's 401
                if (hit.Kind == "route") return new Decision(DECOY_ROUTE, null, blocking && tarpit != null);
                return new Decision(DECOY_CANARY, null);
            }
        }
        // IDENTITY DENY-LIST (opt-in): after the decoy block, before the body. Never records the token, never rate-limit
        // counted, never blocks the source IP, fails OPEN. It stays LOCAL: it reaches only the OnEvent sink.
        if (identityDeny && identityDeniedToken(info))
        {
            string action = blocking ? "blocked" : "observed";
            emit(() => buildEvent("identity_denied", action, null, null, info));
            if (blocking) return new Decision(BLOCKED, "identity.denied");
            // observe mode: fall through to the ordinary rule checks
        }
        return decideRules(info, blocking); // XDefendConsole.cs: slam, then the rules
    }

    // ---- adapters: read a request the way the app will, put the body back --------------------------------------------

    /// <summary>the request an adapter hands <see cref="Inspect"/>: the framework's own values, nothing decoded</summary>
    public sealed class Request
    {
        internal string method = "GET", target = "/", peer = "", contentType = "";
        internal readonly Dictionary<string, List<string>> headers = new Dictionary<string, List<string>>();
        internal Stream body;
        internal long contentLength = -1;
        internal object native_;
        internal string charset;
        internal readonly List<string> pathViews = new List<string>();

        /// <summary>
        /// The charset the app's framework decodes this body with when the Content-Type names none. The guard then also
        /// reads the body in it, under the shared policy (a form in a charset other than UTF-8 with %80-%FF escapes is
        /// uninspectable).
        /// </summary>
        public Request BodyCharset(string label)
        {
            charset = label == null || javaTrim(label).Length == 0 ? null : javaTrim(label);
            return this;
        }

        /// <summary>a DECODED path the framework routes on (see <see cref="Info.PathView"/>)</summary>
        public Request PathView(string decodedPath)
        {
            if (decodedPath != null) pathViews.Add(decodedPath);
            return this;
        }

        /// <summary>the method and the RAW request target (path and query as sent; never a decoded path)</summary>
        public Request(string method, string rawTarget)
        {
            this.method = method == null ? "GET" : method;
            this.target = rawTarget == null || rawTarget.Length == 0 ? "/" : rawTarget;
        }

        /// <summary>every value of one header, in order (call once per name; the name in any case)</summary>
        public Request Header(string name, IEnumerable<string> values)
        {
            if (name != null && values != null)
            {
                var vs = new List<string>(values);
                if (vs.Count != 0)
                {
                    string n = name.ToLowerInvariant();
                    if (!headers.TryGetValue(n, out var l))
                    {
                        l = new List<string>();
                        headers[n] = l;
                    }
                    l.AddRange(vs);
                }
            }
            return this;
        }

        /// <summary>the socket peer's address</summary>
        public Request Peer(string ip) { this.peer = ip == null ? "" : ip; return this; }

        /// <summary>the body stream and its declared length (-1 unknown, 0 = no body)</summary>
        public Request Body(Stream @in, long contentLength) { body = @in; this.contentLength = contentLength; return this; }

        /// <summary>the framework's request object, handed to Options.IpOf</summary>
        public Request NativeRequest(object r) { native_ = r; return this; }

        internal string first(string lowerName)
        {
            return headers.TryGetValue(lowerName, out var v) && v != null && v.Count != 0 ? v[0] : "";
        }
    }

    /// <summary>
    /// One request read by <see cref="Inspect"/>: the Info the guard decides, the unread mark, and the body your app reads
    /// (every byte the guard read, then the rest of the stream). Dispose it when the request is done (a multipart copy
    /// may sit in a temporary file).
    /// </summary>
    public sealed class Inspection : IDisposable
    {
        internal readonly Info info;
        internal string unread = "";
        internal Stream replay;
        internal Multipart.Spool spool;
        internal byte[] head;
        internal bool whole;
        internal string kind = "", enc = "", contentType = "", charset;
        internal bool read, uninspectable;
        internal IReadOnlyList<BodyPart> parts;
        internal Decision decision; // decided once per request: the report and the answer share it
        internal int unscannedEmitted; // body.unscanned reaches OnEvent once per request, however often Answer runs
        internal bool partUnscanned; // a part / opaque body the scanner could not inspect, or a read that failed part way

        internal Inspection(Info info) { this.info = info; }

        /// <summary>true = the answer from <see cref="XDefend.Answer(Inspection)"/> should go out after one tarpit wait</summary>
        public bool Tarpit => decision != null && decision.Tarpit;

        /// <summary>the source address the guard read for this request ("" when none)</summary>
        public string Source => info.ip ?? "";

        /// <summary>the guard's reading of the body's type: "form", "multipart", "json", "binary" or "any" ("" = no body read)</summary>
        public string BodyKind => kind;

        /// <summary>the first Content-Type value, the one the guard read</summary>
        public string ContentType => contentType;

        /// <summary>the charset the adapter said the app decodes the body with (null = none given)</summary>
        public string Charset => charset;

        /// <summary>
        /// The urlencoded form body the guard read WHOLE and inspected (no Content-Encoding, not over maxRead, readable),
        /// else null (a fresh copy each time). An adapter that parses form parameters itself parses these bytes and
        /// nothing else.
        /// </summary>
        public byte[] FormBody
        {
            get
            {
                if (!read || !whole || uninspectable || unread.Length != 0 || kind != "form" || enc.Length != 0 || head == null) return null;
                return (byte[])head.Clone();
            }
        }

        /// <summary>
        /// The parts of a multipart body exactly as the guard's scanner read them (name, file or field, headers, where each
        /// sits in the spooled copy), when it read the whole body and it was readable; else null. Hand the app these parts
        /// and never a second parse of the bytes.
        /// </summary>
        public IReadOnlyList<BodyPart> Parts
        {
            get
            {
                // "unscanned" from an opaque part means the body WAS read whole (that part was just left un-scanned), so
                // the parts still stand; too-large / encoding (an unread body) withhold them. Since F5, "unscanned" can
                // also stand in for a strict-mode too-large scan (bytes past the budget), where parts was never set
                // (parts == null below withholds them, as it should).
                if (!read || uninspectable || (unread.Length != 0 && unread != "unscanned") || parts == null) return null;
                return parts;
            }
        }

        /// <summary>the size of the spooled multipart copy (0 when none)</summary>
        public long SpooledSize => spool == null ? 0 : spool.size();

        /// <summary>one part's content as sent (no transfer decoding), from the spooled copy</summary>
        /// <exception cref="IOException">no spooled copy, or not one of its parts</exception>
        public Stream Open(BodyPart p)
        {
            if (spool == null || p == null || p.start < 0 || p.end < p.start) throw new IOException("xdefend: no such part");
            return spool.slice(p.start, p.end);
        }

        /// <summary>the request as the guard decides it</summary>
        public Info Info => info;

        /// <summary>"" when the body was read whole or not wanted; "too-large" or "encoding" otherwise</summary>
        public string Unread => unread;

        /// <summary>the body your app reads (null when the guard did not touch it: read the framework's own stream)</summary>
        public Stream Body => replay;

        /// <summary>removes the spooled multipart copy</summary>
        public void Dispose()
        {
            var sp = spool;
            spool = null;
            if (sp != null) sp.close();
        }

        /// <summary>
        /// The middleware's answer path, before a tarpit wait: removes the spooled copy and drops the head / replay /
        /// parts views too (the app never runs on this path), so no spool, temp file or view is held while the answer
        /// waits. The scanned body text the decision read (info.body, at most maxRead per request) stays until the
        /// answer is written.
        /// </summary>
        internal void Release()
        {
            Dispose();
            replay = null;
            head = null;
            parts = null;
        }
    }

    /// <summary>one part of a multipart body as the guard's scanner read it</summary>
    public sealed class BodyPart
    {
        internal readonly string name, fileName, cte, contentType;
        internal readonly IReadOnlyDictionary<string, string> headers;
        internal long start = -1, end = -1;

        internal BodyPart(string name, string fileName, IEnumerable<KeyValuePair<string, string>> headers, string cte, string contentType)
        {
            this.name = name;
            this.fileName = fileName;
            var h = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var e in headers) h[e.Key] = e.Value;
            this.headers = new ReadOnlyDictionary<string, string>(h);
            this.cte = cte;
            this.contentType = contentType;
        }

        /// <summary>the field name</summary>
        public string Name => name;

        /// <summary>the submitted file name (filename, else filename* decoded); null = a field</summary>
        public string FileName => fileName;

        /// <summary>true for a file part</summary>
        public bool IsFile => fileName != null;

        /// <summary>the part's headers, lower-case names (the scanner refuses a repeated one)</summary>
        public IReadOnlyDictionary<string, string> Headers => headers;

        /// <summary>the Content-Type ("" when none)</summary>
        public string ContentType => contentType;

        /// <summary>the Content-Transfer-Encoding, lower-case ("" when none)</summary>
        public string TransferEncoding => cte;

        /// <summary>the content's size in bytes</summary>
        public long Size => end - start;
    }

    internal static readonly Regex CHARSET_LABEL = new Regex(@"^[A-Za-z0-9._:+\-]{1,64}\z", RX, Regex.InfiniteMatchTimeout);

    /// <summary>ipFrom: the proxyHops-th X-Forwarded-For entry from the RIGHT when proxyHops is set, else the peer.</summary>
    internal string ipFrom(string peer, string xff)
    {
        if (proxyHops > 0)
        {
            List<string> parts = new List<string>();
            foreach (string x0 in Js.split(xff, ","))
            {
                string x = Js.trimSet(x0, " \t\n\r\u000b\f");
                if (x.Length != 0) parts.Add(x);
            }
            if (parts.Count >= proxyHops)
            {
                string ip = parts[parts.Count - proxyHops];
                if (IP_RE.IsMatch(ip)) return ip;
            }
        }
        return peer;
    }

    /// <summary>
    /// Reads one request the way the app will (the shared body policy of conformance/http-cases.json): the raw target,
    /// the headers (joined as Node joins them for the rules, every raw value kept for decoy canaries), the source IP and,
    /// with body inspection on, every view of the body. The body is put back: read <see cref="Inspection.Body"/>.
    /// </summary>
    public Inspection Inspect(Request r)
    {
        // synchronous reads complete every await inline: one code path for both
        return inspect(r, true, CancellationToken.None).AsTask().GetAwaiter().GetResult();
    }

    /// <summary>
    /// <see cref="Inspect"/> with asynchronous body reads: no thread waits on a slow client. In block mode the body read is
    /// bounded by <see cref="Options.BodyReadSeconds"/> (408 when it runs out); the token is the request's own (aborted =
    /// <see cref="OperationCanceledException"/>).
    /// </summary>
    public Task<Inspection> InspectAsync(Request r, CancellationToken cancellationToken = default)
    {
        return inspect(r, false, cancellationToken).AsTask();
    }

    private async ValueTask<Inspection> inspect(Request r, bool sync, CancellationToken aborted)
    {
        Info info = Info.Of(r.method, r.target);
        info.request = r.native_;
        foreach (var e in r.headers) info.HeaderValues(e.Key, e.Value);
        foreach (string v in r.pathViews) info.PathView(v);
        Inspection ins = new Inspection(info);
        if (ipOf != null)
        {
            try
            {
                info.Ip(ipOf(r.native_));
            }
            catch (Exception e)
            {
                OnError(e);
                info.Ip("");
            }
        }
        else
        {
            r.headers.TryGetValue("x-forwarded-for", out var xff);
            info.Ip(ipFrom(stripPort(r.peer), xff == null ? "" : string.Join(", ", xff)));
        }
        if (!inspectBody || r.body == null || r.contentLength == 0) return ins;
        string ct = r.first("content-type");
        r.headers.TryGetValue("content-encoding", out var ce);
        string[] plan = global::Xtarwall.XDefend.Body.bodyPlan(ct, ce == null ? "" : string.Join(", ", ce));
        string kind = plan[0], enc = plan[1], unread = plan[2];
        ins.kind = kind;
        ins.enc = enc;
        ins.contentType = ct;
        ins.charset = r.charset;
        string bodyCt = ct; // the charset the app decodes with is read too, as if declared
        if (r.charset != null)
        {
            string label = CHARSET_LABEL.IsMatch(r.charset) ? r.charset : "invalid-label";
            string want = global::Xtarwall.XDefend.Body.codecName(label);
            bool have = want.Length != 0 && global::Xtarwall.XDefend.Body.utf8Family(want);
            foreach (string d in global::Xtarwall.XDefend.Body.declaredCharsets(ct)) if (want.Length != 0 && global::Xtarwall.XDefend.Body.codecName(d) == want) have = true;
            if (!have) bodyCt = ct + "; charset=" + label;
        }
        BodyViews bv = null;
        CancellationTokenSource limit = null;
        if (!sync && bodyReadMs > 0 && Mode == Mode.Block)
        {
            limit = CancellationTokenSource.CreateLinkedTokenSource(aborted);
            limit.CancelAfter(TimeSpan.FromMilliseconds(Math.Min(bodyReadMs, int.MaxValue)));
        }
        // the idle limit above catches a stall; this total minimum rate (never reset) catches a trickle that keeps
        // restarting the idle window. Block mode only, like the idle limit; a legitimate steady upload stays above it.
        double rate = !sync && Mode == Mode.Block ? minBodyRate : 0;
        Reader rd = new Reader(r.body, sync, limit == null ? aborted : limit.Token, aborted, limit, bodyReadMs, rate, bodyGraceMs);
        try
        {
            if (unread.Length != 0)
            {
                // not read: the app reads the live stream
            }
            else if (kind == "multipart")
            {
                Multipart.Scan scan = Multipart.start(bodyCt, maxRead, maxUpload);
                if (scan == Multipart.BAD) bv = new BodyViews(null, true);
                else if (scan == null)
                {
                    (bv, unread) = await readPlain(ins, "any", "", rd, bodyCt, r.contentLength, declaredBody(r)).ConfigureAwait(false);
                }
                else if (r.contentLength > maxUpload) unread = (strictUploads && !tooLargeOn && unscannedOn) ? "unscanned" : "too-large"; // hard cap, never read: strict + body.too-large off still fails closed (F5 sibling)
                else
                {
                    (bv, unread) = await readMultipart(ins, scan, rd, r.contentLength, declaredBody(r)).ConfigureAwait(false);
                }
            }
            else if (kind != "binary" && r.contentLength > maxRead && tooLargeOn && Mode == Mode.Block)
            {
                unread = "too-large"; // answered without reading it
            }
            else
            {
                (bv, unread) = await readPlain(ins, kind, enc, rd, bodyCt, r.contentLength, declaredBody(r)).ConfigureAwait(false);
            }
            ins.read = true;
        }
        catch (OperationCanceledException) when (aborted.IsCancellationRequested)
        {
            limit?.Dispose();
            ins.Dispose(); // the client went away: no spooled copy outlives the request
            throw;
        }
        catch (Exception e)
        {
            // never a silent pass: what could not be inspected is uninspectable (403 in block mode, reported in observe)
            OnError(e);
            bv = new BodyViews(null, true);
            ins.head = null;
            ins.parts = null;
            unread = "";
            ins.read = true;
        }
        finally
        {
            limit?.Dispose();
        }
        if (rd.timedOut) unread = "timeout";
        ins.uninspectable = bv != null && bv.uninspectable;
        if (bv != null && (bv.views.Count != 0 || bv.uninspectable)) info.body = bv;
        if (unread == "too-large" && !tooLargeOn || unread == "encoding" && !encodingOn || unread == "unscanned" && !unscannedOn
            || unread == "timeout" && Mode != Mode.Block)
        {
            unread = "";
            info.bodyUnread = true; // a slammed body-reading rule still refuses it (decide)
        }
        // also with strictUploads off or body.unscanned disabled: a part the guard could not inspect (opaque binary, a read
        // that failed part way) is unread for a slammed body-reading rule; so is a body read the wrong way with
        // body.uninspectable disabled
        if (ins.partUnscanned || bv != null && bv.uninspectable && !uninspectOn) info.bodyUnread = true;
        ins.unread = unread;
        return ins;
    }

    internal static string stripPort(string s)
    {
        if (s.StartsWith("[", StringComparison.Ordinal))
        {
            int e = s.IndexOf(']');
            return e > 0 ? s.Substring(1, e - 1) : s;
        }
        if (Js.count(s, ':') == 1) return s.Substring(0, s.IndexOf(':'));
        return s;
    }

    /// <summary>Java's String.trim(): strips characters up to U+0020 from both ends (not Unicode white space).</summary>
    internal static string javaTrim(string s)
    {
        int a = 0, b = s.Length;
        while (a < b && s[a] <= ' ') a++;
        while (b > a && s[b - 1] <= ' ') b--;
        return a == 0 && b == s.Length ? s : s.Substring(a, b - a);
    }

    /// <summary>the body stream read synchronously (the core API) or asynchronously (the middleware), with the read deadline</summary>
    internal sealed class Reader
    {
        internal readonly Stream s;
        internal readonly bool sync;
        internal readonly CancellationToken token, aborted;
        internal readonly CancellationTokenSource idle;
        internal readonly double idleMs;
        internal readonly double minRate, graceMs;
        private readonly System.Diagnostics.Stopwatch clock;
        private long total;
        internal bool timedOut;

        internal Reader(Stream s, bool sync, CancellationToken token, CancellationToken aborted, CancellationTokenSource idle, double idleMs, double minRate, double graceMs)
        {
            this.s = s;
            this.sync = sync;
            this.token = token;
            this.aborted = aborted;
            this.idle = idle;
            this.idleMs = idleMs;
            this.minRate = minRate;
            this.graceMs = graceMs;
            // the total-rate clock starts when the first read is awaited (set below), so a slow START is not counted
            this.clock = minRate > 0 && !sync ? new System.Diagnostics.Stopwatch() : null;
        }

        internal async ValueTask<int> read(byte[] b, int off, int len)
        {
            if (sync) return s.Read(b, off, len);
            if (clock != null && !clock.IsRunning) clock.Start();
            try
            {
                int n = await s.ReadAsync(new Memory<byte>(b, off, len), token).ConfigureAwait(false);
                // an idle limit, not a deadline: every chunk that arrives restarts it (a slow but steady upload is fine)
                if (n > 0 && idle != null) idle.CancelAfter(TimeSpan.FromMilliseconds(Math.Min(idleMs, int.MaxValue)));
                if (n > 0) total += n;
                // the total minimum data rate: never reset, so a trickle that keeps restarting the idle window is still cut.
                // Enforced only after a warm-up, so a short slow start (or a tiny body that finishes inside it) is not cut.
                if (clock != null)
                {
                    double ms = clock.Elapsed.TotalMilliseconds;
                    if (ms > graceMs && total < minRate * (ms / 1000.0))
                    {
                        timedOut = true;
                        throw new IOException("xdefend: the request body arrived below the minimum data rate");
                    }
                }
                return n;
            }
            catch (OperationCanceledException) when (!aborted.IsCancellationRequested && token.IsCancellationRequested)
            {
                timedOut = true;
                throw new IOException("xdefend: the request body was not received in time");
            }
        }
    }

    /// <summary>the request declares a body: Content-Length over 0 or any Transfer-Encoding (go bodyDeclared)</summary>
    // an unknown length (-1: HTTP/2 or HTTP/3 with no Content-Length) counts as declared, as Go does; the middleware passes
    // Body(null, 0) for a request that cannot have a body
    private static bool declaredBody(Request r) => r.contentLength != 0 || r.headers.ContainsKey("transfer-encoding");

    private async ValueTask<(BodyViews, string)> readPlain(Inspection ins, string kind, string enc, Reader rd, string ct, long cl, bool declared)
    {
        Stream @in = rd.s;
        byte[] buf = new byte[Math.Min(maxRead + 1, 64 << 10)];
        int n = 0;
        Stream rest = @in;
        IOException err = null;
        try
        {
            while (n < maxRead + 1)
            {
                if (n == buf.Length) Array.Resize(ref buf, Math.Min(maxRead + 1, buf.Length * 2));
                int k = await rd.read(buf, n, buf.Length - n).ConfigureAwait(false);
                if (k <= 0) break; // 0 = the end of the stream in .NET
                n += k;
            }
        }
        catch (IOException e)
        {
            err = e;
            rest = new FailingStream(e);
            OnError(e);
        }
        byte[] data = new byte[n];
        Array.Copy(buf, data, n);
        bool whole = err == null && n <= maxRead;
        // a declared body that gave no bytes (an outer layer consumed the stream) or one that ended short of its
        // Content-Length was never fully inspected: unread for a slammed body-reading rule (go/middleware.go
        // bodyDeclared / shortOfLength; REVIEW-XD-PR95 LOW)
        if (err == null && ((n == 0 && declared) || (whole && cl >= 0 && n < cl))) ins.partUnscanned = true;
        ins.head = data;
        ins.whole = whole;
        ins.replay = new SequenceStream(new MemoryStream(data, false), rest);
        var bi = global::Xtarwall.XDefend.Body.bodyInfo(kind, enc, data, whole, ct, maxRead);
        // opaque binary bytes were never inspected: unread for a slammed body-reading rule (REVIEW-AUTO-XD034 3)
        if (bi.opaque) ins.partUnscanned = true;
        if (enc.Length == 0 || data.Length == 0) return (new BodyViews(bi.views, !bi.ok), bi.unread);
        // ASP.NET never inflates a request body by itself: an app reading Request.Body gets the encoded bytes. Those are
        // read too, as the app would parse them (raw text, JSON, form), next to the inflated text (CROSS-PORT note).
        List<object> all = bi.views == null ? new List<object>() : new List<object>(bi.views);
        string rk = kind == "multipart" ? "any" : kind;
        bool skip = false;
        if (rk == "binary")
        {
            if (global::Xtarwall.XDefend.Body.sniff(data).Length == 0) skip = true;
            else rk = "any";
        }
        if (!skip)
        {
            byte[] raw = data.Length > maxRead ? global::Xtarwall.XDefend.Body.copyOf(data, maxRead) : data;
            List<object> rawViews = global::Xtarwall.XDefend.Body.bodyViewsOf(rk, raw, whole, ct)
                ?? global::Xtarwall.XDefend.Body.bodyViewsOf("any", raw, whole, "");
            if (rawViews != null) all.AddRange(rawViews);
        }
        return (new BodyViews(all, !bi.ok), bi.unread);
    }

    private async ValueTask<(BodyViews, string)> readMultipart(Inspection ins, Multipart.Scan scan, Reader rd, long cl, bool declared)
    {
        long total = 0;
        bool failed = false;
        Stream @in = rd.s;
        Multipart.Spool sp = new Multipart.Spool();
        ins.spool = sp;
        byte[] buf = new byte[32 << 10];
        Stream rest = @in;
        bool over = false;
        try
        {
            while (true)
            {
                int n = await rd.read(buf, 0, buf.Length).ConfigureAwait(false);
                if (n <= 0) break; // 0 = the end of the stream in .NET (Java: -1 ends, 0 loops)
                total += n;
                sp.write(buf, n);
                scan.feed(buf, n, false);
                if (scan.overLimit())
                {
                    over = true;
                    break;
                }
            }
        }
        catch (IOException e)
        {
            OnError(e);
            rest = new FailingStream(e);
            ins.partUnscanned = true;
            failed = true;
        }
        finally
        {
            // whatever happened (a scanner error too), the app's body is the copy, then the rest of the stream
            ins.replay = new SequenceStream(sp.reader(), rest);
        }
        if (over) return (new BodyViews(null, false), (strictUploads && !tooLargeOn && unscannedOn) ? "unscanned" : "too-large"); // stopped at maxUpload: strict + body.too-large off still fails closed (F5 sibling)
        scan.feed(buf, 0, true);
        // read to its end: no bytes from a declared body, or fewer than its Content-Length, is unread (as readPlain)
        if (!failed && ((total == 0 && declared) || (cl >= 0 && total < cl))) ins.partUnscanned = true;
        if (scan.seen == 0) return (new BodyViews(null, false), "");
        Multipart.Result res = scan.result();
        if (scan.unscanned) ins.partUnscanned = true;
        if (!res.bad && !res.tooLarge && scan.complete()) ins.parts = new List<BodyPart>(scan.slices).AsReadOnly();
        // strict uploads, enabled-aware so the downstream gate cannot drop the block (F5). A part the guard could not
        // fully inspect — an opaque binary part (scan.unscanned) OR a scanned field past the read budget (res.tooLarge,
        // within maxUpload) — fails closed as body.unscanned (403) when that rule is on; when it is off the too-large
        // signal keeps its own answer, so disabling body.unscanned loses no too-large block. Outside strict unchanged.
        string unread = (strictUploads && !res.bad && (scan.unscanned || res.tooLarge))
            ? (unscannedOn ? "unscanned" : (res.tooLarge ? "too-large" : ""))
            : (res.tooLarge ? "too-large" : "");
        return (new BodyViews(res.views, res.bad), unread);
    }

    /// <summary>the one decision for this inspection (made on first use, then shared by the report and the answer)</summary>
    internal Decision decisionOf(Inspection ins)
    {
        if (ins.decision == null) ins.decision = Decide(ins.info);
        return ins.decision;
    }

    /// <summary>
    /// The answer for an inspected request: the guard's decision, or in block mode 413 / 415 / 408 for a body it could
    /// not read whole (after every rule and view); null = let it through. The request is decided once: calling this and
    /// <see cref="Reported"/> on the same inspection counts one match, not two.
    /// </summary>
    public Response Answer(Inspection ins)
    {
        return Answer(ins, out _);
    }

    /// <summary><see cref="Answer(Inspection)"/> and <see cref="Reported"/> from one decision</summary>
    public Response Answer(Inspection ins, out string reported)
    {
        reported = null;
        try
        {
            Decision d = decisionOf(ins);
            reported = d.Rule ?? (ins.unread.Length == 0 ? null : ins.unread);
            Response resp = d.Respond;
            // body.unscanned (strict uploads) is decided here, not in Decide: it reaches OnEvent in both modes only when
            // nothing else answered and no rule matched (an early decoy / blocked-IP / held answer or a real rule already
            // produced its own event: one request, one event). Only body.unscanned among the body.* marks emits.
            if (resp == null && d.Rule == null && ins.unread == "unscanned" && (onEvent != null || reporter != null)
                && Interlocked.Exchange(ref ins.unscannedEmitted, 1) == 0)
            {
                string action = Mode == Mode.Block || d.forcedBody ? "blocked" : "observed";
                emit(() => buildEvent("rule_match", action, UNSCANNED, null, ins.info));
                if (reporter != null) report(UNSCANNED, action, ins.info, global::Xtarwall.XDefend.Rules.context(ins.info, false, maxBody));
            }
            // after every rule and view; a slammed body-reading rule (d.forcedBody) answers as block mode does in observe
            // mode too
            if (resp == null && ins.unread.Length != 0 && (Mode == Mode.Block || d.forcedBody))
            {
                // body.unscanned -> 403 Forbidden (matching body.uninspectable), encoding -> 415, timeout -> 408, else 413
                resp = ins.unread == "encoding" ? UNSUPPORTED_ENCODING
                    : ins.unread == "unscanned" ? BLOCKED
                    : ins.unread == "timeout" ? REQUEST_TIMEOUT : PAYLOAD_TOO_LARGE;
            }
            return resp;
        }
        catch (Exception e)
        {
            OnError(e);
            Decision f = failClosed();
            reported = f.Rule;
            return f.Respond;
        }
    }

    /// <summary>what the guard reports for an inspected request in observe mode: the rule, else the unread mark, else null</summary>
    public string Reported(Inspection ins)
    {
        Answer(ins, out string reported);
        return reported;
    }

    // ---- helpers: Java's collections and streams, with the same order semantics --------------------------------------

    /// <summary>a LinkedHashMap in insertion order: put on an existing key keeps its place; toEnd moves it last</summary>
    private sealed class Linked<V>
    {
        private readonly Dictionary<string, LinkedListNode<KeyValuePair<string, V>>> map = new Dictionary<string, LinkedListNode<KeyValuePair<string, V>>>(StringComparer.Ordinal);
        private readonly LinkedList<KeyValuePair<string, V>> list = new LinkedList<KeyValuePair<string, V>>();

        internal int size() { return map.Count; }

        internal bool containsKey(string k) { return map.ContainsKey(k); }

        internal bool tryGet(string k, out V v)
        {
            if (map.TryGetValue(k, out var node))
            {
                v = node.Value.Value;
                return true;
            }
            v = default;
            return false;
        }

        internal void put(string k, V v)
        {
            if (map.TryGetValue(k, out var node)) node.Value = new KeyValuePair<string, V>(k, v);
            else map[k] = list.AddLast(new KeyValuePair<string, V>(k, v));
        }

        internal bool remove(string k) { return remove(k, out _); }

        internal bool remove(string k, out V v)
        {
            if (!map.TryGetValue(k, out var node))
            {
                v = default;
                return false;
            }
            map.Remove(k);
            list.Remove(node);
            v = node.Value.Value;
            return true;
        }

        internal void toEnd(string k)
        {
            if (!map.TryGetValue(k, out var node)) return;
            list.Remove(node);
            list.AddLast(node);
        }

        internal string first() { return list.First == null ? null : list.First.Value.Key; }

        internal bool tryFirst(out string k, out V v)
        {
            var f = list.First;
            if (f == null)
            {
                k = null;
                v = default;
                return false;
            }
            k = f.Value.Key;
            v = f.Value.Value;
            return true;
        }
    }

    private sealed class HeapNode
    {
        internal readonly double until;
        internal readonly string key;

        internal HeapNode(double until, string key) { this.until = until; this.key = key; }
    }

    /// <summary>java.util.PriorityQueue (a binary heap, ordered by until with Double.compare): the same tie order as Java</summary>
    private sealed class JavaHeap
    {
        private HeapNode[] q = new HeapNode[11];
        private int n;

        private static int cmp(HeapNode a, HeapNode b) { return javaDoubleCompare(a.until, b.until); }

        internal int size() { return n; }

        internal bool isEmpty() { return n == 0; }

        internal HeapNode peek() { return n == 0 ? null : q[0]; }

        internal void clear()
        {
            Array.Clear(q, 0, n);
            n = 0;
        }

        internal void add(HeapNode x)
        {
            int k = n;
            if (k >= q.Length) Array.Resize(ref q, q.Length < 64 ? q.Length * 2 + 2 : q.Length + (q.Length >> 1));
            while (k > 0)
            {
                int parent = (k - 1) >> 1;
                HeapNode e = q[parent];
                if (cmp(x, e) >= 0) break;
                q[k] = e;
                k = parent;
            }
            q[k] = x;
            n++;
        }

        internal HeapNode poll()
        {
            if (n == 0) return null;
            HeapNode result = q[0];
            int size = --n;
            HeapNode x = q[size];
            q[size] = null;
            if (size > 0)
            {
                int k = 0, half = size >> 1;
                while (k < half)
                {
                    int child = (k << 1) + 1;
                    HeapNode c = q[child];
                    int right = child + 1;
                    if (right < size && cmp(c, q[right]) > 0) c = q[child = right];
                    if (cmp(x, c) <= 0) break;
                    q[k] = c;
                    k = child;
                }
                q[k] = x;
            }
            return result;
        }
    }

    /// <summary>Java's Double.compare: -0.0 below 0.0, NaN above everything</summary>
    private static int javaDoubleCompare(double a, double b)
    {
        if (a < b) return -1;
        if (a > b) return 1;
        long x = double.IsNaN(a) ? 0x7ff8000000000000L : BitConverter.DoubleToInt64Bits(a);
        long y = double.IsNaN(b) ? 0x7ff8000000000000L : BitConverter.DoubleToInt64Bits(b);
        return x == y ? 0 : (x < y ? -1 : 1);
    }

    /// <summary>java.io.SequenceInputStream: reads the first stream to its end, then the next; disposing closes both</summary>
    private sealed class SequenceStream : Stream
    {
        private readonly Stream[] parts;
        private int cur;

        internal SequenceStream(Stream a, Stream b) { parts = new[] { a, b }; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (cur >= parts.Length) return 0;
            if (count == 0) return 0;
            do
            {
                int n = parts[cur].Read(buffer, offset, count);
                if (n > 0) return n;
                cur++;
            } while (cur < parts.Length);
            return 0;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return ReadAsync(new Memory<byte>(buffer, offset, count), cancellationToken).AsTask();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (cur >= parts.Length) return 0;
            if (buffer.Length == 0) return 0;
            do
            {
                int n = await parts[cur].ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (n > 0) return n;
                cur++;
            } while (cur < parts.Length);
            return 0;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                foreach (Stream s in parts) s.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>the rest of a body whose read failed: every read throws that error again</summary>
    private sealed class FailingStream : Stream
    {
        private readonly IOException e;

        internal FailingStream(IOException e) { this.e = e; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) { throw e; }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    }
}
