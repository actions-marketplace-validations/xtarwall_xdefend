#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Xtarwall.XDefend;

/// <summary>The contain hooks and the tarpit behind <see cref="Trap"/> (internal; see Trap for the contract).</summary>
internal static class Contain
{
    internal const int SeenMax = 10000; // per hook: the dedupe table never grows past this (oldest key leaves first)
    /// <summary>per hook: the calls holding a running slot; past it a call is not started (settable so tests can lower it)</summary>
    internal static int LiveMax = 256;
    /// <summary>all kinds, per guard: the SYNCHRONOUS hooks running at once (each holds a dedicated thread it cannot be
    /// cancelled off); past it a call is not started (settable so tests can lower it)</summary>
    internal static int SyncMax = 32;
    /// <summary>of SyncMax, the slots only a synchronous ROTATE may take: stalled sync evict / isolate hooks (together at
    /// most SyncMax - this) never block a rotate (settable so tests can change it)</summary>
    internal static int SyncRotateReserve = 8;
    /// <summary>a rotate still in flight after this long no longer holds its key: a new canary may rotate it again</summary>
    internal const double RotatingTtlMs = 600_000;
    /// <summary>per hook, calls really unfinished (stalled ones whose slot the 600 s reclaim freed included) stay under
    /// AliveFactor x LiveMax, and unfinished synchronous hook threads under AliveFactor x SyncMax; at either a hook is
    /// not started (onError told; the block / tarpit / mark itself still applies: never fail open)</summary>
    internal const int AliveFactor = 4;
    private static readonly System.Diagnostics.Stopwatch Mono = System.Diagnostics.Stopwatch.StartNew();
    /// <summary>a monotonic millisecond reading for slot age</summary>
    internal static double MonoMs() => Mono.Elapsed.TotalMilliseconds;
    /// <summary>starts one hook task: an async hook on the shared pool, a synchronous one on its own dedicated thread
    /// (LongRunning), so a blocked sync hook never pins ThreadPool threads (settable so a test can make a start fail)</summary>
    internal static Func<Func<Task>, bool, Task> Start = DefaultStart;

    internal static Task DefaultStart(Func<Task> f, bool sync) => sync
        ? Task.Factory.StartNew(f, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap()
        : Task.Run(f);

    internal static double Clamp(double? v, double def, double lo, double hi)
    {
        if (v == null || double.IsNaN(v.Value) || double.IsInfinity(v.Value)) return def;
        return Math.Max(lo, Math.Min(hi, v.Value));
    }

    /// <summary>caps s at n code points (never splitting a surrogate pair); null = ""</summary>
    internal static string Cap(string s, int n)
    {
        if (s == null) return "";
        int count = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (count == n) return s.Substring(0, i);
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) i++;
            count++;
        }
        return s;
    }

    internal static int Utf8Len(string s) => s == null ? 0 : Encoding.UTF8.GetByteCount(s);

    /// <summary>the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (null is "-"), the same key as Python's</summary>
    internal static string IdentityKey(string sid, string uid)
    {
        var buf = new List<byte>();
        string[] vs = { sid, uid };
        for (int i = 0; i < vs.Length; i++)
        {
            if (i > 0) buf.Add((byte)'|');
            if (vs[i] == null) buf.Add((byte)'-');
            else
            {
                byte[] b = Encoding.UTF8.GetBytes(vs[i]);
                buf.AddRange(Encoding.ASCII.GetBytes(b.Length.ToString(CultureInfo.InvariantCulture) + ":"));
                buf.AddRange(b);
            }
        }
        byte[] d;
        using (var sha = SHA256.Create()) d = sha.ComputeHash(buf.ToArray());
        var sb = new StringBuilder();
        foreach (byte x in d) sb.Append(x.ToString("x2", CultureInfo.InvariantCulture));
        return sb.ToString();
    }

    // ---- request marks ----------------------------------------------------------------------------------------

    internal static string H(Dictionary<string, string> hs, string n)
    {
        return hs != null && hs.TryGetValue(n, out var v) && v != null ? v.Trim().ToLowerInvariant() : "";
    }

    internal static bool Present(Dictionary<string, string> hs, string n) => hs != null && hs.ContainsKey(n);

    /// <summary>host[:port] of an absolute http(s) URL, the scheme's default port dropped; "" when it is not one</summary>
    internal static string OriginHost(string s)
    {
        if (s == null) return "";
        string l = s.Trim().ToLowerInvariant();
        string sc;
        if (l.StartsWith("https://", StringComparison.Ordinal)) sc = "https";
        else if (l.StartsWith("http://", StringComparison.Ordinal)) sc = "http";
        else return "";
        string rest = l.Substring(sc.Length + 3);
        int end = rest.IndexOfAny(new[] { '/', '?', '#', '\\' });
        string host = end < 0 ? rest : rest.Substring(0, end);
        int at = host.LastIndexOf('@');
        if (at >= 0) host = host.Substring(at + 1);
        if (host.Length == 0) return "";
        if ((sc == "https" && host.EndsWith(":443", StringComparison.Ordinal)) || (sc == "http" && host.EndsWith(":80", StringComparison.Ordinal)))
            host = host.Substring(0, host.LastIndexOf(':'));
        return host;
    }

    /// <summary>your own page's script calling your own origin (Sec-Fetch-Site same-origin, mode cors / same-origin,
    /// dest empty; without Sec-Fetch-* an Origin whose host is the Host header)</summary>
    internal static bool SameOriginScript(Dictionary<string, string> hs)
    {
        string site = H(hs, "sec-fetch-site");
        if (site.Length != 0)
        {
            string m = H(hs, "sec-fetch-mode");
            return site == "same-origin" && (m == "cors" || m == "same-origin") && H(hs, "sec-fetch-dest") == "empty";
        }
        string origin = H(hs, "origin"), host = H(hs, "host");
        if (origin.Length == 0 || host.Length == 0 || origin == "null") return false;
        string oh = OriginHost(origin);
        return oh.Length != 0 && oh == host;
    }

    /// <summary>the request looks like a browser's: any Sec-Fetch-*, an Origin (also "null"), Upgrade-Insecure-Requests,
    /// or a Referer that is not this origin (unreadable, or no host to compare with, counts as a mark)</summary>
    internal static bool BrowserMarked(Dictionary<string, string> hs)
    {
        foreach (string n in new[] { "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "origin", "upgrade-insecure-requests" })
            if (Present(hs, n)) return true;
        if (Present(hs, "referer"))
        {
            string host = H(hs, "host");
            return host.Length == 0 || OriginHost(H(hs, "referer")) != host;
        }
        return false;
    }

    /// <summary>the path of a request target: no query or fragment, printable ASCII only, at most 512 characters</summary>
    internal static string PathOf(string s)
    {
        if (string.IsNullOrEmpty(s)) s = "/";
        string l = s.ToLowerInvariant();
        if (l.StartsWith("http://", StringComparison.Ordinal) || l.StartsWith("https://", StringComparison.Ordinal))
        {
            string rest = s.Substring(l.StartsWith("https://", StringComparison.Ordinal) ? 8 : 7);
            int i = rest.IndexOfAny(new[] { '/', '?', '#' });
            s = i >= 0 && rest[i] == '/' ? rest.Substring(i) : "/";
        }
        int q = s.IndexOfAny(new[] { '?', '#' });
        if (q >= 0) s = s.Substring(0, q);
        if (!s.StartsWith("/", StringComparison.Ordinal)) s = "/";
        var b = new StringBuilder();
        for (int i = 0; i < s.Length && b.Length < 512; i++) if (s[i] >= '!' && s[i] <= '~') b.Append(s[i]);
        return b.Length == 0 ? "/" : b.ToString();
    }

    internal static Dictionary<string, string> Table(Dictionary<string, string> m)
    {
        var @out = new Dictionary<string, string>();
        foreach (var e in m)
        {
            if (@out.Count >= 1000) break;
            string v = e.Value;
            if (e.Key != null && !string.IsNullOrEmpty(v) && Cap(v, 256).Length == v.Length) @out[e.Key] = v;
        }
        return @out;
    }

    // ---- hooks ------------------------------------------------------------------------------------------------

    internal sealed class Call
    {
        internal readonly string Kind, Key;
        internal readonly Func<CancellationToken, Task> Run;

        /// <summary>run once, after the hook returned in time (never after a throw, a cancel or a timeout): the response event</summary>
        internal readonly Action Then;

        internal Call(string kind, string key, Func<CancellationToken, Task> run, Action then = null) { Kind = kind; Key = key; Run = run; Then = then; }
    }

    internal sealed class Hooks
    {
        internal readonly Trap trap;
        internal readonly Dictionary<string, string> keys, comps;
        internal readonly HashSet<string> routeIsolate = new HashSet<string>();
        internal readonly double perMinute, dedupeMs, timeoutMs;
        private readonly Action<Exception> onErr;
        private readonly Func<double> now;
        private readonly object gate = new object();
        private readonly Dictionary<string, Dictionary<string, double>> seen = new Dictionary<string, Dictionary<string, double>>();
        private readonly Dictionary<string, LinkedList<string>> order = new Dictionary<string, LinkedList<string>>();
        private readonly Dictionary<string, double[]> win = new Dictionary<string, double[]>();
        private readonly HashSet<string> rotated = new HashSet<string>();
        /// <summary>kind + NUL + key -> its in-flight mark, every kind (the object is the mark's identity; At = when it was
        /// taken): an evict / isolate still running past DedupeSeconds is not started again either</summary>
        private readonly Dictionary<string, Fly> inflight = new Dictionary<string, Fly>();
        private static string Fk(string kind, string key) => kind + "\0" + key;
        private readonly Dictionary<string, int> live = new Dictionary<string, int>();
        /// <summary>each running call's slot (live, and the sync counts for a sync hook): whoever removes it frees the
        /// slot (the call's end, or the 600 s reclaim in start), so a late end never frees a slot twice and stalled hooks
        /// never hold every slot for good</summary>
        private readonly HashSet<Slot> slots = new HashSet<Slot>();

        private sealed class Slot
        {
            internal string Kind;
            internal double At;
            internal bool Sync, Other;
        }
        /// <summary>per hook: calls really unfinished (+1 at the reservation, -1 only when the task ends or fails to
        /// start; the reclaim never lowers it); syncAlive = unfinished synchronous hook threads, all kinds</summary>
        internal readonly Dictionary<string, int> alive = new Dictionary<string, int>();
        private int syncAlive;
        /// <summary>the sync evict / isolate threads among syncAlive: under AliveFactor x (SyncMax - SyncRotateReserve), so
        /// stalled ones never take the alive room kept for a sync rotate (AUTO-SEC-W11A item 14)</summary>
        private int syncOtherAlive;
        internal readonly Func<double> slotNow;
        private int running, syncRunning, syncOther; // syncOther = the sync evict / isolate hooks among syncRunning

        private sealed class Fly
        {
            internal readonly double At;
            internal Fly(double at) { At = at; }
        }
        internal int called, deduped, dropped, failed, rearmed;

        internal Hooks(Trap t, Action<Exception> onErr, Func<double> now) : this(t, onErr, now, now) { }

        internal Hooks(Trap t, Action<Exception> onErr, Func<double> now, Func<double> slotNow)
        {
            this.slotNow = slotNow ?? now;
            trap = t;
            keys = Table(t.keys);
            comps = Table(t.components);
            perMinute = Clamp(t.maxPerMinute, 30, 1, 1000);
            dedupeMs = Clamp(t.dedupeSeconds, 300, 10, 86400) * 1000;
            timeoutMs = Clamp(t.hookTimeoutMs, 30000, 100, 600000);
            this.onErr = onErr;
            this.now = now;
            foreach (string d in t.isolateOnRoute)
            {
                if (routeIsolate.Count >= 1000) break;
                if (d != null) routeIsolate.Add(d);
            }
            if (routeIsolate.Count != 0 && t.identify == null)
                onErr(new InvalidOperationException("live guard: trap.IsolateOnRoute needs trap.Identify (a route isolates only for a verified identity); no route will isolate"));
            foreach (string k in new[] { "evict", "rotate", "isolate" })
            {
                seen[k] = new Dictionary<string, double>();
                order[k] = new LinkedList<string>();
                win[k] = new[] { double.NegativeInfinity, 0 };
                live[k] = 0;
            }
        }

        internal bool Has(string kind) => kind switch
        {
            "evict" => trap.onEvict != null,
            "rotate" => trap.onRotate != null,
            "isolate" => trap.onIsolate != null,
            _ => false,
        };

        /// <summary>a synchronous Action hook (cannot see the token): its own thread, under the SyncMax cap</summary>
        internal bool Sync(string kind) => kind switch
        {
            "evict" => trap.evictSync,
            "rotate" => trap.rotateSync,
            "isolate" => trap.isolateSync,
            _ => false,
        };

        private void forget(string kind, string key)
        {
            if (seen[kind].Remove(key)) order[kind].Remove(key);
        }

        /// <summary>dedupe and the per-minute cap for one call; true = it goes ahead (counted as called). A rotate is
        /// marked in flight here, BEFORE Identify runs app code; Run() always starts or releases it.</summary>
        internal bool Take(string kind, string key)
        {
            if (!Has(kind)) return false;
            double t = now();
            string stale = null;
            bool go = false;
            lock (gate)
            {
                if (kind == "rotate" && rotated.Contains(key)) { deduped++; return false; }
                if (inflight.TryGetValue(Fk(kind, key), out Fly f))
                {
                    if (t - f.At < RotatingTtlMs) { deduped++; return false; }
                    stale = key; // a hung call: its mark expired; replaced below only if this call goes ahead
                }
                if (seen[kind].TryGetValue(key, out double last) && t - last < dedupeMs) { deduped++; return false; }
                double[] w = win[kind];
                if (t - w[0] >= 60000) { w[0] = t; w[1] = 0; }
                if (w[1] >= perMinute) dropped++;
                else
                {
                    w[1]++;
                    forget(kind, key);
                    if (seen[kind].Count >= SeenMax)
                    {
                        string first = order[kind].First.Value;
                        forget(kind, first);
                    }
                    seen[kind][key] = t;
                    order[kind].AddLast(key);
                    inflight[Fk(kind, key)] = new Fly(t);
                    if (stale != null) rearmed++;
                    called++;
                    go = true;
                }
            }
            if (go && stale != null) onErr(new TimeoutException(kind == "rotate"
                ? "live guard: contain rotate for " + stale + " still in flight after " + (long)(RotatingTtlMs / 1000) + "s; its mark expired, so a new canary may rotate it again"
                : "live guard: contain " + kind + " for " + stale + " still in flight after " + (long)(RotatingTtlMs / 1000) + "s; its mark expired, so it is started again"));
            if (go) return true;
            onErr(new InvalidOperationException("live guard: contain " + kind + " cap (" + (long)perMinute + " a minute) reached; hook not called"));
            return false;
        }

        private void started(string kind, string key)
        {
            double t = now();
            lock (gate) if (seen[kind].ContainsKey(key)) seen[kind][key] = t;
        }

        /// <summary>a call ended: its own rotate mark goes (fly null = whatever mark the key has; a newer mark taken after
        /// this one expired stays); ok = rotated for good; failed counted unless already counted</summary>
        private void done(string kind, string key, Fly fly, bool ok, bool countFail)
        {
            lock (gate)
            {
                string k = Fk(kind, key);
                if (fly == null || (inflight.TryGetValue(k, out Fly cur) && ReferenceEquals(cur, fly))) inflight.Remove(k);
                if (ok && kind == "rotate") rotated.Add(key);
                if (!ok && countFail) failed++;
            }
        }

        private void notStarted(Call c, Exception e)
        {
            lock (gate) forget(c.Kind, c.Key);
            done(c.Kind, c.Key, null, false, true);
            onErr(e);
        }

        /// <summary>Identify on the hit request only; a throw = no identity (OnError told); a value over 4096 UTF-8 bytes
        /// = refused (OnError told)</summary>
        internal Trap.Id Identity(Info info)
        {
            Trap.Id r;
            try
            {
                r = trap.identify(info);
            }
            catch (Exception e)
            {
                onErr(e);
                return null;
            }
            if (r == null || (r.UserId == null && r.SessionId == null)) return null;
            if (Utf8Len(r.UserId) > Trap.Id.MaxBytes || Utf8Len(r.SessionId) > Trap.Id.MaxBytes)
            {
                onErr(new InvalidOperationException("live guard: trap.Identify returned a UserId / SessionId over " + Trap.Id.MaxBytes + " bytes; refused (no identity used, nothing evicted or isolated)"));
                return null;
            }
            return r;
        }

        /// <summary>starts each call on its own task: a stalled hook never holds back a later one. Never throws.</summary>
        internal void Run(List<Call> calls)
        {
            foreach (Call c in calls)
            {
                try
                {
                    start(c);
                }
                catch (Exception e)
                {
                    notStarted(c, e);
                }
            }
        }

        private void start(Call c)
        {
            bool sync = Sync(c.Kind);
            bool other = sync && c.Kind != "rotate";
            Fly fly = null;
            double at;
            try
            {
                at = slotNow(); // read outside the lock (the clock may be app code)
            }
            catch (Exception)
            {
                at = double.PositiveInfinity; // a broken clock: the slot is held until the call ends, as before
            }
            var slot = new Slot { Kind = c.Kind, At = at, Sync = sync, Other = other };
            var freed = new List<string>();
            string refuse = null;
            lock (gate)
            {
                int otherMax = Math.Max(0, SyncMax - Math.Max(0, SyncRotateReserve));
                if (live[c.Kind] >= LiveMax || (sync && syncRunning >= SyncMax) || (other && syncOther >= otherMax))
                {
                    // at a cap: calls started RotatingTtlMs ago or more free their slots (they may still be running)
                    foreach (Slot s in slots.Where(x => at - x.At >= RotatingTtlMs).ToList())
                    {
                        free(s);
                        freed.Add(s.Kind);
                    }
                }
                if (live[c.Kind] >= LiveMax)
                    refuse = "live guard: " + LiveMax + " contain " + c.Kind + " hooks still running; " + c.Kind + " hook not started";
                else if (sync && syncRunning >= SyncMax)
                    refuse = "live guard: " + SyncMax + " synchronous contain hooks still running (each holds its own thread); " + c.Kind + " hook not started";
                else if (other && syncOther >= otherMax)
                    refuse = "live guard: " + otherMax + " synchronous evict / isolate hooks still running (each holds its own thread; " + (SyncMax - otherMax) + " of the " + SyncMax + " sync slots are kept for rotate); " + c.Kind + " hook not started";
                else if (alive.TryGetValue(c.Kind, out int a) && a >= AliveFactor * LiveMax)
                    refuse = "live guard: " + (AliveFactor * LiveMax) + " contain " + c.Kind + " hook calls still alive (stalled ones included); " + c.Kind + " hook not started (the containment itself still applies)";
                else if (other && syncOtherAlive >= AliveFactor * otherMax)
                    refuse = "live guard: " + (AliveFactor * otherMax) + " synchronous evict / isolate hook threads still alive (stalled ones included; the rest of the " + (AliveFactor * SyncMax) + " are kept for rotate); " + c.Kind + " hook not started (the containment itself still applies)";
                else if (sync && syncAlive >= AliveFactor * SyncMax)
                    refuse = "live guard: " + (AliveFactor * SyncMax) + " synchronous contain hook threads still alive (stalled ones included); " + c.Kind + " hook not started (the containment itself still applies)";
                else
                {
                    alive[c.Kind] = (alive.TryGetValue(c.Kind, out int a2) ? a2 : 0) + 1;
                    if (sync) syncAlive++;
                    if (other) syncOtherAlive++;
                    live[c.Kind]++;
                    running++;
                    if (sync) syncRunning++;
                    if (other) syncOther++;
                    slots.Add(slot);
                    inflight.TryGetValue(Fk(c.Kind, c.Key), out fly);
                }
            }
            // the freed slots are told once per kind (with the count), after the start decision (AUTO-SEC-W11A item 8)
            Action tellFreed = () =>
            {
                foreach (var g in freed.GroupBy(k => k))
                    onErr(new InvalidOperationException("live guard: " + g.Count() + " contain " + g.Key + " hook call(s) have not returned after " + (long)(RotatingTtlMs / 1000) + " s; their running slots are freed (the calls may still be running)"));
            };
            if (refuse != null)
            {
                tellFreed();
                throw new InvalidOperationException(refuse);
            }
            var cts = new CancellationTokenSource();
            Task task;
            try
            {
                task = Start(() =>
                {
                    started(c.Kind, c.Key);
                    return c.Run(cts.Token) ?? Task.CompletedTask;
                }, sync);
                if (task == null) throw new InvalidOperationException("live guard: contain " + c.Kind + " hook not started: no task");
            }
            catch
            {
                lock (gate)
                {
                    if (slots.Contains(slot)) free(slot);
                    unalive(c.Kind, sync, other);
                    running--;
                    Monitor.PulseAll(gate);
                }
                cts.Dispose();
                tellFreed();
                throw;
            }
            tellFreed();
            // one state decides once (REVIEW-XD-PR85: settle vs timeout counted one failure twice): 0 running, 1 ended,
            // 2 timed out (counted failed by the timer; the late end counts nothing)
            int state = 0;
            Timer timer = null;
            try
            {
                timer = new Timer(_ =>
                {
                    if (Interlocked.CompareExchange(ref state, 2, 0) != 0) return;
                    lock (gate) failed++;
                    onErr(new TimeoutException("live guard: contain " + c.Kind + " hook still running after " + (long)timeoutMs + "ms; counted failed and its token cancelled"));
                    try { cts.Cancel(); } catch (Exception) { /* disposed: it already ended */ }
                }, null, (long)timeoutMs, Timeout.Infinite);
            }
            catch (Exception e)
            {
                onErr(e); // the hook still runs, without a time limit
            }
            task.ContinueWith(t =>
            {
                bool late = Interlocked.CompareExchange(ref state, 1, 0) == 2;
                timer?.Dispose();
                bool ok = t.Status == TaskStatus.RanToCompletion;
                if (t.IsFaulted) onErr(t.Exception?.GetBaseException() ?? new InvalidOperationException("live guard: contain " + c.Kind + " hook failed"));
                else if (t.IsCanceled && !late) onErr(new OperationCanceledException("live guard: contain " + c.Kind + " hook was cancelled"));
                done(c.Kind, c.Key, fly, ok, !late); // a timed-out call was already counted failed
                lock (gate)
                {
                    if (slots.Contains(slot)) free(slot);
                    unalive(c.Kind, sync, other); // this call really ended: once
                    running--;
                    Monitor.PulseAll(gate);
                }
                cts.Dispose();
                // the hook SUCCEEDED in time: tell the owner (a failed, refused or timed-out hook took no action)
                if (ok && !late && c.Then != null)
                {
                    try { c.Then(); }
                    catch (Exception e) { onErr(e); }
                }
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        /// <summary>one call really ended or never started (under gate): its alive counts</summary>
        private void unalive(string kind, bool sync, bool other)
        {
            alive[kind]--;
            if (sync) syncAlive--;
            if (other) syncOtherAlive--;
        }

        /// <summary>frees one call's slot (under gate): live and its sync counts</summary>
        private void free(Slot s)
        {
            slots.Remove(s);
            live[s.Kind]--;
            if (s.Sync) syncRunning--;
            if (s.Other) syncOther--;
        }

        /// <summary>waits up to ms for every hook started so far to end (tests; never the request path)</summary>
        internal bool Drain(int ms)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(ms);
            lock (gate)
            {
                while (running > 0)
                {
                    int left = (int)(end - DateTime.UtcNow).TotalMilliseconds;
                    if (left <= 0) return false;
                    Monitor.Wait(gate, left);
                }
                return true;
            }
        }

        internal IReadOnlyDictionary<string, object> Stats()
        {
            lock (gate)
            {
                // alive: per kind, calls really unfinished (stalled ones included); saturated: some kind (or the sync-thread
                // ceiling, or its evict / isolate share) is at its alive ceiling, so new calls of it are not started until
                // calls return (the block / tarpit / mark still applies). The same shape in every port (decision 11+12 (a)).
                var al = new Dictionary<string, object>();
                bool sat = false;
                foreach (string k in new[] { "evict", "rotate", "isolate" })
                {
                    int n = alive.TryGetValue(k, out int v) ? v : 0;
                    al[k] = n;
                    if (n >= AliveFactor * LiveMax) sat = true;
                }
                int otherMax = Math.Max(0, SyncMax - Math.Max(0, SyncRotateReserve));
                if (syncAlive >= AliveFactor * SyncMax || (otherMax > 0 && syncOtherAlive >= AliveFactor * otherMax)) sat = true;
                return new Dictionary<string, object> { ["called"] = called, ["deduped"] = deduped, ["dropped"] = dropped, ["failed"] = failed, ["rearmed"] = rearmed, ["alive"] = al, ["saturated"] = sat };
            }
        }
    }

    // ---- tarpit -----------------------------------------------------------------------------------------------

    /// <summary>one bounded async wait per tarpitted answer: at most MaxConcurrent at once and at most ONE per source key;
    /// the wait ends when the token is cancelled (the client hung up). No free slot = no wait (fail open).</summary>
    internal sealed class Tarpit
    {
        internal readonly double delayMs;
        internal readonly int maxConcurrent;
        private readonly object gate = new object();
        private readonly HashSet<string> sources = new HashSet<string>();
        internal int active, applied, skipped, peak;

        internal Tarpit(double? delay, double? max)
        {
            delayMs = Clamp(delay, 5000, 0, 30000);
            maxConcurrent = (int)Clamp(max, 32, 1, 1024);
        }

        internal static string Key(string source)
        {
            if (string.IsNullOrEmpty(source)) return "";
            string k = XDefend.sourceKey(source);
            return string.IsNullOrEmpty(k) ? source : k;
        }

        private bool take(string k)
        {
            lock (gate)
            {
                if (delayMs <= 0 || active >= maxConcurrent || (k.Length != 0 && sources.Contains(k))) { skipped++; return false; }
                if (k.Length != 0) sources.Add(k);
                active++;
                applied++;
                if (active > peak) peak = active;
                return true;
            }
        }

        private void release(string k)
        {
            lock (gate)
            {
                active--;
                if (k.Length != 0) sources.Remove(k);
            }
        }

        internal async Task<bool> HoldAsync(string source, CancellationToken aborted)
        {
            string k = Key(source);
            if (aborted.IsCancellationRequested || !take(k)) return false;
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(delayMs), aborted).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // the client hung up: the wait ends now and frees its slot
            }
            finally
            {
                release(k);
            }
            return true;
        }

        internal IReadOnlyDictionary<string, object> Stats()
        {
            lock (gate)
                return new Dictionary<string, object> { ["active"] = active, ["applied"] = applied, ["skipped"] = skipped, ["peak"] = peak, ["delayMs"] = delayMs, ["maxConcurrent"] = maxConcurrent };
        }
    }
}
