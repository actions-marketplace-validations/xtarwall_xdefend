#nullable disable
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Xtarwall.XDefend;

/// <summary>
/// CONTAIN (opt-in, OFF by default): the app's own hooks, called on a high-confidence signal, ported from guard.js /
/// contain.py / contain.go. Nothing here runs unless the app sets <see cref="Options.Contain"/>(true) AND its OWN mode
/// Block (AllowBlock not false) AND supplies the hook here. The guard only CALLS the app's hooks; it never ends a session,
/// rotates a key or switches anything off itself. No network code, no dependency.
/// <para>Signals: the request that ITSELF hit a decoy route, presented a canary key, or read a honey record
/// (<see cref="XDefend.HoneyRead"/>). Never a later request from the now-blocked source. Each hook call runs on its own
/// task (Task.Run), never on the request path, so a stalled hook never holds back a later one; a throw goes to OnError and
/// never changes the answer. At most 256 calls of EACH hook run at once (stalled evicts never block a rotate; past it the
/// call is not started: failed, OnError told, retried on a later hit). Each hook gets a CancellationToken that is
/// cancelled after <see cref="HookTimeoutMs"/> (the call is then counted failed, OnError told). A canary always rotates
/// (once per key reference per process; a failed rotate is retried on a later hit; a slow rotate keeps its once-only
/// mark until it really ends); it isolates or evicts only for a same-origin script request, or a request with no browser
/// marks (no Sec-Fetch-*, Origin, Upgrade-Insecure-Requests or cross-origin Referer) that also carries no ambient browser
/// credentials (no Cookie, and the canary not in HTTP Basic credentials). A decoy route hit or a honey read evicts /
/// isolates only on a same-origin script request.</para>
/// </summary>
public sealed class Trap
{
    /// <summary>
    /// What <see cref="Identify"/> returns: a SERVER-VERIFIED identity only (a session your app already checked, a JWT
    /// whose signature you verified), never a raw header. null / "" = unknown. OnEvict gets both values WHOLE (never cut
    /// short); a value over <see cref="MaxBytes"/> UTF-8 bytes is refused (nothing evicted or isolated) and reported.
    /// </summary>
    public sealed class Id
    {
        /// <summary>the largest UserId / SessionId accepted, in UTF-8 bytes</summary>
        public const int MaxBytes = 4096;

        /// <summary>A verified identity (either may be null).</summary>
        public Id(string userId, string sessionId)
        {
            UserId = string.IsNullOrEmpty(userId) ? null : userId;
            SessionId = string.IsNullOrEmpty(sessionId) ? null : sessionId;
        }

        /// <summary>the verified user id, or null</summary>
        public string UserId { get; }

        /// <summary>the verified session id, or null</summary>
        public string SessionId { get; }

        /// <summary>never prints the values</summary>
        public override string ToString() => "Id{user=" + (UserId != null) + ", session=" + (SessionId != null) + "}";
    }

    /// <summary>
    /// Passed to every hook. Reason is "decoy_route", "canary_key" or "honey_record"; Path has no query string; At is the
    /// guard's clock in ms. Path is at most 512 characters, Source 64, Method 16, DecoyId 256; nothing from headers or
    /// bodies is passed, never the canary value.
    /// </summary>
    public sealed class Context
    {
        internal Context(string reason, string decoyId, string source, string method, string path, double at)
        {
            Reason = reason; DecoyId = decoyId; Source = source; Method = method; Path = path; At = at;
        }

        /// <summary>"decoy_route", "canary_key" or "honey_record"</summary>
        public string Reason { get; }
        /// <summary>the decoy that was touched</summary>
        public string DecoyId { get; }
        /// <summary>the source address the guard read</summary>
        public string Source { get; }
        /// <summary>the request method</summary>
        public string Method { get; }
        /// <summary>the path, no query string</summary>
        public string Path { get; }
        /// <summary>the guard's clock, ms</summary>
        public double At { get; }
    }

    internal Func<Info, Id> identify;
    internal Func<Id, Context, CancellationToken, Task> onEvict;
    internal Func<string, Context, CancellationToken, Task> onRotate, onIsolate;
    internal bool evictSync, rotateSync, isolateSync; // a synchronous Action hook: run on its own thread, never the shared pool
    internal readonly Dictionary<string, string> keys = new Dictionary<string, string>(), components = new Dictionary<string, string>();
    internal readonly List<string> isolateOnRoute = new List<string>();
    internal double? dedupeSeconds, maxPerMinute, hookTimeoutMs;
    internal bool tarpit;
    internal bool slam, caseSensitivePaths;

    /// <summary>SLAM (default off; only with an <see cref="Options.Reporter"/>, never with AllowBlock false): a path or
    /// rule Xtarwall proved for your org, sent in a verified console answer, is denied: the EXACT path with its one method
    /// (HEAD hits a GET slam) is answered 403 in any mode; a slammed rule blocks in observe mode too. Independent of
    /// contain.</summary>
    public Trap Slam(bool on) { slam = on; return this; }

    /// <summary>Slam paths compare case-sensitively (default false: JS toLowerCase on both sides).</summary>
    public Trap CaseSensitivePaths(bool on) { caseSensitivePaths = on; return this; }
    internal double? tarpitDelayMs, tarpitMaxConcurrent;

    /// <summary>Reads the hit request's identity (your session cookie from <see cref="Info.Headers"/>, or the HttpContext
    /// from <see cref="Info.FrameworkRequest"/>: the middleware sets it). Must be fast and synchronous; a throw = no
    /// identity (OnError told).</summary>
    public Trap Identify(Func<Info, Id> f) { identify = f; return this; }

    /// <summary>Ends that identity's session (decoy route and honey read: only on a same-origin script request).</summary>
    public Trap OnEvict(Func<Id, Context, CancellationToken, Task> h) { onEvict = h; evictSync = false; return this; }

    /// <summary><see cref="OnEvict(Func{Id, Context, CancellationToken, Task})"/>, synchronous. A synchronous hook cannot see
    /// the token, so it cannot be cancelled: each runs on its own dedicated thread (never the shared ThreadPool), and at
    /// most 32 synchronous hooks run at once per guard, 8 of them kept for rotate (sync evict + isolate together at most
    /// 24, so stalled ones never block a rotate); past that a call is counted failed (OnError told).</summary>
    public Trap OnEvict(Action<Id, Context> h) { onEvict = h == null ? null : (id, c, _) => { h(id, c); return Task.CompletedTask; }; evictSync = h != null; return this; }

    /// <summary>Rotates the key you mapped in <see cref="Keys"/> for the canary presented (once per key reference per process).</summary>
    public Trap OnRotate(Func<string, Context, CancellationToken, Task> h) { onRotate = h; rotateSync = false; return this; }

    /// <summary><see cref="OnRotate(Func{string, Context, CancellationToken, Task})"/>, synchronous (cannot be cancelled; its own
    /// thread, at most 32 synchronous hooks at once, 8 of them only for rotate: see OnEvict).</summary>
    public Trap OnRotate(Action<string, Context> h) { onRotate = h == null ? null : (k, c, _) => { h(k, c); return Task.CompletedTask; }; rotateSync = h != null; return this; }

    /// <summary>Fences off the component you mapped in <see cref="Components"/> (a route decoy also needs IsolateOnRoute).</summary>
    public Trap OnIsolate(Func<string, Context, CancellationToken, Task> h) { onIsolate = h; isolateSync = false; return this; }

    /// <summary><see cref="OnIsolate(Func{string, Context, CancellationToken, Task})"/>, synchronous (cannot be cancelled; its own
    /// thread, at most 32 synchronous hooks at once, sync evict + isolate together at most 24: see OnEvict).</summary>
    public Trap OnIsolate(Action<string, Context> h) { onIsolate = h == null ? null : (k, c, _) => { h(k, c); return Task.CompletedTask; }; isolateSync = h != null; return this; }

    /// <summary>canary decoy id -> your own key reference (at most 1,000; values 1..256 characters).</summary>
    public Trap Keys(IDictionary<string, string> m) { foreach (var e in m) keys[e.Key] = e.Value; return this; }

    /// <summary>decoy id -> your component (at most 1,000; values 1..256 characters).</summary>
    public Trap Components(IDictionary<string, string> m) { foreach (var e in m) components[e.Key] = e.Value; return this; }

    /// <summary>route decoy ids that may isolate (needs Identify; a same-origin script request with an identity).</summary>
    public Trap IsolateOnRoute(IEnumerable<string> ids) { isolateOnRoute.AddRange(ids); return this; }

    /// <summary>each (hook, key) at most once per this many seconds (default 300, 10..86400).</summary>
    public Trap DedupeSeconds(double s) { dedupeSeconds = s; return this; }

    /// <summary>each hook at most this many calls a minute (default 30, 1..1000).</summary>
    public Trap MaxPerMinute(double n) { maxPerMinute = n; return this; }

    /// <summary>a hook's token is cancelled after this many ms and the call counted failed (default 30000, 100..600000).</summary>
    public Trap HookTimeoutMs(double ms) { hookTimeoutMs = ms; return this; }

    /// <summary>The TARPIT with its defaults: a decoy route's 404 and an already-blocked source's 403 wait DelayMs (default
    /// 5000, 0..30000) first, at most MaxConcurrent at once (default 32, 1..1024) and at most ONE per source (an IPv6
    /// address by its /64, IPv4-mapped IPv6 as IPv4). The wait is async and ends when the client hangs up
    /// (RequestAborted). No free slot = no wait (fail open).</summary>
    public Trap Tarpit() { tarpit = true; return this; }

    /// <summary>The TARPIT with your delay (ms) and max concurrent waits.</summary>
    public Trap Tarpit(double delayMs, double maxConcurrent) { tarpit = true; tarpitDelayMs = delayMs; tarpitMaxConcurrent = maxConcurrent; return this; }

    internal bool Wants => identify != null || onEvict != null || onRotate != null || onIsolate != null || tarpit;
}
