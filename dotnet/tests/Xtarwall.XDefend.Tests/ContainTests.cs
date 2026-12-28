#nullable disable
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>W11A item 8 (REVIEW-XD-PR85): ContainTests change the process-wide statics Contain.LiveMax / Contain.Start, so
/// the class runs alone (xUnit runs other classes in parallel; any class that triggers contain could flake).</summary>
[CollectionDefinition("ContainStatics", DisableParallelization = true)]
public sealed class ContainStaticsCollection { }

/// <summary>CONTAIN hooks + tarpit (issue #24 part 3), mirroring python/tests/test_contain.py.</summary>
[Collection("ContainStatics")]
public sealed class ContainTests : IDisposable
{
    const string CANARY = "sk_live_canary_value_1";
    readonly ConcurrentQueue<string> calls = new ConcurrentQueue<string>();
    readonly ConcurrentQueue<Exception> errors = new ConcurrentQueue<Exception>();
    double clock = 1_000_000;

    public void Dispose()
    {
        Contain.LiveMax = 256;
        Contain.SyncMax = 32;
        Contain.SyncRotateReserve = 8;
        Contain.Start = Contain.DefaultStart;
    }

    static DecoyGuard Decoys() => DecoyGuard.Builder().Route("r1", "/admin-old").Canary("c1", DecoyGuard.CanarySha256(CANARY)).Record("h1", "row-77").Build();

    Trap FullTrap() => new Trap()
        .Identify(i =>
        {
            i.Headers.TryGetValue("cookie", out string c);
            return c != null && c.StartsWith("sid=", StringComparison.Ordinal) ? new Trap.Id(null, c.Substring(4)) : new Trap.Id("u-api", null);
        })
        .OnEvict((Trap.Id id, Trap.Context ctx) => calls.Enqueue("evict:" + (id.SessionId ?? id.UserId) + ":" + ctx.Reason + ":" + ctx.Path))
        .OnRotate((string r, Trap.Context ctx) => calls.Enqueue("rotate:" + r))
        .OnIsolate((string comp, Trap.Context ctx) => calls.Enqueue("isolate:" + comp))
        .Keys(new Dictionary<string, string> { ["c1"] = "stripe-live" })
        .Components(new Dictionary<string, string> { ["c1"] = "billing", ["r1"] = "admin" })
        .IsolateOnRoute(new[] { "r1" });

    XDefend Guard(Trap t) => XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Contain(true).Trap(t).Now(() => clock).OnError(e => errors.Enqueue(e)));

    static Info SameOrigin(string target, string ip = "203.0.113.5", string cookie = "sid=S1") =>
        Info.Of("GET", target).Ip(ip).Header("host", "app.example").Header("sec-fetch-site", "same-origin")
            .Header("sec-fetch-mode", "cors").Header("sec-fetch-dest", "empty").Header("cookie", cookie);

    static Info CanaryReq(string ip = "198.51.100.9") => Info.Of("GET", "/v1/charges").Ip(ip).Header("authorization", "Bearer " + CANARY);

    static void Drain(XDefend g) => Assert.True(g.DrainContain(5000));

    List<string> Calls => calls.ToList();

    bool Err(string part) => errors.Any(e => e.Message.Contains(part));

    [Fact]
    public void OffByDefaultAndNeedsAllThreeSwitches()
    {
        var obs = XDefend.Create(new Options().Decoys(Decoys()).Contain(true).Trap(FullTrap()).OnError(e => errors.Enqueue(e)));
        Assert.False((bool)obs.ContainStats()["on"]);
        Assert.True(Err("configured but off"));
        var noContain = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Trap(FullTrap()).OnError(e => errors.Enqueue(e)));
        noContain.Decide(CanaryReq());
        Assert.False(noContain.Decide(SameOrigin("/admin-old", "203.0.113.9")).Tarpit);
        Thread.Sleep(50);
        Assert.Empty(calls);
    }

    [Fact]
    public void DecoyRouteSameOriginScriptIsolatesAndEvictsWithAPathWithoutQuery()
    {
        var g = Guard(FullTrap());
        Assert.Equal(404, g.Decide(SameOrigin("/admin-old?token=secret")).Respond.Status);
        Drain(g);
        Assert.Contains("isolate:admin", Calls);
        Assert.Contains("evict:S1:decoy_route:/admin-old", Calls);
    }

    [Fact]
    public void CrossSiteRouteAndAnonymousCurlNeverEvictOrIsolate()
    {
        var g = Guard(FullTrap());
        g.Decide(Info.Of("GET", "/admin-old").Ip("203.0.113.6").Header("host", "app.example").Header("sec-fetch-site", "cross-site")
            .Header("sec-fetch-mode", "navigate").Header("sec-fetch-dest", "document").Header("cookie", "sid=VICTIM"));
        g.Decide(Info.Of("GET", "/admin-old").Ip("203.0.113.7"));
        Drain(g);
        Assert.Empty(calls);
    }

    [Fact]
    public void CanaryRotatesOnceThenAServerClientIsEvictedAndIsolated()
    {
        var g = Guard(FullTrap());
        Assert.Equal(401, g.Decide(CanaryReq()).Respond.Status);
        Drain(g);
        Assert.Contains("rotate:stripe-live", Calls);
        Assert.Contains("isolate:billing", Calls);
        Assert.Contains("evict:u-api:canary_key:/v1/charges", Calls);
        clock += 400_000;
        while (calls.TryDequeue(out _)) { }
        g.Decide(CanaryReq("198.51.100.10"));
        Drain(g);
        Assert.DoesNotContain("rotate:stripe-live", Calls);
    }

    [Fact]
    public void CrossSiteCanaryOrAmbientCredentialsRotateButNeverEvict()
    {
        var g = Guard(FullTrap());
        g.Decide(CanaryReq().Header("sec-fetch-site", "cross-site").Header("sec-fetch-mode", "no-cors").Header("cookie", "sid=VICTIM"));
        Drain(g);
        Assert.Equal(new[] { "rotate:stripe-live" }, Calls);
        while (calls.TryDequeue(out _)) { }
        string basic = Convert.ToBase64String(Encoding.UTF8.GetBytes(CANARY + ":x"));
        var g2 = Guard(FullTrap());
        g2.Decide(Info.Of("GET", "/v1").Ip("198.51.100.20").Header("authorization", "Basic " + basic));
        g2.Decide(CanaryReq("198.51.100.21").Header("cookie", "sid=VICTIM2"));
        g2.Decide(CanaryReq("198.51.100.22").Header("host", "app.example").Header("referer", "https://evil.example/x"));
        Drain(g2);
        Assert.Equal(new[] { "rotate:stripe-live" }, Calls);
    }

    [Fact]
    public void IdentifyThrowingStillStartsTheReservedRotateAndIsReported()
    {
        var g = Guard(FullTrap().Identify(i => throw new InvalidOperationException("boom")));
        g.Decide(CanaryReq());
        Drain(g);
        Assert.Contains("rotate:stripe-live", Calls);
        Assert.DoesNotContain(Calls, c => c.StartsWith("evict:", StringComparison.Ordinal));
        Assert.True(Err("boom"));
        Assert.Equal(0, ((IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"])["failed"]);
    }

    [Fact]
    public void AFailedRotateIsRetriedAndTwoConcurrentHitsRunOneRotate()
    {
        int n = 0;
        var gate = new ManualResetEventSlim();
        var g = Guard(FullTrap().OnRotate((string r, Trap.Context ctx) =>
        {
            if (Interlocked.Increment(ref n) == 1) throw new InvalidOperationException("rotate down");
            gate.Wait(2000);
        }));
        g.Decide(CanaryReq());
        Drain(g);
        clock += 400_000;
        g.Decide(CanaryReq("198.51.100.30"));
        clock += 400_000;
        g.Decide(CanaryReq("198.51.100.31"));
        gate.Set();
        Drain(g);
        Assert.Equal(2, n);
    }

    [Fact]
    public void DedupePerIdentityAndPerMinuteCap()
    {
        var g = Guard(FullTrap().MaxPerMinute(1));
        g.Decide(SameOrigin("/admin-old", "203.0.113.40"));
        g.Decide(SameOrigin("/admin-old", "203.0.113.41"));
        g.Decide(SameOrigin("/admin-old", "203.0.113.42", "sid=S2"));
        Drain(g);
        Assert.Single(Calls, c => c.StartsWith("evict:", StringComparison.Ordinal));
        Assert.True((int)((IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"])["dropped"] >= 1);
        Assert.True(Err("cap (1 a minute)"));
    }

    [Fact]
    public void IdentitiesReachEvictWholeOverlongIsRefusedAndTheKeyMatchesPython()
    {
        Assert.Equal("7e3c41a3242b3af983b0c50c2e7ee07babc4cd5dc38622e2a158895907391417", Contain.IdentityKey(null, "u1"));
        Assert.Equal("47081fb2cc33ee39d2e078a239ad730c78a0c4af2135ac3d2a27a0a35b05a406", Contain.IdentityKey("s1", "u1"));
        Assert.Equal("ed72660a7af0a348eec46822faf690352de08a81b80de271b0588f68749de220", Contain.IdentityKey("sé", "ü"));
        string longSid = new string('a', 4000), got = null;
        var g = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx) => got = id.SessionId));
        g.Decide(SameOrigin("/admin-old", cookie: "sid=" + longSid));
        Drain(g);
        Assert.Equal(longSid, got);
        got = null;
        g.Decide(SameOrigin("/admin-old", "203.0.113.50", "sid=" + new string('é', 2049))); // 2049 chars, 4098 UTF-8 bytes
        Drain(g);
        Assert.Null(got);
        Assert.True(Err("over 4096 bytes"));
    }

    [Fact]
    public void AStalledHookNeverHoldsBackAnotherKindAndTheCapIsPerKind()
    {
        Contain.LiveMax = 1;
        var stall = new ManualResetEventSlim();
        var g = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx) => stall.Wait(3000)));
        g.Decide(SameOrigin("/admin-old"));
        g.Decide(SameOrigin("/admin-old", "203.0.113.60", "sid=S9"));
        g.Decide(CanaryReq());
        var end = DateTime.UtcNow.AddSeconds(2);
        while (!Calls.Contains("rotate:stripe-live") && DateTime.UtcNow < end) Thread.Sleep(10);
        Assert.Contains("rotate:stripe-live", Calls);
        Assert.True(Err("contain evict hooks still running"));
        stall.Set();
        Drain(g);
    }

    /// <summary>W11A-2 (AUTO-SEC-W11A item 1): hooks that never return must not stop containment for good; a late end
    /// never frees a slot twice</summary>
    [Fact]
    public void StalledHooksFreeTheirRunningSlotsAfter600s()
    {
        Contain.LiveMax = 1;
        var stall = new ManualResetEventSlim();
        var ran = new ConcurrentQueue<string>();
        var g = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx) => { ran.Enqueue(id.SessionId); stall.Wait(5000); }));
        g.Decide(SameOrigin("/admin-old", "203.0.113.70", "sid=A1"));
        g.Decide(SameOrigin("/admin-old", "203.0.113.71", "sid=A2")); // the one slot is held: refused
        Assert.True(Err("contain evict hooks still running"));
        clock += 600_001;
        g.Decide(SameOrigin("/admin-old", "203.0.113.72", "sid=A3"));
        var end = DateTime.UtcNow.AddSeconds(2);
        while (ran.Count < 2 && DateTime.UtcNow < end) Thread.Sleep(10);
        Assert.Equal(new[] { "A1", "A3" }, ran.ToArray());
        Assert.True(Err("contain evict hook call(s) have not returned after 600 s; their running slots are freed")); // W11A-3 (c): once, with the count
        stall.Set();
        Drain(g);
        stall.Reset();
        g.Decide(SameOrigin("/admin-old", "203.0.113.73", "sid=A4"));
        g.Decide(SameOrigin("/admin-old", "203.0.113.74", "sid=A5"));
        Thread.Sleep(200);
        Assert.Equal(new[] { "A1", "A3", "A4" }, ran.ToArray()); // the late end freed nothing twice: one slot, one call
        stall.Set();
        Drain(g);
    }

    /// <summary>W11A-2: the same for the synchronous-hook thread cap (stalled sync evicts must not hold it for good)</summary>
    [Fact]
    public void StalledSyncHooksFreeTheSyncCapAfter600s()
    {
        Contain.SyncMax = 1;
        Contain.SyncRotateReserve = 0;
        var stall = new ManualResetEventSlim();
        var ran = new ConcurrentQueue<string>();
        // evict only (no isolate hook, no components, no isolateOnRoute): with SyncMax = 1 a route isolate would race the
        // evict for the one sync slot (W11A-3 (a))
        var g = Guard(new Trap()
            .Identify(i => { i.Headers.TryGetValue("cookie", out string c); return new Trap.Id(null, c != null && c.StartsWith("sid=", StringComparison.Ordinal) ? c.Substring(4) : null); })
            .OnEvict((Trap.Id id, Trap.Context ctx) => { ran.Enqueue(id.SessionId); stall.Wait(5000); }));
        g.Decide(SameOrigin("/admin-old", "203.0.113.80", "sid=B1"));
        g.Decide(SameOrigin("/admin-old", "203.0.113.81", "sid=B2"));
        Assert.True(Err("synchronous contain hooks still running"));
        clock += 600_001;
        g.Decide(SameOrigin("/admin-old", "203.0.113.82", "sid=B3"));
        var end = DateTime.UtcNow.AddSeconds(2);
        while (ran.Count < 2 && DateTime.UtcNow < end) Thread.Sleep(10);
        Assert.Equal(new[] { "B1", "B3" }, ran.ToArray());
        stall.Set();
        Drain(g);
    }

    /// <summary>W11A-3 (b) (AUTO-SEC-W11A item 10): a reclaimed slot's call is still unfinished; at AliveFactor x LiveMax
    /// a hook is not started (reported) while the block for a NEW source still applies; late ends never decrement twice</summary>
    [Fact]
    public void AliveCeilingRefusesTheHookNotTheBlock()
    {
        Contain.LiveMax = 1;
        var stall = new ManualResetEventSlim();
        var ran = new ConcurrentQueue<string>();
        var g = Guard(new Trap()
            .Identify(i => { i.Headers.TryGetValue("cookie", out string c); return new Trap.Id(null, c != null && c.StartsWith("sid=", StringComparison.Ordinal) ? c.Substring(4) : null); })
            .OnEvict((Trap.Id id, Trap.Context ctx) => { ran.Enqueue(id.SessionId); stall.Wait(10000); })
            .HookTimeoutMs(300_000));
        for (int r = 0; r < 4; r++)
        {
            g.Decide(SameOrigin("/admin-old", "203.0.113." + (100 + r), "sid=C" + r));
            clock += 600_001;
        }
        var end = DateTime.UtcNow.AddSeconds(3);
        while (ran.Count < 4 && DateTime.UtcNow < end) Thread.Sleep(10);
        Assert.Equal(4, ran.Count);
        g.Decide(SameOrigin("/admin-old", "203.0.113.120", "sid=OVER"));
        Thread.Sleep(100);
        Assert.DoesNotContain("OVER", ran);
        Assert.Equal(1, errors.Count(e => e.Message.Contains("4 contain evict hook calls still alive (stalled ones included); evict hook not started")));
        Assert.Equal(403, g.Decide(Info.Of("GET", "/").Ip("203.0.113.120")).Respond.Status);
        stall.Set();
        Drain(g);
        lock (g.contain) { } // happens-before for the read below (the continuation writes under the hooks' own gate)
        Assert.Equal(0, g.contain.alive["evict"]); // late ends decremented once each
        Assert.Equal(new[] { "C0", "C1", "C2", "C3" }, ran.OrderBy(x => x).ToArray());
    }

    /// <summary>W11A-5 (a) (AUTO-SEC-W11A item 14): stalled sync evicts reclaimed every 600 s fill only their own share of the
    /// sync alive ceiling (AliveFactor x (SyncMax - SyncRotateReserve)); a sync rotate still runs, the block still applies</summary>
    [Fact]
    public void StalledSyncEvictsAcrossReclaimRoundsNeverTakeTheAliveRoomKeptForRotate()
    {
        Contain.SyncMax = 4;
        Contain.SyncRotateReserve = 1; // other share: 3 running, 4 x 3 = 12 alive; the overall sync bound stays 4 x 4 = 16
        var stall = new ManualResetEventSlim();
        var rotated = new ManualResetEventSlim();
        int evicts = 0;
        var g = Guard(new Trap().MaxPerMinute(1000).HookTimeoutMs(600_000)
            .Identify(i => { i.Headers.TryGetValue("cookie", out string c); return new Trap.Id(null, c != null && c.StartsWith("sid=", StringComparison.Ordinal) ? c.Substring(4) : null); })
            .OnEvict((Trap.Id id, Trap.Context ctx) => { Interlocked.Increment(ref evicts); stall.Wait(10000); })
            .OnRotate((string r, Trap.Context ctx) => rotated.Set())
            .Keys(new Dictionary<string, string> { ["c1"] = "stripe-live" }));
        try
        {
            int n = 0;
            for (int round = 0; round < 7; round++)
            {
                for (int i = 0; i < 4; i++, n++) g.Decide(SameOrigin("/admin-old", "203.0.113." + (10 + n), "sid=R" + n));
                var end = DateTime.UtcNow.AddSeconds(3);
                int want = Math.Min(12, 3 * (round + 1));
                while (Volatile.Read(ref evicts) < want && DateTime.UtcNow < end) Thread.Sleep(10);
                clock += 600_001;
            }
            Thread.Sleep(50);
            Assert.Equal(12, Volatile.Read(ref evicts));
            Assert.True(Err("12 synchronous evict / isolate hook threads still alive"));
            var hs = (IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"];
            Assert.True((bool)hs["saturated"]);
            Assert.Equal(12, ((IReadOnlyDictionary<string, object>)hs["alive"])["evict"]);
            Assert.Equal(401, g.Decide(CanaryReq()).Respond.Status); // the canary is refused (401, as every canary test), and its SYNC rotate still runs
            Assert.True(rotated.Wait(2000), "the sync rotate ran while 12 stalled evicts filled their alive share");
        }
        finally
        {
            stall.Set();
            Drain(g);
        }
        var after = (IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"];
        Assert.False((bool)after["saturated"]);
        Assert.Equal(0, ((IReadOnlyDictionary<string, object>)after["alive"])["evict"]);
    }

    /// <summary>W11A-5 (c) (decision 11+12 (a)): stats show per-kind alive and saturated at the alive ceiling; returns clear it</summary>
    [Fact]
    public void StatsShowAliveAndSaturatedAtTheCeilingAndReturnsClearIt()
    {
        Contain.LiveMax = 1;
        var stall = new ManualResetEventSlim();
        int ran = 0;
        var g = Guard(new Trap().HookTimeoutMs(300_000)
            .Identify(i => { i.Headers.TryGetValue("cookie", out string c); return new Trap.Id(null, c != null && c.StartsWith("sid=", StringComparison.Ordinal) ? c.Substring(4) : null); })
            .OnEvict((Trap.Id id, Trap.Context ctx, CancellationToken ct) => { Interlocked.Increment(ref ran); return Task.Run(() => stall.Wait(10000)); }));
        IReadOnlyDictionary<string, object> H() => (IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"];
        Assert.False((bool)H()["saturated"]);
        for (int r = 0; r < 4; r++)
        {
            g.Decide(SameOrigin("/admin-old", "203.0.113." + (130 + r), "sid=D" + r));
            clock += 600_001;
        }
        var end = DateTime.UtcNow.AddSeconds(3);
        while (Volatile.Read(ref ran) < 4 && DateTime.UtcNow < end) Thread.Sleep(10);
        Assert.Equal(4, ((IReadOnlyDictionary<string, object>)H()["alive"])["evict"]);
        Assert.Equal(0, ((IReadOnlyDictionary<string, object>)H()["alive"])["rotate"]);
        Assert.True((bool)H()["saturated"]);
        stall.Set();
        Drain(g);
        Assert.Equal(0, ((IReadOnlyDictionary<string, object>)H()["alive"])["evict"]);
        Assert.False((bool)H()["saturated"]);
    }

    /// <summary>W11A-3 (d): without an injected Now, slot age reads a Stopwatch (monotonic), never the wall clock</summary>
    [Fact]
    public void SlotAgeIsMonotonicWithoutAnInjectedClock()
    {
        var g = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Contain(true).Trap(FullTrap()).OnError(e => errors.Enqueue(e)));
        double got = g.contain.slotNow(), mono = Contain.MonoMs();
        Assert.True(Math.Abs(got - mono) < 5_000, "slot clock " + got + " vs Stopwatch ms " + mono);
    }

    [Fact]
    public void ASyncHookRunsOnItsOwnThreadNeverThePool()
    {
        var onPool = new ConcurrentQueue<bool>();
        var g = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx) => onPool.Enqueue(Thread.CurrentThread.IsThreadPoolThread)));
        g.Decide(SameOrigin("/admin-old"));
        Drain(g);
        Assert.Equal(new[] { false }, onPool.ToArray());
        var asyncOnPool = new ConcurrentQueue<bool>();
        var g2 = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx, CancellationToken ct) =>
        {
            asyncOnPool.Enqueue(Thread.CurrentThread.IsThreadPoolThread);
            return Task.CompletedTask;
        }));
        g2.Decide(SameOrigin("/admin-old", "203.0.113.6", "sid=S2"));
        Drain(g2);
        Assert.Equal(new[] { true }, asyncOnPool.ToArray());
    }

    [Fact]
    public void SyncHooksAreCappedAcrossAllKindsAndAnOverflowFailsFreesDedupeAndRetries()
    {
        Contain.SyncMax = 2;
        Contain.SyncRotateReserve = 0; // the total cap alone (the rotate reserve has its own test)
        var stall = new ManualResetEventSlim();
        int evicts = 0;
        var g = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx) => { Interlocked.Increment(ref evicts); stall.Wait(3000); })
            .OnIsolate((string comp, Trap.Context ctx) => stall.Wait(3000)));
        g.Decide(SameOrigin("/admin-old")); // isolate:admin + evict:S1 = 2 sync hooks running
        g.Decide(SameOrigin("/admin-old", "203.0.113.61", "sid=S7")); // evict:S7 is the third
        Assert.True(Err("2 synchronous contain hooks still running"));
        Assert.Equal(1, ((IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"])["failed"]);
        var asyncRan = new ManualResetEventSlim();
        var g2 = Guard(FullTrap().OnEvict((Trap.Id id, Trap.Context ctx) => stall.Wait(3000))
            .OnIsolate((string comp, Trap.Context ctx, CancellationToken ct) => Task.CompletedTask)
            .OnRotate((string r, Trap.Context ctx, CancellationToken ct) => { asyncRan.Set(); return Task.CompletedTask; }));
        g2.Decide(SameOrigin("/admin-old", "203.0.113.62", "sid=S8"));
        g2.Decide(SameOrigin("/admin-old", "203.0.113.63", "sid=S9")); // 2 sync evicts hold the cap
        g2.Decide(CanaryReq()); // its sync evict is refused; the async rotate still runs
        Assert.True(asyncRan.Wait(2000));
        stall.Set();
        Drain(g);
        Drain(g2);
        g.Decide(SameOrigin("/admin-old", "203.0.113.65", "sid=S7")); // the refused call's dedupe entry was freed
        Drain(g);
        Assert.Equal(2, evicts); // S1, then S7 on the retry
    }

    [Fact]
    public void StalledSyncEvictsAndIsolatesNeverTakeTheSlotsKeptForASyncRotate()
    {
        // REVIEW-AUTO-XD027 item 1: the default caps (32 sync hooks, 8 of them kept for rotate)
        var stall = new ManualResetEventSlim();
        var rotated = new ManualResetEventSlim();
        int evicts = 0, isolates = 0;
        var g = Guard(FullTrap().MaxPerMinute(1000)
            .OnEvict((Trap.Id id, Trap.Context ctx) => { Interlocked.Increment(ref evicts); stall.Wait(5000); })
            .OnIsolate((string comp, Trap.Context ctx) => { Interlocked.Increment(ref isolates); stall.Wait(5000); })
            .OnRotate((string r, Trap.Context ctx) => rotated.Set()));
        try
        {
            for (int i = 0; i < 40; i++) g.Decide(SameOrigin("/admin-old", "203.0.113." + (100 + i), "sid=F" + i)); // isolate:admin once + 40 evicts
            var end = DateTime.UtcNow.AddSeconds(3);
            while (Volatile.Read(ref evicts) + Volatile.Read(ref isolates) < 24 && DateTime.UtcNow < end) Thread.Sleep(10);
            Assert.Equal(24, Volatile.Read(ref evicts) + Volatile.Read(ref isolates)); // evict + isolate together: 32 - 8
            Assert.True(Err("24 synchronous evict / isolate hooks still running"));
            g.Decide(CanaryReq()); // a SYNC rotate: still runs (its sync evict and isolate are refused)
            Assert.True(rotated.Wait(2000), "the sync rotate ran while 24 stalled evict / isolate hooks held their cap");
            Thread.Sleep(50);
            Assert.Equal(24, Volatile.Read(ref evicts) + Volatile.Read(ref isolates));
        }
        finally
        {
            stall.Set();
            Drain(g);
        }
    }

    [Fact]
    public void AHungRotateFreesItsKeyAfterTheTtlAndItsLateEndKeepsTheNewMark()
    {
        int n = 0;
        var first = new ManualResetEventSlim();
        var second = new ManualResetEventSlim();
        var g = Guard(FullTrap().HookTimeoutMs(100).OnRotate((string r, Trap.Context ctx) =>
        {
            if (Interlocked.Increment(ref n) == 1) first.Wait(5000); // hung: ignores everything, then fails
            else second.Wait(5000);
            throw new InvalidOperationException("rotate down");
        }));
        g.Decide(CanaryReq());
        clock += 400_000;
        g.Decide(CanaryReq("198.51.100.40")); // in flight, under the 600 s TTL: no second rotate
        Thread.Sleep(50);
        Assert.Equal(1, Volatile.Read(ref n));
        clock += 201_000;
        g.Decide(CanaryReq("198.51.100.41")); // past the TTL: a new canary rotates again
        var end = DateTime.UtcNow.AddSeconds(2);
        while (Volatile.Read(ref n) < 2 && DateTime.UtcNow < end) Thread.Sleep(10);
        Assert.Equal(2, Volatile.Read(ref n));
        Assert.True(Err("still in flight after 600s"));
        first.Set(); // the hung one ends late: it must not clear the second's mark
        Thread.Sleep(100);
        clock += 1_000;
        g.Decide(CanaryReq("198.51.100.42"));
        Thread.Sleep(50);
        Assert.Equal(2, Volatile.Read(ref n));
        second.Set();
        Drain(g);
    }

    [Fact]
    public void ATaskStartFailureMarksFailedFreesDedupeAndRetries()
    {
        Contain.Start = (f, sync) => throw new OutOfMemoryException("no thread pool");
        var g = Guard(FullTrap());
        g.Decide(CanaryReq());
        Assert.Equal(3, ((IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"])["failed"]);
        Contain.Start = Contain.DefaultStart;
        g.Decide(CanaryReq("198.51.100.70"));
        Drain(g);
        Assert.Contains("rotate:stripe-live", Calls);
    }

    [Fact]
    public async Task ASlowRotateIsCancelledAtTheTimeoutAndALateSuccessKeepsItsOnceOnlyMark()
    {
        int n = 0;
        CancellationToken seen = default;
        var g = Guard(FullTrap().HookTimeoutMs(100).OnRotate(async (string r, Trap.Context ctx, CancellationToken ct) =>
        {
            Interlocked.Increment(ref n);
            seen = ct;
            await Task.Delay(2000).ConfigureAwait(false); // ignores the token, then succeeds
        }));
        g.Decide(CanaryReq());
        var until = DateTime.UtcNow.AddMilliseconds(1800); // a busy CI thread pool can fire the 100 ms timer late
        while (!(seen.IsCancellationRequested && Err("still running after 100ms")) && DateTime.UtcNow < until) await Task.Delay(20);
        Assert.True(seen.IsCancellationRequested, "the hook's token is cancelled at the timeout");
        Assert.True(Err("still running after 100ms"));
        clock += 400_000;
        g.Decide(CanaryReq("198.51.100.80"));
        Drain(g);
        clock += 400_000;
        g.Decide(CanaryReq("198.51.100.81"));
        Drain(g);
        Assert.Equal(1, n);
    }

    [Fact]
    public void HoneyReadIsolatesAndEvictsAndANonRecordIsNull()
    {
        var g = Guard(FullTrap().Components(new Dictionary<string, string> { ["h1"] = "rows" }));
        Assert.Null(g.HoneyRead("row-1", SameOrigin("/")));
        Assert.Equal("h1", g.HoneyRead("row-77", SameOrigin("/rows/77?x=1")));
        Drain(g);
        Assert.Contains("isolate:rows", Calls);
        Assert.Contains("evict:S1:honey_record:/rows/77", Calls);
        Assert.True(g.IsBlocked("203.0.113.5"));
    }

    [Fact]
    public void IdentifyGetsTheFrameworkRequest()
    {
        object native = new object(), got = null;
        var g = Guard(FullTrap().Identify(i => { got = i.FrameworkRequest; return new Trap.Id("u", null); }));
        g.Decide(SameOrigin("/admin-old").WithRequest(native));
        Drain(g);
        Assert.Same(native, got);
    }

    [Fact]
    public void TarpitFlagsOnlyTheRouteAndTheBlockedSource()
    {
        var g = Guard(FullTrap().Tarpit(10, 4));
        Assert.True(g.Decide(Info.Of("GET", "/admin-old").Ip("203.0.113.90")).Tarpit);
        Assert.True(g.Decide(Info.Of("GET", "/").Ip("203.0.113.90")).Tarpit);
        Assert.False(g.Decide(CanaryReq("203.0.113.91")).Tarpit);
        Assert.False(g.Decide(Info.Of("GET", "/").Ip("203.0.113.92")).Tarpit);
    }

    [Fact]
    public async Task MiddlewareReleasesTheInspectionBeforeTheTarpitWait()
    {
        // XDefend 0.1.10 list item 9 (MEDIUM): the middleware held the inspection (body spool, head / replay views) for
        // the whole tarpit wait; it must release it first and only then wait and write (as the JVM and Rust ports do)
        var g = Guard(FullTrap().Tarpit(800, 4));
        byte[] body = Encoding.ASCII.GetBytes("--b0\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b0--\r\n");
        var q = new XDefend.Request("POST", "/admin-old").Peer("203.0.113.77")
            .Header("host", new[] { "app.example" })
            .Header("content-type", new[] { "multipart/form-data; boundary=b0" })
            .Body(new System.IO.MemoryStream(body), body.Length);
        var ins = await g.InspectAsync(q);
        Assert.NotNull(ins.spool);
        Response resp = g.Answer(ins, out _);
        Assert.NotNull(resp);
        Assert.True(ins.Tarpit);
        var ctx = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        var sink = new System.IO.MemoryStream();
        ctx.Response.Body = sink;
        var started = System.Diagnostics.Stopwatch.StartNew();
        Task t = Xtarwall.XDefend.AspNetCore.XDefendMiddleware.AnswerAsync(g, ctx, ins, resp);
        await Task.Delay(150);
        Assert.False(t.IsCompleted, "still in the tarpit wait");
        Assert.Null(ins.spool); // the spooled copy (a temporary file past 1 MiB) is gone before the delay ends
        Assert.Equal(0, ins.SpooledSize);
        Assert.Null(ins.Body);
        Assert.Null(ins.head);
        var tp = (IReadOnlyDictionary<string, object>)g.ContainStats()["tarpit"];
        Assert.Equal(1, tp["active"]); // the wait itself is still running
        await t;
        Assert.True(started.ElapsedMilliseconds >= 600, "the answer still waited: " + started.ElapsedMilliseconds);
        Assert.Equal(resp.Status, ctx.Response.StatusCode);
        Assert.True(sink.Length > 0);
        ins.Dispose(); // the middleware's finally: a second release is harmless
    }

    [Fact]
    public async Task OneWaitPerSourceKeyAndAbortFreesTheSlot()
    {
        var g = Guard(FullTrap().Tarpit(2000, 8));
        using var cts = new CancellationTokenSource();
        Task<bool> first = g.TarpitAsync("2001:db8:1:2::1", cts.Token);
        Assert.False(await g.TarpitAsync("2001:db8:1:2::99"), "same /64: one wait");
        cts.Cancel(); // the client hung up
        Assert.True(await first);
        using var cts2 = new CancellationTokenSource();
        Task<bool> again = g.TarpitAsync("2001:db8:1:2::5", cts2.Token);
        Assert.False(again.IsCompleted, "the /64 is free again");
        cts2.Cancel();
        await again;
        var tp = (IReadOnlyDictionary<string, object>)g.ContainStats()["tarpit"];
        Assert.Equal(0, tp["active"]);
    }

    [Fact]
    public async Task NoFreeSlotMeansNoWait()
    {
        var g = Guard(FullTrap().Tarpit(2000, 1));
        using var cts = new CancellationTokenSource();
        Task<bool> first = g.TarpitAsync("192.0.2.10", cts.Token);
        Assert.False(await g.TarpitAsync("192.0.2.11"));
        cts.Cancel();
        await first;
        Assert.False(await Guard(FullTrap().Tarpit(0, 1)).TarpitAsync("192.0.2.12"));
        Assert.False(await XDefend.Create(new Options()).TarpitAsync("192.0.2.13"));
    }

    [Fact]
    public void W11AAnEvictStillRunningIsNotStartedAgainAndAStaleHoldRearms()
    {
        int n = 0;
        var release = new ManualResetEventSlim();
        var g = Guard(FullTrap().IsolateOnRoute(new string[0]).OnEvict((Trap.Id id, Trap.Context ctx) =>
        {
            Interlocked.Increment(ref n);
            release.Wait(5000);
        }));
        g.Decide(SameOrigin("/admin-old"));
        var until = DateTime.UtcNow.AddSeconds(2);
        while (Volatile.Read(ref n) < 1 && DateTime.UtcNow < until) Thread.Sleep(5);
        clock += 400_000; // past DedupeSeconds (300), under the 600 s hold
        g.Decide(SameOrigin("/admin-old", "203.0.113.6"));
        Thread.Sleep(50);
        Assert.Equal(1, Volatile.Read(ref n));
        Assert.Equal(0, ((IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"])["rearmed"]);
        clock += 201_000;
        g.Decide(SameOrigin("/admin-old", "203.0.113.7"));
        until = DateTime.UtcNow.AddSeconds(2);
        while (Volatile.Read(ref n) < 2 && DateTime.UtcNow < until) Thread.Sleep(5);
        Assert.Equal(2, Volatile.Read(ref n));
        Assert.Equal(1, ((IReadOnlyDictionary<string, object>)g.ContainStats()["hooks"])["rearmed"]);
        Assert.Contains(errors, e => e.Message.Contains("contain evict") && e.Message.Contains("still in flight after 600s"));
        release.Set();
        Drain(g);
    }
}
