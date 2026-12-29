#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// The identity deny-list (opt-in, default OFF): blocks / records a request whose opaque token is denied, fails OPEN on a
/// throw, a timeout or a start failure, never skips the check when the worker pool is full, releases each worker slot
/// exactly once, reads every value of a repeated header, keeps the scan cap of the JS oracle, stays local, and never
/// leaks the HMAC secret.
/// </summary>
public class IdentityTests
{
    const string SECRET = "s3cr3t-key-never-shown";
    static readonly string BAD = Identity.HashIdentity(SECRET, "mallory@example.com");

    static (XDefend g, List<Event> evs, List<Exception> errs) Guard(Func<Options, Options> f) => FeedsTests.Guard(f);

    static Info Req(string target = "/account") => FeedsTests.Req("POST", target).Ip("203.0.113.7").Header("User-Agent", "ua/x");

    static void WaitFor(Func<bool> cond)
    {
        var sw = Stopwatch.StartNew();
        while (!cond() && sw.ElapsedMilliseconds < 5000) Thread.Sleep(5);
        Assert.True(cond());
    }

    [Fact]
    public void HashIdentity_MatchesNode_AndNeverPutsTheSecretInAnException()
    {
        Assert.Equal("9886476f7e4e106c09fa5d339a94efdd3af6542fcb076e9162aea69549cf771e", Identity.HashIdentity("s3cr3t-key", "alice@example.com"));
        var e1 = Assert.Throws<ArgumentException>(() => Identity.HashIdentity(SECRET, ""));
        var e2 = Assert.Throws<ArgumentException>(() => Identity.HashIdentity("", "v"));
        Assert.DoesNotContain(SECRET, e1.ToString());
        Assert.DoesNotContain("v\"", e2.Message);
    }

    [Fact]
    public void Block_DeniedToken_Is403_WithOneLocalEvent_AndObserveFallsThrough()
    {
        var (g, evs, _) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD }).IdentityOf(i => new[] { Identity.HashIdentity(SECRET, "mallory@example.com") }));
        Decision d = g.Decide(Req());
        Assert.Equal((403, "identity.denied"), (d.Respond.Status, d.Rule));
        var ev = Assert.Single(evs);
        Assert.Equal(("identity_denied", "blocked", "", "", "/account"), (ev.Type, ev.Action, ev.RuleId, ev.Ref, ev.Path));
        Assert.True(g.Decide(Req()).Blocked);

        var (o2, oe, _) = Guard(o => o.Mode(Mode.Observe).IdentityTimeoutMs(5000).DenyList(new[] { BAD }).IdentityOf(i => new[] { BAD }));
        Decision od = o2.Decide(Req("/.env"));
        Assert.False(od.Blocked);
        Assert.Equal(new[] { "identity_denied", "rule_match" }, oe.Select(e => e.Type));
        Assert.Equal("observed", oe[0].Action);
        Assert.Equal(od.Rule, oe[1].RuleId);
    }

    [Fact]
    public void DefaultOff_NoIdentityOfOrNoDenyList_IsZeroChange()
    {
        int calls = 0;
        var noList = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).IdentityOf(i => { calls++; return new[] { BAD }; }));
        var noFn = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).DenyList(new[] { BAD }));
        var empty = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).DenyList(new string[0]).IdentityOf(i => { calls++; return new[] { BAD }; }));
        foreach (var g in new[] { noList, noFn, empty })
        {
            Assert.False(g.identityDeny);
            Assert.False(g.Decide(Req()).Blocked);
        }
        Assert.Equal(0, calls);
        Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().DenyList(new[] { "", null })));
    }

    [Fact]
    public void HeaderValues_ReadsEveryValueOfARepeatedHeader()
    {
        string good = "key-good", bad = "key-bad";
        var deny = new[] { Identity.HashIdentity(SECRET, bad) };
        var (g, evs, _) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(deny)
            .IdentityOf(i => i.HeaderValues("x-api-key").Select(v => Identity.HashIdentity(SECRET, v)).ToArray()));
        var r = new XDefend.Request("GET", "/api").Header("Host", new[] { "h.test" }).Header("X-Api-Key", new[] { good, bad });
        using var ins = g.Inspect(r);
        Assert.Equal(new[] { good, bad }, ins.info.HeaderValues("X-API-KEY"));
        Assert.Equal("key-good, key-bad", ins.info.Headers["x-api-key"]); // the joined form would hide the denied value
        Assert.Equal(403, g.Answer(ins).Status);
        Assert.Equal("identity_denied", Assert.Single(evs).Type);
        // a header set once later replaces every earlier value
        Assert.Equal(new[] { "x" }, Info.Of("GET", "/").HeaderValues("A", new[] { "1", "2" }).Header("a", "x").HeaderValues("a"));
    }

    [Fact]
    public void HeaderValues_EmptyDuplicateDoesNotFailOpen_WithTheReadmeExample()
    {
        // REVIEW-DOTNET-FEEDS MEDIUM: "X-Api-Key: <revoked>" plus an empty "X-Api-Key:" line made the README lambda
        // throw on HashIdentity(""), so the deny-list failed open. The README lambda filters empties first.
        string bad = "key-revoked";
        var deny = new[] { Identity.HashIdentity(SECRET, bad) };
        var (g, evs, errs) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(deny)
            .IdentityOf(i => i.HeaderValues("x-api-key").Where(v => !string.IsNullOrEmpty(v))
                .Select(v => Identity.HashIdentity(SECRET, v)).ToArray()));
        foreach (var vals in new[] { new[] { bad, "" }, new[] { "", bad } })
        {
            var r = new XDefend.Request("GET", "/api").Header("Host", new[] { "h.test" }).Header("X-Api-Key", vals);
            using var ins = g.Inspect(r);
            Assert.Equal(403, g.Answer(ins).Status);
        }
        Assert.Equal(2, evs.Count);
        Assert.Empty(errs);
    }

    [Fact]
    public void ScanCap_1024_IsASilentShortCircuit_NotFailClosed()
    {
        Assert.Equal(1024, XDefend.IDENTITY_SCAN_CAP);
        var deny = new HashSet<string>(StringComparer.Ordinal) { BAD };
        List<string> At(int idx) { var l = Enumerable.Repeat("pad", idx).ToList(); l.Add(BAD); return l; }
        Assert.True(XDefend.identityHit(At(1023), deny));  // the 1024th examined value is caught
        Assert.False(XDefend.identityHit(At(1024), deny)); // past the cap: not examined, and the request is NOT failed closed
        Assert.True(XDefend.identityHit(new string[] { null, "", BAD }, deny));
        Assert.False(XDefend.identityHit(new[] { BAD.Substring(0, 10) }, deny));
        var (g, evs, errs) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD }).IdentityOf(i => At(1024)));
        Assert.False(g.Decide(Req()).Blocked);
        Assert.Empty(evs);
        Assert.Empty(errs);
    }

    [Fact]
    public void Throw_FailsOpen_AndTellsOnError()
    {
        var (g, evs, errs) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD }).IdentityOf(i => throw new InvalidOperationException("idp down")));
        Assert.False(g.Decide(Req()).Blocked);
        Assert.Contains(errs, e => e.Message == "idp down");
        Assert.Empty(evs);
        WaitFor(() => g.identitySlots.CurrentCount == XDefend.IDENTITY_THREAD_SLOTS);
    }

    [Fact]
    public void Timeout_FailsOpen_CancelsTheWork_AndTheSlotComesBackExactlyOnce()
    {
        bool cancelled = false;
        var (g, evs, errs) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(20).DenyList(new[] { BAD })
            .IdentityOf((i, ct) => { cancelled = ct.WaitHandle.WaitOne(10000); return new[] { BAD }; }));
        var sw = Stopwatch.StartNew();
        Assert.False(g.Decide(Req()).Blocked);
        Assert.True(sw.ElapsedMilliseconds < 3000);
        Assert.Contains(errs, e => e is TimeoutException && e.Message.Contains("20ms"));
        Assert.Empty(evs);
        WaitFor(() => Volatile.Read(ref cancelled));
        WaitFor(() => g.identitySlots.CurrentCount == XDefend.IDENTITY_THREAD_SLOTS); // max count 64: a double release would throw

        // a worker that ignores the token keeps its slot only until it returns, then gives it back once. The worker blocks on
        // a gate the test opens only after Decide has returned, so it cannot finish inside the 5 ms window however the runner
        // schedules the threads (a 150 ms sleep did, when the request thread was descheduled past it, and the hit blocked)
        using var gate = new ManualResetEventSlim(false);
        var (g2, _, errs2) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5).DenyList(new[] { BAD })
            .IdentityOf(i => { gate.Wait(); return new[] { BAD }; }));
        Assert.False(g2.Decide(Req()).Blocked);
        Assert.IsType<TimeoutException>(Assert.Single(errs2));
        Assert.Equal(XDefend.IDENTITY_THREAD_SLOTS - 1, g2.identitySlots.CurrentCount); // still held: the worker has not returned
        gate.Set();
        WaitFor(() => g2.identitySlots.CurrentCount == XDefend.IDENTITY_THREAD_SLOTS);
        Thread.Sleep(50); // room for a second release to show; max count 64, so a double release would also throw
        Assert.Equal(XDefend.IDENTITY_THREAD_SLOTS, g2.identitySlots.CurrentCount);
    }

    [Fact]
    public void FullPool_RunsIdentityOfInline_NeverSkipsTheDenyList()
    {
        int caller = Environment.CurrentManagedThreadId, ran = -1;
        var (g, evs, _) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD }).IdentityOf(i => { ran = Environment.CurrentManagedThreadId; return new[] { BAD }; }));
        for (int i = 0; i < XDefend.IDENTITY_THREAD_SLOTS; i++) Assert.True(g.identitySlots.Wait(0));
        try
        {
            Assert.True(g.Decide(Req()).Blocked);
            Assert.Equal(caller, ran);
            Assert.Equal(0, g.identitySlots.CurrentCount);
        }
        finally
        {
            g.identitySlots.Release(XDefend.IDENTITY_THREAD_SLOTS);
        }
        Assert.True(g.Decide(Req()).Blocked);
        Assert.NotEqual(caller, ran); // a free slot runs it on a worker again
    }

    [Fact]
    public void StartFailure_ReleasesTheSlot_AndFailsOpen()
    {
        var (g, _, errs) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD }).IdentityOf(i => new[] { BAD }));
        g.identityBeforeStart = () => throw new InvalidOperationException("no thread");
        for (int i = 0; i < 3; i++) Assert.False(g.Decide(Req()).Blocked);
        Assert.Equal(3, errs.Count(e => e.Message == "no thread"));
        Assert.Equal(XDefend.IDENTITY_THREAD_SLOTS, g.identitySlots.CurrentCount);
        g.identityBeforeStart = null;
        Assert.True(g.Decide(Req()).Blocked);
    }

    [Fact]
    public void Timeout_IsClamped()
    {
        Assert.Equal(50, XDefend.Create(new Options()).identityTimeoutMs);
        Assert.Equal(1, XDefend.Create(new Options().IdentityTimeoutMs(0)).identityTimeoutMs);
        Assert.Equal(5000, XDefend.Create(new Options().IdentityTimeoutMs(1e9)).identityTimeoutMs);
        Assert.Equal(50, XDefend.Create(new Options().IdentityTimeoutMs(double.NaN)).identityTimeoutMs);
    }

    [Fact]
    public void SecretAndRawIdentity_NeverAppearInEventsToStringOrErrors()
    {
        var (g, evs, errs) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD })
            .IdentityOf(i => new[] { Identity.HashIdentity(SECRET, "mallory@example.com") }));
        g.Decide(Req());
        var (g2, _, errs2) = Guard(o => o.Mode(Mode.Block).IdentityTimeoutMs(5000).DenyList(new[] { BAD })
            .IdentityOf(i => new[] { Identity.HashIdentity(SECRET, "") }));
        g2.Decide(Req());
        var seen = string.Join("\n", evs.Select(e => e.ToString() + JsonSerializer.Serialize(Feeds.ToOcsf(e)) + JsonSerializer.Serialize(Feeds.ToEcs(e))
            + JsonSerializer.Serialize(Feeds.ToSiemEvent(e))).Concat(errs.Concat(errs2).Select(e => e.ToString()))
            .Concat(new[] { g.ToString(), g2.ToString(), new Options().ToString() }));
        Assert.NotEmpty(evs);
        Assert.NotEmpty(errs2);
        foreach (string s in new[] { SECRET, "mallory", BAD }) Assert.DoesNotContain(s, seen);
    }

    [Fact]
    public void IdentityDeny_StaysLocal_TheLibraryHasNoNetworkCode()
    {
        string src = Path.Combine(ConformanceTests.Root(), "dotnet", "src", "Xtarwall.XDefend");
        foreach (string f in Directory.GetFiles(src, "*.cs", SearchOption.AllDirectories))
        {
            string t = File.ReadAllText(f);
            foreach (string net in new[] { "HttpClient", "System.Net.Sockets", "WebRequest", "TcpClient", "System.Net.Http" })
                Assert.False(t.Contains(net), Path.GetFileName(f) + " uses " + net);
        }
    }
}
