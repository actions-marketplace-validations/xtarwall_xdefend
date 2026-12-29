using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// Row 55 + AVAD L2/L3 in the .NET port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
/// replayed on IdentityList (every sequence and order, incl. seq-local-full-keeps-orders, seq-order-entry-cap and
/// order-duplicate-token), the response feed golden, then thread safety.
public class IdentityListTests
{
    internal static Js.JsObject Cases() => ConformanceTests.O(ConformanceTests.Load("conformance/avad-l2-l3-cases.json"));

    static string S(object o, string k) => o is Js.JsObject j && j.get(k) is string s ? s : null;

    static string Canon(object v) => Js.jsonStringify(Js.fromJava(v, 0));

    internal static void Replay(double start, Js.JsObject c)
    {
        string id = S(c, "id");
        var o = (Js.JsObject)c.get("options");
        double clock = start;
        var opts = new IdentityList.Options { Now = () => clock };
        if (o.get("maxEntries") is double me) opts.MaxEntries = me;
        if (o.get("maxTtlSeconds") is double mt) opts.MaxTtlSeconds = mt;
        if (o.get("defaultTtlSeconds") is double dt) opts.DefaultTtlSeconds = dt;
        opts.OrgId = S(o, "orgId");
        opts.OrderKey = S(o, "orderKey");
        opts.OriginId = S(o, "originId");
        var l = new IdentityList(opts);
        var steps = ConformanceTests.L(c.get("steps"));
        for (int i = 0; i < steps.Count; i++)
        {
            var s = (Js.JsObject)steps[i];
            clock = start + (double)s.get("at");
            string op = S(s, "op");
            var args = s.get("args") is List<object> a ? a : new List<object>();
            string a0 = args.Count > 0 ? args[0] as string : null;
            object got;
            switch (op)
            {
                case "add":
                    // a ttl that is not a number (a string, a bool, null) gets the default
                    got = args.Count > 1 && args[1] is double ttl ? l.Add(a0, ttl) : l.Add(a0);
                    break;
                case "has": got = l.Has(a0); break;
                case "remove": got = l.Remove(a0); break;
                case "size": got = l.Size(); break;
                case "snapshot": got = l.Snapshot(); break;
                case "expiresAt": got = l.ExpiresAt(a0); break;
                case "load":
                case "loadJson":
                {
                    string json = op == "load" ? Js.jsonStringify(args[0]) : S(s, "json");
                    try { got = l.Load(json); }
                    catch (ArgumentException) { got = "throws"; }
                    break;
                }
                case "order":
                {
                    var r = l.ApplySignedOrder(S(s, "body"), S(s, "header"));
                    var m = new OrderedDictionary { { "ok", r.Ok } };
                    if (r.Ok) m.Add("applied", r.Applied);
                    else m.Add("reason", r.Reason);
                    got = m;
                    break;
                }
                default: throw new Xunit.Sdk.XunitException(id + ": unknown op " + op);
            }
            // byte-for-byte against the reference's JSON (key order included)
            Assert.True(Js.jsonStringify(s.get("expect")) == Canon(got), $"{id} step {i} ({op}): got {Canon(got)}, want {Js.jsonStringify(s.get("expect"))}");
        }
        AvadMark(id);
    }

    static readonly object AvadMarkLock = new();

    /// records a shared vector this port replayed with the recorded answer, for scripts/avad-port.mjs (the AVAD L2/L3
    /// runner): one id per line in $XDEFEND_AVAD_REPORT; unset (every normal run): nothing is written
    internal static void AvadMark(string id)
    {
        var p = System.Environment.GetEnvironmentVariable("XDEFEND_AVAD_REPORT");
        if (string.IsNullOrEmpty(p)) return;
        lock (AvadMarkLock) System.IO.File.AppendAllText(p, id + "\n");
    }

    [Fact]
    public void Tokens()
    {
        var toks = ConformanceTests.L(Cases().get("tokens"));
        Assert.Equal(12, toks.Count);
        foreach (var t in toks) Assert.Equal((bool)((Js.JsObject)t).get("accepted"), IdentityList.IsIdentityToken(S(t, "token")));
    }

    [Fact]
    public void Sequences()
    {
        var f = Cases();
        var seqs = ConformanceTests.L(f.get("sequences"));
        Assert.True(seqs.Count >= 20, "only " + seqs.Count + " sequences");
        foreach (var c in seqs) Replay((double)f.get("startMs"), (Js.JsObject)c);
    }

    [Fact]
    public void Orders()
    {
        var f = Cases();
        var ords = ConformanceTests.L(f.get("orders"));
        Assert.True(ords.Count >= 20, "only " + ords.Count + " orders");
        foreach (var c in ords) Replay((double)f.get("startMs"), (Js.JsObject)c);
    }

    [Fact]
    public void RestartRoundTripAndForeignOriginRefused()
    {
        double clock = 1_767_000_000_000;
        var a = new IdentityList(new IdentityList.Options { OriginId = "w1", Now = () => clock });
        string t = string.Concat(Enumerable.Repeat("ab", 32));
        Assert.True(a.Add(t, 120));
        string snap = a.SnapshotJson();
        var b = new IdentityList(new IdentityList.Options { OriginId = "w1", Now = () => clock });
        Assert.Equal(1, b.Load(snap));
        Assert.True(b.Has(t));
        Assert.Throws<ArgumentException>(() => b.Load(snap));
        var c = new IdentityList(new IdentityList.Options { OriginId = "w2", Now = () => clock });
        Assert.Throws<ArgumentException>(() => c.Load(snap));
        Assert.False(c.Has(t));
        Assert.Throws<ArgumentException>(() => c.Load("{not json"));
        Assert.Null(c.ExpiresAt(t));
        Assert.NotNull(b.ExpiresAt(t));
    }

    [Fact]
    public void OrderKeyNeverPrinted()
    {
        var l = new IdentityList(new IdentityList.Options { OrgId = "o", OrderKey = "super-secret-order-key-1", OriginId = "x1" });
        Assert.DoesNotContain("super-secret", l.ToString());
        Assert.DoesNotContain("super-secret", new IdentityList.Options { OrderKey = "super-secret-order-key-1" }.ToString());
        Assert.Throws<ArgumentException>(() => new IdentityList(new IdentityList.Options { OrderKey = "short" }));
        Assert.Throws<ArgumentException>(() => new IdentityList(new IdentityList.Options { OriginId = "bad origin" }));
        Assert.Equal("not_configured", new IdentityList().ApplySignedOrder("{}", "t=1,v1=" + new string('a', 64)).Reason);
    }

    [Fact]
    public void OneLockManyThreads()
    {
        var l = new IdentityList(new IdentityList.Options { MaxEntries = 500 });
        int errors = 0;
        Parallel.For(0, 8, w =>
        {
            try
            {
                for (int i = 0; i < 400; i++)
                {
                    string tok = (w * 1000 + i).ToString("x64");
                    l.Add(tok, 60);
                    l.Has(tok);
                    if (i % 7 == 0) l.Remove(tok);
                    if (i % 50 == 0) l.Snapshot();
                }
            }
            catch (Exception)
            {
                Interlocked.Increment(ref errors);
            }
        });
        Assert.Equal(0, errors);
        Assert.True(l.Size() <= 500);
    }

    // ---- AVAD response class + feeds response rows -------------------------------------------------------------------

    [Fact]
    public void AvadResponseVectors()
    {
        var rs = ConformanceTests.L(Cases().get("responses"));
        Assert.Equal(5, rs.Count);
        foreach (var o in rs)
        {
            var r = (Js.JsObject)o;
            var ev = (Js.JsObject)r.get("event");
            AvadEvent got = Avad.Map(ev.get, S(r.get("opts"), "id"), false, null);
            Assert.True(Js.jsonStringify(r.get("avad")) == got.ToJson(), S(r, "id") + ": got " + got.ToJson());
            AvadMark(S(r, "id"));
        }
    }

    /// python/tests/fixtures/response_feed_golden.json (from feeds.js) byte for byte, 10 of 11: the case with action null is
    /// skipped (Event.Action is a string; feeds.js writes that null into the OCSF / ECS / Sentinel rows)
    [Fact]
    public void ResponseFeedGolden()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(ConformanceTests.Root(), "python", "tests", "fixtures", "response_feed_golden.json")));
        int n = 0, i = 0;
        foreach (var row in doc.RootElement.EnumerateArray())
        {
            var e = row.GetProperty("ev");
            i++;
            if (!e.TryGetProperty("action", out var act) || act.ValueKind != JsonValueKind.String) continue;
            string G(JsonElement o, string k) => o.TryGetProperty(k, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            int? asn = e.TryGetProperty("asn", out var a) && a.ValueKind == JsonValueKind.Number ? a.GetInt32() : (int?)null;
            double ts = e.TryGetProperty("timestamp", out var t) && t.ValueKind == JsonValueKind.Number ? t.GetDouble() : 0;
            var ev = new Event(G(e, "type"), G(e, "action"), G(e, "ruleId"), G(e, "ref"), G(e, "method"), G(e, "path"), G(e, "ip"), asn, G(e, "country"), G(e, "userAgent"), ts);
            double? x = e.TryGetProperty("expires", out var xe) && xe.ValueKind == JsonValueKind.Number ? xe.GetDouble() : (double?)null;
            AvadIdentity id = e.TryGetProperty("identity", out var ie) && ie.ValueKind == JsonValueKind.Object ? new AvadIdentity(G(ie, "kind"), G(ie, "hash"), G(ie, "hash_key_id")) : null;
            ev.WithResponse(x, id);
            Assert.Equal(row.GetProperty("severity").GetString(), Feeds.FeedSeverity(ev));
            Assert.Equal(row.GetProperty("message").GetString(), Feeds.DescribeFeedEvent(ev));
            Assert.True(JsonSerializer.Serialize(row.GetProperty("ocsf")) == JsonSerializer.Serialize(Feeds.ToOcsf(ev)), i + " ocsf " + JsonSerializer.Serialize(Feeds.ToOcsf(ev)));
            Assert.True(JsonSerializer.Serialize(row.GetProperty("ecs")) == JsonSerializer.Serialize(Feeds.ToEcs(ev)), i + " ecs " + JsonSerializer.Serialize(Feeds.ToEcs(ev)));
            Assert.True(JsonSerializer.Serialize(row.GetProperty("siem")) == JsonSerializer.Serialize(Feeds.ToSiemEvent(ev)), i + " siem " + JsonSerializer.Serialize(Feeds.ToSiemEvent(ev)));
            n++;
        }
        Assert.Equal(10, n);
    }

    // ---- the guard: shared list, quarantine, response events ---------------------------------------------------------

    static string Tok(string v) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(v))).ToLowerInvariant();

    double clock = 1_767_000_000_000;
    readonly ConcurrentQueue<Exception> errors = new ConcurrentQueue<Exception>();
    readonly ConcurrentQueue<Event> events = new ConcurrentQueue<Event>();

    static DecoyGuard Decoys() => DecoyGuard.Builder().Route("r1", "/admin-old").Record("h1", "row-77").Build();

    static Info SameOrigin(string target, string session)
    {
        var i = Info.Of("GET", target).Ip("203.0.113.5").Header("host", "app.example").Header("sec-fetch-site", "same-origin")
            .Header("sec-fetch-mode", "cors").Header("sec-fetch-dest", "empty");
        return session == null ? i : i.Header("x-session", session);
    }

    Options Quarantining(IdentityList list, Mode mode) => new Options().Mode(mode).Decoys(Decoys()).IdentityList(list).Quarantine(600)
        .QuarantineIdentity(i => i.Headers.TryGetValue("x-session", out string s) ? new AvadIdentity("session", Tok(s), "k1") : null)
        .Now(() => clock).OnError(e => errors.Enqueue(e)).OnEvent(e => events.Enqueue(e));

    static IReadOnlyList<string> FromHeader(Info i) => i.Headers.TryGetValue("x-session", out string s) ? new[] { Tok(s) } : null;

    List<Event> Responses() => events.Where(e => e.Type == "response").ToList();

    bool Erred(string part) => errors.Any(e => (e.Message ?? "").Contains(part));

    [Fact]
    public void OffByDefaultAndRefusedWithoutItsParts()
    {
        var list = new IdentityList();
        Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().Mode(Mode.Block).Quarantine(true).QuarantineIdentity(i => null)));
        Assert.Throws<ArgumentException>(() => XDefend.Create(new Options().Mode(Mode.Block).IdentityList(list).Quarantine(true)));
        var g = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).IdentityList(list).OnEvent(e => events.Enqueue(e)));
        g.Decide(SameOrigin("/admin-old", "S1"));
        Assert.Equal(0, list.Size());
        Assert.Empty(Responses());
    }

    [Fact]
    public void QuarantineCrossGuardAndRelease()
    {
        var list = new IdentityList(new IdentityList.Options { MaxTtlSeconds = 300, Now = () => clock });
        var app = XDefend.Create(Quarantining(list, Mode.Block));
        var front = XDefend.Create(new Options().Mode(Mode.Block).IdentityOf(FromHeader).IdentityList(list).Now(() => clock));
        Info Plain() => Info.Of("GET", "/").Ip("198.51.100.7").Header("x-session", "S1");
        Assert.False(front.Decide(Plain()).Blocked);
        app.Decide(SameOrigin("/admin-old", "S1"));
        Assert.True(list.Has(Tok("S1")));
        Assert.True(front.Decide(Plain()).Blocked);
        var rs = Responses();
        Assert.Single(rs);
        Assert.Equal("identity_quarantine", rs[0].Action);
        Assert.Equal(Tok("S1"), rs[0].Identity.Hash);
        Assert.Equal(clock + 300_000, rs[0].Expires.Value);
        var avad = Avad.ToAvad(rs[0]);
        Assert.Equal("response.identity_quarantine", avad["signal"]);
        Assert.Equal("response", avad["class"]);
        Assert.True(list.Remove(Tok("S1")));
        Assert.False(front.Decide(Plain()).Blocked);
        Assert.Empty(errors);
    }

    [Fact]
    public void CrossSiteAndAnonymousNeverQuarantine()
    {
        var list = new IdentityList();
        var app = XDefend.Create(Quarantining(list, Mode.Block));
        app.Decide(Info.Of("GET", "/admin-old").Ip("203.0.113.6").Header("sec-fetch-site", "cross-site").Header("sec-fetch-mode", "navigate").Header("x-session", "VICTIM"));
        app.Decide(Info.Of("GET", "/admin-old").Ip("203.0.113.8").Header("x-session", "NOMARKS"));
        app.Decide(SameOrigin("/admin-old", null).Ip("203.0.113.9"));
        Assert.Equal(0, list.Size());
        Assert.Empty(Responses());
    }

    [Fact]
    public void OnlyInTheAppsOwnBlockMode()
    {
        var list = new IdentityList();
        var app = XDefend.Create(Quarantining(list, Mode.Observe));
        Assert.True(Erred("quarantine is configured but off"));
        app.Decide(SameOrigin("/admin-old", "S1"));
        app.HoneyRead("row-77", SameOrigin("/rows", "S2"));
        Assert.Equal(0, list.Size());
    }

    [Fact]
    public void HoneyReadQuarantinesInBlockMode()
    {
        var list = new IdentityList();
        var app = XDefend.Create(Quarantining(list, Mode.Block));
        Assert.Equal("h1", app.HoneyRead("row-77", SameOrigin("/rows", "S2")));
        Assert.True(list.Has(Tok("S2")));
    }

    [Fact]
    public void BadHookShapeAndFullListFailOpen()
    {
        var list = new IdentityList(new IdentityList.Options { MaxEntries = 1 });
        var bad = XDefend.Create(Quarantining(list, Mode.Block).QuarantineIdentity(i => new AvadIdentity("session", "raw-user-id", "k1")));
        bad.Decide(SameOrigin("/admin-old", "S1"));
        Assert.Equal(0, list.Size());
        Assert.True(Erred("nothing quarantined"));
        var full = new IdentityList(new IdentityList.Options { MaxEntries = 1, OrgId = "org-test-1", OrderKey = "test-order-key-not-a-secret-0001", Now = () => 1_767_000_000_000 });
        string body = "{\"orgId\":\"org-test-1\",\"issuedAt\":1767000000,\"identities\":[{\"token\":\"" + new string('a', 64) + "\",\"ttlSeconds\":600}]}";
        string mac;
        using (var h = new HMACSHA256(Encoding.UTF8.GetBytes("test-order-key-not-a-secret-0001"))) mac = Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes("1767000000." + body))).ToLowerInvariant();
        Assert.True(full.ApplySignedOrder(body, "t=1767000000,v1=" + mac).Ok);
        var g = XDefend.Create(Quarantining(full, Mode.Block));
        g.Decide(SameOrigin("/admin-old", "S9"));
        Assert.True(full.Has(new string('a', 64)));
        Assert.False(full.Has(Tok("S9")));
        Assert.True(Erred("full of console-ordered"));
    }

    static void Await(Func<bool> ok)
    {
        for (int i = 0; i < 200 && !ok(); i++) Thread.Sleep(10);
    }

    [Fact]
    public void ResponseEventOnlyAfterTheHookSucceeded()
    {
        var good = new Trap().Identify(i => i.Headers.TryGetValue("x-session", out string s) ? new Trap.Id(null, s) : null)
            .OnEvict((Trap.Id id, Trap.Context ctx) => { });
        var g = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Contain(true).Trap(good).Now(() => clock)
            .OnError(e => errors.Enqueue(e)).OnEvent(e => events.Enqueue(e)));
        g.Decide(SameOrigin("/admin-old", "S1"));
        Await(() => Responses().Count > 0);
        Assert.Single(Responses());
        Assert.Equal("session_kill", Responses()[0].Action);
        events.Clear();
        var bad = new Trap().Identify(i => new Trap.Id(null, "S2"))
            .OnEvict((Trap.Id id, Trap.Context ctx) => throw new InvalidOperationException("hook failed"));
        var g2 = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Contain(true).Trap(bad).Now(() => clock)
            .OnError(e => errors.Enqueue(e)).OnEvent(e => events.Enqueue(e)));
        g2.Decide(SameOrigin("/admin-old", "S2").Ip("203.0.113.77"));
        Await(() => Erred("hook failed"));
        Thread.Sleep(50);
        Assert.Empty(Responses());
    }

    // AUTO-SEC-W13M 21: the response event's request fields are read on the request thread; the contain task never touches
    // Info or the framework request (Kestrel pools and reuses the HttpContext once the request ends)
    [Fact]
    public void ResponseEventIsBuiltOnTheRequestThread()
    {
        var hold = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int caller = Environment.CurrentManagedThreadId;
        var idThreads = new ConcurrentQueue<string>();
        var t = new Trap().Identify(i => i.Headers.TryGetValue("x-session", out string s) ? new Trap.Id(null, s) : null)
            .OnEvict(async (Trap.Id id, Trap.Context ctx, CancellationToken ct) => { await hold.Task; });
        var g = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Contain(true).Trap(t).Now(() => clock)
            .EventIdentity(i =>
            {
                idThreads.Enqueue(Environment.CurrentManagedThreadId == caller ? "request" : "worker");
                if (i.FrameworkRequest == null) throw new InvalidOperationException("request recycled");
                return new AvadIdentity("session", Tok("TELEMETRY"), "k1");
            })
            .OnError(e => errors.Enqueue(e)).OnEvent(e => events.Enqueue(e)));
        var info = SameOrigin("/admin-old", "S1").Header("user-agent", "agent/original").WithRequest(new object());
        g.Decide(info);
        // the request ends and the server reuses it before the hook returns
        info.Header("user-agent", "agent/recycled").WithRequest(null);
        hold.SetResult(true);
        Await(() => Responses().Count > 0);
        Assert.Single(Responses());
        var r = Responses()[0];
        Assert.Equal("session_kill", r.Action);
        Assert.Equal("agent/original", r.UserAgent);
        Assert.Equal("/admin-old", r.Path);
        Assert.Null(r.Identity);
        Assert.DoesNotContain("worker", idThreads);
        Assert.Empty(errors);
    }

    // AUTO-SEC-W13M 22: a response event names only the verified identity the action used (QuarantineIdentity's), else none
    [Fact]
    public void ResponseEventsNeverCarryTheTelemetryIdentity()
    {
        var telemetry = new AvadIdentity("session", Tok("TELEMETRY"), "k1");
        var t = new Trap().Identify(i => new Trap.Id(null, "S1")).OnEvict((Trap.Id id, Trap.Context ctx) => { });
        var g = XDefend.Create(new Options().Mode(Mode.Block).Decoys(Decoys()).Contain(true).Trap(t).Now(() => clock)
            .EventIdentity(i => telemetry).OnError(e => errors.Enqueue(e)).OnEvent(e => events.Enqueue(e)));
        g.Decide(SameOrigin("/admin-old", "S1"));
        Await(() => Responses().Count > 0);
        Assert.Equal("session_kill", Responses()[0].Action);
        Assert.Null(Responses()[0].Identity);
        Assert.Contains(events, e => e.Type != "response" && e.Identity != null); // the decoy hit keeps its telemetry identity
        events.Clear();
        var list = new IdentityList();
        var q = XDefend.Create(Quarantining(list, Mode.Block).EventIdentity(i => telemetry));
        q.Decide(SameOrigin("/admin-old", "S2"));
        var rs = Responses();
        Assert.Single(rs);
        Assert.Equal("identity_quarantine", rs[0].Action);
        Assert.Equal(Tok("S2"), rs[0].Identity.Hash);
    }

    // LOW (review PR #131 finding 4): an order's HMAC and JSON parse run outside the list's lock, so a lookup is never
    // stuck behind an order being checked (a timed-out lookup fails open for a listed token)
    [Fact]
    public void LookupIsNotBlockedByAnOrderBeingChecked()
    {
        using var inCheck = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        int orderThread = -1, fired = 0;
        var l = new IdentityList(new IdentityList.Options
        {
            OrgId = "org-test-1", OrderKey = "test-order-key-not-a-secret-0001",
            Now = () =>
            {
                if (Environment.CurrentManagedThreadId == Volatile.Read(ref orderThread) && Interlocked.Exchange(ref fired, 1) == 0)
                {
                    inCheck.Set();
                    release.Wait(5000);
                }
                return 1_767_000_000_000;
            },
        });
        string listed = new string('b', 64);
        Assert.True(l.Add(listed, 600));
        var order = new Thread(() =>
        {
            Volatile.Write(ref orderThread, Environment.CurrentManagedThreadId);
            l.ApplySignedOrder("{}", "t=1767000000,v1=" + new string('c', 64));
        });
        order.Start();
        try
        {
            Assert.True(inCheck.Wait(5000));
            var look = Task.Run(() => l.Has(listed));
            Assert.True(look.Wait(2000), "Has() waited on the list's lock behind an order's signature check");
            Assert.True(look.Result);
        }
        finally
        {
            release.Set();
            order.Join(5000);
        }
    }

    [Fact]
    public void OrderKeyIsNotAReadableProperty()
    {
        var o = new IdentityList.Options { OrgId = "o", OrderKey = "super-secret-order-key-1", OriginId = "x1" };
        Assert.Null(typeof(IdentityList.Options).GetProperty("OrderKey").GetGetMethod());
        Assert.DoesNotContain("super-secret", JsonSerializer.Serialize(o));
        Assert.Equal("not_configured", new IdentityList(new IdentityList.Options { OrderKey = "super-secret-order-key-1" })
            .ApplySignedOrder("{}", "t=1,v1=" + new string('a', 64)).Reason); // still used: no org, nothing applied
    }
}
