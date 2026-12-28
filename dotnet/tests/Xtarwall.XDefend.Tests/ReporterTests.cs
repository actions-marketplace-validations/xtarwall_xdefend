#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;
using Xunit.Abstractions;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// The console side of the core (jvm ReporterTest, go/reporter_test.go): a fake reporter records what the guard hands it
/// and applies answers through the captured sink (the signature checks are the console package's job, tested there).
/// conformance/slam-cases.json is replayed whole.
/// </summary>
public class ReporterTests
{
    const string SLAM_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    readonly ITestOutputHelper log;

    public ReporterTests(ITestOutputHelper log) { this.log = log; }

    internal sealed class Fake : IReporter, ITrapReporter
    {
        internal ReporterSink sink;
        internal readonly List<string> events = new List<string>();
        internal readonly List<ReportInfo> infos = new List<ReportInfo>();
        internal readonly List<string> kinds = new List<string>();
        internal readonly List<TrapInfo> traps = new List<TrapInfo>();
        internal int ticks, pulls;

        public void Attach(ReporterSink s)
        {
            lock (this)
            {
                if (sink != null) throw new InvalidOperationException("already attached");
                sink = s;
            }
        }

        public void Event(string rule, string action, ReportInfo info) { lock (this) { events.Add(rule + "|" + action); infos.Add(info); } }
        public void Tick() { lock (this) ticks++; }
        public void Pull() { lock (this) pulls++; }
        public bool Drain(long ms) => true;
        public void Trap(string kind, TrapInfo i) { lock (this) { kinds.Add(kind); traps.Add(i); } }
        internal void Apply(string json) => sink.Apply((IReadOnlyDictionary<string, object>)ToNet(Js.jsonParse(json)));
    }

    /// <summary>a parsed JSON value as the console package hands it: Dictionary / List / string / double / bool / null</summary>
    internal static object ToNet(object v)
    {
        if (v == Js.NULL) return null;
        if (v is Js.JsObject o)
        {
            var m = new Dictionary<string, object>(StringComparer.Ordinal);
            for (int i = 0; i < o.keys.Count; i++) m[o.keys[i]] = ToNet(o.get(o.keys[i]));
            return m;
        }
        if (v is List<object> l) return l.Select(ToNet).ToList();
        return v;
    }

    static Info Get(string url) => Info.Of("GET", url).Header("user-agent", "t/1").Ip("203.0.113.9");

    static string Slams(params string[] entries) => "{\"slam\":[" + string.Join(",", entries) + "]}";

    static string SlamOf(string path, string method) => "{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"path\":\"" + path + "\",\"method\":\"" + method + "\"}";

    static readonly string RULE_SLAM = "{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}";

    static int Status(Decision d) => d.Respond == null ? 200 : d.Respond.Status;

    static object DeepBody(int n)
    {
        object cur = new Dictionary<string, object> { ["amount"] = -5 };
        for (int i = 0; i < n; i++) cur = new Dictionary<string, object> { ["a"] = cur };
        return cur;
    }

    static XDefend.Inspection Post(XDefend g, string ct, byte[] body) =>
        g.Inspect(new XDefend.Request("POST", "/pay").Header("content-type", new[] { ct }).Body(new MemoryStream(body), body.Length).Peer("203.0.113.9"));

    [Fact]
    public void SlamConformance()
    {
        var c = ConformanceTests.O(ConformanceTests.Load("conformance/slam-cases.json"));
        Assert.Equal("xdefend-slam-conformance", c.get("format"));
        var sp = ConformanceTests.L(c.get("slamPath"));
        var ds = ConformanceTests.L(c.get("decisions"));
        Assert.True(sp.Count >= 50 && ds.Count >= 30, "slam-cases.json too small");
        var fails = new List<string>();
        foreach (var x in sp)
        {
            var o = ConformanceTests.O(x);
            string want = ConformanceTests.S(o.get("expect")) ?? "";
            bool cs = o.get("caseSensitive") is bool b && b;
            string got = SlamCore.slamPath(ConformanceTests.S(o.get("input")), cs);
            if (got != want) fails.Add("slamPath(" + o.get("input") + ", " + cs + ") = " + got + ", want " + want);
        }
        foreach (var x in ds)
        {
            var d = ConformanceTests.O(x);
            var op = ConformanceTests.O(d.get("options"));
            var rq = ConformanceTests.O(d.get("request"));
            var ex = ConformanceTests.O(d.get("expect"));
            var rep = new Fake();
            var o = new Options().Reporter(rep).Hints(false).RateLimitOff()
                .Trap(new Trap().Slam(!(op.get("slam") is bool sl && !sl)).CaseSensitivePaths(op.get("caseSensitivePaths") is bool csp && csp))
                .StrictUploads(op.get("strictUploads") is bool su && su)
                .FailClosedUnknownLength(op.get("failClosedUnknownLength") is bool fu && fu);
            if (op.get("allowBlock") is bool ab && !ab) o.AllowBlock(false);
            XDefend g = XDefend.Create(o);
            rep.sink.Apply(new Dictionary<string, object> { ["slam"] = ToNet(d.get("slams")) });
            Info info = Info.Of(ConformanceTests.S(rq.get("method")), ConformanceTests.S(rq.get("url"))).Header("user-agent", "slam-conformance/1").Ip("203.0.113.9");
            if (rq.get("headers") is Js.JsObject hs) // request.headers (ul-* vectors)
                foreach (string k in hs.keys) info.Header(k, ConformanceTests.S(hs.get(k)));
            object body = rq.get("body");
            if (body is string bs) info.Body(bs);
            else if (body != null && body != Js.NULL) info.JsonBody(Js.jsonStringify(body)); // a parsed body, its key order kept
            object shape = rq.get("bodyShape");
            if ("cycle".Equals(shape))
            {
                var m = new Dictionary<string, object> { ["amount"] = 5 };
                m["self"] = m;
                info.ParsedBody(m);
            }
            else if ("deep".Equals(shape)) info.ParsedBody(DeepBody(20000));
            bool unscanned = rq.get("unscanned") is bool u && u;
            // a body the adapter could not read: decide's own marker (too large / encoding / unscanned are Answer's, below)
            if (unscanned) info.body = new XDefend.BodyViews(null, true);
            Decision dec = g.Decide(info);
            string want = ConformanceTests.S(ex.get("rule"));
            if (unscanned && want == "body.unscanned" && dec.Rule == "body.uninspectable") want = "body.uninspectable";
            int ws = (int)(double)ex.get("status");
            if (Status(dec) != ws || dec.Rule != want) fails.Add(d.get("id") + ": got " + Status(dec) + " " + dec.Rule + ", want " + ws + " " + want);
            // REVIEW-XD-PR95 LOW 3: an "unscanned" case expecting body.unscanned is also replayed on .NET's real path, an
            // opaque multipart part under StrictUploads(true) through Inspect + Answer, and must give body.unscanned exactly
            if (unscanned && ConformanceTests.S(ex.get("rule")) == "body.unscanned")
            {
                var rep2 = new Fake();
                var o2 = new Options().Reporter(rep2).Hints(false).RateLimitOff()
                    .Trap(new Trap().Slam(!(op.get("slam") is bool sl2 && !sl2)).CaseSensitivePaths(op.get("caseSensitivePaths") is bool csp2 && csp2))
                    .StrictUploads(true);
                if (op.get("allowBlock") is bool ab2 && !ab2) o2.AllowBlock(false);
                XDefend g2 = XDefend.Create(o2);
                rep2.sink.Apply(new Dictionary<string, object> { ["slam"] = ToNet(d.get("slams")) });
                byte[] mp = Encoding.ASCII.GetBytes("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\u0001\u0002\u0003\u0000\u0004\r\n--b--\r\n");
                var ins = g2.Inspect(new XDefend.Request(ConformanceTests.S(rq.get("method")), ConformanceTests.S(rq.get("url")))
                    .Header("content-type", new[] { "multipart/form-data; boundary=b" }).Header("user-agent", new[] { "slam-conformance/1" })
                    .Body(new MemoryStream(mp), mp.Length).Peer("203.0.113.9"));
                Response ans = g2.Answer(ins);
                int st2 = ans == null ? 200 : ans.Status;
                if (st2 != ws || !rep2.events.Any(e => e.StartsWith("body.unscanned|", StringComparison.Ordinal)))
                    fails.Add(d.get("id") + " (strict-uploads replay): got " + st2 + " [" + string.Join(",", rep2.events) + "], want " + ws + " body.unscanned");
            }
        }
        Assert.True(fails.Count == 0, string.Join("\n", fails));
        log.WriteLine("slam-cases: " + sp.Count + " slam paths, " + ds.Count + " decisions give the JS answers");
    }

    [Fact]
    public void AnswerModeTogglesBlocks()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false));
        Assert.False(g.Local);
        Assert.Equal(Mode.Observe, g.Mode);
        Decision d = g.Decide(Get("/.env"));
        Assert.Null(d.Respond);
        Assert.Equal("probe.secret-file", d.Rule);
        rep.Apply("{\"mode\":\"block\",\"disable\":[\"money.negative-amount\",\"probe.secret-file\",3],\"block\":[\"198.51.100.7\",5,\"nope\"],\"blockSeconds\":60}");
        Assert.Equal(Mode.Block, g.Mode);
        Assert.Equal(new[] { "money.negative-amount" }, g.ConsoleDisabled().ToArray());
        Assert.Equal(403, Status(g.Decide(Get("/.env"))));
        Assert.True(g.IsBlocked("198.51.100.7"));
        Assert.NotEqual("money.negative-amount", g.Decide(Get("/pay?amount=-5")).Rule);
        rep.Apply("{\"mode\":\"weird\"}");
        Assert.Equal(Mode.Block, g.Mode);
        Assert.Equal("probe.secret-file|observed", rep.events[0]);
        Assert.Equal("probe.secret-file|blocked", rep.events[1]);
        ReportInfo i = rep.infos[0];
        Assert.Equal("/.env", i.Path);
        Assert.Equal("GET", i.Method);
        Assert.Equal("t/1", i.UserAgent);
        Assert.Equal("203.0.113.9", i.Ip);
        Assert.True(rep.ticks >= 3);
        // AllowBlock false: the console can never switch block mode on
        var rep2 = new Fake();
        XDefend g2 = XDefend.Create(new Options().Reporter(rep2).AllowBlock(false));
        rep2.Apply("{\"mode\":\"block\"}");
        Assert.Equal(Mode.Observe, g2.Mode);
        // one reporter per guard
        Assert.Throws<InvalidOperationException>(() => XDefend.Create(new Options().Reporter(rep)));
        // local-only: Pull / Drain are no-ops
        XDefend l = XDefend.Create();
        Assert.True(l.Local);
        l.Pull();
        Assert.True(l.Drain(10));
        g.Pull();
        Assert.Equal(1, rep.pulls);
    }

    [Fact]
    public void TripwireHitReachesTheReporter()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false));
        g.TripEvent(Get("/page;jsessionid=S3CR3T?q=1"), "observed", 1);
        Assert.Equal(new[] { "response.tripwire|observed" }, rep.events.ToArray());
        Assert.Equal("/page", rep.infos[0].Path);
    }

    [Fact]
    public void BlockSecondsBounds()
    {
        double now = 1e12;
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Mode(Mode.Block).Now(() => now));
        rep.Apply("{\"block\":[\"198.51.100.1\"],\"blockSeconds\":999999}");
        now += 86400 * 1000 - 1;
        Assert.True(g.IsBlocked("198.51.100.1"));
        now += 2;
        Assert.False(g.IsBlocked("198.51.100.1"));
        rep.Apply("{\"block\":[\"198.51.100.2\"],\"blockSeconds\":\"x\"}");
        now += 600 * 1000 - 1;
        Assert.True(g.IsBlocked("198.51.100.2"), "a bad blockSeconds takes the default 600");
        now += 2;
        Assert.False(g.IsBlocked("198.51.100.2"));
        rep.Apply("{\"block\":[\"198.51.100.3\"],\"blockSeconds\":\"0x3c\"}");
        now += 60 * 1000 - 1;
        Assert.True(g.IsBlocked("198.51.100.3"), "JS Number(\"0x3c\") = 60");
        now += 2;
        Assert.False(g.IsBlocked("198.51.100.3"));
    }

    [Fact]
    public void SlamLifecycleAndTrapEvents()
    {
        double now = 1e12;
        var rep = new Fake();
        var errs = new List<Exception>();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Now(() => now).OnError(errs.Add).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(SlamOf("/Admin/", "HEAD"), "{\"id\":\"bad\",\"seconds\":60,\"path\":\"/x\",\"method\":\"GET\"}",
            "{\"id\":\"" + SLAM_ID.Replace('6', '7') + "\",\"seconds\":60,\"path\":\"/\",\"method\":\"GET\"}"));
        SlamState st = g.Slam();
        Assert.True(st.On);
        Assert.Single(st.Slams);
        Assert.Equal("/admin", st.Slams[0].Path);
        Assert.Equal("GET", st.Slams[0].Method);
        Assert.Equal(new[] { "rule_slammed" }, rep.kinds.ToArray());
        Assert.Equal(SLAM_ID, rep.traps[0].Ref);
        Assert.Equal(403, Status(g.Decide(Get("/ADMIN;x=1"))));
        Assert.Equal(403, Status(g.Decide(Info.Of("HEAD", "/admin").Ip("203.0.113.9"))));
        Assert.Null(g.Decide(Info.Of("POST", "/admin").Ip("203.0.113.9")).Respond);
        Assert.Null(g.Decide(Get("/admin/below")).Respond);
        Assert.Equal(403, Status(g.Decide(Get("/a#b"))));
        // trap events coalesced: one per (kind, source, slam) a minute, repeats ride along as a count
        Assert.Equal(new[] { "rule_slammed", "slam_blocked", "slam_blocked" }, rep.kinds.ToArray());
        now += 60001;
        g.Decide(Get("/admin"));
        Assert.Equal(2, rep.traps[3].Count);
        Assert.Equal("/admin", rep.traps[3].Path);
        // the same slam again is not re-announced; [] clears
        rep.Apply(Slams(SlamOf("/admin", "GET")));
        Assert.Equal(4, rep.kinds.Count);
        rep.Apply("{\"slam\":[]}");
        Assert.Null(g.Decide(Get("/admin")).Respond);
        // expiry
        rep.Apply(Slams(SlamOf("/admin", "GET").Replace("3600", "1")));
        now += 1001;
        Assert.Null(g.Decide(Get("/admin")).Respond);
        Assert.Empty(g.Slam().Slams);
        // slam off (no Trap.Slam): the list is ignored
        var rep2 = new Fake();
        XDefend g2 = XDefend.Create(new Options().Reporter(rep2).Hints(false));
        rep2.Apply(Slams(SlamOf("/admin", "GET")));
        Assert.False(g2.Slam().On);
        Assert.Null(g2.Decide(Get("/admin")).Respond);
        Assert.Empty(errs);
    }

    [Fact]
    public void FoldsAreJsIdentical()
    {
        // JS toLowerCase: İ -> i + U+0307, final sigma (.NET's ToLowerInvariant does neither)
        Assert.Equal("/i̇", SlamCore.canonPath("/İ", false));
        Assert.Equal("/ος", SlamCore.canonPath("/ΟΣ", false));
        Assert.Equal("/σο", SlamCore.canonPath("/ΣΟ", false));
        Assert.Equal("/ος/σ", SlamCore.canonPath("/ΟΣ/Σ", false));
        // F2 (each code point on its own): a slam on /i hits /İ through the wider deny comparison
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(SlamOf("/i", "GET")));
        Assert.Equal(403, Status(g.Decide(Get("/%C4%B0"))));
        Assert.Equal(new[] { "/b", "/a/../b" }, SlamCore.readings("/a/..;/b").ToArray());
        Assert.Equal(new[] { "/a" }, SlamCore.readings("/a;b").ToArray());
    }

    [Fact]
    public void ObserveModeBodyRefusalsUnderASlammedBodyRule()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Trap(new Trap().Slam(true)).MaxRead(16));
        rep.Apply(Slams(RULE_SLAM));
        // past maxRead: observe mode answers 413 under the slammed body rule
        Response r = g.Answer(Post(g, "application/json", new byte[64]));
        Assert.NotNull(r);
        Assert.Equal(413, r.Status);
        // the same without the slam: let through
        XDefend g2 = XDefend.Create(new Options().Hints(false).MaxRead(16));
        Assert.Null(g2.Answer(Post(g2, "application/json", new byte[64])));
        // body.too-large disabled: the unread mark is dropped, the slammed body rule still refuses it (body.unscanned)
        var rep3 = new Fake();
        XDefend g3 = XDefend.Create(new Options().Reporter(rep3).Hints(false).Trap(new Trap().Slam(true)).MaxRead(16).Disable("body.too-large"));
        rep3.Apply(Slams(RULE_SLAM));
        Response r3 = g3.Answer(Post(g3, "application/json", new byte[64]));
        Assert.NotNull(r3);
        Assert.Equal(403, r3.Status);
        Assert.Contains("body.unscanned|blocked", rep3.events);
    }

    [Fact]
    public void StrictUploadsUnscannedReachesTheReporterWithoutAnOnEventSink()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).StrictUploads(true));
        byte[] mp = Encoding.ASCII.GetBytes("--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\u0001\u0002\u0003\u0000\u0004\r\n--b--\r\n");
        var ins = Post(g, "multipart/form-data; boundary=b", mp);
        Assert.Null(g.Answer(ins)); // observe mode, no slam: reported, not refused
        Assert.Null(g.Answer(ins));
        Assert.Equal(new[] { "body.unscanned|observed" }, rep.events.ToArray()); // once per request, however often Answer runs
    }

    /// <summary>REVIEW-AUTO-XD034 1 / XD035 A1: a slam compares every path view and both raw readings with ';params' cut before decoding</summary>
    [Fact]
    public void SlamReadsEveryPathViewAndTheRawParamsPath()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(SlamOf("/admin", "GET")));
        Assert.Equal(403, Status(g.Decide(Get("/admin;%2Fx"))));
        Assert.Equal(403, Status(g.Decide(Get("http://h/admin;%2Fx?y=1"))));
        Assert.Equal(403, Status(g.Decide(Get("/admin%3Bx"))));
        Assert.Null(g.Decide(Get("/admin;%2Fx/below")).Respond);
        Assert.Equal(403, Status(g.Decide(Get("/elsewhere").PathView("/Admin/"))));
        Assert.Null(g.Decide(Get("/elsewhere").PathView("/admin/x")).Respond);
        var ins = g.Inspect(new XDefend.Request("GET", "/zz").PathView("/admin").Peer("203.0.113.9"));
        Assert.Equal(403, g.Answer(ins).Status);
        Assert.Equal(new[] { "/admin" }, SlamCore.readings(SlamCore.rawParamsReading("/admin;%2Fx")).ToArray());
        Assert.Null(SlamCore.rawParamsReading("/admin%3Bx"));
        rep.Apply(Slams(SlamOf("/admin", "GET"), SlamOf("/api/admin", "GET")));
        Assert.Equal(403, Status(g.Decide(Get("/api/x/..%3B/../../admin;%2Fx"))));
        Assert.Equal(403, Status(g.Decide(Get("/admin%3B%2Fx"))));
        Assert.Equal(403, Status(g.Decide(Get("/admin%253B%2Fx"))));
        Assert.Equal(403, Status(g.Decide(Get("/admin%3b%2Fx"))));
        Assert.Null(g.Decide(Get("/admin%3B%2Fx/below")).Respond);
        Assert.Equal(new[] { "/admin" }, SlamCore.readings(SlamCore.rawEncodedParamsReading("/admin%3B%2Fx")).ToArray());
        Assert.Null(SlamCore.rawEncodedParamsReading("/admin/x"));
    }

    /// <summary>REVIEW-AUTO-XD034 2, 4, 8: what reaches the reporter (events and trap events) never carries ;params</summary>
    [Fact]
    public void ReportedPathsDropParams()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Trap(new Trap().Slam(true)));
        g.Decide(Get("/a;jsessionid=S3CR3T/.env;x=1"));
        Assert.Single(rep.infos);
        Assert.Equal("/a/.env", rep.infos[0].Path);
        rep.Apply(Slams(SlamOf("/admin", "GET")));
        Assert.Equal(403, Status(g.Decide(Get("/admin;jsessionid=S3CR3T"))));
        Assert.Equal("slam_blocked", rep.kinds[rep.kinds.Count - 1]);
        Assert.Equal("/admin", rep.traps[rep.traps.Count - 1].Path);
        Assert.Equal("/a/b", XDefend.reportPath("/a;p=1/b;q"));
        Assert.Equal("/", XDefend.reportPath(";x"));
        int n = rep.infos.Count;
        g.Decide(Get("/a;token=x%2FS3CR3T/.env"));
        Assert.Equal(n + 1, rep.infos.Count);
        Assert.Equal("/a/.env", rep.infos[n].Path);
        Assert.Equal("/a/.env", XDefend.reportPath("/a;token=x%2FS3CR3T/.env"));
        Assert.Equal("/a/.env", XDefend.reportPath("/a%3Btoken=x/.env"));
        Assert.Equal("/a/.env", XDefend.reportPath("/a%3Btoken=x%2FS3CR3T/.env"));
        Assert.Equal("/a/.env", XDefend.reportPath("/a%3btoken=x%2FS3CR3T/.env"));
        Assert.Equal("/a/.env", XDefend.reportPath("/a%253Btoken=S3CR3T/.env"));
        Assert.Equal("/a/.env", XDefend.reportPath("/a%25253btoken=x%252FS3CR3T/.env"));
        Assert.Equal("/a%25/b", XDefend.reportPath("/a%2525/b"));
        Assert.Equal("/a/b", XDefend.reportPath("http://h.example/a;x%2Fy/b?q=%2F;z#f;g"));
        Assert.Equal("/p", XDefend.reportPath("/p;x?y=1/2"));
        Assert.Equal("/", XDefend.reportPath(null));
        Assert.True(XDefend.reportPath("/" + new string('a', 20000) + ";x%2FS3CR3T").Length <= 512);
    }

    /// <summary>REVIEW-AUTO-XD034 3: opaque binary bytes (never inspected) are unread for a slammed body-reading rule</summary>
    [Fact]
    public void OpaqueBinaryBodyIsUnreadUnderASlammedBodyRule()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(RULE_SLAM));
        byte[] bin = { (byte)'a', (byte)'m', (byte)'o', (byte)'u', (byte)'n', (byte)'t', (byte)'=', (byte)'-', (byte)'5', 0x01, 0x02 };
        Response r = g.Answer(Post(g, "application/octet-stream", bin));
        Assert.NotNull(r);
        Assert.Equal(403, r.Status);
        Assert.Contains("body.unscanned|blocked", rep.events.ToArray());
        XDefend g2 = XDefend.Create(new Options().Hints(false));
        Assert.Null(g2.Answer(Post(g2, "application/octet-stream", bin)));
        Assert.Null(g.Answer(Post(g, "application/octet-stream", Encoding.UTF8.GetBytes("{\"amount\":5}"))));
    }

    /// <summary>W11D-4 (AUTO-SEC-W11D2 3, confirm, no fix): a body an earlier reader drained (an HTTP/2 stream with no
    /// Content-Length, or fewer bytes than its Content-Length) is unread for a slammed body rule with
    /// FailClosedUnknownLength on, and already with it off (.NET counts an unknown length as declared)</summary>
    [Fact]
    public void DrainedBodyIsUnreadUnderASlammedBodyRule()
    {
        foreach (bool on in new[] { true, false })
        {
            var rep = new Fake();
            XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).FailClosedUnknownLength(on).Trap(new Trap().Slam(true)));
            rep.Apply(Slams(RULE_SLAM));
            foreach (string ct in new[] { "application/json", "multipart/form-data; boundary=xb" })
            {
                foreach (long cl in new long[] { -1, 40 })
                {
                    var q = new XDefend.Request("POST", "/pay").Header("content-type", new[] { ct });
                    if (cl >= 0) q.Header("content-length", new[] { cl.ToString() });
                    Response r = g.Answer(g.Inspect(q.Body(new MemoryStream(Array.Empty<byte>()), cl).Peer("203.0.113.9")));
                    Assert.True(r != null && r.Status == 403, ct + " cl " + cl + " option " + on);
                }
            }
            byte[] ok = Encoding.UTF8.GetBytes("{\"amount\":5}");
            // a whole body with its Content-Length header (as Kestrel reports it) still passes
            Assert.Null(g.Answer(g.Inspect(new XDefend.Request("POST", "/pay").Header("content-type", new[] { "application/json" })
                .Header("content-length", new[] { ok.Length.ToString() }).Body(new MemoryStream(ok), ok.Length).Peer("203.0.113.9"))));
        }
    }

    [Fact]
    public void SlamIneffectiveWarnsOnce()
    {
        var rep = new Fake();
        var errs = new List<Exception>();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).InspectBody(false).OnError(errs.Add).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(RULE_SLAM));
        g.Decide(Info.Of("POST", "/pay").Header("content-length", "5").Body("{}"));
        g.Decide(Info.Of("POST", "/pay").Header("content-length", "5").Body("{}"));
        Assert.Single(errs);
        Assert.StartsWith("slam_ineffective", errs[0].Message);
    }

    sealed class Bad : IReporter
    {
        public void Attach(ReporterSink s) { }
        public void Event(string r, string a, ReportInfo i) => throw new InvalidOperationException("boom");
        public void Tick() => throw new InvalidOperationException("tick");
        public void Pull() { }
        public bool Drain(long ms) => true;
    }

    [Fact]
    public void AThrowingReporterNeverTouchesTheRequest()
    {
        var errs = new List<Exception>();
        XDefend g = XDefend.Create(new Options().Reporter(new Bad()).Hints(false).Mode(Mode.Block).OnError(errs.Add));
        Assert.Equal(403, Status(g.Decide(Get("/.env"))));
        Assert.Equal(2, errs.Count);
    }

    [Fact]
    public void TrapSourceCapDropsAreToldOnceASecond()
    {
        double now = 1e12;
        var rep = new Fake();
        var errs = new List<Exception>();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Now(() => now).OnError(errs.Add).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(SlamOf("/admin", "GET")));
        for (int i = 0; i < SlamCore.TRAP_SOURCES + 10; i++) g.Decide(Get("/admin").Ip("10." + (i >> 16 & 255) + "." + (i >> 8 & 255) + "." + (i & 255)));
        Assert.Single(errs);
        Assert.Contains("1 trap events dropped", errs[0].Message);
        Assert.Equal(SlamCore.TRAP_SOURCES, rep.kinds.Count);
    }

    /// <summary>W11C item 18: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam</summary>
    [Fact]
    public void TrapSourceCapNeverDropsRuleSlammed()
    {
        var rep = new Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Now(() => 1e12).OnError(e => { }).Trap(new Trap().Slam(true)));
        rep.Apply(Slams(SlamOf("/admin", "GET")));
        for (int i = 0; i < SlamCore.TRAP_SOURCES + 10; i++) g.Decide(Get("/admin").Ip("10." + (i >> 16 & 255) + "." + (i >> 8 & 255) + "." + (i & 255)));
        Assert.Equal(SlamCore.TRAP_SOURCES - 1, rep.kinds.Count(k => k == "slam_blocked")); // the table is full: the first rule_slammed holds one slot
        string id2 = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        rep.Apply(Slams(SlamOf("/admin", "GET"), "{\"id\":\"" + id2 + "\",\"seconds\":3600,\"path\":\"/export\",\"method\":\"GET\"}"));
        var refs = new List<string>();
        for (int i = 0; i < rep.kinds.Count; i++) if (rep.kinds[i] == "rule_slammed") refs.Add(rep.traps[i].Ref);
        Assert.Equal(new List<string> { SLAM_ID, id2 }, refs); // the new slam's notice is sent
        Assert.Equal(403, Status(g.Decide(Get("/admin").Ip("10.200.0.1")))); // blocking is unaffected
        Assert.Equal(SlamCore.TRAP_SOURCES - 1, rep.kinds.Count(k => k == "slam_blocked")); // a new attacker source is still capped
    }

    /// <summary>the core has no network code: no reference to a networking assembly, and no networking type in its source</summary>
    [Fact]
    public void CoreHasNoNetworkCode()
    {
        string[] bannedAsm = { "System.Net.Http", "System.Net.Sockets", "System.Net.Requests", "System.Net.WebClient", "System.Net.NameResolution",
            "System.Net.Security", "System.Net.Quic", "System.Net.WebSockets", "Xtarwall.XDefend.Console" };
        var refs = typeof(XDefend).Assembly.GetReferencedAssemblies().Select(a => a.Name).ToList();
        foreach (string b in bannedAsm) Assert.DoesNotContain(b, refs);
        string[] banned = { "System.Net.Http", "System.Net.Sockets", "HttpClient", "HttpMessageHandler", "Socket", "WebRequest", "TcpClient",
            "UdpClient", "Dns.", "WebClient", "Xtarwall.XDefend.Console" };
        var hits = new List<string>();
        string src = Path.Combine(ConformanceTests.Root(), "dotnet", "src", "Xtarwall.XDefend");
        foreach (string f in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories))
        {
            if (f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar) || f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar)) continue;
            // code only: block comments, doc comments and line comments dropped (a comment may name the console package)
            string code = Regex.Replace(File.ReadAllText(f), @"/\*.*?\*/", "", RegexOptions.Singleline);
            code = Regex.Replace(code, @"(?m)//.*$", "");
            foreach (string b in banned) if (code.Contains(b, StringComparison.Ordinal)) hits.Add(f + ": " + b);
        }
        Assert.True(hits.Count == 0, string.Join("\n", hits));
    }
}
