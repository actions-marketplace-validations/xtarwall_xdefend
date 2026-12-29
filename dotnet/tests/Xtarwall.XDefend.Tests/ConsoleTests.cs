#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Xtarwall.XDefend.Console;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>The console package (jvm ConsoleTest / LoopbackTest / DecoyAndJsonTest, go/console tests): a fake transport,
/// never a real console; one loopback server for the transport's deadline and redirects.</summary>
public class ConsoleTests
{
    const string ORG = "11111111-2222-4333-8444-555555555555";
    const string OTHER = "99999999-2222-4333-8444-555555555555";
    const double NOW = 1_800_000_000_000;
    static readonly byte[] TRIP = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    static readonly string TRIP_KEY = Convert.ToBase64String(TRIP).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    static readonly byte[] K = HMACSHA256.HashData(TRIP, Encoding.ASCII.GetBytes("dh-defend-v1"));

    internal sealed class Call
    {
        internal string url;
        internal Dictionary<string, string> headers;
        internal byte[] body;
        internal JsonElement Json => JsonDocument.Parse(body).RootElement;
    }

    internal sealed class FakeTransport : ITransport
    {
        internal readonly List<Call> calls = new List<Call>();
        internal Func<Call, Task<TransportReply>> handler = c => Task.FromResult(new TransportReply(200, null, Array.Empty<byte>()));

        public Task<TransportReply> PostAsync(string url, IReadOnlyList<KeyValuePair<string, string>> headers, byte[] body, TimeSpan timeout, int maxBody)
        {
            var c = new Call { url = url, headers = headers.ToDictionary(h => h.Key, h => h.Value), body = body };
            lock (calls) calls.Add(c);
            return handler(c);
        }

        internal Call[] Of(string suffix) { lock (calls) return calls.Where(c => c.url.EndsWith(suffix, StringComparison.Ordinal)).ToArray(); }
    }

    static string Sig(byte[] key, long t, byte[] body) =>
        "t=" + t + ",v1=" + Convert.ToHexString(HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(t + ".").Concat(body).ToArray())).ToLowerInvariant();

    static TransportReply Answer(string json, long t = (long)(NOW / 1000), byte[] key = null, params KeyValuePair<string, string>[] extra)
    {
        byte[] b = Encoding.UTF8.GetBytes(json);
        var h = new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("X-Xtarwall-Defend-Signature", Sig(key ?? K, t, b)) };
        h.AddRange(extra);
        return new TransportReply(200, h, b);
    }

    static (ConsoleReporter, FakeTransport, List<IReadOnlyDictionary<string, object>>, List<Exception>) Make(int maxInFlight = 0, double coalesceMs = 5000, double pullSeconds = 30, Func<double> now = null)
    {
        var tr = new FakeTransport();
        var applied = new List<IReadOnlyDictionary<string, object>>();
        var errs = new List<Exception>();
        var rep = new ConsoleReporter(new ConsoleSettings
        {
            ConsoleUrl = "https://console.example/",
            OrgId = ORG,
            TripKey = TRIP_KEY,
            Transport = tr,
            Now = now ?? (() => NOW),
            MaxInFlight = maxInFlight,
            CoalesceMs = coalesceMs,
            PullSeconds = pullSeconds,
            OnError = e => { lock (errs) errs.Add(e); },
        });
        rep.delayScale = 0.001f;
        rep.Attach(new ReporterSink(a => { lock (applied) applied.Add(a); }, e => { lock (errs) errs.Add(e); }));
        return (rep, tr, applied, errs);
    }

    static ReportInfo Info(string ip = "203.0.113.9", string path = "/pay") => new ReportInfo(ip, 64500, "DE", "ua/1", "POST", path);

    static void Until(Func<bool> f, int ms = 5000)
    {
        var sw = Stopwatch.StartNew();
        while (!f())
        {
            Assert.True(sw.ElapsedMilliseconds < ms, "timed out waiting");
            Thread.Sleep(5);
        }
    }

    [Fact]
    public void SettingsAreChecked()
    {
        ConsoleSettings S(string url, string org, string key) => new ConsoleSettings { ConsoleUrl = url, OrgId = org, TripKey = key, Transport = new FakeTransport() };
        Assert.Throws<ArgumentException>(() => new ConsoleReporter(S("http://console.example", ORG, TRIP_KEY)));
        Assert.Throws<ArgumentException>(() => new ConsoleReporter(S("https://u:p@console.example", ORG, TRIP_KEY)));
        Assert.Throws<ArgumentException>(() => new ConsoleReporter(S("https://console.example/?x=1", ORG, TRIP_KEY)));
        Assert.Throws<ArgumentException>(() => new ConsoleReporter(S("https://console.example", "not-a-uuid", TRIP_KEY)));
        Assert.Throws<ArgumentException>(() => new ConsoleReporter(S("https://console.example", ORG, "c2hvcnQ")));
        Assert.Throws<ArgumentException>(() => new ConsoleReporter(S("https://console.example", ORG + "\n", TRIP_KEY)));
        new ConsoleReporter(S("http://127.0.0.1:8080", ORG, TRIP_KEY));
        new ConsoleReporter(S("http://[::1]:8080/", ORG, TRIP_KEY));
        new ConsoleReporter(S("http://localhost", ORG, TRIP_KEY + "=="));
        var (rep, _, _, _) = Make();
        Assert.Throws<InvalidOperationException>(() => rep.Attach(new ReporterSink(a => { }, e => { })));
    }

    [Fact]
    public void OnlyVerifiedAnswersApply()
    {
        var (rep, _, applied, _) = Make();
        string ok = "{\"orgId\":\"" + ORG + "\",\"mode\":\"block\"}";
        Assert.Equal(0, rep.ApplyAnswer(Answer(ok, key: new byte[32])));                       // another key
        Assert.Equal(0, rep.ApplyAnswer(Answer(ok, t: (long)(NOW / 1000) - 301)));               // outside the window
        Assert.Equal(0, rep.ApplyAnswer(Answer("{\"orgId\":\"" + OTHER + "\",\"mode\":\"block\"}"))); // another org
        Assert.Equal(0, rep.ApplyAnswer(Answer(ok, extra: new[] { new KeyValuePair<string, string>("content-length", "1000001") })));
        var two = Answer(ok, extra: new[] { new KeyValuePair<string, string>(ConsoleReporter.SIGNATURE_HEADER, "t=1,v1=" + new string('0', 64)) });
        Assert.Equal(0, rep.ApplyAnswer(two));                                                   // two signature headers
        byte[] b = Encoding.UTF8.GetBytes(ok);
        var nl = new TransportReply(200, new[] { new KeyValuePair<string, string>(ConsoleReporter.SIGNATURE_HEADER, Sig(K, (long)(NOW / 1000), b) + "\n") }, b);
        Assert.Equal(0, rep.ApplyAnswer(nl));                                                    // \z, not $
        Assert.Empty(applied);
        Assert.Equal(ConsoleReporter.APPLIED, rep.ApplyAnswer(Answer(ok, t: (long)(NOW / 1000) + 300)));
        Assert.Single(applied);
        Assert.Equal("block", applied[0]["mode"]);
        Assert.False(applied[0].ContainsKey("orgId"));
    }

    [Fact]
    public void PerFieldWatermarks()
    {
        var (rep, _, applied, _) = Make();
        long t = (long)(NOW / 1000);
        rep.ApplyAnswer(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"block\",\"slam\":[]}", t));
        // older: its mode is dropped, its block (never carried before) applies with blockSeconds
        int a = rep.ApplyAnswer(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"observe\",\"block\":[\"198.51.100.1\"],\"blockSeconds\":60}", t - 5));
        Assert.Equal(ConsoleReporter.APPLIED | ConsoleReporter.STALE, a);
        Assert.Equal(2, applied.Count);
        Assert.False(applied[1].ContainsKey("mode"));
        Assert.Equal(60.0, applied[1]["blockSeconds"]);
        // the same t re-applies
        Assert.Equal(ConsoleReporter.APPLIED, rep.ApplyAnswer(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"observe\"}", t)));
        // duplicate keys: the last wins, as JSON.parse
        rep.ApplyAnswer(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"observe\",\"mode\":\"block\"}", t));
        Assert.Equal("block", applied[applied.Count - 1]["mode"]);
    }

    [Fact]
    public void EventsAreSignedCoalescedAndRetriedWithTheSameId()
    {
        var (rep, tr, _, errs) = Make(coalesceMs: 50, now: () => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        int n = 0;
        tr.handler = c => Task.FromResult(new TransportReply(Interlocked.Increment(ref n) == 1 ? 503 : 200, null, Array.Empty<byte>()));
        rep.Event("money.negative-amount", "observed", Info());
        Assert.True(rep.Drain(10000));
        var ev = tr.Of("/api/defend/event");
        Assert.Equal(2, ev.Length);
        Assert.Equal("https://console.example/api/defend/event", ev[0].url);
        Assert.Equal(ev[0].Json.GetProperty("eventId").GetString(), ev[1].Json.GetProperty("eventId").GetString());
        var j = ev[0].Json;
        Assert.Equal(ORG, j.GetProperty("orgId").GetString());
        Assert.Equal(1, j.GetProperty("count").GetInt32());
        Assert.Matches("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$", j.GetProperty("observedAt").GetString());
        Assert.Equal("/pay", j.GetProperty("source").GetProperty("path").GetString());
        string sig = ev[0].headers[ConsoleReporter.SIGNATURE_HEADER];
        long st = long.Parse(sig.Substring(2, sig.IndexOf(',') - 2));
        Assert.Equal(Sig(K, st, ev[0].body), sig);
        // coalesced: three repeats from one source key (IPv6 /64) ride along as one count
        tr.handler = c => Task.FromResult(new TransportReply(200, null, Array.Empty<byte>()));
        lock (tr.calls) tr.calls.Clear();
        rep.Event("r", "blocked", Info("2001:db8::1"));
        rep.Event("r", "blocked", Info("2001:db8::2"));
        rep.Event("r", "blocked", Info("2001:db8::3"));
        Assert.True(rep.Drain(10000));
        ev = tr.Of("/api/defend/event");
        Assert.Equal(2, ev.Length);
        Assert.Equal(2, ev[1].Json.GetProperty("count").GetInt32());
        Assert.NotEqual(ev[0].Json.GetProperty("eventId").GetString(), ev[1].Json.GetProperty("eventId").GetString());
    }

    [Fact]
    public void TrapEventsSendNullRefAndLeaveOutAnEmptyPath()
    {
        var (rep, tr, _, _) = Make();
        rep.Trap("rule_slammed", new TrapInfo("", 0, "", "", "", "", "", 1));
        rep.Trap("slam_blocked", new TrapInfo("203.0.113.9", 0, "", "ua", "GET", "/admin", "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", 3));
        rep.Trap("other", null);
        Assert.True(rep.Drain(5000));
        var t = tr.Of("/api/defend/trap").Select(c => c.Json).OrderBy(j => j.GetProperty("kind").GetString()).ToArray();
        Assert.Equal(2, t.Length);
        Assert.Equal(JsonValueKind.Null, t[0].GetProperty("ref").ValueKind);
        Assert.False(t[0].GetProperty("source").TryGetProperty("path", out _));
        Assert.Equal("6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", t[1].GetProperty("ref").GetString());
        Assert.Equal(3, t[1].GetProperty("count").GetInt32());
    }

    /// <summary>the Rust #96 pool bug must not repeat: with every event slot held by a stalled POST, a pull still goes at once</summary>
    [Fact]
    public void PullIsNotDelayedByStalledEventPosts()
    {
        var (rep, tr, applied, _) = Make(coalesceMs: 10);
        var stall = new TaskCompletionSource<TransportReply>(TaskCreationOptions.RunContinuationsAsynchronously);
        long t = (long)(NOW / 1000);
        tr.handler = c => c.url.EndsWith("/pull", StringComparison.Ordinal)
            ? Task.FromResult(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"block\"}", t))
            : stall.Task;
        for (int i = 0; i < 40; i++) rep.Event("rule" + i, "observed", Info("198.51." + i + ".7")); // 15 slots held, the rest wait
        Until(() => tr.Of("/event").Length == 15);
        var sw = Stopwatch.StartNew();
        rep.Pull();
        Until(() => tr.Of("/pull").Length == 1, 2000);
        Until(() => { lock (applied) return applied.Count == 1; }, 2000);
        Assert.True(sw.ElapsedMilliseconds < 2000);
        Assert.Equal(15, tr.Of("/event").Length); // the FIFO still waits: the pull took no event slot
        stall.SetResult(new TransportReply(200, null, Array.Empty<byte>()));
        Assert.True(rep.Drain(15000));
        Assert.Equal(40, tr.Of("/event").Length);
    }

    /// <summary>W13U-x5: the reporter forwards rising; a verified pull answer without it = [] (no rules); an event answer
    /// without it keeps the rules in force</summary>
    [Fact]
    public void APullAnswerCarriesRisingAndAPullWithoutItClearsTheRules()
    {
        var tr = new FakeTransport();
        var rep = new ConsoleReporter(new ConsoleSettings { ConsoleUrl = "https://c.example", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, Now = () => NOW, CoalesceMs = 0, PullSeconds = 30 });
        rep.delayScale = 0.001f;
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).RateLimitOff());
        long t = (long)(NOW / 1000);
        string org = "\"orgId\":\"" + ORG + "\"";
        string rule = "{\"id\":\"g2.v1.cwe-89-sql-injection\",\"match\":[\"sqli.tautology\"],\"action\":\"block\"}";
        tr.handler = c => Task.FromResult(Answer("{" + org + ",\"mode\":\"observe\"" + (c.url.EndsWith("/pull", StringComparison.Ordinal) ? ",\"rising\":[" + rule + "]}" : "}"), t));
        rep.Pull();
        Assert.True(rep.Drain(5000));
        Assert.Single(g.Rising());
        var req = Xtarwall.XDefend.Info.Of("GET", "/search?q=%27%20OR%201%3D1--").Header("user-agent", "t").Ip("203.0.113.9");
        Assert.Equal(403, g.Decide(req).Respond.Status); // a rising block rule blocks in observe mode
        Assert.True(rep.Drain(5000));
        Assert.Single(g.Rising()); // an event answer without rising keeps the rules
        Assert.Contains(tr.Of("/event"), c => c.Json.GetProperty("ruleId").GetString() == "g2.v1.cwe-89-sql-injection");
        tr.handler = c => Task.FromResult(Answer("{" + org + ",\"mode\":\"observe\"}", t));
        rep.Pull();
        Assert.True(rep.Drain(5000));
        Assert.Empty(g.Rising()); // a pull without rising = no rules
        Assert.Null(g.Decide(Xtarwall.XDefend.Info.Of("GET", "/search?q=%27%20OR%201%3D1--").Header("user-agent", "t").Ip("203.0.113.10")).Respond);
    }

    [Fact]
    public void StalePullAnswerAsksForOneEarlyRepull()
    {
        double now = NOW;
        var tr = new FakeTransport();
        var rep = new ConsoleReporter(new ConsoleSettings { ConsoleUrl = "https://c.example", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, Now = () => Volatile.Read(ref now) });
        rep.Attach(new ReporterSink(a => { }, e => { }));
        long t = (long)(NOW / 1000);
        rep.ApplyAnswer(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"block\"}", t));
        tr.handler = c => Task.FromResult(Answer("{\"orgId\":\"" + ORG + "\",\"mode\":\"observe\"}", t - 10));
        rep.Tick();
        Assert.True(rep.Drain(5000));
        Assert.Single(tr.Of("/pull"));
        Volatile.Write(ref now, NOW + 1500);
        rep.Tick();
        Assert.True(rep.Drain(5000));
        Assert.Equal(2, tr.Of("/pull").Length); // the early re-pull
        Volatile.Write(ref now, NOW + 3000);
        rep.Tick();
        Assert.True(rep.Drain(5000));
        Assert.Equal(2, tr.Of("/pull").Length); // never chained
    }

    /// <summary>the JVM #92 bug: a console that sends its headers, then trickles the body, fails at the one deadline</summary>
    [Fact]
    public async Task TransportDeadlineCoversTheBodyAndRedirectsAreNotFollowed()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        using var stop = new CancellationTokenSource();
        int conns = 0;
        _ = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                TcpClient c;
                try { c = await l.AcceptTcpClientAsync(stop.Token); } catch (Exception) { return; }
                int k = Interlocked.Increment(ref conns);
                _ = Task.Run(async () =>
                {
                    using (c)
                    {
                        var s = c.GetStream();
                        var buf = new byte[65536];
                        var got = new StringBuilder();
                        while (!got.ToString().Contains("\r\n\r\n"))
                        {
                            int n = await s.ReadAsync(buf, 0, buf.Length);
                            if (n <= 0) return;
                            got.Append(Encoding.ASCII.GetString(buf, 0, n));
                        }
                        string req = got.ToString();
                        if (req.StartsWith("POST /redirect", StringComparison.Ordinal))
                        {
                            byte[] r = Encoding.ASCII.GetBytes("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:" + port + "/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            await s.WriteAsync(r, 0, r.Length);
                            return;
                        }
                        byte[] head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n");
                        await s.WriteAsync(head, 0, head.Length);
                        try
                        {
                            for (int i = 0; i < 100 && !stop.IsCancellationRequested; i++)
                            {
                                await Task.Delay(200);
                                await s.WriteAsync(new byte[] { (byte)'x' }, 0, 1);
                            }
                        }
                        catch (Exception) { }
                    }
                });
            }
        });
        try
        {
            var tr = new HttpTransport(TimeSpan.FromSeconds(5));
            var h = new[] { new KeyValuePair<string, string>("content-type", "application/json") };
            var sw = Stopwatch.StartNew();
            await Assert.ThrowsAsync<TimeoutException>(() => tr.PostAsync("http://127.0.0.1:" + port + "/trickle", h, new byte[] { (byte)'{', (byte)'}' }, TimeSpan.FromMilliseconds(600), 1000000));
            Assert.True(sw.ElapsedMilliseconds < 3000, "the deadline covers the body: " + sw.ElapsedMilliseconds + " ms");
            TransportReply r = await tr.PostAsync("http://127.0.0.1:" + port + "/redirect", h, new byte[] { (byte)'{', (byte)'}' }, TimeSpan.FromSeconds(3), 1000000);
            Assert.Equal(302, r.Status);
            Assert.Null(r.Body);
            Assert.Equal(2, Volatile.Read(ref conns)); // the Location was never fetched
        }
        finally
        {
            stop.Cancel();
            l.Stop();
        }
    }

    [Fact]
    public void JsonIsWrittenAsJsonStringify()
    {
        var o = Wire.Obj();
        o.Put("s", "a\"b\\c\n\u0001\ud800x\U0001F600é");
        o.Put("n", 1);
        o.Put("d", 1.5);
        o.Put("z", null);
        o.Put("l", new List<object> { true, "x" });
        Assert.Equal("{\"s\":\"a\\\"b\\\\c\\n\\u0001\\ud800x\U0001F600é\",\"n\":1,\"d\":1.5,\"z\":null,\"l\":[true,\"x\"]}", Encoding.UTF8.GetString(Wire.Write(o)));
        var p = (Dictionary<string, object>)Wire.Parse(Encoding.UTF8.GetBytes("{\"a\":[1,{\"b\":null}],\"a\":2,\"c\":1e400}"));
        Assert.Equal(2.0, p["a"]);
        Assert.Equal(double.PositiveInfinity, p["c"]);
        Assert.Throws<Wire.NotJson>(() => Wire.Parse(Encoding.UTF8.GetBytes("{\"a\":1,}")));
    }

    [Fact]
    public void DecoyTouchesAreSignedWithTheRawKeyCoalescedAndCutAtParams()
    {
        var tr = new FakeTransport();
        var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/api/decoy/report", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, Now = () => NOW });
        var touch = new DecoyTouch { Ip = "203.0.113.9", Method = "GET", UserAgent = "ua", Url = "/a;token=x%2FS3CR3T/.env?q=1" };
        dr.Trip("d1", touch);
        dr.Trip("d1", touch);                                                       // a repeat in the window: not sent
        dr.Trip("d1", new DecoyTouch { Ip = "not-an-ip", Path = "/b;jsessionid=1/c" }); // a non-IP source: never coalesced
        dr.Trip("d1", new DecoyTouch { Ip = "not-an-ip", Path = "/b;jsessionid=1/c" });
        Assert.True(dr.Drain(5000));
        Assert.Equal(3, tr.calls.Count);
        var c0 = tr.calls.First(c => c.Json.GetProperty("source").TryGetProperty("ip", out var ip) && ip.GetString() == "203.0.113.9");
        Assert.Equal(Sig(TRIP, (long)(NOW / 1000), c0.body), c0.headers[DecoyReporter.SIGNATURE_HEADER]);
        Assert.Equal("/a/.env", c0.Json.GetProperty("source").GetProperty("path").GetString());
        Assert.Equal("d1", c0.Json.GetProperty("decoyId").GetString());
        Assert.All(tr.calls.Where(c => c != c0), c => Assert.Equal("/b", c.Json.GetProperty("source").GetProperty("path").GetString()));
    }

    static string Str(Js.JsObject o, string k) => o.get(k) as string;

    /// <summary>the body's keys and string values in order ("k=v"), so a key order difference fails too</summary>
    static string[] Pairs(JsonElement e) => e.EnumerateObject().Select(p => p.Name + "=" + p.Value.GetString()).ToArray();

    /// <summary>conformance/decoy-uncoalesced-cases.json (JS console-queue.test.js, Python
    /// test_w11b3_decoy_paced_wide_network_quiet_limit, rust console tests/decoy.rs): a paced wide network (a touch every
    /// 110 ms, each from a fresh /24 or /48) stays quiet but takes at most ~1 quiet-reserve touch a second (W11B-3, item 54)</summary>
    [Fact]
    public void W11B3_DecoyUncoalescedVectorsReplay()
    {
        var du = ConformanceTests.O(ConformanceTests.Load("conformance/decoy-uncoalesced-cases.json"));
        double coalesce = (double)ConformanceTests.O(du.get("defaults")).get("coalesceMs");
        foreach (object x in ConformanceTests.L(du.get("cases")))
        {
            var c = ConformanceTests.O(x);
            string id = (string)c.get("id");
            var tr = new FakeTransport();
            double t = 1_000_000;
            var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, CoalesceMs = coalesce, Now = () => t });
            void Send(string ip) => dr.Trip("d", new DecoyTouch { Ip = ip, Url = "/x" });
            int Count() { lock (tr.calls) return tr.calls.Count; }
            // the window table filled: 10 /16s x two /24s x 250 sources (each /16 at its 500 share, 5,000 in all)
            int n = 0;
            for (int w = 0; w < 10; w++)
                for (int v = 0; v < 2; v++)
                    for (int i = 0; i < 250; i++)
                    {
                        Send("10." + w + "." + v + "." + i);
                        if (++n % 10 == 0) Assert.True(dr.Settle(10000));
                    }
            Assert.True(dr.Settle(10000));
            Assert.Equal(5000, Count());
            int k = 0;
            void Flood(int m)
            {
                for (int j = 0; j < m; j++, k++) Send("10." + (k % 10) + "." + (2 + k / 10) + ".1");
                Assert.True(dr.Settle(10000));
            }
            Flood((int)(double)c.get("setupFlood"));
            var sent = new List<int>();
            for (int i = 0; i < (int)(double)c.get("touches"); i++)
            {
                t += (double)c.get("everyMs");
                Flood((int)(double)c.get("perStepFlood"));
                string ip = ((string)c.get("attacker")).Replace("{i}", i.ToString(System.Globalization.CultureInfo.InvariantCulture)).Replace("{x}", i.ToString("x"));
                int before = Count();
                Send(ip);
                Assert.True(dr.Settle(10000));
                if (Count() > before)
                {
                    Assert.Equal(before + 1, Count());
                    lock (tr.calls) Assert.Equal(ip, tr.calls[before].Json.GetProperty("source").GetProperty("ip").GetString());
                    sent.Add(i);
                }
            }
            Assert.True(ConformanceTests.L(c.get("sent")).Select(v => (int)(double)v).SequenceEqual(sent), id + ": sent " + string.Join(",", sent));
        }
    }

    /// <summary>the wide (/16 | /32) bucket is checked first: 10/s (burst 20) per wide network, whatever /24s or /48s the
    /// touches come from</summary>
    [Fact]
    public void W11B3_DecoyUncoalescedWideBucketBoundsRotatingNetworks()
    {
        var tr = new FakeTransport();
        var errs = new List<string>();
        var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, CoalesceMs = 60000, Now = () => NOW, OnError = e => { lock (errs) errs.Add(e.Message); } });
        // 2 /48s x 250 sources (each its own /64): the /32's 500 share full
        for (int i = 0; i < 500; i++)
        {
            dr.Trip("d", new DecoyTouch { Ip = "2001:db8:" + (i / 250).ToString("x") + ":" + (i % 250).ToString("x") + "::1", Url = "/x" });
            if (i % 10 == 9) Assert.True(dr.Settle(10000));
        }
        Assert.True(dr.Settle(10000));
        Assert.Equal(500, tr.calls.Count);
        // 40 fresh /48s of that /32 at one instant: a burst of 20
        for (int i = 0; i < 40; i++) dr.Trip("d", new DecoyTouch { Ip = "2001:db8:" + (100 + i).ToString("x") + "::2", Url = "/x" });
        Assert.True(dr.Drain(10000));
        Assert.Equal(520, tr.calls.Count);
        lock (errs) Assert.Contains("decoy reporter: too many uncoalesced reports from one wide network; 20 dropped", errs);
    }

    /// <summary>conformance/decoy-presented-cases.json meta[]: the trip body's <c>request</c> object exactly (console.js
    /// requestMeta, key order included), or no request key at all</summary>
    [Fact]
    public void W12A_DecoyPresentedMetaVectorsReplay()
    {
        var dp = ConformanceTests.O(ConformanceTests.Load("conformance/decoy-presented-cases.json"));
        foreach (object x in ConformanceTests.L(dp.get("meta")))
        {
            var c = ConformanceTests.O(x);
            string id = (string)c.get("id");
            var h = ConformanceTests.O(c.get("headers"));
            var tr = new FakeTransport();
            var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, CoalesceMs = 0, Now = () => NOW });
            dr.Trip("d", new DecoyTouch
            {
                Ip = "203.0.113.9", Url = "/x", FetchSite = Str(h, "sec-fetch-site"), FetchMode = Str(h, "sec-fetch-mode"),
                PresentedHeader = Str(c, "presentedHeader"), PresentedScheme = Str(c, "presentedScheme"),
            });
            Assert.True(dr.Drain(5000));
            JsonElement body = tr.calls.Single().Json;
            object want = c.get("request");
            if (want == null || want == Js.NULL) Assert.False(body.TryGetProperty("request", out _), id);
            else
            {
                var w = ConformanceTests.O(want);
                Assert.Equal(w.keys.Select((kk, i) => kk + "=" + (string)w.vals[i]).ToArray(), Pairs(body.GetProperty("request")));
                Assert.Equal("request", body.EnumerateObject().Last().Name);
            }
        }
    }

    /// <summary>a canary hit in the live guard carries the header + scheme that presented it on its decoy_hit event, and the
    /// decoy reporter fed from OnEvent sends them (client.js presented(info, hit)); a route hit carries none</summary>
    [Fact]
    public void W12A_ACanaryHitForwardsPresentedHeaderAndScheme()
    {
        var tr = new FakeTransport();
        var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, CoalesceMs = 0, Now = () => NOW });
        var evs = new List<Event>();
        var g = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).Now(() => 1.0).OnEvent(e => { lock (evs) evs.Add(e); dr.Trip(e); })
            .Decoys(DecoyGuard.Builder().Route("r", "/admin-old")
                .Canary("dp-a", DecoyGuard.CanarySha256("ck_dp_alpha_conformance_7Qx")).Canary("dp-b", DecoyGuard.CanarySha256("ck_dp_bravo_conformance_7Qx"))
                .CredentialHeaders(new[] { "cookie", "X-Api-Key" }).Build()));
        g.Decide(Xtarwall.XDefend.Info.Of("GET", "/app").Header("cookie", "ck_dp_alpha_conformance_7Qx").Header("x-api-key", "ck_dp_bravo_conformance_7Qx").Ip("198.51.100.7"));
        g.Decide(Xtarwall.XDefend.Info.Of("GET", "/admin-old").Ip("198.51.100.8"));
        Assert.True(dr.Drain(5000));
        lock (evs)
        {
            Assert.Equal(2, evs.Count);
            Assert.Equal(("dp-b", "x-api-key", "plain"), (evs[0].Ref, evs[0].PresentedHeader, evs[0].PresentedScheme));
            Assert.Equal(("r", "", ""), (evs[1].Ref, evs[1].PresentedHeader, evs[1].PresentedScheme));
        }
        var canary = tr.calls.Single(c => c.Json.GetProperty("decoyId").GetString() == "dp-b").Json;
        Assert.Equal(new[] { "presentedHeader=x-api-key", "presentedScheme=plain" }, Pairs(canary.GetProperty("request")));
        var route = tr.calls.Single(c => c.Json.GetProperty("decoyId").GetString() == "r").Json;
        Assert.False(route.TryGetProperty("request", out _));
    }

    /// <summary>AUTO-SEC-W12A 1: every decoy_hit (canary, route, honey record) carries the request's Sec-Fetch-Site /
    /// Sec-Fetch-Mode (allowlisted, trimmed, ASCII lower-cased, as JVM withRequestMeta), and Trip(Event) sends them, so a
    /// coerced cross-site no-cors browser hit reaches the engine as such instead of as block evidence; an unknown value is dropped</summary>
    [Fact]
    public void W12A_DecoyHitEventsCarryFetchMetadataToTheReporter()
    {
        var tr = new FakeTransport();
        var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, CoalesceMs = 0, Now = () => NOW });
        var evs = new List<Event>();
        var g = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).Now(() => 1.0).OnEvent(e => { lock (evs) evs.Add(e); dr.Trip(e); })
            .Decoys(DecoyGuard.Builder().Route("r", "/admin-old").Record("h", "row-9")
                .Canary("dp-a", DecoyGuard.CanarySha256("ck_dp_alpha_conformance_7Qx")).CredentialHeaders(new[] { "accept" }).Build()));
        g.Decide(Xtarwall.XDefend.Info.Of("GET", "/app").Header("accept", "ck_dp_alpha_conformance_7Qx")
            .Header("Sec-Fetch-Site", " Cross-Site ").Header("sec-fetch-mode", "NO-CORS").Ip("198.51.100.7"));
        g.Decide(Xtarwall.XDefend.Info.Of("GET", "/admin-old").Header("sec-fetch-site", "same-origin").Header("sec-fetch-mode", "evil\nx").Ip("198.51.100.8"));
        Assert.Equal("h", g.HoneyRead("row-9", Xtarwall.XDefend.Info.Of("GET", "/rows").Header("sec-fetch-site", "same-site").Header("sec-fetch-mode", "cors").Ip("198.51.100.9")));
        Assert.True(dr.Drain(5000));
        lock (evs)
        {
            Assert.Equal(3, evs.Count);
            Assert.Equal(("dp-a", "cross-site", "no-cors"), (evs[0].Ref, evs[0].FetchSite, evs[0].FetchMode));
            Assert.Equal(("r", "same-origin", ""), (evs[1].Ref, evs[1].FetchSite, evs[1].FetchMode));
            Assert.Equal(("h", "same-site", "cors"), (evs[2].Ref, evs[2].FetchSite, evs[2].FetchMode));
        }
        var canary = tr.calls.Single(c => c.Json.GetProperty("decoyId").GetString() == "dp-a").Json;
        Assert.Equal(new[] { "fetchSite=cross-site", "fetchMode=no-cors", "presentedHeader=accept", "presentedScheme=plain" }, Pairs(canary.GetProperty("request")));
        var route = tr.calls.Single(c => c.Json.GetProperty("decoyId").GetString() == "r").Json;
        Assert.Equal(new[] { "fetchSite=same-origin" }, Pairs(route.GetProperty("request")));
        var honey = tr.calls.Single(c => c.Json.GetProperty("decoyId").GetString() == "h").Json;
        Assert.Equal(new[] { "fetchSite=same-site", "fetchMode=cors" }, Pairs(honey.GetProperty("request")));
    }

    [Fact]
    public void DecoyOutstandingSharesAndQuietSlots()
    {
        var tr = new FakeTransport();
        var stall = new TaskCompletionSource<TransportReply>(TaskCreationOptions.RunContinuationsAsynchronously);
        tr.handler = c => stall.Task;
        var errs = new List<string>();
        var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, CoalesceMs = 0, TimeoutMs = 30000, OnError = e => { lock (errs) errs.Add(e.Message); } });
        for (int i = 0; i < 40; i++) dr.Trip("d", new DecoyTouch { Ip = "198.51.100." + (i + 1) }); // one /24: 16 outstanding
        Until(() => tr.calls.Count == 16);
        for (int n = 0; n < 300; n++) dr.Trip("d", new DecoyTouch { Ip = "10." + (n / 200) + "." + n % 200 + ".1" }); // many /24s: 25 per /16
        Until(() => { lock (tr.calls) return tr.calls.Count == 16 + 25 + 25; }); // 25 from 10.0/16 and 25 from 10.1/16
        Thread.Sleep(200);
        lock (tr.calls) Assert.Equal(16 + 25 + 25, tr.calls.Count); // W11B item 25: the per-network shares exactly
        // fill to 240 from fresh /24s (25 per /16), then the last 16 slots take only a network with none open
        for (int n = 0; n < 174; n++) dr.Trip("d", new DecoyTouch { Ip = "20." + (n / 25) + "." + (n % 25) + ".1" });
        Until(() => { lock (tr.calls) return tr.calls.Count == 240; });
        dr.Trip("d", new DecoyTouch { Ip = "20.0.0.2" }); // its /24 has one open: not quiet, refused in the quiet slots
        Thread.Sleep(200);
        lock (tr.calls) Assert.Equal(240, tr.calls.Count);
        for (int n = 0; n < 17; n++) dr.Trip("d", new DecoyTouch { Ip = "30." + n + ".0.1" }); // quiet networks: 16 slots
        Until(() => { lock (tr.calls) return tr.calls.Count == 256; });
        Thread.Sleep(200);
        lock (tr.calls) Assert.Equal(256, tr.calls.Count); // the 17th: past the 256 outstanding
        stall.SetResult(new TransportReply(200, null, null));
        Assert.True(dr.Drain(10000));
        Until(() => { lock (errs) return errs.Any(m => m.Contains("from one network")); }, 3000);
    }

    // ---- W11B item 25: the reporter bounds a custom ITransport that never answers (timeout + 1 s, status 0) -----------

    [Fact]
    public void CustomTransportThatNeverAnswersIsCutAtTimeoutPlusOneSecond()
    {
        var tr = new FakeTransport();
        tr.handler = c => new TaskCompletionSource<TransportReply>().Task; // never completes
        var errs = new List<string>();
        var dr = new DecoyReporter(new DecoySettings { ReportUrl = "https://c.example/r", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, TimeoutMs = 100, MaxRetries = 0, CoalesceMs = 0, OnError = e => { lock (errs) errs.Add(e.Message); } });
        var sw = Stopwatch.StartNew();
        dr.Trip("d", new DecoyTouch { Ip = "203.0.113.9" });
        Assert.True(dr.Drain(5000), "the stalled report is given up at timeout + 1 s, so drain finishes");
        Assert.True(sw.ElapsedMilliseconds < 4000, sw.ElapsedMilliseconds.ToString());
        lock (errs) Assert.Contains(errs, m => m.Contains("no answer within 1100 ms"));
        var rep = new ConsoleReporter(new ConsoleSettings { ConsoleUrl = "https://c.example", OrgId = ORG, TripKey = TRIP_KEY, Transport = tr, TimeoutMs = 100, PullSeconds = 3600, OnError = e => { lock (errs) errs.Add("console: " + e.Message); } }); // PullSeconds 0 = never: Pull() would be a no-op
        sw.Restart();
        rep.Pull();
        Assert.True(rep.Drain(5000), "the stalled pull is given up at timeout + 1 s");
        Assert.True(sw.ElapsedMilliseconds < 4000, sw.ElapsedMilliseconds.ToString());
        lock (errs) Assert.Contains(errs, m => m.StartsWith("console: ", StringComparison.Ordinal) && m.Contains("no answer within 1100 ms"));
    }

    [Fact]
    public void HttpTransportIsDisposable()
    {
        using var t = new HttpTransport(TimeSpan.FromSeconds(1));
        Assert.IsAssignableFrom<IDisposable>(t);
    }

    // ---- core fixes of the same review (REVIEW-XD-PR95 LOWs) -----------------------------------------------------------

    static readonly string RULE_SLAM = "{\"slam\":[{\"id\":\"6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}]}";

    static XDefend.Inspection Post(XDefend g, Stream body, long cl) =>
        g.Inspect(new XDefend.Request("POST", "/pay").Header("content-type", new[] { "application/json" }).Body(body, cl).Peer("203.0.113.9"));

    [Fact]
    public void DrainedOrShortBodiesAreUnreadUnderASlammedBodyRule()
    {
        var rep = new ReporterTests.Fake();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).Trap(new Trap().Slam(true)));
        rep.Apply(RULE_SLAM);
        var drained = new MemoryStream(Encoding.ASCII.GetBytes("{\"amount\":5}"));
        drained.Position = drained.Length; // an outer layer already read it
        Response r = g.Answer(Post(g, drained, 12));
        Assert.NotNull(r);
        Assert.Equal(403, r.Status);
        // an HTTP/2 body with no Content-Length (-1, never a Transfer-Encoding header) that an outer layer drained
        var drainedH2 = new MemoryStream(Encoding.ASCII.GetBytes("{\"amount\":5}"));
        drainedH2.Position = drainedH2.Length;
        Response rh2 = g.Answer(Post(g, drainedH2, -1));
        Assert.NotNull(rh2);
        Assert.Equal(403, rh2.Status);
        Response r2 = g.Answer(Post(g, new MemoryStream(Encoding.ASCII.GetBytes("{\"amount\":5}")), 64)); // short of its length
        Assert.NotNull(r2);
        Assert.Equal(403, r2.Status);
        Assert.Null(g.Answer(Post(g, new MemoryStream(Encoding.ASCII.GetBytes("{\"amount\":5}")), 12))); // whole: let through
        XDefend g2 = XDefend.Create(new Options().Hints(false));
        var d2 = new MemoryStream(new byte[12]);
        d2.Position = 12;
        Assert.Null(g2.Answer(Post(g2, d2, 12))); // no slam: unchanged
    }

    [Fact]
    public void JsNumberOfAOneElementList()
    {
        Assert.True(double.IsNaN(SlamCore.jsNum(new List<object> { true }, true)));
        Assert.Equal(5, SlamCore.jsNum(new List<object> { new List<object> { 5.0 } }, true));
        Assert.Equal(7, SlamCore.jsNum(new List<object> { "7" }, true));
        Assert.Equal(0, SlamCore.jsNum(new List<object> { null }, true));
        Assert.Equal(0, SlamCore.jsNum(new List<object>(), true));
        Assert.True(double.IsNaN(SlamCore.jsNum(new List<object> { 1.0, 2.0 }, true)));
        Assert.True(double.IsNaN(SlamCore.jsNum(new List<object> { new Dictionary<string, object>() }, true)));
    }

    [Fact]
    public void CoreNeverReferencesTheConsolePackage()
    {
        Assert.DoesNotContain(typeof(XDefend).Assembly.GetReferencedAssemblies(), a => a.Name == "Xtarwall.XDefend.Console");
        Assert.Contains(typeof(ConsoleReporter).Assembly.GetReferencedAssemblies(), a => a.Name == "Xtarwall.XDefend");
    }
}
