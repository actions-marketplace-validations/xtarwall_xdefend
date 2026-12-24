#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// The OnEvent sink and the pure Feeds formatters: byte-for-byte against the node-generated golden the Python and JVM
/// ports test against, one event per request (no phantom double-emit), only body.unscanned among the body.* marks, and
/// every event string valid for a JSON encoder after truncation.
/// </summary>
public class FeedsTests
{
    internal static readonly string GOLDEN = Path.Combine(ConformanceTests.Root(), "python", "tests", "fixtures", "feeds_golden.json");

    internal static Info Req(string method, string target) => Info.Of(method, target).Header("Host", "h.test");

    internal static (XDefend g, List<Event> evs, List<Exception> errs) Guard(Func<Options, Options> f)
    {
        var evs = new List<Event>();
        var errs = new List<Exception>();
        var o = new Options().Hints(false).RateLimitOff().OnError(e => { lock (errs) errs.Add(e); }).OnEvent(e => { lock (evs) evs.Add(e); });
        return (XDefend.Create(f(o)), evs, errs);
    }

    /// <summary>a strict-uploads multipart request whose one file part is opaque binary (the guard leaves it un-scanned)</summary>
    internal static XDefend.Request OpaqueUpload(string target, string ip)
    {
        var ms = new MemoryStream();
        void w(string s) { var b = Encoding.ASCII.GetBytes(s); ms.Write(b, 0, b.Length); }
        w("--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n");
        byte[] bin = new byte[256];
        for (int i = 0; i < bin.Length; i++) bin[i] = (byte)(255 - i);
        ms.Write(bin, 0, bin.Length);
        w("\r\n--XyZ--\r\n");
        byte[] body = ms.ToArray();
        return new XDefend.Request("POST", target)
            .Header("Host", new[] { "h.test" })
            .Header("Content-Type", new[] { "multipart/form-data; boundary=XyZ" })
            .Header("Content-Length", new[] { body.Length.ToString() })
            .Peer(ip)
            .Body(new MemoryStream(body), body.Length);
    }

    static string Js(object v) => JsonSerializer.Serialize(v);

    static Event FromGolden(JsonElement ev)
    {
        string S(string k) => ev.TryGetProperty(k, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
        int? asn = ev.TryGetProperty("asn", out var a) && a.ValueKind == JsonValueKind.Number ? a.GetInt32() : null;
        return new Event(S("type"), S("action"), S("ruleId"), S("ref"), S("method"), S("path"), S("ip"), asn, S("country"), S("userAgent"),
            ev.GetProperty("timestamp").GetDouble());
    }

    static Feeds.FeedOptions OptsFromGolden(JsonElement o)
    {
        string S(JsonElement e, string k) => e.TryGetProperty(k, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
        var fo = new Feeds.FeedOptions { ProductVersion = S(o, "productVersion"), RepoId = S(o, "repoId") };
        if (o.TryGetProperty("product", out var p) && p.ValueKind == JsonValueKind.Object)
            fo.Product = new Feeds.FeedProduct { Name = S(p, "name"), Vendor = S(p, "vendor"), Url = S(p, "url"), Version = S(p, "version") };
        return fo;
    }

    [Fact]
    public void Formatters_MatchTheNodeGolden_ByteForByte()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(GOLDEN));
        var root = doc.RootElement;
        Assert.Equal(root.GetProperty("columns").EnumerateArray().Select(x => x.GetString()), Feeds.SiemColumns);
        int n = 0;
        foreach (var c in root.GetProperty("cases").EnumerateObject())
        {
            Event ev = FromGolden(c.Value.GetProperty("ev"));
            var opts = OptsFromGolden(c.Value.GetProperty("opts"));
            Assert.True(c.Value.GetProperty("severity").GetString() == Feeds.FeedSeverity(ev), c.Name);
            Assert.True(c.Value.GetProperty("describe").GetString() == Feeds.DescribeFeedEvent(ev), c.Name);
            // order-sensitive: the same encoder writes both, so equal text proves the keys, their order and the values match
            Assert.True(Js(c.Value.GetProperty("ocsf")) == Js(Feeds.ToOcsf(ev, opts)), "ocsf " + c.Name + "\n" + Js(Feeds.ToOcsf(ev, opts)));
            Assert.True(Js(c.Value.GetProperty("ecs")) == Js(Feeds.ToEcs(ev, opts)), "ecs " + c.Name + "\n" + Js(Feeds.ToEcs(ev, opts)));
            Assert.True(Js(c.Value.GetProperty("siem")) == Js(Feeds.ToSiemEvent(ev, opts)), "siem " + c.Name + "\n" + Js(Feeds.ToSiemEvent(ev, opts)));
            Assert.DoesNotContain("proven", Js(Feeds.ToOcsf(ev, opts)));
            n++;
        }
        Assert.Equal(11, n); // incl. the empty-ruleid, empty-ref, empty-ip and asn-zero edge cases
        var h = root.GetProperty("hmac");
        Assert.Equal(h.GetProperty("token").GetString(), Identity.HashIdentity(h.GetProperty("secret").GetString(), h.GetProperty("value").GetString()));
    }

    [Fact]
    public void FeedSeverity_Levels()
    {
        Event E(string t, string a) => new Event(t, a, null, null, "GET", "/", null, 0, null, null, 1);
        Assert.Equal("low", Feeds.FeedSeverity(E("rule_match", "observed")));
        Assert.Equal("medium", Feeds.FeedSeverity(E("rule_match", "blocked")));
        Assert.Equal("high", Feeds.FeedSeverity(E("decoy_hit", "blocked")));
        Assert.Equal("high", Feeds.FeedSeverity(E("slam_blocked", "blocked")));
    }

    [Fact]
    public void RuleMatch_EmitsOneEvent_InBothModes_WithNoQueryAndNoBody()
    {
        foreach (var mode in new[] { Mode.Observe, Mode.Block })
        {
            var (g, evs, _) = Guard(o => o.Mode(mode));
            Decision d = g.Decide(Req("GET", "/.env?zzq=1").Header("User-Agent", "ua/1").Ip("203.0.113.5").Asn(64500).Country("US"));
            Assert.NotNull(d.Rule);
            var ev = Assert.Single(evs);
            Assert.Equal("rule_match", ev.Type);
            Assert.Equal(mode == Mode.Block ? "blocked" : "observed", ev.Action);
            Assert.Equal(d.Rule, ev.RuleId);
            Assert.Equal("/.env", ev.Path);
            Assert.Equal(("GET", "203.0.113.5", 64500, "US", "ua/1"), (ev.Method, ev.Ip, ev.Asn, ev.Country, ev.UserAgent));
            Assert.DoesNotContain("zzq", Js(Feeds.ToOcsf(ev)));
        }
    }

    [Fact]
    public void NoSink_IsZeroChange_AndAThrowingSink_NeverChangesTheAnswer()
    {
        var plain = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).RateLimitOff());
        var errs = new List<Exception>();
        var broken = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).RateLimitOff()
            .OnError(errs.Add).OnEvent(_ => throw new InvalidOperationException("sink down")));
        foreach (string t in new[] { "/.env", "/ok", "/a?q=%27%20union%20select%201--" })
        {
            Decision a = plain.Decide(Req("GET", t)), b = broken.Decide(Req("GET", t));
            Assert.Equal(a.ToString(), b.ToString());
        }
        Assert.Contains(errs, e => e.Message == "sink down");
    }

    [Fact]
    public void BodyMarks_OnlyUnscannedReachesOnEvent()
    {
        // body.uninspectable: a non-UTF-8 form with %80-%FF escapes
        var (g1, e1, _) = Guard(o => o.Mode(Mode.Observe));
        byte[] form = Encoding.ASCII.GetBytes("a=%E9");
        using (var ins = g1.Inspect(new XDefend.Request("POST", "/f").Header("Host", new[] { "h.test" })
                   .Header("Content-Type", new[] { "application/x-www-form-urlencoded; charset=iso-8859-1" })
                   .Header("Content-Length", new[] { form.Length.ToString() }).Body(new MemoryStream(form), form.Length)))
        {
            Assert.Equal("body.uninspectable", g1.Reported(ins));
            Assert.Empty(e1);
        }
        // body.too-large: past MaxRead, block mode answers 413 and emits nothing
        var (g2, e2, _) = Guard(o => o.Mode(Mode.Block).MaxRead(16));
        byte[] big = Encoding.ASCII.GetBytes(new string('x', 200));
        using (var ins = g2.Inspect(new XDefend.Request("POST", "/t").Header("Host", new[] { "h.test" })
                   .Header("Content-Type", new[] { "text/plain" }).Header("Content-Length", new[] { "200" }).Body(new MemoryStream(big), 200)))
        {
            Assert.Equal(413, g2.Answer(ins).Status);
            Assert.Empty(e2);
        }
        // body.unscanned: exactly one event, however often Answer / Reported run
        foreach (var mode in new[] { Mode.Observe, Mode.Block })
        {
            var (g3, e3, _) = Guard(o => o.Mode(mode).StrictUploads(true));
            using var ins = g3.Inspect(OpaqueUpload("/up", "203.0.113.9"));
            Assert.Equal("unscanned", ins.Unread);
            g3.Answer(ins);
            g3.Reported(ins);
            g3.Answer(ins);
            var ev = Assert.Single(e3);
            Assert.Equal(("rule_match", "body.unscanned", mode == Mode.Block ? "blocked" : "observed"), (ev.Type, ev.RuleId, ev.Action));
        }
    }

    [Fact]
    public void PhantomDoubleEmit_EarlyAnswersEmitExactlyOneEvent()
    {
        // an early decoy answer on a strict upload: one decoy_hit, no body.unscanned on top
        var decoys = DecoyGuard.Builder().Route("d1", "/up").Build();
        var (g, evs, _) = Guard(o => o.Mode(Mode.Block).StrictUploads(true).Decoys(decoys));
        using (var ins = g.Inspect(OpaqueUpload("/up", "203.0.113.9")))
        {
            Assert.NotNull(g.Answer(ins));
            var ev = Assert.Single(evs);
            Assert.Equal(("decoy_hit", "d1"), (ev.Type, ev.Ref));
        }
        // the source is now blocked: its next strict upload is answered 403 with NO event at all
        evs.Clear();
        using (var ins = g.Inspect(OpaqueUpload("/other", "203.0.113.9")))
        {
            Assert.Equal(403, g.Answer(ins).Status);
            Assert.Empty(evs);
        }
        // an identity deny on a strict upload: one identity_denied, no body.unscanned on top
        string secret = "k", tok = Identity.HashIdentity(secret, "bob");
        var (g2, e2, _) = Guard(o => o.Mode(Mode.Block).StrictUploads(true).IdentityTimeoutMs(5000).DenyList(new[] { tok })
            .IdentityOf(i => new[] { Identity.HashIdentity(secret, "bob") }));
        using (var ins = g2.Inspect(OpaqueUpload("/up", "198.51.100.1")))
        {
            Assert.Equal(403, g2.Answer(ins).Status);
            var ev = Assert.Single(e2);
            Assert.Equal("identity_denied", ev.Type);
        }
    }

    static bool WellFormed(string s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { i++; continue; }
            if (char.IsSurrogate(s[i])) return false;
        }
        return true;
    }

    static IEnumerable<string> Strings(object v)
    {
        if (v is string s) { yield return s; yield break; }
        if (v is IDictionary d) foreach (DictionaryEntry e in d) { yield return (string)e.Key; foreach (var x in Strings(e.Value)) yield return x; }
        else if (v is IEnumerable l) foreach (var o in l) foreach (var x in Strings(o)) yield return x;
    }

    [Fact]
    public void EventStrings_StayValidAfterTruncation_AndEveryFormatterSerialises()
    {
        string pairAtCut = new string('a', 511) + "😀" + "tail"; // a 512-unit cut would split the pair
        string lone = "bad\uD800ua\uDC00x";
        string invalidBytes = Encoding.UTF8.GetString(new byte[] { 0x75, 0xff, 0xfe, 0xc3 });
        var strict = new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        foreach (string ua in new[] { pairAtCut, lone, invalidBytes })
        {
            var (g, evs, _) = Guard(o => o.Mode(Mode.Observe));
            g.Decide(Info.Of("G\uD800T", "/.env\uD800/x").Header("User-Agent", ua).Ip("203.0.113.5\uDC00"));
            var ev = Assert.Single(evs);
            Assert.True(ev.UserAgent.Length <= 512);
            foreach (string s in new[] { ev.UserAgent, ev.Method, ev.Path, ev.Ip }) Assert.True(WellFormed(s), s);
            foreach (var f in new object[] { Feeds.ToOcsf(ev), Feeds.ToEcs(ev), Feeds.ToSiemEvent(ev) })
            {
                foreach (string s in Strings(f)) Assert.True(WellFormed(s));
                Assert.NotEmpty(JsonSerializer.Serialize(f));
                Assert.NotEmpty(JsonSerializer.Serialize(f, strict));
                using var w = new Utf8JsonWriter(new MemoryStream(), new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
                JsonSerializer.Serialize(w, f);
            }
        }
        Assert.Equal(511, Event.Cut(pairAtCut, 512).Length);
    }

    /// <summary>the response_tripwire golden (written by scripts/gen-feeds-golden.mjs from feeds.js): every not_scannable
    /// reason gets feeds.js's own sentence and severity (FIX-LIST-XDB #20)</summary>
    [Fact]
    public void TripwireNotScannableSentencesMatchFeedsJs()
    {
        var path = Path.Combine(ConformanceTests.Root(), "python", "tests", "fixtures", "tripwire_feed_golden.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var seen = new List<string>();
        foreach (var r in doc.RootElement.EnumerateArray())
        {
            var e = r.GetProperty("ev");
            string S(string k) => e.TryGetProperty(k, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            var reason = S("reason");
            if (S("action") != "not_scannable" || reason == "scan_timeout") continue;
            var ev = new Event(S("type"), S("action"), null, null, S("method"), S("path"), S("ip"), 0, null, S("userAgent"), 0).Because(reason);
            Assert.Equal(r.GetProperty("message").GetString(), Feeds.DescribeFeedEvent(ev));
            Assert.Equal(r.GetProperty("severity").GetString(), Feeds.FeedSeverity(ev));
            seen.Add(reason ?? "");
        }
        foreach (var want in new[] { "charset", "partial", "encoding", "offload", "upgrade", "unscanned", "async" })
            Assert.Contains(want, seen);
    }
}

