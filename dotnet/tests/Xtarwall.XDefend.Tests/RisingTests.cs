#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// W13U-x5: the rising field of the console's signed pull, against the shared vectors (conformance/rising-cases.json).
/// An observe rule tags a match (one more event, ruleId = the rising id); a block rule also blocks, even in observe mode,
/// never with AllowBlock false; anything malformed = no rules.
/// </summary>
public class RisingTests
{
    static Js.JsObject Cases() => ConformanceTests.O(ConformanceTests.Load("conformance/rising-cases.json"));

    static List<string> Strs(object v) => ConformanceTests.L(v).Select(x => (string)x).ToList();

    [Fact]
    public void LimitsMatchTheVectors()
    {
        var c = Cases();
        var l = ConformanceTests.O(c.get("limits"));
        Assert.Equal(RisingCore.MAX, (int)(double)l.get("maxRules"));
        Assert.Equal(RisingCore.ID_MAX, (int)(double)l.get("maxIdLength"));
        Assert.Equal(RisingCore.TAGS_MAX, (int)(double)l.get("maxTagsPerRequest"));
        Assert.Equal(RisingCore.ID_PATTERN, ConformanceTests.S(l.get("idPattern")));
        Assert.True(ConformanceTests.L(c.get("parse")).Count >= 10 && ConformanceTests.L(c.get("decide")).Count >= 8, "rising-cases.json too small");
    }

    [Fact]
    public void ParseVectors()
    {
        var fails = new List<string>();
        foreach (object x in ConformanceTests.L(Cases().get("parse")))
        {
            var pc = ConformanceTests.O(x);
            var want = new List<string>();
            foreach (object e in ConformanceTests.L(pc.get("expect")))
            {
                var eo = ConformanceTests.O(e);
                want.Add(eo.get("id") + "|" + string.Join(",", Strs(eo.get("match"))) + "|" + eo.get("action"));
            }
            var got = RisingCore.Parse(ReporterTests.ToNet(pc.get("input"))).Select(r => r.Id + "|" + string.Join(",", r.Match) + "|" + r.Action).ToList();
            if (!want.SequenceEqual(got)) fails.Add(pc.get("name") + ": got [" + string.Join("; ", got) + "], want [" + string.Join("; ", want) + "]");
        }
        Assert.True(fails.Count == 0, string.Join("\n", fails));
    }

    [Fact]
    public void DecideVectors()
    {
        var c = Cases();
        var d0 = ConformanceTests.O(c.get("defaults"));
        var fails = new List<string>();
        foreach (object x in ConformanceTests.L(c.get("decide")))
        {
            var d = ConformanceTests.O(x);
            var rq = ConformanceTests.O(d.get("request"));
            var ex = ConformanceTests.O(d.get("expect"));
            var op = d.get("options") as Js.JsObject;
            var rep = new ReporterTests.Fake();
            var local = new List<string>();
            var o = new Options().Reporter(rep).Hints(false).RateLimitOff().OnEvent(e => local.Add(e.Type + "|" + e.RuleId + "|" + e.Action));
            if (op != null && ConformanceTests.S(op.get("mode")) == "block") o.Mode(Mode.Block);
            if (op != null && op.get("allowBlock") is bool ab && !ab) o.AllowBlock(false);
            XDefend g = XDefend.Create(o);
            var ans = new Dictionary<string, object> { ["rising"] = ReporterTests.ToNet(d.get("rising")) };
            // the rules the org switched off in its console (W13U-x5F)
            if (d.get("disable") != null) ans["disable"] = ReporterTests.ToNet(d.get("disable"));
            rep.sink.Apply(ans);
            Decision dec = g.Decide(Info.Of(ConformanceTests.S(rq.get("method")), ConformanceTests.S(rq.get("url")))
                .Header("user-agent", ConformanceTests.S(d0.get("userAgent"))).Ip(ConformanceTests.S(d0.get("ip"))));
            int status = dec.Respond == null ? 200 : dec.Respond.Status;
            string wantRule = ConformanceTests.S(ex.get("rule"));
            int ws = (int)(double)ex.get("status");
            if (status != ws || dec.Rule != wantRule)
            {
                fails.Add(d.get("name") + ": got " + status + " " + dec.Rule + ", want " + ws + " " + wantRule);
                continue;
            }
            var want = new List<string>();
            if (wantRule != null)
            {
                string a = ConformanceTests.S(ex.get("action"));
                want.Add(wantRule + "|" + a);
                foreach (string t in Strs(ex.get("tags"))) want.Add(t + "|" + a);
            }
            var wantLocal = want.Select(w => "rule_match|" + w).ToList();
            lock (rep)
            {
                if (!rep.events.SequenceEqual(want)) fails.Add(d.get("name") + ": reporter events [" + string.Join(", ", rep.events) + "], want [" + string.Join(", ", want) + "]");
            }
            if (!local.SequenceEqual(wantLocal)) fails.Add(d.get("name") + ": OnEvent [" + string.Join(", ", local) + "], want [" + string.Join(", ", wantLocal) + "]");
        }
        Assert.True(fails.Count == 0, string.Join("\n", fails));
    }

    /// <summary>a list whose reading throws (a hostile value from a buggy reporter)</summary>
    sealed class Throwing : List<object>, IList
    {
        int IList.Add(object v) => throw new InvalidOperationException("boom");
        object IList.this[int i] { get => throw new InvalidOperationException("boom"); set => throw new InvalidOperationException("boom"); }
        int ICollection.Count => throw new InvalidOperationException("boom");
    }

    [Fact]
    public void ReplacedClearedAndHostileValues()
    {
        var rep = new ReporterTests.Fake();
        var errors = new List<Exception>();
        XDefend g = XDefend.Create(new Options().Reporter(rep).Hints(false).OnError(errors.Add));
        string rule = "{\"id\":\"g2.v1.x\",\"match\":[\"sqli.tautology\"],\"action\":\"block\"}";
        rep.Apply("{\"rising\":[" + rule + "]}");
        Assert.Single(g.Rising());
        Assert.Equal("block", g.Rising()[0].Action);
        // a value that is not a list clears (never the old list); the other fields still apply
        rep.Apply("{\"mode\":\"block\",\"rising\":\"nope\"}");
        Assert.Empty(g.Rising());
        Assert.Equal(Mode.Block, g.Mode);
        // an answer without the field keeps the list (only a pull answer carries rising: [] from the console package)
        rep.Apply("{\"rising\":[" + rule + "]}");
        rep.Apply("{\"mode\":\"observe\"}");
        Assert.Single(g.Rising());
        // a throw while reading the list = no rules (never the old list), told to OnError; the fields before still apply
        rep.sink.Apply(new Dictionary<string, object> { ["mode"] = "block", ["rising"] = new Throwing { 1 } });
        Assert.Empty(g.Rising());
        Assert.Equal(Mode.Block, g.Mode);
        Assert.Contains(errors, e => e.Message.Contains("rising"));
        // more than RisingCore.MAX entries: only the first RisingCore.MAX are read
        var many = string.Join(",", Enumerable.Range(0, RisingCore.MAX + 10).Select(i => "{\"id\":\"g2.v1.r" + i + "\",\"match\":[\"sqli.tautology\"]}"));
        rep.Apply("{\"rising\":[" + many + "]}");
        Assert.Equal(RisingCore.MAX, g.Rising().Count);
    }
}
