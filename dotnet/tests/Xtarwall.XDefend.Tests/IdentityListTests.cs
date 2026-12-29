using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// Row 55 + AVAD L2/L3 in the .NET port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
/// replayed on IdentityList, plus the two sequences PR #130 adds (identity-list-pending-cases.json, until it merges), then
/// thread safety.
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
        Assert.True(seqs.Count >= 18, "only " + seqs.Count + " sequences");
        foreach (var c in seqs) Replay((double)f.get("startMs"), (Js.JsObject)c);
    }

    [Fact]
    public void Orders()
    {
        var f = Cases();
        var ords = ConformanceTests.L(f.get("orders"));
        Assert.True(ords.Count >= 19, "only " + ords.Count + " orders");
        foreach (var c in ords) Replay((double)f.get("startMs"), (Js.JsObject)c);
    }

    /// the 07:16 decision (a local add never evicts a live console-order entry): PR #130's two vectors, verbatim
    [Fact]
    public void LocalCatchNeverEvictsConsoleOrders()
    {
        var f = ConformanceTests.O(ConformanceTests.Load("dotnet/tests/Xtarwall.XDefend.Tests/identity-list-pending-cases.json"));
        var seqs = ConformanceTests.L(f.get("sequences"));
        Assert.Equal(2, seqs.Count);
        foreach (var c in seqs) Replay((double)f.get("startMs"), (Js.JsObject)c);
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
}
