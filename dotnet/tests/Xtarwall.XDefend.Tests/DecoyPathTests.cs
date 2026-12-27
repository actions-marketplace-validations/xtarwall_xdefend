// XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
// from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or null) as JavaScript.
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Xtarwall.XDefend.Tests;

public class DecoyPathTests
{
    [Fact]
    public void EveryCaseAgreesWithJavaScript()
    {
        var d = ConformanceTests.O(ConformanceTests.Load("conformance/decoy-path-cases.json"));
        var b = DecoyGuard.Builder();
        foreach (object x in ConformanceTests.L(d.get("routes"))) b.Route((string)ConformanceTests.O(x).get("decoyId"), (string)ConformanceTests.O(x).get("path"));
        DecoyGuard g = b.Build();
        var cases = ConformanceTests.L(d.get("cases"));
        var bad = new List<string>();
        foreach (object o in cases)
        {
            var c = ConformanceTests.L(o);
            string url = (string)c[0];
            string want = c[1] is string w ? w : null;
            DecoyGuard.Hit h = g.Inspect(Info.Of("GET", url));
            string got = h?.DecoyId;
            if (want != got) bad.Add(url + " want " + want + " got " + got);
        }
        Assert.True(bad.Count == 0, bad.Count + " of " + cases.Count + " disagree: " + string.Join(" | ", bad.Take(20)));
        Assert.True(cases.Count > 5000);
    }

    /// <summary>XD045: IgnoreCase(true) agrees with JavaScript's ignoreCase on every ignoreCaseCases vector</summary>
    [Fact]
    public void IgnoreCaseCasesAgreeWithJavaScript()
    {
        var d = ConformanceTests.O(ConformanceTests.Load("conformance/decoy-path-cases.json"));
        var b = DecoyGuard.Builder().IgnoreCase(true);
        foreach (object x in ConformanceTests.L(d.get("routes"))) b.Route((string)ConformanceTests.O(x).get("decoyId"), (string)ConformanceTests.O(x).get("path"));
        DecoyGuard g = b.Build();
        var cases = ConformanceTests.L(d.get("ignoreCaseCases"));
        var bad = new List<string>();
        foreach (object o in cases)
        {
            var c = ConformanceTests.L(o);
            string url = (string)c[0];
            string want = c[1] is string w ? w : null;
            string got = g.Inspect(Info.Of("GET", url))?.DecoyId;
            if (want != got) bad.Add(url + " want " + want + " got " + got);
        }
        Assert.True(bad.Count == 0, bad.Count + " of " + cases.Count + " disagree: " + string.Join(" | ", bad.Take(20)));
        Assert.True(cases.Count > 1000);
    }

    /// <summary>XD045: off by default (as JavaScript); on, ASCII A-Z only; the route check keeps case; a server path view
    /// (what ASP.NET routes on) is compared folded too</summary>
    [Fact]
    public void IgnoreCaseIsOptInAndAsciiOnly()
    {
        DecoyGuard off = DecoyGuard.Builder().Route("d1", "/admin-old").Build();
        Assert.Null(off.Inspect(Info.Of("GET", "/ADMIN-OLD")));
        DecoyGuard on = DecoyGuard.Builder().Route("d1", "/admin-old").Route("d2", "/Old-Admin").IgnoreCase(true).Build();
        Assert.Equal("d1", on.Inspect(Info.Of("GET", "/ADMIN-OLD"))?.DecoyId);
        Assert.Equal("d1", on.Inspect(Info.Of("GET", "/Admin-Old%3Bx"))?.DecoyId);
        Assert.Equal("d2", on.Inspect(Info.Of("GET", "/old-admin"))?.DecoyId);
        Assert.Null(on.Inspect(Info.Of("GET", "/ADM\u0130N-OLD")));
        Assert.Null(on.Inspect(Info.Of("GET", "/admin-ol\u212A")));
        Assert.Equal("/admin-old\u212A\u0130", DecoyGuard.AsciiLower("/ADMIN-OLD\u212A\u0130"));
        Assert.Throws<System.ArgumentException>(() => DecoyGuard.Builder().Route("d", "/").IgnoreCase(true).Build());
        Assert.Equal("d1", on.Inspect(Info.Of("GET", "/x").PathView("/ADMIN-OLD"))?.DecoyId);
        Assert.Null(off.Inspect(Info.Of("GET", "/x").PathView("/ADMIN-OLD")));
    }

    [Fact]
    public void StructureIsNeverDecoded()
    {
        Assert.Equal("/wp-backup/", DecoyGuard.CanonicalPath("//wp-backup/;x"));
        Assert.Equal("/a", DecoyGuard.CanonicalPath("/x/%2e%2e/../a"));
        Assert.Equal("/a%2Fb%5Cc\\d%3Be", DecoyGuard.CanonicalPath("/a%2Fb%5Cc\\d%3Be"));
        Assert.Equal("/%2561", DecoyGuard.CanonicalPath("/%2561"));
    }

    /// <summary>XD042B: a route that is not already canonical is refused at config time, exactly as client.js decides</summary>
    [Fact]
    public void RouteChecksAgreeWithJavaScript()
    {
        var d = ConformanceTests.O(ConformanceTests.Load("conformance/decoy-path-cases.json"));
        var checks = ConformanceTests.L(d.get("routeChecks"));
        Assert.True(checks.Count >= 40);
        foreach (object o in checks)
        {
            var c = ConformanceTests.L(o);
            string path = (string)c[0];
            bool refused = c[1] is bool r && r;
            string err = null;
            try { DecoyGuard.Builder().Route("d-check", path).Build(); }
            catch (System.ArgumentException e) { err = e.Message; }
            if (refused) Assert.True(err != null && err.StartsWith("decoy guard: route " + Js.jsonStringify(path) + " ", System.StringComparison.Ordinal), path + ": " + err);
            else Assert.True(err == null, path + ": " + err);
        }
    }
}
