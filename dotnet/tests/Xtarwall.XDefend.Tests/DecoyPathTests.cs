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

    [Fact]
    public void StructureIsNeverDecoded()
    {
        Assert.Equal("/wp-backup/", DecoyGuard.CanonicalPath("//wp-backup/;x"));
        Assert.Equal("/a", DecoyGuard.CanonicalPath("/x/%2e%2e/../a"));
        Assert.Equal("/a%2Fb%5Cc\\d%3Be", DecoyGuard.CanonicalPath("/a%2Fb%5Cc\\d%3Be"));
        Assert.Equal("/%2561", DecoyGuard.CanonicalPath("/%2561"));
    }
}
