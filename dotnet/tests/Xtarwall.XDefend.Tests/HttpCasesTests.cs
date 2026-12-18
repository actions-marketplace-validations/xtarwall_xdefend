#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Xunit;
using Xunit.Abstractions;
using static Xtarwall.XDefend.Tests.ConformanceTests;

namespace Xtarwall.XDefend.Tests;

/// <summary>conformance/http-cases.json: whole HTTP requests as raw bytes through a real Kestrel and the middleware.</summary>
public class HttpCasesTests
{
    readonly ITestOutputHelper log;

    public HttpCasesTests(ITestOutputHelper log) { this.log = log; }

    [Fact]
    public async Task EveryCaseThroughKestrel()
    {
        var c = O(Load("conformance/http-cases.json"));
        var cases = L(c.get("cases"));
        var listed = new Dictionary<string, Js.JsObject>(StringComparer.Ordinal);
        foreach (var x in L(O(Js.jsonParse(File.ReadAllText(Path.Combine(Root(), "dotnet", "tests", "http-cases-dotnet.json")))).get("cases")))
            listed[S(O(x).get("id"))] = O(x);
        await using var block = await Kestrel.Start(o => o.Mode(Mode.Block).RateLimitOff()); // a fresh guard per case: no carried-over holds
        await using var observe = await Kestrel.Start(o => o.Mode(Mode.Observe).RateLimitOff());
        // strictUploads is server-level under Kestrel (the option is set when the guard is built), so the strict cases run
        // against a strict guard; the control case (m-strict-off) uses the plain pair
        await using var blockStrict = await Kestrel.Start(o => o.Mode(Mode.Block).RateLimitOff().StrictUploads(true));
        await using var observeStrict = await Kestrel.Start(o => o.Mode(Mode.Observe).RateLimitOff().StrictUploads(true));
        // the capabilities this port's adapter advertises; a case requiring one it does not is skipped (conformance/README.md)
        var caps = new HashSet<string>(StringComparer.Ordinal) { "strictUploads" };
        var bad = new List<string>();
        var got = new List<string>();
        int pass = 0;
        foreach (var x in cases)
        {
            var k = O(x);
            string id = S(k.get("id"));
            // capability-gating (conformance/README.md): a case requiring a capability this port does not advertise is skipped
            if (k.get("requires") is List<object> rq && rq.Any(r => !caps.Contains(S(r)))) continue;
            bool strict = k.get("options") is Js.JsObject op && true.Equals(op.get("strictUploads"));
            var headers = L(k.get("headers")).Select(h => new[] { S(L(h)[0]), S(L(h)[1]) }).ToList();
            byte[] body = k.get("body64") is string b64 ? Convert.FromBase64String(b64) : Array.Empty<byte>();
            bool chunked = true.Equals(k.get("chunked"));
            string target = S(k.get("target"));
            string path = "/body";
            var raw = Kestrel.Raw(S(k.get("method")), target, headers, body, chunked);
            var rb = await (strict ? blockStrict : block).Send(raw);
            var ro = await (strict ? observeStrict : observe).Send(raw);
            int wantBlock = Spec.num(k.get("block"));
            bool wantObserve = true.Equals(k.get("observe"));
            bool reported = ro.Headers.TryGetValue("x-reported", out var rep) && rep.Length > 0;
            bool bodyIntact = ro.Status != 200 || ro.Body.StartsWith("len=" + body.Length + ";sha=" + Kestrel.Sha(body), StringComparison.Ordinal);
            string line = id + ": block " + rb.Status + " observe " + ro.Status + (reported ? " reported " + rep : " not reported") + (bodyIntact ? "" : " BODY CHANGED " + ro.Body);
            got.Add(line);
            if (listed.TryGetValue(id, out var l))
            {
                // a listed deviation: the .NET answer must be exactly the one written down (with its proof)
                int lb = Spec.num(O(l.get("dotnet")).get("block"));
                bool lo = true.Equals(O(l.get("dotnet")).get("observe"));
                if (rb.Status != lb || reported != lo || rb.Body.StartsWith("len=", StringComparison.Ordinal) || ro.Body.StartsWith("len=", StringComparison.Ordinal)) bad.Add(id + " (listed) got " + line + ", listed block " + lb + " observe " + lo);
                else pass++;
                continue;
            }
            bool ok = rb.Status == wantBlock && reported == wantObserve && ro.Status == 200 && bodyIntact;
            if (!ok) bad.Add(id + " [" + S(k.get("about")) + "] got " + line + "; want block " + wantBlock + " observe " + wantObserve);
            else pass++;
            _ = path;
        }
        log.WriteLine("http-cases: " + pass + " of " + cases.Count + " through Kestrel");
        foreach (var g in got) log.WriteLine(g);
        Assert.True(bad.Count == 0, bad.Count + " differences\n" + string.Join("\n", bad));
    }
}
