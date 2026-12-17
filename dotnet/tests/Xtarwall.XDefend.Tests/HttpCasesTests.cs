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
        var bad = new List<string>();
        var got = new List<string>();
        int pass = 0;
        foreach (var x in cases)
        {
            var k = O(x);
            string id = S(k.get("id"));
            // capability-gating (conformance/README.md): this port advertises no extra capability yet, so a case that
            // requires one (e.g. strictUploads) is skipped. A follow-on wave adds strictUploads to the middleware.
            if (k.get("requires") is List<object> rq && rq.Count > 0) continue;
            var headers = L(k.get("headers")).Select(h => new[] { S(L(h)[0]), S(L(h)[1]) }).ToList();
            byte[] body = k.get("body64") is string b64 ? Convert.FromBase64String(b64) : Array.Empty<byte>();
            bool chunked = true.Equals(k.get("chunked"));
            string target = S(k.get("target"));
            string path = "/body";
            var raw = Kestrel.Raw(S(k.get("method")), target, headers, body, chunked);
            var rb = await block.Send(raw);
            var ro = await observe.Send(raw);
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
