// Latency micro-bench for the .NET guard: the per-request cost of XDefend.Decide(info), the one call the ASP.NET Core
// middleware makes per request. Not part of the NuGet package (it lives outside dotnet/). From the repo root:
//
//   dotnet run -c Release --project bench/latency/dotnet -- [--passes 50] [--warmup 10] [--out FILE]
//
// Method: the same as bench/latency/js.mjs (read its header) and docs/LATENCY.md: the conformance corpus in file order,
// ONE long-lived guard (block, contain on, hints off, no reporter, other options default), the conformance decoys
// (blockSeconds 0), an injected clock (+60,000 ms per call), validation before and after timing, warm-up, then N passes
// timing each request with the guard and then with a no-op of the same shape (the "guard off" baseline). Each request is
// built as dotnet/tests/.../ConformanceTests.cs builds it, through the public API (Info.Of, Header for lower-case names,
// Ip, Body / ParsedBody). A JSON object or array body is parsed ONCE at setup by the guard's own JSON reader (reached by
// reflection: it is internal), so ParsedBody gets the same value the conformance test passes. A fresh Info is built for
// every call on BOTH sides, before the timer starts. Microseconds, rounded UP.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xtarwall.XDefend;

static class LatencyBench
{
    sealed class Req
    {
        public string Id, Method, Url, Ip, Cls, WantRule, WantText;
        public int WantStatus;
        public bool WantPass;
        public List<KeyValuePair<string, string>> Headers = new();
        public string BodyText;
        public object BodyParsed;
        public bool HasBody, BodyIsText;
    }

    static string Arg(string[] a, string name, string dflt)
    {
        for (int i = 0; i + 1 < a.Length; i++) if (a[i] == "--" + name) return a[i + 1];
        return dflt;
    }

    static Info MakeInfo(Req r)
    {
        var info = Info.Of(r.Method, r.Url);
        foreach (var h in r.Headers) info.Header(h.Key, h.Value);
        info.Ip(r.Ip);
        if (r.HasBody)
        {
            if (r.BodyIsText) info.Body(r.BodyText);
            else info.ParsedBody(r.BodyParsed);
        }
        return info;
    }

    static bool Same(Decision d, Req r)
    {
        if (!string.Equals(d.Rule, r.WantRule, StringComparison.Ordinal)) return false;
        if ((d.Respond == null) != r.WantPass) return false;
        if (r.WantPass) return true;
        return d.Respond.Status == r.WantStatus && string.Equals(d.Respond.Text, r.WantText, StringComparison.Ordinal);
    }

    static Decision Off(Info info) => null;

    static double Up(double x) => Math.Ceiling(x * 10) / 10;

    static double Pct(double[] s, double q) => s[Math.Max(0, (int)Math.Ceiling(q * s.Length) - 1)];

    static double[] Stats(double[] a)
    {
        var s = (double[])a.Clone();
        Array.Sort(s);
        return new[] { s.Length, Pct(s, 0.5), Pct(s, 0.95), Pct(s, 0.99), s[^1], s.Average() };
    }

    static readonly string[] Keys = { "p50", "p95", "p99", "max", "mean" };

    static JsonObject Rounded(double[] st)
    {
        var o = new JsonObject { ["n"] = (long)st[0] };
        for (int k = 0; k < Keys.Length; k++) o[Keys[k]] = Up(st[k + 1]);
        return o;
    }

    static JsonArray LoadAvg()
    {
        try
        {
            if (File.Exists("/proc/loadavg"))
            {
                var f = File.ReadAllText("/proc/loadavg").Trim().Split(' ');
                return new JsonArray(R2(f[0]), R2(f[1]), R2(f[2]));
            }
        }
        catch (Exception) { }
        return null;
    }

    static double R2(string x) => Math.Round(double.Parse(x, System.Globalization.CultureInfo.InvariantCulture), 2);

    static string CpuModel()
    {
        try
        {
            if (File.Exists("/proc/cpuinfo"))
                foreach (var line in File.ReadLines("/proc/cpuinfo"))
                    if (line.StartsWith("model name", StringComparison.Ordinal)) return line.Split(':', 2)[1].Trim();
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                var p = Process.Start(new ProcessStartInfo("sysctl", "-n machdep.cpu.brand_string") { RedirectStandardOutput = true });
                var s = p.StandardOutput.ReadToEnd().Trim();
                p.WaitForExit();
                if (s.Length > 0) return s;
            }
        }
        catch (Exception) { }
        return "unknown";
    }

    static int Main(string[] a)
    {
        int passes = int.Parse(Arg(a, "passes", "50")), warmup = int.Parse(Arg(a, "warmup", "10"));
        string root = Path.GetFullPath(Arg(a, "root", "."));
        string outPath = Arg(a, "out", Path.Combine(root, "bench", "latency", "results-dotnet.json"));
        byte[] raw = File.ReadAllBytes(Path.Combine(root, "conformance", "cases.json"));
        using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 10000 });
        var cases = doc.RootElement;

        // the guard's own JSON reader (internal Js.jsonParse), used once per body at setup only
        var asm = typeof(XDefend).Assembly;
        var jsonParse = asm.GetType("Xtarwall.XDefend.Js", true).GetMethod("jsonParse", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
            ?? throw new InvalidOperationException("Js.jsonParse not found");

        var dd = cases.GetProperty("decoys");
        var db = DecoyGuard.Builder().BlockSeconds(0);
        foreach (var r in dd.GetProperty("routes").EnumerateArray()) db.Route(r.GetProperty("decoyId").GetString(), r.GetProperty("path").GetString());
        foreach (var r in dd.GetProperty("canaries").EnumerateArray()) db.Canary(r.GetProperty("decoyId").GetString(), r.GetProperty("sha256").GetString());
        foreach (var r in dd.GetProperty("records").EnumerateArray()) db.Record(r.GetProperty("decoyId").GetString(), r.GetProperty("ref").GetString());
        double clock = 1_700_000_000_000.0;
        var guard = XDefend.Create(new Options().Mode(Mode.Block).Contain(true).Hints(false).Decoys(db.Build()).Now(() => clock += 60_000.0));

        static string Str(JsonElement o, string k) => o.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        var reqs = new List<Req>();
        foreach (var c in cases.GetProperty("requests").EnumerateArray())
        {
            var rq = c.GetProperty("request");
            var want = c.GetProperty("block");
            var r = new Req { Id = Str(c, "id"), Method = Str(rq, "method"), Url = Str(rq, "url"), Ip = Str(rq, "ip"), WantRule = Str(want, "rule") };
            if (rq.TryGetProperty("headers", out var hh) && hh.ValueKind == JsonValueKind.Object)
                foreach (var h in hh.EnumerateObject())
                    if (h.Name == h.Name.ToLowerInvariant()) r.Headers.Add(new(h.Name, h.Value.GetString()));
            if (rq.TryGetProperty("body", out var b) && b.ValueKind != JsonValueKind.Null && b.ValueKind != JsonValueKind.Undefined)
            {
                r.HasBody = true;
                if (b.ValueKind == JsonValueKind.String) { r.BodyIsText = true; r.BodyText = b.GetString(); }
                else r.BodyParsed = jsonParse.Invoke(null, new object[] { b.GetRawText() });
            }
            var resp = want.GetProperty("respond");
            r.WantPass = resp.ValueKind == JsonValueKind.Null;
            if (!r.WantPass) { r.WantStatus = resp.GetProperty("status").GetInt32(); r.WantText = Str(resp, "text"); }
            r.Cls = r.WantRule != null ? "attack" : !r.WantPass ? "decoy" : "benign";
            reqs.Add(r);
        }
        int n = reqs.Count;

        bool Validate(string when)
        {
            var bad = new List<string>();
            foreach (var r in reqs)
            {
                var d = guard.Decide(MakeInfo(r));
                if (!Same(d, r)) bad.Add($"{r.Id}: got {d} want rule={r.WantRule} status={(r.WantPass ? "pass" : r.WantStatus.ToString())}");
            }
            if (bad.Count == 0) return true;
            Console.Error.WriteLine($"validation failed {when} timing ({bad.Count}):\n" + string.Join("\n", bad.Take(20)));
            return false;
        }

        var load0 = LoadAvg();
        if (!Validate("before")) return 1;
        var G = new double[n * passes];
        var B = new double[n * passes];
        var ig = new Info[n];
        var ib = new Info[n];
        double tick = 1e6 / Stopwatch.Frequency;
        long sink = 0;
        for (int p = 0; p < warmup + passes; p++)
        {
            int k0 = (p - warmup) * n;
            bool timed = p >= warmup;
            for (int i = 0; i < n; i++) { ig[i] = MakeInfo(reqs[i]); ib[i] = MakeInfo(reqs[i]); }
            for (int i = 0; i < n; i++)
            {
                long t0 = Stopwatch.GetTimestamp();
                var d = guard.Decide(ig[i]);
                long t1 = Stopwatch.GetTimestamp();
                if (d != null) sink++;
                if (timed) G[k0 + i] = (t1 - t0) * tick;
            }
            for (int i = 0; i < n; i++)
            {
                long t0 = Stopwatch.GetTimestamp();
                var d = Off(ib[i]);
                long t1 = Stopwatch.GetTimestamp();
                if (d != null) sink++;
                if (timed) B[k0 + i] = (t1 - t0) * tick;
            }
        }
        if (!Validate("after")) return 1;
        var load1 = LoadAvg();

        var results = new JsonObject();
        double[] gAll = null;
        foreach (var cls in new[] { "all", "benign", "attack", "decoy" })
        {
            var idx = Enumerable.Range(0, n).Where(i => cls == "all" || reqs[i].Cls == cls).ToArray();
            var gs = new List<double>();
            var bs = new List<double>();
            for (int p = 0; p < passes; p++) foreach (var i in idx) { gs.Add(G[p * n + i]); bs.Add(B[p * n + i]); }
            var g = Stats(gs.ToArray());
            var bb = Stats(bs.ToArray());
            if (cls == "all") gAll = g;
            var added = new JsonObject();
            for (int k = 0; k < Keys.Length; k++) added[Keys[k]] = Up(g[k + 1] - bb[k + 1]);
            results[cls] = new JsonObject { ["guard"] = Rounded(g), ["baseline"] = Rounded(bb), ["added"] = added };
        }
        string guardVersion = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0] ?? asm.GetName().Version?.ToString();
        string where = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != null
            ? $"GitHub-hosted runner ({Environment.GetEnvironmentVariable("RUNNER_OS")}, {Environment.GetEnvironmentVariable("RUNNER_ARCH")})" : "local machine";
        var classes = new JsonObject();
        foreach (var c in new[] { "benign", "attack", "decoy" }) classes[c] = reqs.Count(r => r.Cls == c);
        var res = new JsonObject
        {
            ["format"] = "xdefend-latency", ["formatVersion"] = 1, ["runtime"] = "dotnet",
            ["runtimeVersion"] = RuntimeInformation.FrameworkDescription + (System.Runtime.GCSettings.IsServerGC ? " (server GC)" : " (workstation GC)"),
            ["guardVersion"] = guardVersion, ["call"] = "XDefend.Decide(info)", ["where"] = where,
            ["generatedAt"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", System.Globalization.CultureInfo.InvariantCulture),
            ["machine"] = new JsonObject { ["os"] = RuntimeInformation.OSDescription, ["arch"] = RuntimeInformation.OSArchitecture.ToString(), ["cpu"] = CpuModel(), ["cores"] = Environment.ProcessorCount },
            ["loadAverage"] = new JsonObject { ["before"] = load0, ["after"] = load1 },
            ["corpus"] = new JsonObject { ["file"] = "conformance/cases.json", ["sha256"] = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant(), ["requests"] = n, ["classes"] = classes },
            ["options"] = new JsonObject { ["mode"] = "block", ["contain"] = true, ["hints"] = false, ["reporter"] = "none (console off)", ["decoys"] = "conformance decoys, blockSeconds 0",
                ["clock"] = "injected, +60000 ms per decide call", ["other"] = "defaults" },
            ["method"] = new JsonObject { ["warmupPasses"] = warmup, ["timedPasses"] = passes, ["timedCallsPerSide"] = n * passes, ["timer"] = "Stopwatch.GetTimestamp()",
                ["percentile"] = "nearest rank", ["rounding"] = "up to 0.1 us", ["added"] = "guard minus baseline at each percentile",
                ["info"] = "a fresh Info per call on both sides, built before the timer starts" },
            ["validation"] = new JsonObject { ["checked"] = n * 2, ["mismatches"] = 0 },
            ["unit"] = "microseconds",
            ["results"] = results,
            ["requestsPerSecondOneCore"] = (long)Math.Floor(1e6 / gAll[5]),
        };
        File.WriteAllText(outPath, res.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
        var all = results["all"]["added"];
        var ben = results["benign"]["added"];
        Console.WriteLine($"dotnet: all p50 +{all["p50"]} us, p99 +{all["p99"]} us | benign p50 +{ben["p50"]} us, p99 +{ben["p99"]} us | {res["requestsPerSecondOneCore"]} req/s one core | load {load0?.ToJsonString()} -> {load1?.ToJsonString()} | {outPath} (sink {sink})");
        return 0;
    }
}
