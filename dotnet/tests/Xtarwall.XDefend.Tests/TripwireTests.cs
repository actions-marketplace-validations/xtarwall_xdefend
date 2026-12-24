using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xtarwall.XDefend.AspNetCore;
using Xunit;
using static Xtarwall.XDefend.Tests.ConformanceTests;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// The response tripwire on the shared vectors (conformance/tripwire-cases.json) through a real Kestrel and the
/// middleware, raw HTTP/1.0 over a socket, using expectStrict where a case has it (this port advertises "flush", "charset",
/// "partial", "bom" and "offload"; it skips "untypedOptions", which a typed API cannot express, and any case with a chunk type it does not
/// know). Then the edges the vectors do not reach: BodyWriter,
/// WriteAsJsonAsync, SendFileAsync, StartAsync, Response.Clear(), an exception, charsets, the request a block-mode app sees.
/// </summary>
public class TripwireTests
{
    static readonly HashSet<string> Caps = new(StringComparer.Ordinal) { "flush", "charset", "partial", "bom", "offload" };
    const string Marker = "CANARY_7f3a9b2c4d";

    static Js.JsObject Cases() => O(Load("conformance/tripwire-cases.json"));

    static bool Skipped(Js.JsObject c) => L(c.get("requires")).Any(r => !Caps.Contains((string)r));

    /// <summary>the option on the typed API; false = the case needs untypedOptions</summary>
    static bool Apply(object v, Options o)
    {
        if (v == null || v == Js.NULL || false.Equals(v)) return true;
        if (v is not Js.JsObject t) return false;
        List<string> markers = null;
        object m = t.get("markers");
        if (m != null)
        {
            if (m is not List<object> l) return false;
            markers = new List<string>();
            foreach (object x in l)
            {
                if (x is not string s) return false;
                markers.Add(s);
            }
        }
        double? max = null;
        object ms = t.get("maxScan");
        if (ms != null && ms != Js.NULL)
        {
            if (ms is not double d) return false;
            max = d;
        }
        object to = t.get("onTimeout");
        if (to != null && to is not string) return false;
        o.ResponseTripwire(markers, max, (string)to);
        return true;
    }

    /// <summary>a case's chunks as bytes: a string (UTF-8), { pad: n } (n 'x' bytes), { hex: "..." }; null = a chunk type
    /// this runner does not know (the case is skipped, never failed)</summary>
    static List<byte[]> Chunks(object v)
    {
        var out_ = new List<byte[]>();
        foreach (object ch in L(v))
        {
            if (ch is string s) out_.Add(Encoding.UTF8.GetBytes(s));
            else if (ch is Js.JsObject p && p.keys.Count == 1 && p.get("pad") is double n) out_.Add(Enumerable.Repeat((byte)'x', (int)n).ToArray());
            else if (ch is Js.JsObject h && h.keys.Count == 1 && h.get("hex") is string x) out_.Add(Convert.FromHexString(x));
            else return null;
        }
        return out_;
    }

    internal sealed class Reply
    {
        internal int Status;
        internal Dictionary<string, string> Headers = new(StringComparer.OrdinalIgnoreCase);
        internal byte[] Body = Array.Empty<byte>();
        internal string Text => Encoding.UTF8.GetString(Body);
    }

    internal static async Task<Reply> Get(int port, string extra = "")
    {
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, port);
        var s = c.GetStream();
        await s.WriteAsync(Encoding.ASCII.GetBytes("GET /export?token=SECRET HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: tripwire-conformance/1\r\n" + extra + "\r\n"));
        var buf = new MemoryStream();
        using var cts = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(20));
        await s.CopyToAsync(buf, cts.Token);
        var all = buf.ToArray();
        int he = -1;
        for (int i = 0; i + 4 <= all.Length; i++) if (all[i] == '\r' && all[i + 1] == '\n' && all[i + 2] == '\r' && all[i + 3] == '\n') { he = i; break; }
        var r = new Reply();
        var lines = Encoding.ASCII.GetString(all, 0, he).Split("\r\n");
        r.Status = int.Parse(lines[0].Split(' ')[1]);
        foreach (var l in lines.Skip(1))
        {
            int i = l.IndexOf(':');
            if (i > 0) r.Headers[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
        }
        r.Body = all.Skip(he + 4).ToArray();
        return r;
    }

    static async Task<List<Event>> Wait(List<Event> evs, int n)
    {
        for (int i = 0; i < 100; i++)
        {
            lock (evs) if (evs.Count(e => e.Type == "response_tripwire") >= n) break;
            await Task.Delay(10);
        }
        await Task.Delay(20);
        lock (evs) return evs.Where(e => e.Type == "response_tripwire").ToList();
    }

    static Task<Kestrel> Serve(Action<Options> configure, RequestDelegate handler) =>
        Kestrel.Start(configure, null, app => app.MapGet("/export", handler), true);

    [Fact]
    public void LimitsMatchTheSharedFile()
    {
        var l = O(Cases().get("limits"));
        Assert.Equal(8.0, l.get("markerMinLength"));
        Assert.Equal(512.0, l.get("markerMaxLength"));
        Assert.Equal(256.0, l.get("markerMaxCount"));
        var m = O(l.get("maxScan"));
        Assert.Equal(new object[] { 65536.0, 256.0, 262144.0 }, new[] { m.get("default"), m.get("min"), m.get("max") });
    }

    [Fact]
    public void OptionCases()
    {
        int ran = 0, skip = 0;
        foreach (var x in L(Cases().get("options")))
        {
            var c = O(x);
            string id = S(c.get("id"));
            var o = new Options().Hints(false);
            if (Skipped(c) || !Apply(c.get("tripwire"), o)) { skip++; continue; }
            ran++;
            var ex = O(c.get("expect"));
            string throws = S(ex.get("throws"));
            if (throws != null)
            {
                var e = Assert.Throws<ArgumentException>(() => XDefend.Create(o));
                Assert.True(e.Message.Contains(throws), id + ": " + e.Message);
                continue;
            }
            var g = XDefend.Create(o);
            int count = (int)(double)ex.get("count");
            Assert.True((bool)ex.get("on") == (g.trip != null), id);
            if (g.trip == null) continue;
            var t = c.get("tripwire") as Js.JsObject;
            byte[] body = Encoding.UTF8.GetBytes(string.Join(" ", L(t.get("markers")).Select(m => (string)m)));
            Assert.True(count == g.trip.Count(body, body.Length, null), id);
        }
        Assert.True(ran >= 18 && skip == 3, "ran " + ran + " skipped " + skip);
    }

    [Fact]
    public async Task ResponseCases()
    {
        int ran = 0, skip = 0, unknown = 0;
        foreach (var x in L(Cases().get("responses")))
        {
            var c = O(x);
            string id = S(c.get("id"));
            var evs = new List<Event>();
            bool typed = true;
            Action<Options> conf = o =>
            {
                o.RateLimitOff().Mode(S(c.get("mode")) == "block" ? Mode.Block : Mode.Observe).OnEvent(e => { lock (evs) evs.Add(e); });
                typed = Apply(c.get("tripwire"), o);
            };
            if (Skipped(c) || !Apply(c.get("tripwire"), new Options())) { skip++; continue; }
            ran++;
            var res = O(c.get("response"));
            var headers = res.get("headers") as Js.JsObject;
            var chunks = Chunks(res.get("chunks"));
            if (chunks == null) { unknown++; ran--; continue; } // a chunk type this runner does not know: skipped, never failed
            int flushAfter = c.get("flushAfter") is double f ? (int)f : -1;
            await using var k = await Serve(conf, async ctx =>
            {
                ctx.Response.StatusCode = (int)(double)res.get("status");
                if (headers != null) for (int i = 0; i < headers.keys.Count; i++) ctx.Response.Headers[headers.keys[i]] = (string)headers.vals[i];
                for (int i = 0; i < chunks.Count; i++)
                {
                    await ctx.Response.Body.WriteAsync(chunks[i]);
                    if (i == flushAfter) await ctx.Response.Body.FlushAsync();
                }
            });
            Assert.True(typed, id);
            var r = await Get(k.Port);
            var ex = O(c.get("expectStrict") ?? c.get("expect"));
            Assert.True((int)(double)ex.get("status") == r.Status, id + ": status " + r.Status);
            if (S(ex.get("body")) == "original") Assert.True(chunks.SelectMany(b => b).SequenceEqual(r.Body), id + ": body differs");
            else
            {
                Assert.True(r.Text == "Forbidden", id + ": " + r.Text);
                Assert.True(r.Headers.TryGetValue("Content-Type", out var ct) && ct == "text/plain", id);
            }
            foreach (var h in L(ex.get("absentHeaders"))) Assert.False(r.Headers.ContainsKey((string)h), id + ": kept " + h);
            foreach (var h in L(ex.get("keptHeaders")))
            {
                string want = null;
                for (int i = 0; i < headers.keys.Count; i++) if (headers.keys[i] == (string)h) want = (string)headers.vals[i];
                Assert.True(r.Headers.TryGetValue((string)h, out var got) && got == want, id + ": header " + h);
            }
            var wantEv = L(ex.get("events")).Select(e => S(O(e).get("action")) + ":" + (S(O(e).get("ref")) ?? "")).ToList();
            var got2 = await Wait(evs, wantEv.Count);
            Assert.True(wantEv.SequenceEqual(got2.Select(e => e.Action + ":" + e.Ref)), id + ": events " + string.Join(",", got2.Select(e => e.Action + ":" + e.Ref)));
            foreach (var e in got2) Assert.True(e.RuleId == "" && e.Method == "GET" && e.Path == "/export" && e.UserAgent == "tripwire-conformance/1", id);
        }
        Assert.True(ran + unknown >= 59 && skip == 4, "ran " + ran + " skipped " + skip + " unknown chunk types " + unknown);
    }

    // ---- edges ----------------------------------------------------------------------------------------------------------

    static async Task<(Reply, List<Event>)> Edge(Mode mode, RequestDelegate handler, string extra = "")
    {
        var evs = new List<Event>();
        await using var k = await Serve(o => o.RateLimitOff().Mode(mode).OnEvent(e => { lock (evs) evs.Add(e); }).ResponseTripwire(new[] { Marker }), handler);
        var r = await Get(k.Port, extra);
        return (r, await Wait(evs, 1));
    }

    static string Acts(List<Event> evs) => string.Join(",", evs.Select(e => e.Action + ":" + e.Ref));

    [Fact]
    public async Task BodyWriterIsScanned()
    {
        var (r, evs) = await Edge(Mode.Block, async ctx => await ctx.Response.BodyWriter.WriteAsync(Encoding.UTF8.GetBytes("{\"k\":\"" + Marker + "\"}")));
        Assert.Equal((403, "Forbidden", "blocked:1"), (r.Status, r.Text, Acts(evs)));
    }

    [Fact]
    public async Task WriteAsJsonIsScanned()
    {
        var (r, evs) = await Edge(Mode.Block, ctx => ctx.Response.WriteAsJsonAsync(new { apiKey = Marker, rows = 9999 }));
        Assert.Equal((403, "blocked:1"), (r.Status, Acts(evs)));
    }

    [Fact]
    public async Task MinimalApiTextResultIsScanned()
    {
        var (r, evs) = await Edge(Mode.Block, ctx => Results.Text("dump " + Marker).ExecuteAsync(ctx));
        Assert.Equal((403, "blocked:1"), (r.Status, Acts(evs)));
    }

    [Fact]
    public async Task SendFileIsScanned()
    {
        string path = Path.GetTempFileName();
        File.WriteAllText(path, "secret file " + Marker);
        try
        {
            var (r, evs) = await Edge(Mode.Block, ctx => ctx.Response.SendFileAsync(path));
            Assert.Equal((403, "blocked:1"), (r.Status, Acts(evs)));
            var (o, oevs) = await Edge(Mode.Observe, ctx => ctx.Response.SendFileAsync(path));
            Assert.Equal((200, "secret file " + Marker, "observed:1"), (o.Status, o.Text, Acts(oevs)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task StartAsyncIsDeferredWhileHeld()
    {
        var (r, evs) = await Edge(Mode.Block, async ctx =>
        {
            await ctx.Response.StartAsync();
            await ctx.Response.WriteAsync(Marker);
        });
        Assert.Equal((403, "blocked:1"), (r.Status, Acts(evs)));
        var (f, fevs) = await Edge(Mode.Block, async ctx =>
        {
            await ctx.Response.WriteAsync("clean head ");
            await ctx.Response.Body.FlushAsync();
            await ctx.Response.WriteAsync(Marker);
        });
        Assert.Equal((200, "clean head " + Marker, "observed:1"), (f.Status, f.Text, Acts(fevs)));
        var (r2, evs2) = await Edge(Mode.Block, async ctx =>
        {
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes(Marker));
            await ctx.Response.StartAsync();
        });
        Assert.Equal((403, "blocked:1"), (r2.Status, Acts(evs2)));
    }

    [Fact]
    public async Task ClearDropsWhatIsHeld()
    {
        var (r, evs) = await Edge(Mode.Block, async ctx =>
        {
            ctx.Response.Headers["x-app"] = "1";
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("partial " + Marker));
            ctx.Response.Clear();
            await ctx.Response.WriteAsync("clean");
        });
        Assert.Equal((200, "clean", ""), (r.Status, r.Text, Acts(evs)));
        Assert.False(r.Headers.ContainsKey("x-app"));
    }

    [Fact]
    public async Task AnExceptionSendsNothingHeld()
    {
        var (r, evs) = await Edge(Mode.Block, async ctx =>
        {
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("partial " + Marker));
            throw new InvalidOperationException("boom");
        });
        Assert.Equal(500, r.Status);
        Assert.DoesNotContain(Marker, r.Text);
        Assert.Equal("", Acts(evs));
        var (o, oevs) = await Edge(Mode.Observe, async ctx =>
        {
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("partial " + Marker));
            await ctx.Response.Body.FlushAsync();
            throw new InvalidOperationException("boom");
        });
        Assert.Equal("observed:1", Acts(oevs));
    }

    [Fact]
    public async Task Utf16IsScannedAndAnUnknownCharsetIsStillScannedAsUtf8()
    {
        var (r, evs) = await Edge(Mode.Block, async ctx =>
        {
            ctx.Response.ContentType = "application/json; charset=utf-16";
            await ctx.Response.Body.WriteAsync(Encoding.Unicode.GetBytes("{\"k\":\"" + Marker + "\"}"));
        });
        Assert.Equal((403, "blocked:1"), (r.Status, Acts(evs)));
        // a charset .NET cannot decode: still held and scanned as UTF-8, so a marker is refused, never waved through
        var (u, uevs) = await Edge(Mode.Block, async ctx =>
        {
            ctx.Response.ContentType = "text/plain; charset=x-no-such-charset";
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes(Marker));
        });
        Assert.Equal((403, "blocked:1"), (u.Status, Acts(uevs)));
        // clean: delivered with ONE not_scannable event, also when the body goes out in several writes
        var (c, cevs) = await Edge(Mode.Block, async ctx =>
        {
            ctx.Response.ContentType = "text/plain; charset=x-no-such-charset";
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("plain "));
            await ctx.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("bytes"));
        });
        Assert.Equal((200, "plain bytes", "not_scannable:"), (c.Status, c.Text, Acts(cevs)));
        // an empty body in an undecodable charset carries nothing to hide: no event
        var (e, eevs) = await Edge(Mode.Observe, ctx =>
        {
            ctx.Response.ContentType = "text/plain; charset=x-no-such-charset";
            return Task.CompletedTask;
        });
        Assert.Equal((200, ""), (e.Status, Acts(eevs)));
    }

    static byte[] Bom(byte[] bom, Encoding e, string text) => bom.Concat(e.GetBytes(text)).ToArray();

    [Fact]
    public async Task ABomOverridesTheDeclaredCharset()
    {
        // a browser lets the BOM win over the label: a UTF-16 body labelled utf-8 (or not labelled) shows its marker
        var bodies = new[]
        {
            Bom(new byte[] { 0xFF, 0xFE }, new UnicodeEncoding(false, false), "<p>" + Marker + "</p>"),
            Bom(new byte[] { 0xFE, 0xFF }, new UnicodeEncoding(true, false), "<p>" + Marker + "</p>"),
            Bom(new byte[] { 0xFF, 0xFE, 0, 0 }, new UTF32Encoding(false, false), "<p>" + Marker + "</p>"),
            Bom(new byte[] { 0, 0, 0xFE, 0xFF }, new UTF32Encoding(true, false), "<p>" + Marker + "</p>"),
        };
        foreach (string ct in new[] { "text/html; charset=utf-8", "text/html", null, "text/html; charset=windows-1252" })
        {
            foreach (var b in bodies)
            {
                var (r, evs) = await Edge(Mode.Block, async ctx =>
                {
                    if (ct != null) ctx.Response.ContentType = ct;
                    await ctx.Response.Body.WriteAsync(b);
                });
                Assert.Equal((403, "Forbidden", "blocked:1"), (r.Status, r.Text, Acts(evs)));
            }
        }
        // observe mode records it; a clean BOM body is delivered byte for byte with no event
        var (o, oevs) = await Edge(Mode.Observe, ctx => ctx.Response.Body.WriteAsync(bodies[0]).AsTask());
        Assert.Equal((200, "observed:1"), (o.Status, Acts(oevs)));
        var clean = Bom(new byte[] { 0xFF, 0xFE }, new UnicodeEncoding(false, false), "<p>nothing here</p>");
        var (c, cevs) = await Edge(Mode.Block, async ctx => { ctx.Response.ContentType = "text/html; charset=utf-8"; await ctx.Response.Body.WriteAsync(clean); });
        Assert.Equal((200, ""), (c.Status, Acts(cevs)));
        Assert.Equal(clean, c.Body);
    }

    [Fact]
    public async Task AnOffloadHeaderIsNotScannableAndAHeldHitIsStillRefused()
    {
        foreach (string h in new[] { "X-Accel-Redirect", "X-Sendfile", "X-LiteSpeed-Location", "X-Lighttpd-Send-File" })
        {
            foreach (var mode in new[] { Mode.Block, Mode.Observe })
            {
                // the usual shape: headers only, the front server sends the file
                var (r, evs) = await Edge(mode, ctx => { ctx.Response.Headers[h] = "/protected/secret.txt"; return Task.CompletedTask; });
                Assert.Equal((200, "not_scannable:"), (r.Status, Acts(evs)));
                Assert.Equal("offload", evs[0].Reason);
                // a short body is still scanned too, and delivered when clean
                var (s, sevs) = await Edge(mode, async ctx => { ctx.Response.Headers[h] = "/f"; await ctx.Response.WriteAsync("redirecting"); });
                Assert.Equal((200, "redirecting", "not_scannable:"), (s.Status, s.Text, Acts(sevs)));
            }
            // a marker in the held body is refused (the offload header goes with every other app header)
            var (b, bevs) = await Edge(Mode.Block, async ctx => { ctx.Response.Headers[h] = "/f"; await ctx.Response.WriteAsync("x " + Marker); });
            Assert.Equal((403, "blocked:1"), (b.Status, Acts(bevs)));
            Assert.False(b.Headers.ContainsKey(h));
        }
        // an empty offload header is ignored
        var (e, eevs) = await Edge(Mode.Block, ctx => { ctx.Response.Headers["X-Sendfile"] = ""; return ctx.Response.WriteAsync("ok"); });
        Assert.Equal((200, ""), (e.Status, Acts(eevs)));
    }

    [Fact]
    public async Task NotScannableEventsCarryAReason()
    {
        var (_, cevs) = await Edge(Mode.Block, ctx => { ctx.Response.ContentType = "text/plain; charset=x-no-such-charset"; return ctx.Response.WriteAsync("plain"); });
        Assert.Equal("charset", Assert.Single(cevs).Reason);
        var (_, pevs) = await Edge(Mode.Block, ctx => { ctx.Response.StatusCode = 206; ctx.Response.Headers["Content-Range"] = "bytes 0-4/99"; return ctx.Response.WriteAsync("plain"); });
        Assert.Equal("partial", Assert.Single(pevs).Reason);
        var (_, eevs) = await Edge(Mode.Block, ctx => { ctx.Response.Headers["Content-Encoding"] = "gzip"; return ctx.Response.Body.WriteAsync(new byte[] { 31, 139, 8 }).AsTask(); });
        Assert.Equal("encoding", Assert.Single(eevs).Reason);
        // encoded AND offloaded: still one not_scannable event per response
        var (_, bothevs) = await Edge(Mode.Block, ctx => { ctx.Response.Headers["Content-Encoding"] = "gzip"; ctx.Response.Headers["X-Sendfile"] = "/f"; return ctx.Response.Body.WriteAsync(new byte[] { 31, 139, 8 }).AsTask(); });
        Assert.Equal("encoding", Assert.Single(bothevs).Reason);
        // a hit carries no reason
        var (_, hevs) = await Edge(Mode.Block, ctx => ctx.Response.WriteAsync(Marker));
        Assert.Equal("", Assert.Single(hevs).Reason);
    }

    [Fact]
    public async Task LegacyCodePagesAreDecodedWithoutAGlobalProvider()
    {
        // "€" is 0x80 in windows-1252 (a C1 control in Latin-1, invalid in UTF-8): only a real windows-1252 decoder finds it
        const string euro = "CANARY_\u20ac_7f3a9b2c";
        var evs = new List<Event>();
        await using var k = await Serve(o => o.RateLimitOff().Mode(Mode.Block).OnEvent(e => { lock (evs) evs.Add(e); }).ResponseTripwire(new[] { euro }), async ctx =>
        {
            ctx.Response.ContentType = "text/plain; charset=windows-1252";
            await ctx.Response.Body.WriteAsync(System.Text.CodePagesEncodingProvider.Instance.GetEncoding(1252).GetBytes("key=" + euro));
        });
        var r = await Get(k.Port);
        Assert.Equal((403, "blocked:1"), (r.Status, Acts(await Wait(evs, 1))));
    }

    [Fact]
    public async Task BlockModeHidesRangeAndCharsetAndAsksForIdentity()
    {
        RequestDelegate echo = ctx =>
        {
            var h = ctx.Request.Headers;
            string v(string n) => h.TryGetValue(n, out var x) ? x.ToString() : "-";
            return ctx.Response.WriteAsync(v("Range") + ";" + v("If-Range") + ";" + v("Accept-Charset") + ";" + v("Accept-Encoding"));
        };
        string rq = "Range: bytes=0-3\r\nIf-Range: \"e1\"\r\nAccept-Charset: utf-16\r\nAccept-Encoding: gzip, br\r\n";
        var (r, _) = await Edge(Mode.Block, echo, rq);
        Assert.Equal("-;-;-;identity", r.Text);
        var (o, _) = await Edge(Mode.Observe, echo, rq);
        Assert.Equal("bytes=0-3;\"e1\";utf-16;gzip, br", o.Text);
        // Accept: every parameter NAMED charset dropped in block mode (quoted values kept whole), untouched in observe
        RequestDelegate acc = ctx => ctx.Response.WriteAsync(ctx.Request.Headers.TryGetValue("Accept", out var a) ? a.ToString() : "-");
        string aq = "Accept: text/html;charset=utf-16, application/json; q=0.9\r\n";
        Assert.Equal("text/html, application/json;q=0.9", (await Edge(Mode.Block, acc, aq)).Item1.Text);
        Assert.Equal("text/html;charset=utf-16, application/json; q=0.9", (await Edge(Mode.Observe, acc, aq)).Item1.Text);
        Assert.Equal("text/plain", (await Edge(Mode.Block, acc, "Accept: text/plain\r\n")).Item1.Text);
        Assert.Equal("-", (await Edge(Mode.Block, acc)).Item1.Text);
        Assert.Equal("text/x;a=\"1,2\"", AspNetCore.XDefendMiddleware.StripAcceptCharset("text/x;a=\"1,2\";CharSet = utf-16"));
        Assert.Equal("*/*", AspNetCore.XDefendMiddleware.StripAcceptCharset("text/x;charcharset=xset=utf-16"));
        Assert.Equal("*/*", AspNetCore.XDefendMiddleware.StripAcceptCharset("text/x;a=\"charset=utf-16\""));
    }

    [Fact]
    public async Task ARefusalNeverCarriesTheAppsOnStartingHeaders()
    {
        RequestDelegate app(string body) => async ctx =>
        {
            var order = new List<string>();
            ctx.Response.OnStarting(() => { order.Add("a"); ctx.Response.Headers["x-order"] = string.Join(",", order); return Task.CompletedTask; });
            ctx.Response.OnStarting(() => { order.Add("b"); ctx.Response.Headers.Append("Set-Cookie", "sid=1; path=/"); return Task.CompletedTask; });
            await ctx.Response.WriteAsync(body);
        };
        var (r, evs) = await Edge(Mode.Block, app("dump " + Marker));
        Assert.Equal((403, "Forbidden", "blocked:1"), (r.Status, r.Text, Acts(evs)));
        Assert.False(r.Headers.ContainsKey("Set-Cookie"));
        Assert.False(r.Headers.ContainsKey("x-order"));
        Assert.Equal(("text/plain", "9"), (r.Headers["Content-Type"], r.Headers["Content-Length"]));
        // a clean response runs them, last registered first, as the server would
        var (c, _) = await Edge(Mode.Block, app("clean"));
        Assert.Equal((200, "clean", "sid=1; path=/", "b,a"), (c.Status, c.Text, c.Headers["Set-Cookie"], c.Headers["x-order"]));
        // an empty response that starts after the guard returned runs them too
        var (e, _) = await Edge(Mode.Block, ctx => { ctx.Response.OnStarting(() => { ctx.Response.Headers["x-late"] = "1"; return Task.CompletedTask; }); return Task.CompletedTask; });
        Assert.Equal((200, "1"), (e.Status, e.Headers["x-late"]));
    }

    /// <summary>a host WITHOUT AddXDefend: the pipeline is exactly what <paramref name="pipeline"/> builds</summary>
    sealed class Bare : IAsyncDisposable
    {
        internal WebApplication App;
        internal int Port;

        internal static async Task<Bare> Start(Action<IServiceCollection> services, Action<WebApplication> pipeline)
        {
            var b = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(Kestrel).Assembly.GetName().Name });
            b.Logging.ClearProviders();
            b.WebHost.UseKestrel(k => k.Listen(IPAddress.Loopback, 0));
            services?.Invoke(b.Services);
            var app = b.Build();
            pipeline(app);
            await app.StartAsync();
            var addr = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>().Addresses.First();
            return new Bare { App = app, Port = new Uri(addr).Port };
        }

        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    static Action<Options> Trip(Mode mode, List<Event> evs, double? maxScan = null) =>
        o => o.Hints(false).RateLimitOff().Mode(mode).OnEvent(e => { lock (evs) evs.Add(e); }).ResponseTripwire(new[] { Marker }, maxScan);

    [Fact]
    public async Task AnErrorPageReExecutedOutsideTheGuardIsScanned()
    {
        foreach (Mode mode in new[] { Mode.Block, Mode.Observe })
        {
            var evs = new List<Event>();
            await using var k = await Bare.Start(null, app =>
            {
                app.UseExceptionHandler("/error");
                app.UseStatusCodePagesWithReExecute("/error");
                app.UseXDefend(Trip(mode, evs));
                app.MapGet("/export", (HttpContext ctx) =>
                {
                    // a cookie callback registered before the throw: never on the refused error page
                    ctx.Response.OnStarting(() => { ctx.Response.Headers.Append("Set-Cookie", "sid=1"); return Task.CompletedTask; });
                    if (ctx.Request.Query.ContainsKey("token")) throw new InvalidOperationException("boom");
                    return Task.CompletedTask;
                });
                app.MapGet("/error", (HttpContext ctx) => ctx.Response.WriteAsync("error page " + Marker));
            });
            var r = await Get(k.Port);
            if (mode == Mode.Block) Assert.Equal((403, "Forbidden", "blocked:1", false), (r.Status, r.Text, Acts(await Wait(evs, 1)), r.Headers.ContainsKey("Set-Cookie")));
            else Assert.Equal((500, "error page " + Marker, "observed:1"), (r.Status, r.Text, Acts(await Wait(evs, 1))));
        }
        // status-code pages re-execute the same way: an empty 404 becomes the error page, which is scanned
        var sevs = new List<Event>();
        await using var s = await Bare.Start(null, app =>
        {
            app.UseStatusCodePagesWithReExecute("/error");
            app.UseXDefend(Trip(Mode.Block, sevs));
            app.MapGet("/export", (HttpContext ctx) =>
            {
                ctx.Response.OnStarting(() => { ctx.Response.Headers.Append("Set-Cookie", "sid=1"); return Task.CompletedTask; });
                ctx.Response.StatusCode = 404;
                return Task.CompletedTask;
            });
            app.MapGet("/error", (HttpContext ctx) => ctx.Response.WriteAsync("not found " + Marker));
        });
        var sr = await Get(s.Port);
        Assert.Equal((403, "Forbidden", "blocked:1", false), (sr.Status, sr.Text, Acts(await Wait(sevs, 1)), sr.Headers.ContainsKey("Set-Cookie")));
    }

    static byte[] Gunzip(byte[] b)
    {
        using var z = new System.IO.Compression.GZipStream(new MemoryStream(b), System.IO.Compression.CompressionMode.Decompress);
        using var m = new MemoryStream();
        z.CopyTo(m);
        return m.ToArray();
    }

    [Fact]
    public async Task CompressionOutsideTheGuardSeesTheClientsAcceptEncoding()
    {
        var evs = new List<Event>();
        string big = new string('a', 2000);
        await using var k = await Bare.Start(sv => sv.AddResponseCompression(), app =>
        {
            app.UseResponseCompression();
            app.UseXDefend(Trip(Mode.Block, evs, 256));
            app.MapGet("/export", async (HttpContext ctx) =>
            {
                string seen = ctx.Request.Headers.AcceptEncoding.ToString();
                ctx.Response.ContentType = "text/plain";
                // past maxScan: the clean head goes live while the app is still writing
                await ctx.Response.WriteAsync(ctx.Request.Query.ContainsKey("token") && seen == "identity" ? big : "app saw " + seen);
            });
            app.MapGet("/hit", (HttpContext ctx) => ctx.Response.WriteAsync("dump " + Marker));
        });
        var r = await Get(k.Port, "Accept-Encoding: gzip\r\n");
        Assert.Equal((200, "gzip"), (r.Status, r.Headers.TryGetValue("Content-Encoding", out var ce) ? ce : "-"));
        Assert.Equal(big, Encoding.UTF8.GetString(Gunzip(r.Body)));
        // a refusal through the same compression is still a well-formed 403
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, k.Port);
        var st = c.GetStream();
        await st.WriteAsync(Encoding.ASCII.GetBytes("GET /hit HTTP/1.0\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\n\r\n"));
        var all = new MemoryStream();
        await st.CopyToAsync(all);
        string raw = Encoding.Latin1.GetString(all.ToArray());
        int he = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        Assert.StartsWith("HTTP/1.1 403", raw);
        byte[] body = all.ToArray().Skip(he + 4).ToArray();
        string text = raw.Substring(0, he).Contains("Content-Encoding: gzip", StringComparison.OrdinalIgnoreCase) ? Encoding.UTF8.GetString(Gunzip(body)) : Encoding.UTF8.GetString(body);
        Assert.Equal("Forbidden", text);
        Assert.DoesNotContain(Marker, raw);
    }

    [Fact]
    public void FeedsDescribeTripwireEvents()
    {
        var info = Info.Of("GET", "/export");
        var g = XDefend.Create(new Options().Hints(false));
        Event ev(string action, string rf) => g.buildEvent("response_tripwire", action, null, rf, info);
        Assert.Equal("high", Feeds.FeedSeverity(ev("blocked", "2")));
        Assert.Equal("medium", Feeds.FeedSeverity(ev("observed", "1")));
        Assert.Equal("info", Feeds.FeedSeverity(ev("not_scannable", null)));
        Assert.Equal("Refused an outgoing response carrying 2 planted marker(s) (GET /export).", Feeds.DescribeFeedEvent(ev("blocked", "2")));
        Assert.Equal("Recorded an outgoing response carrying 1 planted marker(s) (GET /export).", Feeds.DescribeFeedEvent(ev("observed", "1")));
        Assert.Equal("Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned — check the guard's mounting (GET /export).", Feeds.DescribeFeedEvent(ev("not_scannable", null)));
        Assert.Equal("Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (GET /export).", Feeds.DescribeFeedEvent(ev("not_scannable", null).Because("charset")));
        Assert.Equal("Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (GET /export).", Feeds.DescribeFeedEvent(ev("not_scannable", null).Because("partial")));
    }
}
