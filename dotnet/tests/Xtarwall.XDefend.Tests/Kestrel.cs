#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xtarwall.XDefend.AspNetCore;

namespace Xtarwall.XDefend.Tests;

/// <summary>A REAL Kestrel on 127.0.0.1 (not TestServer, which skips Kestrel's HTTP parser) with test endpoints.</summary>
internal sealed class Kestrel : IAsyncDisposable
{
    internal WebApplication App;
    internal int Port;

    internal static Task<Kestrel> Start(Action<Options> configure) => Start(configure, null, null, true);

    /// <summary>build: more services; extra: more middleware and endpoints (after the guard); useXDefend false = AddXDefend alone</summary>
    internal static async Task<Kestrel> Start(Action<Options> configure, Action<WebApplicationBuilder> build, Action<WebApplication> extra, bool useXDefend)
    {
        var b = WebApplication.CreateBuilder(new WebApplicationOptions { ApplicationName = typeof(Kestrel).Assembly.GetName().Name });
        b.Logging.ClearProviders();
        b.WebHost.UseKestrel(k => k.Listen(IPAddress.Loopback, 0));
        b.Services.AddControllers().AddApplicationPart(typeof(Kestrel).Assembly);
        b.Services.AddXDefend(o => { o.Hints(false); configure(o); });
        build?.Invoke(b);
        var app = b.Build();
        if (useXDefend) app.UseXDefend();
        extra?.Invoke(app);
        // every endpoint answers what the app received: the body bytes, the form fields and files, and the guard's report
        app.MapPost("/body", async (HttpContext ctx) =>
        {
            using var m = new MemoryStream();
            await ctx.Request.Body.CopyToAsync(m);
            return Answer(ctx, "len=" + m.Length + ";sha=" + Sha(m.ToArray()));
        });
        app.MapPost("/form", async (HttpContext ctx) =>
        {
            IFormCollection f;
            try { f = await ctx.Request.ReadFormAsync(); }
            catch (InvalidDataException e) { return Answer(ctx, "form-refused:" + e.Message, 400); }
            var sb = new StringBuilder();
            foreach (var k in f.Keys) sb.Append(k).Append('=').Append(string.Join("|", f[k].ToArray())).Append(';');
            foreach (var file in f.Files)
            {
                using var s = file.OpenReadStream();
                using var m = new MemoryStream();
                await s.CopyToAsync(m);
                sb.Append("file:").Append(file.Name).Append(':').Append(file.FileName).Append(':').Append(m.Length).Append(':').Append(Sha(m.ToArray())).Append(';');
            }
            return Answer(ctx, sb.ToString());
        });
        app.MapPost("/minimal/form", ([FromForm] string q, HttpContext ctx) => Answer(ctx, "q=" + q)).DisableAntiforgery();
        app.MapPost("/minimal/json", (Payload p, HttpContext ctx) => Answer(ctx, "name=" + p?.Name));
        app.MapFallback(async (HttpContext ctx) =>
        {
            using var m = new MemoryStream();
            await ctx.Request.Body.CopyToAsync(m);
            return Answer(ctx, "len=" + m.Length + ";sha=" + Sha(m.ToArray()));
        });
        app.MapControllers();
        await app.StartAsync();
        var addr = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>().Addresses.First();
        return new Kestrel { App = app, Port = new Uri(addr).Port };
    }

    static IResult Answer(HttpContext ctx, string text, int status = 200)
    {
        ctx.Response.Headers["x-reported"] = ctx.Items.TryGetValue(XDefendMiddleware.ReportedKey, out var r) ? (string)r : "";
        return Results.Text(text, "text/plain", Encoding.UTF8, status);
    }

    internal static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    public async ValueTask DisposeAsync()
    {
        await App.StopAsync();
        await App.DisposeAsync();
    }

    internal sealed class Reply
    {
        internal int Status;
        internal Dictionary<string, string> Headers = new(StringComparer.OrdinalIgnoreCase);
        internal string Body = "";
        public override string ToString() => Status + " " + Body + (Headers.TryGetValue("x-reported", out var r) && r.Length > 0 ? " reported=" + r : "");
    }

    /// <summary>raw bytes over a TCP connection, the answer read until the server closes or Content-Length is met</summary>
    internal async Task<Reply> Send(byte[] raw)
    {
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, Port);
        var s = c.GetStream();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { await s.WriteAsync(raw, cts.Token); } catch (IOException) { /* the server answered early and closed */ }
        var buf = new MemoryStream();
        var chunk = new byte[16384];
        int headerEnd = -1;
        long want = -1;
        while (true)
        {
            int n;
            try { n = await s.ReadAsync(chunk, cts.Token); } catch (IOException) { break; }
            if (n == 0) break;
            buf.Write(chunk, 0, n);
            var all = buf.ToArray();
            if (headerEnd < 0)
            {
                headerEnd = IndexOf(all, Encoding.ASCII.GetBytes("\r\n\r\n"));
                if (headerEnd >= 0)
                {
                    foreach (var line in Encoding.ASCII.GetString(all, 0, headerEnd).Split("\r\n").Skip(1))
                        if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) want = long.Parse(line.Substring(15).Trim());
                }
            }
            if (headerEnd >= 0 && want >= 0 && all.Length >= headerEnd + 4 + want) break;
        }
        var bytes = buf.ToArray();
        var reply = new Reply();
        int he = IndexOf(bytes, Encoding.ASCII.GetBytes("\r\n\r\n"));
        if (he < 0) { reply.Status = -1; reply.Body = Encoding.ASCII.GetString(bytes); return reply; }
        var lines = Encoding.ASCII.GetString(bytes, 0, he).Split("\r\n");
        reply.Status = int.Parse(lines[0].Split(' ')[1]);
        foreach (var l in lines.Skip(1))
        {
            int i = l.IndexOf(':');
            if (i > 0) reply.Headers[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
        }
        int bodyLen = (int)(want >= 0 ? Math.Min(want, bytes.Length - he - 4) : bytes.Length - he - 4);
        reply.Body = Encoding.UTF8.GetString(bytes, he + 4, bodyLen);
        return reply;
    }

    /// <summary>write the raw bytes, then half-close the send side (client FIN) and read the first response.</summary>
    internal async Task<Reply> SendHalfClose(byte[] raw)
    {
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, Port);
        var s = c.GetStream();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try { await s.WriteAsync(raw, cts.Token); } catch (IOException) { }
        try { c.Client.Shutdown(SocketShutdown.Send); } catch (SocketException) { }
        var buf = new MemoryStream();
        var chunk = new byte[16384];
        int headerEnd = -1;
        long want = -1;
        while (true)
        {
            int n;
            try { n = await s.ReadAsync(chunk, cts.Token); } catch (IOException) { break; } catch (OperationCanceledException) { break; }
            if (n == 0) break;
            buf.Write(chunk, 0, n);
            var all = buf.ToArray();
            if (headerEnd < 0)
            {
                headerEnd = IndexOf(all, Encoding.ASCII.GetBytes("\r\n\r\n"));
                if (headerEnd >= 0)
                    foreach (var line in Encoding.ASCII.GetString(all, 0, headerEnd).Split("\r\n").Skip(1))
                        if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) want = long.Parse(line.Substring(15).Trim());
            }
            if (headerEnd >= 0 && want >= 0 && all.Length >= headerEnd + 4 + want) break;
        }
        var bytes = buf.ToArray();
        var reply = new Reply();
        int he = IndexOf(bytes, Encoding.ASCII.GetBytes("\r\n\r\n"));
        if (he < 0) { reply.Status = -1; reply.Body = Encoding.ASCII.GetString(bytes); return reply; }
        var lines = Encoding.ASCII.GetString(bytes, 0, he).Split("\r\n");
        reply.Status = int.Parse(lines[0].Split(' ')[1]);
        foreach (var l in lines.Skip(1))
        {
            int i = l.IndexOf(':');
            if (i > 0) reply.Headers[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
        }
        int bodyLen = (int)(want >= 0 ? Math.Min(want, bytes.Length - he - 4) : bytes.Length - he - 4);
        reply.Body = Encoding.UTF8.GetString(bytes, he + 4, bodyLen);
        return reply;
    }

    static int IndexOf(byte[] h, byte[] n)
    {
        for (int i = 0; i + n.Length <= h.Length; i++)
        {
            int j = 0;
            while (j < n.Length && h[i + j] == n[j]) j++;
            if (j == n.Length) return i;
        }
        return -1;
    }

    /// <summary>a raw HTTP/1.1 request: the headers in order as given (repeats kept), the body framed or chunked</summary>
    internal static byte[] Raw(string method, string target, IList<string[]> headers, byte[] body, bool chunked)
    {
        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(target).Append(" HTTP/1.1\r\n");
        bool hasHost = false, hasClose = false, hasTe = false;
        foreach (var h in headers)
        {
            sb.Append(h[0]).Append(": ").Append(h[1]).Append("\r\n");
            if (h[0].Equals("host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            if (h[0].Equals("connection", StringComparison.OrdinalIgnoreCase)) hasClose = true;
            if (h[0].Equals("transfer-encoding", StringComparison.OrdinalIgnoreCase)) hasTe = true;
        }
        if (!hasHost) sb.Append("Host: h.test\r\n");
        if (!hasClose) sb.Append("Connection: close\r\n");
        if (chunked && !hasTe) sb.Append("Transfer-Encoding: chunked\r\n");
        sb.Append("\r\n");
        var m = new MemoryStream();
        var head = Encoding.Latin1.GetBytes(sb.ToString());
        m.Write(head);
        body ??= Array.Empty<byte>();
        if (chunked)
        {
            if (body.Length > 0) { m.Write(Encoding.ASCII.GetBytes(body.Length.ToString("x") + "\r\n")); m.Write(body); m.Write(Encoding.ASCII.GetBytes("\r\n")); }
            m.Write(Encoding.ASCII.GetBytes("0\r\n\r\n"));
        }
        else m.Write(body);
        return m.ToArray();
    }
}

public sealed class Payload
{
    public string Name { get; set; }
}

[ApiController]
[Route("mvc")]
public sealed class EchoController : ControllerBase
{
    [HttpPost("form")]
    public IActionResult Form([FromForm] string q, IFormFile file)
    {
        string content = "";
        if (file != null) { using var r = new StreamReader(file.OpenReadStream()); content = r.ReadToEnd(); }
        return Content("q=" + q + ";file=" + file?.FileName + ":" + file?.Length + ":" + content, "text/plain");
    }

    [HttpPost("field")]
    public IActionResult Field([FromForm] string q) => Content("q=" + q, "text/plain");

    [HttpPost("limited")]
    [RequestFormLimits(MultipartBodyLengthLimit = 200_000_000)]
    public IActionResult Limited([FromForm] string q) => Content("q=" + q, "text/plain");

    [HttpPost("few")]
    [RequestFormLimits(ValueCountLimit = 2)]
    public IActionResult Few([FromForm] string a) => Content("a=" + a, "text/plain");

    [HttpPost("json")]
    public IActionResult Json([FromBody] Payload p) => Content("name=" + p?.Name, "text/plain");
}
