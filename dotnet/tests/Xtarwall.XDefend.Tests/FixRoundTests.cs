#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>The .NET review fix round (REVIEW-DOTNET.md #1-#10 and the CROSS-PORT Content-Encoding note).</summary>
public class FixRoundTests
{
    const string SSRF = "http://169.254.169.254/latest/meta-data/";

    static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    static byte[] Req(string method, string target, string contentType, byte[] body, params string[] extra)
    {
        var h = new List<string[]> { new[] { "Host", "h.test" }, new[] { "Content-Type", contentType }, new[] { "Content-Length", body.Length.ToString() } };
        foreach (var e in extra) { int i = e.IndexOf(':'); h.Add(new[] { e.Substring(0, i), e.Substring(i + 1).Trim() }); }
        return Kestrel.Raw(method, target, h, body, false);
    }

    static byte[] Get(string target) => Kestrel.Raw("GET", target, new List<string[]>(), null, false);

    // ---- #1: the body is read asynchronously, bounded in time in block mode --------------------------------------------

    [Fact]
    public async Task SlowBodyIs408AndHoldsNoThread()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block).BodyReadSeconds(2));
        // 48 clients that announce 1,000 bytes and send 10, then wait
        var slow = new List<TcpClient>();
        try
        {
            int before = ThreadPool.ThreadCount;
            for (int i = 0; i < 48; i++)
            {
                var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, k.Port);
                var head = Kestrel.Raw("POST", "/body", new List<string[]> { new[] { "Content-Type", "text/plain" }, new[] { "Content-Length", "1000" } }, B("0123456789"), false);
                await c.GetStream().WriteAsync(head);
                slow.Add(c);
            }
            await Task.Delay(300);
            // the server still answers at once: no pool thread is parked inside a body read
            var sw = Stopwatch.StartNew();
            var r = await k.Send(Get("/ok"));
            sw.Stop();
            Assert.Equal(200, r.Status);
            Assert.True(sw.ElapsedMilliseconds < 1500, "a normal request took " + sw.ElapsedMilliseconds + " ms");
            Assert.True(ThreadPool.ThreadCount - before < 40, "pool grew from " + before + " to " + ThreadPool.ThreadCount);
            // and each slow one is answered 408 once BodyReadSeconds runs out
            var answer = new byte[256];
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            int n = await slow[0].GetStream().ReadAsync(answer, cts.Token);
            Assert.StartsWith("HTTP/1.1 408", Encoding.ASCII.GetString(answer, 0, n), StringComparison.Ordinal);
        }
        finally
        {
            foreach (var c in slow) c.Dispose();
        }
    }

    // BodyReadSeconds is an idle limit: every chunk that arrives restarts it, so a steady body that takes longer than the limit
    // in all is never cut, and a body that goes quiet for the whole limit is. Driven on the guard's own Reader with a manual
    // clock and a body that hands over a chunk only when told, so no runner load can stretch a gap past the limit (the old
    // Kestrel version slept 400 ms between chunks against a real 1 s timer and was answered 408 on a loaded runner).
    // The Reader gets its idle source exactly as the guard builds it: created with the limit, the read token is its token.
    [Fact]
    public async Task SteadySlowBodyIsNeverCut()
    {
        var clock = new ManualClock();
        using var idle = new CancellationTokenSource(TimeSpan.FromSeconds(1), clock);
        var body = new ChunkBody();
        var rd = new XDefend.Reader(body, false, idle.Token, CancellationToken.None, idle, 1000, 0, 0);
        var buf = new byte[64];
        int got = 0;
        for (int i = 0; i < 5; i++) // 10 bytes every 400 ms: 2 s in all, past the 1 s limit, never quiet for 1 s
        {
            var pending = rd.read(buf, got, buf.Length - got).AsTask();
            clock.Advance(TimeSpan.FromMilliseconds(400));
            Assert.False(idle.IsCancellationRequested);
            body.Send(10);
            got += await pending.WaitAsync(TimeSpan.FromSeconds(30));
        }
        Assert.Equal(TimeSpan.FromMilliseconds(2000), clock.Now);
        Assert.Equal(50, got);
        Assert.False(rd.timedOut);
        body.End();
        Assert.Equal(0, await rd.read(buf, got, buf.Length - got).AsTask().WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.False(idle.IsCancellationRequested);
    }

    [Fact]
    public async Task QuietBodyIsCutAtTheIdleLimitNotBefore()
    {
        var clock = new ManualClock();
        using var idle = new CancellationTokenSource(TimeSpan.FromSeconds(1), clock);
        var body = new ChunkBody();
        var rd = new XDefend.Reader(body, false, idle.Token, CancellationToken.None, idle, 1000, 0, 0);
        var buf = new byte[64];
        var first = rd.read(buf, 0, buf.Length).AsTask();
        clock.Advance(TimeSpan.FromMilliseconds(900));
        body.Send(10);
        Assert.Equal(10, await first.WaitAsync(TimeSpan.FromSeconds(30))); // restarted the window
        var second = rd.read(buf, 10, buf.Length - 10).AsTask();
        clock.Advance(TimeSpan.FromMilliseconds(999));
        Assert.False(idle.IsCancellationRequested); // 1899 ms in all, but only 999 ms quiet
        clock.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True(idle.IsCancellationRequested);
        var e = await Assert.ThrowsAsync<IOException>(() => second.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Contains("not received in time", e.Message, StringComparison.Ordinal);
        Assert.True(rd.timedOut);
    }

    /// <summary>a clock that moves only when told; its timers fire inside Advance</summary>
    sealed class ManualClock : TimeProvider
    {
        readonly object gate = new object();
        readonly List<Timer> timers = new List<Timer>();
        internal TimeSpan Now { get; private set; }

        public override ITimer CreateTimer(TimerCallback callback, object state, TimeSpan dueTime, TimeSpan period)
        {
            var t = new Timer(this, callback, state);
            lock (gate) timers.Add(t);
            t.Change(dueTime, period);
            return t;
        }

        internal void Advance(TimeSpan by)
        {
            List<Timer> due;
            lock (gate)
            {
                Now += by;
                due = timers.FindAll(t => t.due != null && t.due <= Now);
                foreach (var t in due) t.due = null; // one-shot: CancelAfter never sets a period
            }
            foreach (var t in due) t.callback(t.state);
        }

        internal sealed class Timer : ITimer
        {
            readonly ManualClock clock;
            internal readonly TimerCallback callback;
            internal readonly object state;
            internal TimeSpan? due;

            internal Timer(ManualClock c, TimerCallback cb, object st) { clock = c; callback = cb; state = st; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (clock.gate) due = dueTime == Timeout.InfiniteTimeSpan ? null : clock.Now + dueTime;
                return true;
            }

            public void Dispose() { lock (clock.gate) { due = null; clock.timers.Remove(this); } }

            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }

    /// <summary>a request body that hands over a chunk only when the test says so, and honours the read token</summary>
    sealed class ChunkBody : Stream
    {
        readonly System.Threading.Channels.Channel<int> chunks = System.Threading.Channels.Channel.CreateUnbounded<int>();

        internal void Send(int n) => Assert.True(chunks.Writer.TryWrite(n));
        internal void End() => chunks.Writer.Complete();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (!await chunks.Reader.WaitToReadAsync(ct).ConfigureAwait(false)) return 0;
            Assert.True(chunks.Reader.TryRead(out int n));
            buffer.Span.Slice(0, n).Fill((byte)'x');
            return n;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // ---- gate-closer: a TOTAL minimum data rate, so a trickle that keeps restarting the idle window is still cut ---------

    [Fact]
    public async Task TricklingBodyBelowRateIsCut()
    {
        // the idle limit is generous (10 s) so it never fires; the TOTAL minimum rate is what cuts the trickle. Kestrel's
        // own MinRequestBodyDataRate is turned off so the guard, not the server, does the cutting.
        await using var k = await Kestrel.Start(
            o => o.Mode(Mode.Block).BodyReadSeconds(10).MinBodyRate(240).BodyRateGraceSeconds(0.3),
            b => b.WebHost.ConfigureKestrel(x => x.Limits.MinRequestBodyDataRate = null), null, true);
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, k.Port);
        var s = c.GetStream();
        // announce a big body, then dribble one byte every 100 ms (10 B/s, far below the 240 floor): the idle window keeps resetting
        await s.WriteAsync(Kestrel.Raw("POST", "/body", new List<string[]> { new[] { "Content-Type", "text/plain" }, new[] { "Content-Length", "100000" } }, null, false));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var writer = Task.Run(async () =>
        {
            try { for (int i = 0; i < 120; i++) { await s.WriteAsync(new byte[] { (byte)'x' }, cts.Token); await Task.Delay(100, cts.Token); } }
            catch { /* the server cut us off: expected */ }
        });
        var answer = new byte[256];
        int n = await s.ReadAsync(answer, cts.Token);
        Assert.StartsWith("HTTP/1.1 408", Encoding.ASCII.GetString(answer, 0, n), StringComparison.Ordinal);
    }

    [Fact]
    public async Task SteadyAboveRateBodyIsNeverCut()
    {
        // past the grace window but always above the 240 B/s floor: never cut. The scaled stand-in for a slow-but-steady
        // large (e.g. 25 MiB) upload; Kestrel's own rate is left on (this upload clears it too).
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block).BodyReadSeconds(10).MinBodyRate(240).BodyRateGraceSeconds(0.3));
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, k.Port);
        var s = c.GetStream();
        await s.WriteAsync(Kestrel.Raw("POST", "/body", new List<string[]> { new[] { "Content-Type", "text/plain" }, new[] { "Content-Length", "1600" } }, null, false));
        var chunk = new byte[200];
        Array.Fill(chunk, (byte)'x');
        for (int i = 0; i < 8; i++) { await s.WriteAsync(chunk); await Task.Delay(100); } // 1600 B over ~0.8 s = 2000 B/s, well past the 0.3 s grace
        var answer = new byte[1024];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        int n = await s.ReadAsync(answer, cts.Token);
        string text = Encoding.ASCII.GetString(answer, 0, n);
        Assert.StartsWith("HTTP/1.1 200", text, StringComparison.Ordinal);
        if (!text.Contains("len=1600;", StringComparison.Ordinal)) { int m = await s.ReadAsync(answer, cts.Token); text += Encoding.ASCII.GetString(answer, 0, m); }
        Assert.Contains("len=1600;", text, StringComparison.Ordinal);
    }

    // ---- #3: one decision per request -----------------------------------------------------------------------------------

    [Fact]
    public async Task RateLimitCountsEachMatchOnce()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block).RateLimit(3, 60, 600));
        var target = "/item?id=1%27%20OR%201=1--";
        for (int i = 1; i <= 3; i++)
        {
            var r = await k.Send(Get(target));
            Assert.True(403 == r.Status, "match " + i + ": " + r);
        }
        var held = await k.Send(Get(target));
        Assert.Equal(429, held.Status);
    }

    [Fact]
    public async Task DecoyRouteAnswersItsOwnReply()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block).Decoys(DecoyGuard.Builder().Route("d-backup", "/admin-backup").Build()));
        var r = await k.Send(Get("/admin-backup"));
        Assert.Equal(XDefend.DECOY_ROUTE.Status, r.Status);
        Assert.Equal(XDefend.DECOY_ROUTE.Text, r.Body);
        // the source is blocked from then on
        r = await k.Send(Get("/ok"));
        Assert.Equal(403, r.Status);
    }

    [Fact]
    public void AnswerAndReportedShareOneDecision()
    {
        var g = XDefend.Create(new Options().Hints(false).Mode(Mode.Block).RateLimit(2, 60, 600));
        var q = new XDefend.Request("GET", "/item?id=1%27%20OR%201=1--").Peer("203.0.113.9");
        var ins = g.Inspect(q);
        Assert.NotNull(g.Reported(ins));
        Assert.Equal(403, g.Answer(ins).Status);
        Assert.Equal(403, g.Answer(ins, out _).Status);
        Assert.False(g.IsHeld("203.0.113.9")); // one match so far, not three
    }

    // ---- #2 + #7: a refused form never looks unread; ASP.NET's form limits apply ---------------------------------------

    [Fact]
    public async Task RefusedFormIsNeverReparsedUnderRequestFormLimits()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Observe));
        var form = B("pad=" + new string('a', 150_000) + "&q=" + Uri.EscapeDataString(SSRF));
        var r = await k.Send(Req("POST", "/mvc/limited", "application/x-www-form-urlencoded", form));
        Assert.True(r.Status >= 400, r.ToString());
        Assert.DoesNotContain("169.254", r.Body, StringComparison.Ordinal);
        // a form the guard read whole still binds
        r = await k.Send(Req("POST", "/mvc/limited", "application/x-www-form-urlencoded", B("q=hello")));
        Assert.Equal("q=hello", r.Body);
    }

    [Fact]
    public async Task EndpointFormLimitsAreMirrored()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var r = await k.Send(Req("POST", "/mvc/few", "application/x-www-form-urlencoded", B("a=1&b=2")));
        Assert.Equal("a=1", r.Body);
        r = await k.Send(Req("POST", "/mvc/few", "application/x-www-form-urlencoded", B("a=1&b=2&c=3")));
        Assert.True(r.Status >= 400, r.ToString());
    }

    [Fact]
    public async Task GlobalFormValueCountIsMirrored()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block), b => b.Services.Configure<Microsoft.AspNetCore.Http.Features.FormOptions>(f => f.ValueCountLimit = 3), null, true);
        var r = await k.Send(Req("POST", "/form", "application/x-www-form-urlencoded", B("a=1&b=2&c=3")));
        Assert.Equal(200, r.Status);
        r = await k.Send(Req("POST", "/form", "application/x-www-form-urlencoded", B("a=1&b=2&c=3&d=4")));
        Assert.Equal(400, r.Status);
        Assert.Contains("Form value count limit 3 exceeded", r.Body, StringComparison.Ordinal);
    }

    // ---- #10: AddXDefend puts the guard before routing, authentication and authorization ------------------------------

    /// <summary>a remote-authentication callback like OpenIdConnect's response_mode=form_post: it reads the form itself</summary>
    public sealed class CallbackHandler : IAuthenticationRequestHandler
    {
        HttpContext ctx;

        public Task InitializeAsync(AuthenticationScheme scheme, HttpContext context) { ctx = context; return Task.CompletedTask; }
        public Task<AuthenticateResult> AuthenticateAsync() => Task.FromResult(AuthenticateResult.NoResult());
        public Task ChallengeAsync(AuthenticationProperties properties) { ctx.Response.StatusCode = 401; return Task.CompletedTask; }
        public Task ForbidAsync(AuthenticationProperties properties) { ctx.Response.StatusCode = 403; return Task.CompletedTask; }

        public async Task<bool> HandleRequestAsync()
        {
            if (!ctx.Request.Path.Equals("/signin-cb", StringComparison.Ordinal)) return false;
            var f = await ctx.Request.ReadFormAsync();
            byte[] text = Encoding.UTF8.GetBytes("cb:" + f["state"]);
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentType = "text/plain";
            ctx.Response.ContentLength = text.Length;
            await ctx.Response.Body.WriteAsync(text);
            return true;
        }
    }

    [Fact]
    public async Task GuardRunsBeforeAuthenticationAndAuthorization()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block),
            b =>
            {
                b.Services.AddAuthentication(a => { a.AddScheme<CallbackHandler>("cb", null); a.DefaultScheme = "cb"; });
                b.Services.AddAuthorization();
            },
            app => app.MapGet("/secure", () => "secret").RequireAuthorization(),
            false); // no app.UseXDefend(): AddXDefend alone
        var r = await k.Send(Req("POST", "/signin-cb", "application/x-www-form-urlencoded", B("state=abc")));
        Assert.Equal("cb:abc", r.Body); // the handler reads the guard's form
        r = await k.Send(Req("POST", "/signin-cb", "application/x-www-form-urlencoded", B("state=" + Uri.EscapeDataString(SSRF))));
        Assert.Equal(403, r.Status);
        Assert.Equal("Forbidden", r.Body);
        // an unauthenticated probe meets the guard, not the 401
        r = await k.Send(Get("/secure?id=1%27%20OR%201=1--"));
        Assert.Equal(403, r.Status);
        r = await k.Send(Get("/secure"));
        Assert.Equal(401, r.Status);
    }

    [Fact]
    public async Task UseXDefendAfterAddXDefendDecidesOnce()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block).RateLimit(2, 60, 600)); // AddXDefend + UseXDefend
        var target = "/item?id=1%27%20OR%201=1--";
        Assert.Equal(403, (await k.Send(Get(target))).Status);
        Assert.Equal(403, (await k.Send(Get(target))).Status);
        Assert.Equal(429, (await k.Send(Get(target))).Status);
    }

    // ---- #4: an error inside the guard is never a silent pass ------------------------------------------------------------

    sealed class ThrowingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("boom");
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void InspectErrorIsUninspectable()
    {
        var errors = new List<Exception>();
        var b = XDefend.Create(new Options().Hints(false).Mode(Mode.Block).RateLimitOff().OnError(e => errors.Add(e)));
        var q = new XDefend.Request("POST", "/x").Header("content-type", new[] { "application/json" }).Body(new ThrowingStream(), 10);
        using (var ins = b.Inspect(q))
        {
            Assert.Equal(403, b.Answer(ins, out string reported).Status);
            Assert.Equal("body.uninspectable", reported);
            Assert.Null(ins.FormBody);
        }
        Assert.NotEmpty(errors);
        var o = XDefend.Create(new Options().Hints(false).Mode(Mode.Observe).RateLimitOff());
        q = new XDefend.Request("POST", "/x").Header("content-type", new[] { "application/json" }).Body(new ThrowingStream(), 10);
        using (var ins = o.Inspect(q))
        {
            Assert.Null(o.Answer(ins, out string reported));
            Assert.Equal("body.uninspectable", reported);
        }
    }

    [Fact]
    public void DecideErrorBlocksInBlockMode()
    {
        var errors = new List<Exception>();
        var g = XDefend.Create(new Options().Hints(false).Mode(Mode.Block).Now(() => throw new InvalidOperationException("clock")).OnError(e => errors.Add(e)));
        var d = g.Decide(Info.Of("GET", "/fine").Ip("203.0.113.7"));
        Assert.True(d.Blocked);
        Assert.Equal("body.uninspectable", d.Rule);
        Assert.NotEmpty(errors);
    }

    // ---- #6: the spool file is the user's alone ---------------------------------------------------------------------------

    [Fact]
    public void SpoolFileIsOwnerOnly()
    {
        if (OperatingSystem.IsWindows()) return;
        string path = Path.Combine(Path.GetTempPath(), "xdefend-test-" + Guid.NewGuid().ToString("N"));
        using (var f = Multipart.Spool.openPrivate(path, false))
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }
        File.Delete(path);
        var sp = new Multipart.Spool();
        var chunk = new byte[600_000];
        sp.write(chunk, chunk.Length);
        sp.write(chunk, chunk.Length); // past 1 MiB: on disk
        Assert.NotNull(sp.file);
        Assert.False(File.Exists(sp.file.Name)); // no name left on disk
        sp.close();
    }

    // ---- CROSS-PORT: Content-Encoding, raw bytes read too ----------------------------------------------------------------

    static byte[] GzipWithComment(byte[] payload, string comment)
    {
        var m = new MemoryStream();
        using (var z = new GZipStream(m, CompressionLevel.Optimal, true)) z.Write(payload);
        byte[] g = m.ToArray();
        var o = new MemoryStream();
        o.Write(g, 0, 3);
        o.WriteByte((byte)(g[3] | 0x10)); // FCOMMENT
        o.Write(g, 4, 6);
        o.Write(Encoding.Latin1.GetBytes(comment));
        o.WriteByte(0);
        o.Write(g, 10, g.Length - 10);
        return o.ToArray();
    }

    [Fact]
    public async Task GzipCommentCarryingAFormFieldIsInspected()
    {
        var body = GzipWithComment(B("a=1"), "&q=" + SSRF + "&");
        await using var b = await Kestrel.Start(o => o.Mode(Mode.Block));
        var r = await b.Send(Req("POST", "/body", "application/x-www-form-urlencoded", body, "Content-Encoding: gzip"));
        Assert.Equal(403, r.Status);
        // a clean gzip body still passes, and its form is refused (ASP.NET would parse the raw bytes)
        r = await b.Send(Req("POST", "/body", "application/x-www-form-urlencoded", GzipWithComment(B("a=1"), "hello"), "Content-Encoding: gzip"));
        Assert.Equal(200, r.Status);
        r = await b.Send(Req("POST", "/form", "application/x-www-form-urlencoded", GzipWithComment(B("a=1"), "hello"), "Content-Encoding: gzip"));
        Assert.Equal(400, r.Status);
        await using var o2 = await Kestrel.Start(o => o.Mode(Mode.Observe));
        r = await o2.Send(Req("POST", "/body", "application/x-www-form-urlencoded", body, "Content-Encoding: gzip"));
        Assert.Equal(200, r.Status);
        Assert.False(string.IsNullOrEmpty(r.Headers["x-reported"]));
    }

    // ---- #8: upgrades are never read as a body --------------------------------------------------------------------------

    [Fact]
    public async Task WebSocketPassesThrough()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block).BodyReadSeconds(30), null, app =>
        {
            app.UseWebSockets();
            app.MapGet("/ws", (RequestDelegate)(async ctx =>
            {
                if (!ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = 400; return; }
                using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
                var buf = new byte[64];
                var got = await ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None);
                await ws.SendAsync(new ArraySegment<byte>(buf, 0, got.Count), WebSocketMessageType.Text, true, CancellationToken.None);
                await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None);
            }));
        }, true);
        using var c = new ClientWebSocket();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await c.ConnectAsync(new Uri("ws://127.0.0.1:" + k.Port + "/ws"), cts.Token);
        await c.SendAsync(new ArraySegment<byte>(B("hi")), WebSocketMessageType.Text, true, cts.Token);
        var rb = new byte[64];
        var res = await c.ReceiveAsync(new ArraySegment<byte>(rb), cts.Token);
        Assert.Equal("hi", Encoding.UTF8.GetString(rb, 0, res.Count));
    }

    [Fact]
    public async Task UpgradeHeaderNeverHidesABody()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var r = await k.Send(Req("POST", "/body", "application/json", B("{\"u\":\"" + SSRF + "\"}"), "Connection: Upgrade", "Upgrade: websocket"));
        Assert.True(r.Status == 400 || r.Status == 403, r.ToString());
    }

    [Fact]
    public async Task UnframedUpgradeNeverHidesABody()
    {
        // Connection: Upgrade + a NON-websocket Upgrade token, NO Content-Length / Transfer-Encoding, SSRF bytes after the
        // headers. An unframed HTTP/1.1 request has no message body, so Kestrel hands the app an empty Request.Body (an
        // upgradable request's body is empty until Upgrade() is called): the guard's upgrade-skip cannot let those bytes
        // reach the app. Proven by reading what the app actually received, not assumed. (A client FIN here would make
        // Kestrel abort the response rather than answer, so the connection is left open to observe the app's reply.)
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        var head = Encoding.Latin1.GetBytes("GET /probe HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
        var attack = B("{\"u\":\"" + SSRF + "\"}");
        var raw = new byte[head.Length + attack.Length];
        Buffer.BlockCopy(head, 0, raw, 0, head.Length);
        Buffer.BlockCopy(attack, 0, raw, head.Length, attack.Length);
        var r = await k.Send(raw);
        // pass ONLY on 200 with an empty body (the app saw len==0), or a 403 refusal; a 400/404/101 or any body length > 0 fails
        bool safe = (r.Status == 200 && r.Body.Contains("len=0;", StringComparison.Ordinal)) || r.Status == 403;
        Assert.True(safe, "an unframed upgrade reached the app or returned an unexpected status: " + r.ToString());
    }

    // ---- LOWs ----------------------------------------------------------------------------------------------------------

    [Fact]
    public void BackslashInAQuotedBoundaryIsRefused()
    {
        var g = XDefend.Create(new Options().Hints(false).Mode(Mode.Block).RateLimitOff());
        var body = B("--a\\\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx\r\n--a\\--\r\n");
        var q = new XDefend.Request("POST", "/x").Header("content-type", new[] { "multipart/form-data; boundary=\"a\\\"b\"" }).Body(new MemoryStream(body), body.Length);
        using var ins = g.Inspect(q);
        Assert.Equal(403, g.Answer(ins).Status);
        Assert.Null(ins.Parts);
    }

    [Fact]
    public async Task FilenameAndFilenameStarMustAgree()
    {
        await using var k = await Kestrel.Start(o => o.Mode(Mode.Block));
        byte[] Mp(string cd) => B("--b\r\nContent-Disposition: form-data; name=\"f\"; " + cd + "\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n");
        var r = await k.Send(Req("POST", "/form", "multipart/form-data; boundary=b", Mp("filename=\"a.txt\"; filename*=UTF-8''a.txt")));
        Assert.Equal(200, r.Status);
        Assert.Contains("file:f:a.txt:5:", r.Body, StringComparison.Ordinal);
        r = await k.Send(Req("POST", "/form", "multipart/form-data; boundary=b", Mp("filename=\"a.txt\"; filename*=UTF-8''b.txt")));
        Assert.Equal(400, r.Status);
        Assert.StartsWith("form-refused:", r.Body, StringComparison.Ordinal);
    }
}
