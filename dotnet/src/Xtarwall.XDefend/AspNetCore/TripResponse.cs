#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipelines;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Xtarwall.XDefend.AspNetCore;

/// <summary>
/// The RESPONSE TRIPWIRE over one request: it replaces the request's <see cref="IHttpResponseBodyFeature"/>, so every
/// way the app writes a body goes through it: <c>Response.Body</c>, <c>Response.BodyWriter</c> (minimal APIs, JSON),
/// <c>SendFileAsync</c>, <c>StartAsync</c>, <c>CompleteAsync</c>. Block mode holds the body (never more than maxScan
/// bytes: a write that crosses it is cut there) and, at maxScan bytes or the end, refuses a response carrying a marker
/// (403 Forbidden text/plain, every app header removed) or releases it; StartAsync is deferred until then (ASP.NET calls
/// it before every Response.WriteAsync). Never silent: an explicit Response.Body flush scans what is held first (refuse on a hit, go live only when clean); a live response (text/event-stream, after a clean
/// flush) keeps being counted up to maxScan and a delivered marker is recorded as "observed"; an encoded body gets a
/// not_scannable event every time; a charset .NET cannot decode is still held and scanned as UTF-8 + Latin-1, and a clean
/// non-empty one, or a clean non-empty 206 / Content-Range part, gets one not_scannable event; observe mode records at a full window, the end, or when the
/// app throws. A delivered response carrying an offload header (X-Accel-Redirect, X-Sendfile, X-LiteSpeed-Location,
/// X-Lighttpd-Send-File) gets a not_scannable "offload" event after what the app wrote was scanned (a hit is refused). While held, <c>Response.Clear()</c> (the exception handler's first step) drops what is held. A
/// PipeWriter's routine flush (serializers flush mid-body) is not an app flush. FAIL OPEN: an error in the tripwire
/// delivers the response (OnError told).
/// </summary>
internal sealed class TripResponse : IHttpResponseBodyFeature
{
    enum St { Buffering, Live, Blocked }

    readonly XDefend g;
    readonly Info info;
    readonly HttpContext ctx;
    readonly bool block;
    readonly IHttpResponseBodyFeature inner;
    readonly int cap;
    readonly MemoryStream buf = new MemoryStream();
    readonly TripStream stream;
    PipeWriter writer;
    St state;
    readonly Action restore;
    bool isChecked, reported, unscan, finished, flagged;
    List<Encoding> alts;
    string badCharset;

    // restore (idempotent): puts back the request headers block mode hid from the app (Range, If-Range, Accept-Charset,
    // Accept-Encoding); called just before the first byte goes to the inner body, so a compression middleware OUTSIDE
    // the guard sees the client's own Accept-Encoding
    internal TripResponse(XDefend g, Info info, HttpContext ctx, bool block, IHttpResponseBodyFeature inner, Action restore = null)
    {
        this.restore = restore;
        this.g = g;
        this.info = info;
        this.ctx = ctx;
        this.block = block;
        this.inner = inner;
        cap = g.trip.MaxScan;
        state = block ? St.Buffering : St.Live;
        stream = new TripStream(this, true);
    }

    public Stream Stream => stream;

    public PipeWriter Writer => writer ??= PipeWriter.Create(new TripStream(this, false), new StreamPipeWriterOptions(leaveOpen: true));

    public void DisableBuffering() => inner.DisableBuffering();

    internal bool Seekable => block && state == St.Buffering && !finished;

    internal long Held => buf.Length;

    /// <summary>Response.Clear() while the body is held: what is held is dropped and the headers are checked again</summary>
    internal void Discard()
    {
        buf.SetLength(0);
        isChecked = false;
        alts = null;
        badCharset = null;
    }

    /// <summary>HttpContext.Items key set once a tripwire refused the request's response: no TripHead of ANY pass (a
    /// first pass that threw and was re-executed included) runs the app's OnStarting callbacks after that</summary>
    internal const string RefusedKey = "xdefend.refused";

    /// <summary>true once this request's response was refused (the 403 is what goes out)</summary>
    internal bool Refused => state == St.Blocked || ctx.Items.ContainsKey(RefusedKey);

    void Restore()
    {
        try
        {
            restore?.Invoke();
        }
        catch (Exception e)
        {
            g.OnError(e);
        }
    }

    bool Sync => ctx.Features.Get<IHttpBodyControlFeature>()?.AllowSynchronousIO ?? false;

    internal void SyncCheck()
    {
        if (!Sync) throw new InvalidOperationException("Synchronous operations are disallowed. Call WriteAsync or set AllowSynchronousIO to true instead.");
    }

    /// <summary>runs once, at the first write or flush: an encoded body is never scanned (a not_scannable event); a
    /// charset .NET cannot decode is still held and scanned as UTF-8 + Latin-1 (see <see cref="Flag"/>); a block-mode
    /// text/event-stream goes live (still counted). true = go live now.</summary>
    bool FirstCheck()
    {
        if (isChecked) return false;
        isChecked = true;
        var r = ctx.Response;
        string enc = TripConfig.Encoded(r.Headers.ContentEncoding.ToString());
        if (enc != null)
        {
            unscan = reported = flagged = true;
            g.TripNotScannable(info, "encoding", enc);
            return true;
        }
        alts = TripConfig.Charset(r.ContentType, out badCharset);
        return block && TripConfig.EventStream(r.ContentType);
    }

    void Collect(ReadOnlySpan<byte> d)
    {
        int room = cap - (int)buf.Length;
        if (room > 0 && d.Length > 0) buf.Write(d.Slice(0, Math.Min(room, d.Length)));
    }

    /// <summary>a live byte stream's first maxScan bytes are counted; a delivered marker is recorded once</summary>
    void Count(ReadOnlySpan<byte> d)
    {
        if (reported || unscan) return;
        Collect(d);
        if (buf.Length >= cap) Report();
    }

    void Report()
    {
        if (reported || unscan) return;
        reported = true;
        int n = g.TripCount(buf.GetBuffer(), (int)buf.Length, alts);
        if (n > 0)
        {
            Offload(); // guard.js order: a delivered offloaded response's not_scannable event first, then the observed one
            g.TripEvent(info, "observed", n);
        }
        else Flag();
    }

    /// <summary>a CLEAN scan of a non-empty body that could not be read whole: a charset .NET cannot decode (only its
    /// UTF-8 / Latin-1 reading was scanned) or a 206 / Content-Range part (a marker may be split across ranges): one
    /// not_scannable event per response</summary>
    void Flag()
    {
        if (flagged || buf.Length == 0) return;
        var r = ctx.Response;
        string why = badCharset != null ? "charset"
            : r.StatusCode == StatusCodes.Status206PartialContent || r.Headers.ContainsKey("Content-Range") ? "partial" : null;
        if (why == null) return;
        flagged = true;
        g.TripNotScannable(info, why, badCharset);
    }

    /// <summary>the offload headers: a front server (nginx, Apache, LiteSpeed, lighttpd) replaces the body with a file the
    /// guard never sees</summary>
    static readonly string[] OFFLOAD = { "X-Accel-Redirect", "X-Sendfile", "X-LiteSpeed-Location", "X-Lighttpd-Send-File" };

    /// <summary>a delivered response carrying a non-empty offload header: one not_scannable "offload" event (any body
    /// the app wrote was still scanned, and a hit refused, before this); at most one not_scannable event per response</summary>
    void Offload()
    {
        if (flagged || state == St.Blocked) return;
        var h = ctx.Response.Headers;
        foreach (string n in OFFLOAD)
        {
            if (!h.TryGetValue(n, out var v) || string.IsNullOrWhiteSpace(v.ToString())) continue;
            flagged = true;
            g.TripNotScannable(info, "offload", n);
            return;
        }
    }

    async Task GoLiveAsync(CancellationToken ct)
    {
        if (state != St.Buffering) return;
        state = St.Live;
        Restore();
        Offload();
        if (buf.Length > 0) await inner.Stream.WriteAsync(buf.GetBuffer().AsMemory(0, (int)buf.Length), ct).ConfigureAwait(false);
    }

    /// <summary>a held head with a marker is refused; a clean one goes live (still counted when the window is not full)</summary>
    async Task DecideAsync(CancellationToken ct)
    {
        int n = g.TripCount(buf.GetBuffer(), (int)buf.Length, alts);
        if (n > 0)
        {
            reported = true;
            await RefuseAsync(n, ct).ConfigureAwait(false);
            return;
        }
        Flag();
        if (buf.Length >= cap) reported = true;
        await GoLiveAsync(ct).ConfigureAwait(false);
    }

    async Task RefuseAsync(int n, CancellationToken ct)
    {
        state = St.Blocked;
        ctx.Items[RefusedKey] = true;
        buf.SetLength(0);
        g.TripEvent(info, "blocked", n);
        var r = ctx.Response;
        byte[] text = Encoding.UTF8.GetBytes(XDefend.BLOCKED.Text);
        r.StatusCode = XDefend.BLOCKED.Status;
        r.Headers.Clear();
        r.ContentType = Response.ContentType;
        r.ContentLength = text.Length;
        Restore();
        await inner.Stream.WriteAsync(text, ct).ConfigureAwait(false);
    }

    async Task FailOpenAsync(Exception e, CancellationToken ct)
    {
        g.OnError(e);
        await GoLiveAsync(ct).ConfigureAwait(false);
    }

    internal async Task WriteAsync(ReadOnlyMemory<byte> d, CancellationToken ct)
    {
        if (state == St.Blocked) return; // the refusal is complete: the app's later writes are swallowed
        if (state == St.Live)
        {
            try
            {
                FirstCheck();
                Count(d.Span);
            }
            catch (Exception e)
            {
                g.OnError(e);
            }
            await inner.Stream.WriteAsync(d, ct).ConfigureAwait(false);
            return;
        }
        int take;
        try
        {
            if (FirstCheck())
            {
                await GoLiveAsync(ct).ConfigureAwait(false);
                Count(d.Span);
                await inner.Stream.WriteAsync(d, ct).ConfigureAwait(false);
                return;
            }
            // never held past maxScan: a write that crosses it is cut there, the rest goes live after a clean decision
            take = Math.Min(cap - (int)buf.Length, d.Length);
            buf.Write(d.Span.Slice(0, take));
            if (buf.Length < cap) return;
            await DecideAsync(ct).ConfigureAwait(false);
        }
        catch (Exception e) when (state == St.Buffering)
        {
            await FailOpenAsync(e, ct).ConfigureAwait(false);
            await inner.Stream.WriteAsync(d, ct).ConfigureAwait(false);
            return;
        }
        if (state == St.Live && take < d.Length) await inner.Stream.WriteAsync(d.Slice(take), ct).ConfigureAwait(false);
    }

    /// <summary>an explicit flush (Response.Body.FlushAsync): what is held is scanned first; a marker is
    /// refused, only a clean head goes live</summary>
    async Task<bool> DecideNowAsync(CancellationToken ct)
    {
        if (state == St.Blocked) return false;
        if (state == St.Buffering)
        {
            try
            {
                if (FirstCheck()) await GoLiveAsync(ct).ConfigureAwait(false);
                else await DecideAsync(ct).ConfigureAwait(false);
            }
            catch (Exception e) when (state == St.Buffering)
            {
                await FailOpenAsync(e, ct).ConfigureAwait(false);
            }
        }
        return state != St.Blocked;
    }

    internal async Task FlushAsync(CancellationToken ct)
    {
        if (await DecideNowAsync(ct).ConfigureAwait(false)) await inner.Stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>StartAsync while the body is held is deferred, as Go defers WriteHeader: ASP.NET's own
    /// Response.WriteAsync(string) (Results.Text, minimal APIs) calls StartAsync before every first write, so treating it
    /// as a flush would send every such body live unscanned. The head goes out with the decision.</summary>
    public Task StartAsync(CancellationToken cancellationToken = default) => state == St.Live ? inner.StartAsync(cancellationToken) : Task.CompletedTask;

    /// <summary>SendFileAsync reads the file through the tripwire (as ASP.NET's own stream feature does), so it is scanned</summary>
    public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default)
        => SendFileFallback.SendFileAsync(stream, path, offset, count, cancellationToken);

    public async Task CompleteAsync()
    {
        await FinishAsync().ConfigureAwait(false);
        await inner.CompleteAsync().ConfigureAwait(false);
    }

    /// <summary>after the app returned: the PipeWriter's unflushed bytes come through first; a held response is scanned
    /// and refused or delivered; a delivered marker is recorded</summary>
    internal async Task FinishAsync()
    {
        if (finished) return;
        if (writer != null)
        {
            try
            {
                await writer.FlushAsync().ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                g.OnError(e);
            }
        }
        finished = true;
        try
        {
            if (ctx.Response.StatusCode == StatusCodes.Status101SwitchingProtocols)
            {
                g.TripNotScannable(info, "upgrade");
                return;
            }
            if (state == St.Live) Report();
            else if (state == St.Buffering && (buf.Length > 0 || isChecked)) await DecideAsync(default).ConfigureAwait(false);
            Offload(); // also a header-only response (the usual X-Accel-Redirect shape: nothing written, nothing held)
        }
        catch (Exception e) when (state == St.Buffering)
        {
            await FailOpenAsync(e, default).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            g.OnError(e);
        }
    }

    /// <summary>the app threw: nothing held is sent (the server answers 500); bytes already delivered are counted</summary>
    internal void Abort()
    {
        if (finished) return;
        finished = true;
        try
        {
            if (state == St.Live) Report();
            buf.SetLength(0);
        }
        catch (Exception e)
        {
            g.OnError(e);
        }
    }

    /// <summary>Response.Body (seekable while held, so Response.Clear() can drop it) or the PipeWriter's stream (its
    /// routine flush is not an app flush)</summary>
    sealed class TripStream : Stream
    {
        readonly TripResponse t;
        readonly bool body;

        internal TripStream(TripResponse t, bool body)
        {
            this.t = t;
            this.body = body;
        }

        public override bool CanRead => false;
        public override bool CanSeek => body && t.Seekable;
        public override bool CanWrite => true;
        public override long Length => CanSeek ? t.Held : throw new NotSupportedException();

        public override long Position
        {
            get => CanSeek ? t.Held : throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void SetLength(long value)
        {
            if (value == 0 && CanSeek) t.Discard();
            else throw new NotSupportedException();
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            t.SyncCheck();
            t.WriteAsync(buffer.AsMemory(offset, count), default).GetAwaiter().GetResult();
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => t.WriteAsync(buffer.AsMemory(offset, count), ct);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => new ValueTask(t.WriteAsync(buffer, ct));

        public override void Flush()
        {
            if (body) t.FlushAsync(default).GetAwaiter().GetResult();
        }

        public override Task FlushAsync(CancellationToken ct) => body ? t.FlushAsync(ct) : Task.CompletedTask;
    }
}
