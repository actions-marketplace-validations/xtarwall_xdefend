#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace Xtarwall.XDefend.AspNetCore;

/// <summary>
/// XDefend as ASP.NET Core middleware (minimal APIs, MVC controllers, Razor Pages: anything on the pipeline). Put it
/// first. It reads the raw request target as Kestrel received it, every header value, the peer address and the body,
/// answers 403 / 429 / 404 / 401 / 413 / 415 itself when the guard stops the request, and otherwise hands the app the
/// request with the body put back.
/// <para>The app reads exactly what the guard inspected: <c>Request.Body</c> gives the original bytes; the form of a
/// urlencoded or multipart body (<c>Request.Form</c>, <c>IFormFile</c>, <c>[FromForm]</c>) is the guard's own parse of the
/// bytes it read whole, never a second parse. A form the guard could not read whole and inspect (over maxRead /
/// maxUpload, uninspectable, a Content-Encoding) makes <c>ReadFormAsync</c> throw <see cref="InvalidDataException"/>,
/// as ASP.NET does past its form limits (MVC and minimal APIs answer 400).</para>
/// </summary>
public sealed class XDefendMiddleware
{
    /// <summary>HttpContext.Items key: the rule the guard reported for this request (also in observe mode), or absent.</summary>
    public const string ReportedKey = "xdefend.reported";

    readonly RequestDelegate next;
    readonly XDefend guard;
    readonly ILogger logger;

    public XDefendMiddleware(RequestDelegate next, XDefend guard, ILoggerFactory loggers = null)
    {
        this.next = next ?? throw new ArgumentNullException(nameof(next));
        this.guard = guard ?? throw new ArgumentNullException(nameof(guard));
        logger = loggers?.CreateLogger("Xtarwall.XDefend");
    }

    /// <summary>the raw request target as Kestrel read it (path and query as sent; or the absolute form)</summary>
    internal static string Target(HttpContext ctx)
    {
        string t = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (string.IsNullOrEmpty(t))
        {
            var r = ctx.Request;
            t = (r.PathBase + r.Path).ToUriComponent() + r.QueryString.ToUriComponent();
        }
        return string.IsNullOrEmpty(t) ? "/" : t;
    }

    internal static string Peer(HttpContext ctx)
    {
        var a = ctx.Connection.RemoteIpAddress;
        if (a == null) return "";
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return a.ToString();
    }

    /// <summary>the request as the guard reads it: method, raw target, every header value, peer, routed path, body</summary>
    internal static XDefend.Request ToRequest(HttpContext ctx)
    {
        var r = ctx.Request;
        var q = new XDefend.Request(r.Method, Target(ctx)).Peer(Peer(ctx)).NativeRequest(ctx);
        foreach (var h in r.Headers)
        {
            var vs = new List<string>();
            foreach (var v in h.Value) if (v != null) vs.Add(v);
            q.Header(h.Key, vs);
        }
        // ASP.NET routes on the decoded path (Kestrel resolves dot segments and decodes everything but %2F)
        string routed = (r.PathBase + r.Path).Value;
        if (!string.IsNullOrEmpty(routed)) q.PathView(routed);
        bool canHaveBody = ctx.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? (r.ContentLength ?? 0) > 0;
        // an upgrade (Upgrade: websocket over HTTP/1.1, extended CONNECT over HTTP/2) carries no request body: Kestrel refuses an
        // upgrade request with Content-Length or Transfer-Encoding, and what follows is the upgraded stream, never read here
        bool framed = (r.ContentLength ?? 0) != 0 || r.Headers.ContainsKey("Transfer-Encoding");
        if (!framed && ctx.Features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest == true) canHaveBody = false;
        if (!framed && ctx.Features.Get<IHttpExtendedConnectFeature>()?.IsExtendedConnect == true) canHaveBody = false;
        if (canHaveBody) q.Body(r.Body, r.ContentLength ?? -1);
        else q.Body(null, 0);
        return q;
    }

    /// <summary>HttpContext.Items key set by the first XDefend middleware on a request (its value: the request's Info once
    /// inspected): a second one, or a re-execution of the pipeline, never inspects or decides again.</summary>
    internal const string SeenKey = "xdefend.seen";

    /// <summary>HttpContext.Items key present while a response tripwire covers the request's body: a nested XDefend
    /// (AddXDefend + UseXDefend) passes straight through; a re-execution after the first one returned or threw
    /// (UseExceptionHandler, UseStatusCodePagesWithReExecute mounted OUTSIDE the guard) gets a fresh tripwire.</summary>
    internal const string TripActiveKey = "xdefend.trip";

    /// <summary>block mode hides Range / If-Range / Accept-Charset and every charset parameter in Accept from the app and
    /// asks for Accept-Encoding: identity; the action puts them back (idempotent)</summary>
    static Action HideRequestHeaders(IHeaderDictionary h)
    {
        var saved = new List<KeyValuePair<string, StringValues>>();
        foreach (string n in new[] { "Range", "If-Range", "Accept-Charset", "Accept-Encoding" }) saved.Add(new KeyValuePair<string, StringValues>(n, h.TryGetValue(n, out var v) ? v : StringValues.Empty));
        h.Remove("Range");
        h.Remove("If-Range");
        h.Remove("Accept-Charset");
        h["Accept-Encoding"] = "identity";
        if (h.TryGetValue("Accept", out var acc) && acc.Count > 0)
        {
            string joined = string.Join(", ", (IEnumerable<string>)acc);
            if (joined.Contains("charset", StringComparison.OrdinalIgnoreCase))
            {
                saved.Add(new KeyValuePair<string, StringValues>("Accept", acc));
                h["Accept"] = StripAcceptCharset(joined);
            }
        }
        bool done = false;
        return () =>
        {
            if (done) return;
            done = true;
            foreach (var kv in saved)
            {
                if (kv.Value.Count == 0) h.Remove(kv.Key);
                else h[kv.Key] = kv.Value;
            }
        };
    }

    /// <summary>split <paramref name="s"/> on <paramref name="sep"/> outside RFC 9110 quoted-strings (inside quotes a
    /// backslash escapes the next character), as guard.js tripSplitUnquoted</summary>
    static List<string> SplitUnquoted(string s, char sep)
    {
        var out_ = new List<string>();
        var cur = new System.Text.StringBuilder();
        bool q = false, esc = false;
        foreach (char ch in s)
        {
            if (q)
            {
                cur.Append(ch);
                if (esc) esc = false;
                else if (ch == '\\') esc = true;
                else if (ch == '"') q = false;
                continue;
            }
            if (ch == '"') { q = true; cur.Append(ch); continue; }
            if (ch == sep) { out_.Add(cur.ToString()); cur.Clear(); continue; }
            cur.Append(ch);
        }
        out_.Add(cur.ToString());
        return out_;
    }

    /// <summary>an Accept header without any charset parameter (guard.js tripStripAcceptCharset): media ranges and their
    /// parameters (quoted-string aware), every parameter NAMED charset dropped, the rest kept and re-serialised (";"
    /// between parameters, ", " between ranges); if "charset" still appears anywhere the app gets "*/*". Never throws.</summary>
    internal static string StripAcceptCharset(string acc)
    {
        try
        {
            var ranges = new List<string>();
            foreach (string r in SplitUnquoted(acc ?? "", ','))
            {
                var parts = SplitUnquoted(r, ';').Select(p => p.Trim()).ToList();
                string media = parts[0];
                if (media.Length == 0) continue;
                var keep = new List<string> { media };
                foreach (string p in parts.Skip(1))
                {
                    if (p.Length == 0) continue;
                    int eq = p.IndexOf('=');
                    if ((eq < 0 ? p : p.Substring(0, eq)).Trim().Equals("charset", StringComparison.OrdinalIgnoreCase)) continue;
                    keep.Add(p);
                }
                ranges.Add(string.Join(";", keep));
            }
            string outv = string.Join(", ", ranges);
            return outv.Length == 0 || outv.Contains("charset", StringComparison.OrdinalIgnoreCase) ? "*/*" : outv;
        }
        catch (Exception)
        {
            return "*/*";
        }
    }

    /// <summary>
    /// RESPONSE TRIPWIRE (opt-in) around <c>next</c>: every body write goes through TripResponse. In block mode the app
    /// sees no Range / If-Range / Accept-Charset, no charset parameter in Accept, and Accept-Encoding: identity, put back just before the first byte
    /// leaves the guard (so a compression middleware OUTSIDE the guard sees the client's own Accept-Encoding) or when the
    /// app returns; and the app's Response.OnStarting callbacks are held by <see cref="TripHead"/> and run only when the
    /// response is not refused (a 403 never carries the app's Set-Cookie). Shared by the first pass and a re-execution.
    /// </summary>
    async Task WithTripwire(HttpContext ctx, Info info)
    {
        var bodyFeature = guard.trip != null ? ctx.Features.Get<IHttpResponseBodyFeature>() : null;
        if (bodyFeature == null)
        {
            await next(ctx).ConfigureAwait(false);
            return;
        }
        bool block = guard.Mode == Mode.Block;
        Action restore = block ? HideRequestHeaders(ctx.Request.Headers) : null;
        var trip = new TripResponse(guard, info, ctx, block, bodyFeature, restore);
        var headFeature = block ? ctx.Features.Get<IHttpResponseFeature>() : null;
        TripHead head = headFeature != null && !headFeature.HasStarted ? new TripHead(headFeature, trip) : null;
        ctx.Features.Set<IHttpResponseBodyFeature>(trip);
        if (head != null) ctx.Features.Set<IHttpResponseFeature>(head);
        ctx.Items[TripActiveKey] = true;
        try
        {
            try
            {
                await next(ctx).ConfigureAwait(false);
            }
            catch
            {
                trip.Abort();
                throw;
            }
            finally
            {
                restore?.Invoke();
            }
            await trip.FinishAsync().ConfigureAwait(false);
        }
        finally
        {
            ctx.Items.Remove(TripActiveKey);
            if (ReferenceEquals(ctx.Features.Get<IHttpResponseBodyFeature>(), trip)) ctx.Features.Set(bodyFeature);
            if (head != null && ReferenceEquals(ctx.Features.Get<IHttpResponseFeature>(), head)) ctx.Features.Set(headFeature);
        }
    }

    static async Task Write(HttpContext ctx, Response resp)
    {
        byte[] text = Encoding.UTF8.GetBytes(resp.Text);
        ctx.Response.StatusCode = resp.Status;
        ctx.Response.ContentType = Response.ContentType;
        foreach (var h in resp.Headers) ctx.Response.Headers[h.Key] = h.Value;
        ctx.Response.ContentLength = text.Length;
        await ctx.Response.Body.WriteAsync(text, 0, text.Length, ctx.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>
    /// Sends the guard's own answer. TARPIT (contain on): a decoy route's 404 / an already-blocked source's 403 goes out
    /// after one bounded async wait; a client that hangs up (RequestAborted) ends it and frees its slot. The inspection
    /// (the body spool, a temporary file past 1 MiB, and the head / replay views) is released BEFORE that wait, so a
    /// tarpitted request never holds a file handle or the body bytes while it waits (as the JVM and Rust ports do).
    /// </summary>
    internal static async Task AnswerAsync(XDefend guard, HttpContext ctx, XDefend.Inspection ins, Response resp)
    {
        bool tarpit = ins.Tarpit;
        string source = ins.Source;
        ins.Release();
        if (tarpit) await guard.TarpitAsync(source, ctx.RequestAborted).ConfigureAwait(false);
        await Write(ctx, resp).ConfigureAwait(false);
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        // AddXDefend puts the guard first (a startup filter); an app.UseXDefend() too never inspects or decides twice
        if (ctx.Items.TryGetValue(SeenKey, out object seen))
        {
            // a re-execution (the exception handler or status-code pages after the first pass) is never inspected again,
            // but its body is still scanned when no tripwire is covering it
            if (seen is Info first && guard.trip != null && !ctx.Items.ContainsKey(TripActiveKey)) await WithTripwire(ctx, first).ConfigureAwait(false);
            else await next(ctx).ConfigureAwait(false);
            return;
        }
        ctx.Items[SeenKey] = true;
        XDefend.Inspection ins;
        try
        {
            // the body is read asynchronously (bounded by maxRead / maxUpload and, in block mode, BodyReadSeconds): no
            // thread waits on a slow client, and synchronous I/O stays exactly as the app configured it
            ins = await guard.InspectAsync(ToRequest(ctx), ctx.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
        {
            return;
        }
        catch (Exception e)
        {
            // never a silent pass: Inspect catches its own errors, so only an adapter bug lands here
            guard.OnError(e);
            logger?.LogWarning(e, "xdefend: the request could not be inspected (adapter error)");
            Decision f = guard.failClosed();
            ctx.Items[ReportedKey] = f.Rule;
            if (f.Respond != null)
            {
                await Write(ctx, f.Respond).ConfigureAwait(false);
                return;
            }
            await next(ctx).ConfigureAwait(false);
            return;
        }
        try
        {
            // one decision per request: the report and the answer share it (rate-limit strikes counted once, decoys answer)
            ctx.Items[SeenKey] = ins.info;
            Response resp = guard.Answer(ins, out string reported);
            if (reported != null) ctx.Items[ReportedKey] = reported;
            if (resp != null)
            {
                await AnswerAsync(guard, ctx, ins, resp).ConfigureAwait(false);
                return;
            }
            Stream original = ctx.Request.Body;
            if (ins.Body != null) ctx.Request.Body = ins.Body;
            var formFeature = GuardForm.For(ctx, ins);
            if (formFeature != null) ctx.Features.Set<IFormFeature>(formFeature);
            try
            {
                await WithTripwire(ctx, ins.info).ConfigureAwait(false);
            }
            finally
            {
                ctx.Request.Body = original;
            }
        }
        finally
        {
            ins.Dispose(); // a spooled multipart copy never outlives the request
        }
    }
}

/// <summary>
/// The form the app reads: the guard's own parse (urlencoded pairs, multipart parts from its scanner), built on the
/// first read with ASP.NET's form limits (FormOptions, then the endpoint's [RequestFormLimits] / IFormOptionsMetadata).
/// A form the guard refused, or one past those limits, throws <see cref="InvalidDataException"/> from every getter,
/// <see cref="Form"/> included, so nothing (MVC's RequestFormLimitsFilter among others) ever mistakes it for "not read
/// yet" and puts ASP.NET's own parser back over bytes the guard did not inspect.
/// </summary>
internal sealed class GuardForm : IFormFeature
{
    readonly HttpContext ctx;
    readonly XDefend.Inspection ins;
    readonly string refusal;
    IFormCollection form;
    string failed;

    GuardForm(HttpContext ctx, XDefend.Inspection ins, string refusal)
    {
        this.ctx = ctx;
        this.ins = ins;
        this.refusal = refusal;
    }

    internal static GuardForm For(HttpContext ctx, XDefend.Inspection ins)
    {
        string kind = ins.BodyKind;
        if (kind != "form" && kind != "multipart")
        {
            // the guard did not read it as a form; if ASP.NET would (a Content-Type the guard reads otherwise), refuse
            if (ins.Body != null && ctx.Request.HasFormContentType) return new GuardForm(ctx, ins, "the guard did not read this body as a form");
            return null;
        }
        if (kind == "form" && ins.FormBody == null) return new GuardForm(ctx, ins, "the form was not read whole and inspected");
        if (kind == "multipart" && ins.Parts == null) return new GuardForm(ctx, ins, "the multipart body was not read whole and inspected");
        return new GuardForm(ctx, ins, null);
    }

    /// <summary>ASP.NET's form limits for this request: FormOptions, then the endpoint's metadata over it</summary>
    internal sealed class Limits
    {
        internal int ValueCount, KeyLength, ValueLength, BoundaryLength, HeadersCount, HeadersLength;
        internal long MultipartBodyLength;

        internal static Limits Of(HttpContext ctx)
        {
            FormOptions fo = ctx.RequestServices?.GetService<IOptions<FormOptions>>()?.Value ?? new FormOptions();
            var ep = ctx.GetEndpoint();
            IFormOptionsMetadata md = ep?.Metadata.GetMetadata<IFormOptionsMetadata>();
            var attr = md == null ? ep?.Metadata.GetMetadata<Microsoft.AspNetCore.Mvc.RequestFormLimitsAttribute>() : null;
            if (attr != null)
            {
                return new Limits
                {
                    ValueCount = attr.ValueCountLimit,
                    KeyLength = attr.KeyLengthLimit,
                    ValueLength = attr.ValueLengthLimit,
                    BoundaryLength = attr.MultipartBoundaryLengthLimit,
                    HeadersCount = attr.MultipartHeadersCountLimit,
                    HeadersLength = attr.MultipartHeadersLengthLimit,
                    MultipartBodyLength = attr.MultipartBodyLengthLimit,
                };
            }
            var l = new Limits
            {
                ValueCount = md?.ValueCountLimit ?? fo.ValueCountLimit,
                KeyLength = md?.KeyLengthLimit ?? fo.KeyLengthLimit,
                ValueLength = md?.ValueLengthLimit ?? fo.ValueLengthLimit,
                BoundaryLength = md?.MultipartBoundaryLengthLimit ?? fo.MultipartBoundaryLengthLimit,
                HeadersCount = md?.MultipartHeadersCountLimit ?? fo.MultipartHeadersCountLimit,
                HeadersLength = md?.MultipartHeadersLengthLimit ?? fo.MultipartHeadersLengthLimit,
                MultipartBodyLength = md?.MultipartBodyLengthLimit ?? fo.MultipartBodyLengthLimit,
            };
            return l;
        }
    }

    static InvalidDataException Over(string what, long limit) => new InvalidDataException(what + " limit " + limit + " exceeded.");

    IFormCollection Build()
    {
        var lim = Limits.Of(ctx);
        if (ins.BodyKind == "form")
        {
            byte[] b = ins.FormBody;
            if (b == null) throw new InvalidDataException("xdefend: the form was not read whole and inspected");
            var order = new List<string>();
            var vals = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            string text = Js.utf8Text(b);
            int count = 0;
            foreach (string piece in text.Split('&'))
            {
                if (piece.Length == 0) continue;
                int i = piece.IndexOf('=');
                int keyLen = i >= 0 ? i : piece.Length;
                if (keyLen > lim.KeyLength) throw Over("Form key length", lim.KeyLength);
                if (i >= 0 && piece.Length - i - 1 > lim.ValueLength) throw Over("Form value length", lim.ValueLength);
                if (++count > lim.ValueCount) throw Over("Form value count", lim.ValueCount);
                string k = Rules.decParam(i >= 0 ? piece.Substring(0, i) : piece);
                string v = Rules.decParam(i >= 0 ? piece.Substring(i + 1) : "");
                if (!vals.TryGetValue(k, out var l)) { l = new List<string>(); vals[k] = l; order.Add(k); }
                l.Add(v);
            }
            var fields = new Dictionary<string, StringValues>(StringComparer.OrdinalIgnoreCase);
            foreach (var k in order) fields[k] = new StringValues(vals[k].ToArray());
            return new FormCollection(fields);
        }
        var parts = ins.Parts;
        if (parts == null) throw new InvalidDataException("xdefend: the multipart body was not read whole and inspected");
        if (ins.SpooledSize > lim.MultipartBodyLength) throw Over("Multipart body length", lim.MultipartBodyLength);
        Match bm = Body.BOUNDARY.Match(ins.ContentType ?? "");
        if (bm.Success)
        {
            string boundary = bm.Groups[1].Success ? bm.Groups[1].Value : bm.Groups[2].Value;
            if (boundary.Length > lim.BoundaryLength) throw Over("Multipart boundary length", lim.BoundaryLength);
        }
        var fvals = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var forder = new List<string>();
        var files = new FormFileCollection();
        int fieldCount = 0;
        foreach (var p in parts)
        {
            if (p.Headers.Count > lim.HeadersCount) throw Over("Multipart headers count", lim.HeadersCount);
            long hl = 0;
            foreach (var h in p.Headers) hl += h.Key.Length + 2 + (h.Value?.Length ?? 0) + 2;
            if (hl > lim.HeadersLength) throw Over("Multipart headers length", lim.HeadersLength);
            string name = p.Name ?? "";
            if (name.Length > lim.KeyLength) throw Over("Form key length", lim.KeyLength);
            if (p.IsFile)
            {
                if (files.Count >= lim.ValueCount) throw Over("Form value count", lim.ValueCount);
                files.Add(new GuardFile(ins, p));
                continue;
            }
            if (++fieldCount > lim.ValueCount) throw Over("Form value count", lim.ValueCount);
            if (p.Size > lim.ValueLength) throw Over("Form value length", lim.ValueLength);
            // one copy: the part's bytes straight from the spool into an array of its exact size
            byte[] raw = new byte[(int)p.Size];
            using (var s = ins.Open(p))
            {
                int at = 0;
                while (at < raw.Length)
                {
                    int n = s.Read(raw, at, raw.Length - at);
                    if (n <= 0) throw new InvalidDataException("xdefend: the spooled part ended early");
                    at += n;
                }
            }
            string value = Js.utf8Text(raw);
            if (!fvals.TryGetValue(name, out var l)) { l = new List<string>(); fvals[name] = l; forder.Add(name); }
            l.Add(value);
        }
        var f2 = new Dictionary<string, StringValues>(StringComparer.OrdinalIgnoreCase);
        foreach (var k in forder) f2[k] = new StringValues(fvals[k].ToArray());
        return new FormCollection(f2, files);
    }

    public bool HasFormContentType => true;

    public IFormCollection Form
    {
        get => ReadForm(); // never null: null reads as "not read yet" and MVC would put ASP.NET's parser back
        set => throw new InvalidOperationException("xdefend: the form is the one the guard inspected");
    }

    public IFormCollection ReadForm()
    {
        if (refusal != null) throw new InvalidDataException("xdefend: " + refusal);
        if (failed != null) throw new InvalidDataException(failed);
        if (form != null) return form;
        try
        {
            form = Build();
        }
        catch (InvalidDataException e)
        {
            failed = e.Message;
            throw;
        }
        catch (Exception e)
        {
            // never fall back to another parse: an error building the guard's form refuses it
            failed = "xdefend: the form could not be built (" + e.GetType().Name + ")";
            throw new InvalidDataException(failed, e);
        }
        return form;
    }

    public Task<IFormCollection> ReadFormAsync(CancellationToken cancellationToken)
    {
        try
        {
            return Task.FromResult(ReadForm());
        }
        catch (InvalidDataException e)
        {
            return Task.FromException<IFormCollection>(e);
        }
    }
}

/// <summary>A file part as the guard's scanner read it; its bytes come from the guard's spooled copy.</summary>
internal sealed class GuardFile : IFormFile
{
    readonly XDefend.Inspection ins;
    readonly XDefend.BodyPart part;
    readonly HeaderDictionary headers = new HeaderDictionary();

    internal GuardFile(XDefend.Inspection ins, XDefend.BodyPart part)
    {
        this.ins = ins;
        this.part = part;
        foreach (var h in part.Headers) headers[h.Key] = h.Value;
        // ASP.NET (and an app re-parsing ContentDisposition) prefers filename*, the guard's scanner filename: when a part
        // sends both and they name different files, the form is refused rather than handing the app a name nobody checked
        string cd = null;
        foreach (var h in part.Headers) if (string.Equals(h.Key, "content-disposition", StringComparison.OrdinalIgnoreCase)) cd = h.Value;
        var ps = cd == null ? null : Multipart.dispositionParams(cd);
        if (ps != null && ps.TryGetValue("filename", out string plain) && ps.TryGetValue("filename*", out string star))
        {
            string decoded = Multipart.submittedName(new Dictionary<string, string>(StringComparer.Ordinal) { ["filename*"] = star });
            if (!string.Equals(decoded, plain, StringComparison.Ordinal))
                throw new InvalidDataException("xdefend: the part's filename and filename* name different files");
        }
    }

    public string ContentType => part.ContentType;
    public string ContentDisposition => headers.TryGetValue("content-disposition", out var v) ? v.ToString() : "";
    public IHeaderDictionary Headers => headers;
    public long Length => part.Size;
    public string Name => part.Name ?? "";
    public string FileName => part.FileName;
    public Stream OpenReadStream() => ins.Open(part);

    public void CopyTo(Stream target)
    {
        using var s = OpenReadStream();
        s.CopyTo(target);
    }

    public async Task CopyToAsync(Stream target, CancellationToken cancellationToken = default)
    {
        using var s = OpenReadStream();
        await s.CopyToAsync(target, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>Inserts the guard at the very start of the pipeline, before anything WebApplication adds (routing, auth).</summary>
internal sealed class XDefendStartupFilter : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
    {
        return app =>
        {
            app.UseMiddleware<XDefendMiddleware>(app.ApplicationServices.GetRequiredService<XDefend>());
            next(app);
        };
    }
}

/// <summary>
/// Registration: <c>builder.Services.AddXDefend(o =&gt; o.Mode(Mode.Block))</c> is enough: it puts the guard first in the
/// pipeline, before the routing, authentication and authorization WebApplication adds by itself. <c>app.UseXDefend()</c>
/// is then optional (it never runs the guard twice).
/// </summary>
public static class XDefendExtensions
{
    /// <summary>
    /// Registers one guard (a singleton: its block and rate-limit tables are shared by every request) and puts it first
    /// in the pipeline through a startup filter, so remote-authentication callbacks, 401s and 403s are inspected too.
    /// </summary>
    public static IServiceCollection AddXDefend(this IServiceCollection services, Action<Options> configure = null)
    {
        var o = new Options();
        configure?.Invoke(o);
        services.AddSingleton(_ => XDefend.Create(o));
        services.Insert(0, ServiceDescriptor.Transient<IStartupFilter, XDefendStartupFilter>());
        return services;
    }

    /// <summary>Adds the guard here: the registered one (AddXDefend, which already put it first), else an observe-mode guard.</summary>
    public static IApplicationBuilder UseXDefend(this IApplicationBuilder app)
    {
        var g = app.ApplicationServices.GetService<XDefend>() ?? XDefend.Create(new Options());
        return app.UseMiddleware<XDefendMiddleware>(g);
    }

    /// <summary>Adds a guard with these options here (without AddXDefend, call it before UseRouting and authentication).</summary>
    public static IApplicationBuilder UseXDefend(this IApplicationBuilder app, Action<Options> configure)
    {
        var o = new Options();
        configure?.Invoke(o);
        return app.UseMiddleware<XDefendMiddleware>(XDefend.Create(o));
    }

    /// <summary>Adds this guard here.</summary>
    public static IApplicationBuilder UseXDefend(this IApplicationBuilder app, XDefend guard) => app.UseMiddleware<XDefendMiddleware>(guard);
}
