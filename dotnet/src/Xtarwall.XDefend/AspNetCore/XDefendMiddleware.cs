#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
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
        if (canHaveBody) q.Body(r.Body, r.ContentLength ?? -1);
        else q.Body(null, 0);
        return q;
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        XDefend.Inspection ins;
        try
        {
            // The guard reads the body synchronously (bounded by maxRead / maxUpload) on a pool thread, and the body the
            // app reads afterwards is the guard's copy followed by the rest of Kestrel's stream, read through the same
            // synchronous replay: synchronous I/O stays allowed for this request.
            var bodyControl = ctx.Features.Get<IHttpBodyControlFeature>();
            if (bodyControl != null) bodyControl.AllowSynchronousIO = true;
            ins = await Task.Run(() => guard.Inspect(ToRequest(ctx)), ctx.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
        {
            return;
        }
        catch (Exception e)
        {
            // fail open: Inspect catches its own errors, so only an adapter bug lands here; never silently
            guard.OnError(e);
            logger?.LogWarning(e, "xdefend: the request was let through uninspected after an adapter error");
            await next(ctx).ConfigureAwait(false);
            return;
        }
        try
        {
            string reported = null;
            try { reported = guard.Reported(ins); } catch (Exception e) { guard.OnError(e); }
            if (reported != null) ctx.Items[ReportedKey] = reported;
            Response resp = guard.Answer(ins);
            if (resp != null)
            {
                byte[] text = Encoding.UTF8.GetBytes(resp.Text);
                ctx.Response.StatusCode = resp.Status;
                ctx.Response.ContentType = Response.ContentType;
                foreach (var h in resp.Headers) ctx.Response.Headers[h.Key] = h.Value;
                ctx.Response.ContentLength = text.Length;
                await ctx.Response.Body.WriteAsync(text, 0, text.Length, ctx.RequestAborted).ConfigureAwait(false);
                return;
            }
            Stream original = ctx.Request.Body;
            if (ins.Body != null) ctx.Request.Body = ins.Body;
            var formFeature = GuardForm.For(ctx, ins);
            if (formFeature != null) ctx.Features.Set<IFormFeature>(formFeature);
            try
            {
                await next(ctx).ConfigureAwait(false);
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

/// <summary>The form the app reads: the guard's own parse (urlencoded pairs, multipart parts from its scanner).</summary>
internal sealed class GuardForm : IFormFeature
{
    readonly IFormCollection form;
    readonly string refusal;

    GuardForm(IFormCollection form, string refusal)
    {
        this.form = form;
        this.refusal = refusal;
    }

    internal static GuardForm For(HttpContext ctx, XDefend.Inspection ins)
    {
        string kind = ins.BodyKind;
        if (kind != "form" && kind != "multipart")
        {
            // the guard did not read it as a form; if ASP.NET would (a Content-Type the guard reads otherwise), refuse
            if (ins.Body != null && ctx.Request.HasFormContentType) return new GuardForm(null, "the guard did not read this body as a form");
            return null;
        }
        if (kind == "form")
        {
            byte[] b = ins.FormBody;
            if (b == null) return new GuardForm(null, "the form was not read whole and inspected");
            var fields = new Dictionary<string, StringValues>(StringComparer.OrdinalIgnoreCase);
            var order = new List<string>();
            var vals = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            string text = Js.utf8Text(b);
            foreach (string piece in text.Split('&'))
            {
                if (piece.Length == 0) continue;
                int i = piece.IndexOf('=');
                string k = Rules.decParam(i >= 0 ? piece.Substring(0, i) : piece);
                string v = Rules.decParam(i >= 0 ? piece.Substring(i + 1) : "");
                if (!vals.TryGetValue(k, out var l)) { l = new List<string>(); vals[k] = l; order.Add(k); }
                l.Add(v);
            }
            foreach (var k in order) fields[k] = new StringValues(vals[k].ToArray());
            return new GuardForm(new FormCollection(fields), null);
        }
        var parts = ins.Parts;
        if (parts == null) return new GuardForm(null, "the multipart body was not read whole and inspected");
        var fvals = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var forder = new List<string>();
        var files = new FormFileCollection();
        foreach (var p in parts)
        {
            if (p.IsFile)
            {
                files.Add(new GuardFile(ins, p));
                continue;
            }
            string value;
            using (var s = ins.Open(p))
            using (var m = new MemoryStream())
            {
                s.CopyTo(m);
                value = Js.utf8Text(m.ToArray());
            }
            string name = p.Name ?? "";
            if (!fvals.TryGetValue(name, out var l)) { l = new List<string>(); fvals[name] = l; forder.Add(name); }
            l.Add(value);
        }
        var f2 = new Dictionary<string, StringValues>(StringComparer.OrdinalIgnoreCase);
        foreach (var k in forder) f2[k] = new StringValues(fvals[k].ToArray());
        return new GuardForm(new FormCollection(f2, files), null);
    }

    public bool HasFormContentType => true;

    public IFormCollection Form
    {
        get => form;
        set => throw new InvalidOperationException("xdefend: the form is the one the guard inspected");
    }

    public IFormCollection ReadForm()
    {
        if (form == null) throw new InvalidDataException("xdefend: " + refusal);
        return form;
    }

    public Task<IFormCollection> ReadFormAsync(CancellationToken cancellationToken)
    {
        if (form == null) return Task.FromException<IFormCollection>(new InvalidDataException("xdefend: " + refusal));
        return Task.FromResult(form);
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

/// <summary>Registration: <c>builder.Services.AddXDefend(o =&gt; o.Mode(Mode.Block))</c>, then <c>app.UseXDefend()</c> first.</summary>
public static class XDefendExtensions
{
    /// <summary>Registers one guard (a singleton: its block and rate-limit tables are shared by every request).</summary>
    public static IServiceCollection AddXDefend(this IServiceCollection services, Action<Options> configure = null)
    {
        var o = new Options();
        configure?.Invoke(o);
        services.AddSingleton(_ => XDefend.Create(o));
        return services;
    }

    /// <summary>Puts the guard first in the pipeline: the registered one (AddXDefend), else an observe-mode guard.</summary>
    public static IApplicationBuilder UseXDefend(this IApplicationBuilder app)
    {
        var g = app.ApplicationServices.GetService<XDefend>() ?? XDefend.Create(new Options());
        return app.UseMiddleware<XDefendMiddleware>(g);
    }

    /// <summary>Puts a guard with these options first in the pipeline.</summary>
    public static IApplicationBuilder UseXDefend(this IApplicationBuilder app, Action<Options> configure)
    {
        var o = new Options();
        configure?.Invoke(o);
        return app.UseMiddleware<XDefendMiddleware>(XDefend.Create(o));
    }

    /// <summary>Puts this guard first in the pipeline.</summary>
    public static IApplicationBuilder UseXDefend(this IApplicationBuilder app, XDefend guard) => app.UseMiddleware<XDefendMiddleware>(guard);
}
