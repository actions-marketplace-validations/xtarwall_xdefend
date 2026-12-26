#nullable disable
using System.Collections.Generic;
using System.Collections.ObjectModel;

namespace Xtarwall.XDefend;

/// <summary>
/// What the guard needs to know about one request: the method, the RAW request target (still percent-encoded, never a
/// decoded path; or an absolute http(s) URL), the headers (names are case-insensitive), the source IP and the body.
/// </summary>
/// <example><code>
/// Info info = Info.Of("GET", "/.env?x=1").Header("User-Agent", ua).Ip("203.0.113.5");
/// </code></example>
public sealed class Info
{
    internal string method = "GET";
    internal string url = "/";
    /// <summary>lower-case name -> value as the rules read it (a repeated header joined as Node's http module joins it)</summary>
    internal readonly Dictionary<string, string> headers = new Dictionary<string, string>();
    /// <summary>lower-case name -> every value as sent (a decoy canary is looked for in each one)</summary>
    internal readonly Dictionary<string, List<string>> rawHeaders = new Dictionary<string, List<string>>();
    internal string ip = "";
    internal int asn;
    internal string country = "";
    internal object body;
    /// <summary>decoded paths the app's framework routes on, when they differ from the raw path (path rules and decoys check them)</summary>
    internal readonly List<string> pathViews = new List<string>();
    /// <summary>the adapter did not read the body whole (past maxRead, a content encoding, a part it could not inspect) or
    /// read it the wrong way, and an operator disable toggle dropped that mark: a slammed body-reading rule still refuses it</summary>
    internal bool bodyUnread;
    /// <summary>the framework's own request (the middleware sets the HttpContext), or null</summary>
    internal object request;

    /// <summary>Attaches the framework's own request (for Trap.Identify); the middleware does this itself.</summary>
    public Info WithRequest(object r) { request = r; return this; }

    /// <summary>the framework's own request object (the HttpContext under the middleware), or null</summary>
    public object FrameworkRequest => request;

    private Info() { }

    /// <summary>A request with this method and raw target (path and query as sent).</summary>
    public static Info Of(string method, string rawTarget)
    {
        Info i = new Info();
        i.method = method == null ? "" : method;
        i.url = rawTarget == null ? "" : rawTarget;
        return i;
    }

    /// <summary>Sets a header (the name in any case); a header set twice keeps the last value.</summary>
    public Info Header(string name, string value)
    {
        if (name != null && value != null)
        {
            string n = name.ToLowerInvariant();
            headers[n] = value;
            if (rawHeaders.ContainsKey(n)) rawHeaders[n] = new List<string> { value };
        }
        return this;
    }

    /// <summary>Adds every value of a repeated header as sent; the rules read them joined as Node joins them.</summary>
    public Info HeaderValues(string name, IEnumerable<string> values)
    {
        if (name == null || values == null) return this;
        var vs = new List<string>(values);
        if (vs.Count == 0) return this;
        string n = name.ToLowerInvariant();
        if (!rawHeaders.TryGetValue(n, out var raw))
        {
            raw = new List<string>();
            rawHeaders[n] = raw;
        }
        raw.AddRange(vs);
        headers[n] = NodeHeaders.join(n, rawHeaders[n]);
        return this;
    }

    /// <summary>The source IP ("" or null when unknown: nothing is then counted or blocked for it).</summary>
    public Info Ip(string ip)
    {
        this.ip = ip == null ? "" : ip;
        return this;
    }

    /// <summary>
    /// Optional source enrichment carried only on an <see cref="Options.OnEvent"/> event (for example from a CDN's
    /// request header): the autonomous-system number (0 = absent). It never affects a decision.
    /// </summary>
    public Info Asn(int asn)
    {
        this.asn = asn;
        return this;
    }

    /// <summary>The source country code carried only on an <see cref="Options.OnEvent"/> event ("" = absent).</summary>
    public Info Country(string country)
    {
        this.country = country == null ? "" : country;
        return this;
    }

    /// <summary>
    /// Every value of one header as sent, in order, each kept SEPARATE (the name in any case; empty when absent).
    /// <see cref="Headers"/> joins a repeated header as Node does ("A, B"), so an identity read from the joined form can
    /// differ from the one your app authenticates. An <see cref="Options.IdentityOf(System.Func{Info, System.Threading.CancellationToken, IReadOnlyList{string}})"/>
    /// should read this for any header that can repeat (an API-key header, a cookie) and return a token for every value.
    /// </summary>
    public IReadOnlyList<string> HeaderValues(string name)
    {
        if (name == null) return new string[0];
        string n = name.ToLowerInvariant();
        if (rawHeaders.TryGetValue(n, out var raw) && raw.Count != 0) return raw.ToArray();
        return headers.TryGetValue(n, out var v) && v != null ? new[] { v } : new string[0];
    }

    /// <summary>
    /// Adds a DECODED path the app's framework routes on, when it differs from the raw target's path (a framework strips
    /// each segment's ;params, decodes and resolves dot segments). The secret-file and traversal rules and the decoy
    /// routes check it as well as the raw path.
    /// </summary>
    public Info PathView(string decodedPath)
    {
        if (decodedPath != null && decodedPath.Length != 0 && !pathViews.Contains(decodedPath)) pathViews.Add(decodedPath);
        return this;
    }

    /// <summary>The body text (null = no body).</summary>
    public Info Body(string text)
    {
        body = text;
        return this;
    }

    /// <summary>The body bytes, read as UTF-8.</summary>
    public Info Body(byte[] bytes)
    {
        body = bytes;
        return this;
    }

    /// <summary>A body your app already parsed: a dictionary, list, string, number or bool (an object or array is walked whole).</summary>
    public Info ParsedBody(object value)
    {
        body = value;
        return this;
    }

    /// <summary>A JSON body as text: parsed here, and an object or array walked whole (as a body your app parses).</summary>
    public Info JsonBody(string json)
    {
        body = json == null ? null : new JsonText(json);
        return this;
    }

    /// <summary>the method</summary>
    public string Method => method;

    /// <summary>the raw request target</summary>
    public string Url => url;

    /// <summary>the source IP ("" when unknown)</summary>
    public string Ip() { return ip; }

    /// <summary>the headers as the rules read them, lower-case names</summary>
    public IReadOnlyDictionary<string, string> Headers => new ReadOnlyDictionary<string, string>(headers);

    internal sealed class JsonText
    {
        internal readonly string text;

        internal JsonText(string t) { text = t; }
    }

    internal Info copyWithoutBody()
    {
        Info i = new Info();
        i.method = method;
        i.url = url;
        foreach (var e in headers) i.headers[e.Key] = e.Value;
        foreach (var e in rawHeaders) i.rawHeaders[e.Key] = new List<string>(e.Value);
        i.ip = ip;
        i.asn = asn;
        i.country = country;
        i.pathViews.AddRange(pathViews);
        return i;
    }
}
