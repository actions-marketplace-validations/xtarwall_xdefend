#nullable disable
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>The answer the guard gives instead of your handler: a status, a plain-text body and extra headers (retry-after on a 429).</summary>
public sealed class Response
{
    private static readonly IReadOnlyDictionary<string, string> EMPTY = new ReadOnlyDictionary<string, string>(new Dictionary<string, string>());

    private readonly int status;
    private readonly string text;
    private readonly IReadOnlyDictionary<string, string> headers;

    internal Response(int status, string text, Dictionary<string, string> headers)
    {
        this.status = status;
        this.text = text;
        this.headers = headers == null ? EMPTY : new ReadOnlyDictionary<string, string>(headers);
    }

    /// <summary>the HTTP status</summary>
    public int Status => status;

    /// <summary>the plain-text body</summary>
    public string Text => text;

    /// <summary>extra headers; the content type is always <see cref="ContentType"/></summary>
    public IReadOnlyDictionary<string, string> Headers => headers;

    /// <summary>text/plain (rules.json guard.responses.contentType)</summary>
    public static string ContentType => XDefend.CONTENT_TYPE;

    /// <summary>"&lt;status&gt; &lt;text&gt;" and the headers as Java's Map prints them ({k=v, k2=v2}).</summary>
    public override string ToString()
    {
        if (headers.Count == 0) return status + " " + text;
        var b = new StringBuilder();
        b.Append('{');
        bool firstOne = true;
        foreach (var e in headers)
        {
            if (!firstOne) b.Append(", ");
            firstOne = false;
            b.Append(e.Key).Append('=').Append(e.Value);
        }
        b.Append('}');
        return status + " " + text + " " + b;
    }
}
