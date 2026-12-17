#nullable disable
using System;
using System.Collections.Generic;

namespace Xtarwall.XDefend;

/// <summary>Node's http module: a repeated header in FIRST_ONLY keeps its first value; cookie is joined with "; ", every other with ", ".</summary>
internal static class NodeHeaders
{
    internal static readonly HashSet<string> FIRST_ONLY = new HashSet<string>(new[] { "age", "authorization", "content-length", "content-type",
            "etag", "expires", "from", "host", "if-modified-since", "if-unmodified-since", "last-modified", "location",
            "max-forwards", "proxy-authorization", "referer", "retry-after", "server", "user-agent" }, StringComparer.Ordinal);

    internal static string join(string lowerName, IList<string> vs)
    {
        if (vs.Count == 1) return vs[0];
        if (FIRST_ONLY.Contains(lowerName)) return vs[0];
        if (lowerName == "cookie") return string.Join("; ", vs);
        return string.Join(", ", vs);
    }
}
