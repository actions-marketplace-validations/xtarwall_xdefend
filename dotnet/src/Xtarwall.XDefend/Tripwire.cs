#nullable disable
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;

namespace Xtarwall.XDefend;

/// <summary>
/// RESPONSE TRIPWIRE settings (opt-in, default OFF; <see cref="Options.ResponseTripwire"/>), ported from guard.js: the
/// ASP.NET Core middleware inspects the OUTGOING response for operator-planted honey-markers (a canary API key, a
/// secret-file sentinel). Same limits as the JS guard (conformance/tripwire-cases.json): each marker 8-512 characters
/// (UTF-16 code units, as JS and .NET count), at most 256 distinct, the first maxScan bytes (default 65536, clamped to
/// [256, 262144], a fraction floored) decoded as UTF-8 and, when the response names another charset .NET can decode
/// (legacy code pages included), in that charset too; a charset it cannot decode is still scanned as UTF-8 and Latin-1.
/// </summary>
internal sealed class TripConfig
{
    internal const int MARKER_MIN = 8, MARKER_MAX = 512, MARKER_COUNT = 256;
    internal static readonly double[] MAX_SCAN = { 65536, 256, 262144 };

    internal readonly string[] Markers;
    internal readonly int MaxScan;

    TripConfig(string[] markers, int maxScan)
    {
        Markers = markers;
        MaxScan = maxScan;
    }

    /// <summary>guard.js order: onTimeout checked first, then the markers; throws where guard.js throws; null = off</summary>
    internal static TripConfig Parse(Options o)
    {
        if (!o.tripSet) return null;
        string t = o.tripOnTimeout;
        if (t != null && t != "open" && t != "closed")
            throw new ArgumentException("live guard: responseTripwire.onTimeout must be \"open\" or \"closed\" (got \"" + (t.Length > 30 ? t.Substring(0, 30) : t) + "\")");
        if (o.tripMarkers == null) return null;
        var keep = new List<string>();
        int seen = 0;
        foreach (string m in o.tripMarkers)
        {
            seen++;
            if (keep.Count >= MARKER_COUNT) break;
            if (m == null) continue;
            if (m.Length >= MARKER_MIN && m.Length <= MARKER_MAX && !keep.Contains(m)) keep.Add(m);
        }
        if (seen == 0) return null;
        if (keep.Count == 0) throw new ArgumentException("live guard: responseTripwire.markers had no usable marker (each must be a string of 8-512 characters)");
        double v = o.tripMaxScan ?? double.NaN;
        double cap = double.IsNaN(v) || double.IsInfinity(v) ? MAX_SCAN[0] : Math.Max(MAX_SCAN[1], Math.Min(v, MAX_SCAN[2]));
        return new TripConfig(keep.ToArray(), (int)Math.Floor(cap));
    }

    /// <summary>how many distinct markers are in the first MaxScan bytes: UTF-8 (an invalid or cut sequence is U+FFFD)
    /// and, with <paramref name="alts"/>, each of those encodings as well</summary>
    internal int Count(byte[] buf, int len, IReadOnlyList<Encoding> alts)
    {
        len = Math.Min(len, MaxScan);
        string text = Encoding.UTF8.GetString(buf, 0, len);
        string[] other = null;
        if (alts != null && alts.Count > 0)
        {
            other = new string[alts.Count];
            for (int i = 0; i < alts.Count; i++) other[i] = alts[i].GetString(buf, 0, len);
        }
        int n = 0;
        foreach (string m in Markers)
        {
            bool hit = text.Contains(m, StringComparison.Ordinal);
            if (!hit && other != null) foreach (string o in other) if (o.Contains(m, StringComparison.Ordinal)) { hit = true; break; }
            if (hit) n++;
        }
        return n;
    }

    static Encoding Lookup(string name)
    {
        // the legacy code pages (windows-1252, shift_jis, gb2312...) without registering a provider for the whole app
        Encoding e = System.Text.CodePagesEncodingProvider.Instance.GetEncoding(name, EncoderFallback.ReplacementFallback, DecoderFallback.ReplacementFallback);
        if (e != null) return e;
        try
        {
            return Encoding.GetEncoding(name, EncoderFallback.ReplacementFallback, DecoderFallback.ReplacementFallback);
        }
        catch (Exception)
        {
            return null;
        }
    }

    static readonly Encoding UTF16BE = new UnicodeEncoding(true, false, false);
    static readonly Encoding LATIN1 = Encoding.Latin1;

    /// <summary>the extra decoders a response's charset needs besides UTF-8 (null for none / UTF-8 / ASCII), and the
    /// declared name in <paramref name="bad"/> when .NET cannot decode it: the body is then still held and scanned as
    /// UTF-8 and Latin-1 (a clean, non-empty one gets a not_scannable event). A UTF-16 label other than an explicit
    /// "utf-16le" is read both little- and big-endian (a BOM-less "utf-16" body is big-endian per RFC 2781), as guard.js does.</summary>
    internal static List<Encoding> Charset(string contentType, out string bad)
    {
        bad = null;
        if (string.IsNullOrEmpty(contentType)) return null;
        foreach (string p in contentType.Split(';'))
        {
            int eq = p.IndexOf('=');
            if (eq < 0 || !p.Substring(0, eq).Trim().Equals("charset", StringComparison.OrdinalIgnoreCase)) continue;
            string name = p.Substring(eq + 1).Trim().Trim('"').Trim().ToLowerInvariant();
            if (name.Length == 0 || name == "utf-8" || name == "utf8" || name == "us-ascii" || name == "ascii") return null;
            Encoding e = name.Length > 64 ? null : Lookup(name);
            if (e == null)
            {
                bad = name.Length > 40 ? name.Substring(0, 40) : name;
                return new List<Encoding> { LATIN1 };
            }
            if (e.CodePage == Encoding.UTF8.CodePage) return null;
            var l = new List<Encoding> { e };
            if (e.CodePage == 1200 && name != "utf-16le") l.Add(UTF16BE);
            return l;
        }
        return null;
    }

    /// <summary>the Content-Encoding that makes a body unscannable (lower case), null for none / identity</summary>
    internal static string Encoded(string v)
    {
        if (string.IsNullOrEmpty(v)) return null;
        var out_ = new List<string>();
        foreach (string p in v.Split(','))
        {
            string x = p.Trim().ToLowerInvariant();
            if (x.Length != 0 && x != "identity") out_.Add(x);
        }
        if (out_.Count == 0) return null;
        string s = string.Join(", ", out_);
        return s.Length > 40 ? s.Substring(0, 40) : s;
    }

    internal static bool EventStream(string ct)
    {
        if (ct == null) return false;
        string t = ct.TrimStart();
        return t.StartsWith("text/event-stream", StringComparison.OrdinalIgnoreCase) && (t.Length == 17 || !(char.IsLetterOrDigit(t[17]) || t[17] == '_'));
    }
}

public sealed partial class XDefend
{
    int tripWarned;

    /// <summary>a response_tripwire event: "blocked" or "observed", ref = the count of distinct markers found</summary>
    internal void TripEvent(Info info, string action, int n)
    {
        emit(() => buildEvent("response_tripwire", action, null, n.ToString(System.Globalization.CultureInfo.InvariantCulture), info));
    }

    /// <summary>a response passed unscanned: a not_scannable event (no ref) EVERY time; OnError warned once per guard</summary>
    internal void TripNotScannable(Info info, string why)
    {
        if (Interlocked.Exchange(ref tripWarned, 1) == 0)
            OnError(new InvalidOperationException("response tripwire: a response was not scanned (" + why + "); mount UseResponseCompression OUTSIDE (before) the guard so it scans the plaintext body, and send text in a charset .NET decodes; a 206 / Content-Range part is scanned only as far as it goes (each such response gets a not_scannable event)"));
        emit(() => buildEvent("response_tripwire", "not_scannable", null, null, info));
    }

    /// <summary>the marker count of a scan window; FAIL OPEN: an error counts 0 (OnError told)</summary>
    internal int TripCount(byte[] buf, int len, IReadOnlyList<Encoding> alts)
    {
        try
        {
            return trip.Count(buf, len, alts);
        }
        catch (Exception e)
        {
            OnError(e);
            return 0;
        }
    }
}
