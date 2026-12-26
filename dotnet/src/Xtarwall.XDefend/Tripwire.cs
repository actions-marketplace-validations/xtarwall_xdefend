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
/// A leading byte-order mark adds the encoding it names (UTF-16LE/BE, UTF-32LE/BE), whatever the declared charset.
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
        var decoders = new List<Encoding>();
        if (alts != null) decoders.AddRange(alts);
        foreach (Encoding b in Bom(buf, len)) if (!decoders.Contains(b)) decoders.Add(b);
        string[] other = null;
        if (decoders.Count > 0)
        {
            other = new string[decoders.Count];
            for (int i = 0; i < decoders.Count; i++) other[i] = decoders[i].GetString(buf, 0, len);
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

    static readonly Encoding UTF16LE = new UnicodeEncoding(false, false, false);
    static readonly Encoding UTF32LE = new UTF32Encoding(false, false, false);
    static readonly Encoding UTF32BE = new UTF32Encoding(true, false, false);

    /// <summary>BOM sniff: the encoding(s) a leading byte-order mark names, whatever charset the response declares (a
    /// browser lets the BOM win over the label, so a UTF-16 body labelled utf-8, or not labelled, shows its text). The
    /// UTF-8 BOM needs nothing extra (the UTF-8 reading is always made); FF FE 00 00 is read as UTF-32LE AND UTF-16LE.</summary>
    internal static List<Encoding> Bom(byte[] b, int len)
    {
        var l = new List<Encoding>();
        if (len >= 4 && b[0] == 0 && b[1] == 0 && b[2] == 0xFE && b[3] == 0xFF) l.Add(UTF32BE);
        else if (len >= 2 && b[0] == 0xFF && b[1] == 0xFE)
        {
            if (len >= 4 && b[2] == 0 && b[3] == 0) l.Add(UTF32LE);
            l.Add(UTF16LE);
        }
        else if (len >= 2 && b[0] == 0xFE && b[1] == 0xFF) l.Add(UTF16BE);
        return l;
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
    readonly HashSet<string> tripWarned = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>a response_tripwire event: "blocked" or "observed", ref = the count of distinct markers found</summary>
    internal void TripEvent(Info info, string action, int n)
    {
        emit(() => buildEvent("response_tripwire", action, null, n.ToString(System.Globalization.CultureInfo.InvariantCulture), info));
        // as guard.js emitTripTasks: the reporter gets it too, with the minimal rule-match fields (never a marker or body);
        // not_scannable and late_write_refused stay local
        reportTrip(action, info);
    }

    /// <summary>the OnError warning for each not_scannable reason (detail = the encoding / charset named)</summary>
    static string TripWarning(string reason, string detail) => reason switch
    {
        "encoding" => "response tripwire: a response is " + detail + "-encoded and was not scanned; mount UseResponseCompression OUTSIDE (before) the guard so it scans the plaintext body (each such response gets a not_scannable event)",
        "charset" => "response tripwire: a response declares the charset " + detail + ", which .NET cannot decode; only its UTF-8 and Latin-1 readings were scanned (each such response gets a not_scannable event)",
        "partial" => "response tripwire: a 206 / Content-Range partial response was delivered with only the part seen scanned (a marker may be split across ranges; each such response gets a not_scannable event)",
        "offload" => "response tripwire: a response carries " + detail + ", so the front server (nginx, Apache, LiteSpeed, lighttpd) sends a file the guard never sees; only the body the app wrote was scanned (each such response gets a not_scannable event)",
        "upgrade" => "response tripwire: an upgraded connection (101 Switching Protocols, e.g. a websocket) is not scanned (each such response gets a not_scannable event)",
        _ => "response tripwire: a response was not scanned (" + reason + ")",
    };

    /// <summary>a response passed (wholly or partly) unscanned: a not_scannable event (no ref) with its
    /// <paramref name="reason"/> (encoding | charset | partial | offload | upgrade) EVERY time; OnError warned once per
    /// guard per reason (a mounting mistake is one warning, not a flood)</summary>
    internal void TripNotScannable(Info info, string reason, string detail = null)
    {
        bool warn;
        lock (tripWarned) warn = tripWarned.Add(reason);
        if (warn) OnError(new InvalidOperationException(TripWarning(reason, detail)));
        emit(() => buildEvent("response_tripwire", "not_scannable", null, null, info).Because(reason));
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
