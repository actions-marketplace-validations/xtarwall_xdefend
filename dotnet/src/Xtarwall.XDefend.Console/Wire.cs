#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend.Console;

/// <summary>The wire helpers every console call shares (console/console.js, go/console, jvm/console): keys, signatures,
/// URLs, caps, ids, time and JSON.</summary>
internal static class Wire
{
    // [0-9] and \z, never \d / $: .NET's \d matches every Unicode digit and $ matches before a trailing '\n'
    internal static readonly Regex UUID = new Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z", RegexOptions.CultureInvariant);
    internal static readonly Regex SIG = new Regex("^t=([0-9]{1,12}),v1=([0-9a-f]{64})\\z", RegexOptions.CultureInvariant);

    /// <summary>base64url (unpadded accepted, the standard alphabet too); null when it does not decode</summary>
    internal static byte[] DecodeKey(string s)
    {
        if (s == null) return null;
        string t = s.Trim().Replace('-', '+').Replace('_', '/');
        while (t.EndsWith("=", StringComparison.Ordinal)) t = t.Substring(0, t.Length - 1);
        foreach (char c in t) if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/')) return null;
        int r = t.Length % 4;
        if (r == 1) return null;
        if (r != 0) t += new string('=', 4 - r);
        try { return Convert.FromBase64String(t); }
        catch (FormatException) { return null; }
    }

    internal static byte[] Hmac(byte[] key, byte[] data) => HMACSHA256.HashData(key, data);

    internal static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    /// <summary>hex HMAC-SHA256(key, "&lt;t&gt;.&lt;body&gt;")</summary>
    internal static string Sign(byte[] key, long t, byte[] body)
    {
        byte[] pre = Encoding.ASCII.GetBytes(t.ToString(CultureInfo.InvariantCulture) + ".");
        byte[] all = new byte[pre.Length + body.Length];
        Buffer.BlockCopy(pre, 0, all, 0, pre.Length);
        Buffer.BlockCopy(body, 0, all, pre.Length, body.Length);
        return Hex(Hmac(key, all));
    }

    /// <summary>https only, except plain http to this machine's loopback names; no user-info, query or fragment. Returns
    /// the URL with any trailing '/' removed; throws ArgumentException.</summary>
    internal static string CheckUrl(string raw, string who, string field)
    {
        var bad = new ArgumentException(who + ": " + field + " must be https://<your console>");
        if (string.IsNullOrEmpty(raw)) throw bad;
        foreach (char c in raw) if (c <= ' ' || c == '\u007f') throw bad;
        int ss = raw.IndexOf("://", StringComparison.Ordinal);
        if (ss <= 0) throw bad;
        int end = raw.IndexOfAny(new[] { '/', '?', '#' }, ss + 3);
        string authority = end < 0 ? raw.Substring(ss + 3) : raw.Substring(ss + 3, end - ss - 3);
        if (authority.IndexOf('@') >= 0)
            throw new ArgumentException(who + ": " + field + " must not carry a user name or password (user@host)");
        if (raw.IndexOf('?') >= 0 || raw.IndexOf('#') >= 0)
            throw new ArgumentException(who + ": " + field + " must not carry a query or fragment");
        if (!Uri.TryCreate(raw, UriKind.Absolute, out Uri u) || authority.Length == 0) throw bad;
        if (!string.IsNullOrEmpty(u.UserInfo))
            throw new ArgumentException(who + ": " + field + " must not carry a user name or password (user@host)");
        string scheme = u.Scheme.ToLowerInvariant();
        string host = (u.Host ?? "").ToLowerInvariant();
        if (host.Length == 0) throw bad;
        bool loop = host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1";
        if (!(scheme == "https" || scheme == "http" && loop))
            throw new ArgumentException(who + ": " + field + " must be https:// (plain http:// is allowed only for localhost, "
                + "127.0.0.1 or [::1] in development); got " + scheme + "://" + host);
        string s = raw;
        while (s.EndsWith("/", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 1);
        return s;
    }

    /// <summary>s cut to n UTF-16 code units at most (JS slice), never splitting a surrogate pair</summary>
    internal static string Cut(string s, int n)
    {
        if (s == null) return "";
        if (s.Length <= n) return s;
        int end = n;
        if (end > 0 && char.IsHighSurrogate(s[end - 1]) && char.IsLowSurrogate(s[end])) end--;
        return s.Substring(0, end);
    }

    internal static string Uuid4()
    {
        byte[] b = new byte[16];
        RandomNumberGenerator.Fill(b);
        b[6] = (byte)(b[6] & 0x0f | 0x40);
        b[8] = (byte)(b[8] & 0x3f | 0x80);
        string h = Hex(b);
        return h.Substring(0, 8) + "-" + h.Substring(8, 4) + "-" + h.Substring(12, 4) + "-" + h.Substring(16, 4) + "-" + h.Substring(20);
    }

    /// <summary>JS Date.prototype.toISOString: YYYY-MM-DDTHH:MM:SS.sssZ</summary>
    internal static string Iso(double ms)
    {
        long v = (long)Math.Floor(ms);
        if (v < -62135596800000L || v > 253402300799999L) v = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return DateTimeOffset.FromUnixTimeMilliseconds(v).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
    }

    internal static double Clamp(double? v, double d, double lo, double hi)
    {
        if (v == null || double.IsNaN(v.Value) || double.IsInfinity(v.Value)) return d;
        return Math.Max(lo, Math.Min(v.Value, hi));
    }

    internal static double WallMs() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    internal static int Random(int bound) => RandomNumberGenerator.GetInt32(bound);

    internal static bool Retryable(int status) => status == 0 || status == 429 || status >= 500;

    // ---- JSON -------------------------------------------------------------------------------------------------------

    /// <summary>JS JSON.stringify of an ordered object (List of key/value pairs), string, int, long, double, bool, null or
    /// nested lists of those; a lone surrogate is written as \uXXXX (well-formed stringify), every other character as is.</summary>
    internal static byte[] Write(object v)
    {
        var sb = new StringBuilder();
        write(sb, v);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static void write(StringBuilder sb, object v)
    {
        switch (v)
        {
            case null: sb.Append("null"); return;
            case string s: str(sb, s); return;
            case bool b: sb.Append(b ? "true" : "false"); return;
            case int i: sb.Append(i.ToString(CultureInfo.InvariantCulture)); return;
            case long l: sb.Append(l.ToString(CultureInfo.InvariantCulture)); return;
            case double d:
                if (double.IsNaN(d) || double.IsInfinity(d)) sb.Append("null");
                else if (d == Math.Floor(d) && Math.Abs(d) < 1e15) sb.Append(((long)d).ToString(CultureInfo.InvariantCulture));
                else sb.Append(d.ToString("R", CultureInfo.InvariantCulture));
                return;
            case List<KeyValuePair<string, object>> o:
                sb.Append('{');
                for (int k = 0; k < o.Count; k++)
                {
                    if (k > 0) sb.Append(',');
                    str(sb, o[k].Key);
                    sb.Append(':');
                    write(sb, o[k].Value);
                }
                sb.Append('}');
                return;
            case System.Collections.IList list:
                sb.Append('[');
                for (int k = 0; k < list.Count; k++)
                {
                    if (k > 0) sb.Append(',');
                    write(sb, list[k]);
                }
                sb.Append(']');
                return;
            default: str(sb, v.ToString()); return;
        }
    }

    private static void str(StringBuilder sb, string s)
    {
        sb.Append('"');
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { sb.Append(c).Append(s[i + 1]); i++; }
                    else if (char.IsSurrogate(c)) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
    }

    /// <summary>Thrown by <see cref="Parse"/> for text that is not JSON.</summary>
    internal sealed class NotJson : Exception
    {
        internal NotJson(string m) : base(m) { }
    }

    /// <summary>JS JSON.parse of UTF-8 bytes (invalid bytes read as U+FFFD, as fetch's text()) into the shapes
    /// <see cref="ReporterSink.Apply"/> takes: Dictionary (ordinal, a repeated key keeps its last value), List, string,
    /// double, bool, null.</summary>
    internal static object Parse(byte[] utf8)
    {
        string text = Encoding.UTF8.GetString(utf8);
        if (text.Length > 0 && text[0] == '﻿') text = text.Substring(1);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 512 });
            return toNet(doc.RootElement);
        }
        catch (Exception e) when (e is JsonException || e is InvalidOperationException || e is FormatException || e is ArgumentException)
        {
            throw new NotJson(e.Message);
        }
    }

    private static object toNet(JsonElement e)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                var m = new Dictionary<string, object>(StringComparer.Ordinal);
                foreach (JsonProperty p in e.EnumerateObject()) m[p.Name] = toNet(p.Value);
                return m;
            case JsonValueKind.Array:
                var l = new List<object>();
                foreach (JsonElement x in e.EnumerateArray()) l.Add(toNet(x));
                return l;
            case JsonValueKind.String: return e.GetString();
            case JsonValueKind.Number:
                if (e.TryGetDouble(out double d)) return d;
                return double.Parse(e.GetRawText(), NumberStyles.Float, CultureInfo.InvariantCulture); // past double: +-Infinity, as JS
            case JsonValueKind.True: return true;
            case JsonValueKind.False: return false;
            default: return null;
        }
    }

    internal static List<KeyValuePair<string, object>> Obj() => new List<KeyValuePair<string, object>>();

    internal static void Put(this List<KeyValuePair<string, object>> o, string k, object v) => o.Add(new KeyValuePair<string, object>(k, v));
}
