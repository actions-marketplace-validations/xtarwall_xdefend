#nullable disable
using System;
using System.Buffers;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend;

/// <summary>One slam in force (<see cref="XDefend.Slam"/>). Path "" = a rule slam only; RuleId "" = a path slam only.</summary>
public sealed class SlamEntry
{
    internal readonly string[] folds; // the deny comparison's folded forms of the case-kept path (never reported)

    internal SlamEntry(string id, string path, string method, string ruleId, double until, string[] folds)
    {
        Id = id;
        Path = path;
        Method = method;
        RuleId = ruleId;
        Until = until;
        this.folds = folds;
    }

    public string Id { get; }
    /// <summary>the canonical slam path ("" = a rule slam only)</summary>
    public string Path { get; }
    /// <summary>the one method the slam covers (HEAD is stored as GET and a GET slam covers HEAD)</summary>
    public string Method { get; }
    /// <summary>the slammed rule id ("" = a path slam only)</summary>
    public string RuleId { get; }
    /// <summary>until when, on the guard's clock (milliseconds)</summary>
    public double Until { get; }

    public override string ToString() => "Slam{" + Id + " " + Method + " " + Path + " " + RuleId + "}";
}

/// <summary>Whether slams are switched on (Trap.Slam) and the slams in force now.</summary>
public sealed class SlamState
{
    internal SlamState(bool on, List<SlamEntry> slams)
    {
        On = on;
        Slams = new List<SlamEntry>(slams).AsReadOnly();
    }

    public bool On { get; }
    public IReadOnlyList<SlamEntry> Slams { get; }
}

/// <summary>what a verified answer sets that decide reads; immutable, swapped whole (copy on write)</summary>
internal sealed class ConsoleState
{
    internal static readonly ConsoleState EMPTY = new ConsoleState(null, new HashSet<string>(StringComparer.Ordinal), new List<SlamEntry>(), new List<RisingRule>().AsReadOnly());
    internal readonly Mode? mode;               // null = none yet (the local mode applies)
    internal readonly HashSet<string> off;      // the console toggles the org switched off
    internal readonly List<SlamEntry> slams;    // the last verified slam list
    internal readonly IReadOnlyList<RisingRule> rising; // the rising rules of the last verified answer carrying "rising" (W13U-x5)

    internal ConsoleState(Mode? mode, HashSet<string> off, List<SlamEntry> slams, IReadOnlyList<RisingRule> rising)
    {
        this.mode = mode;
        this.off = off;
        this.slams = slams;
        this.rising = rising;
    }
}

/// <summary>
/// SLAM, ported from guard.js (slamPath, canonPath, parseSlams, slamReadings / slamFolds) through the JVM port: a path
/// (or a rule) Xtarwall proved for your org, sent in a VERIFIED console answer, is denied. Only with an
/// <see cref="IReporter"/> and <c>Trap.Slam(true)</c>, never with AllowBlock false. Still no network code.
/// <para>The deny comparison is wider than the one canonical form on purpose (a slam only ever denies more): a request is
/// denied when ANY of its readings, under ANY of the folds, equals the slam's path under the same fold. Readings (case
/// kept): R1 = canonPath (';params' stripped BEFORE dots resolve); R2 = dots resolved with ';params' KEPT, then params
/// stripped. Folds: F1 = JS toLowerCase (written out here: .NET's ToLowerInvariant has no İ to i + U+0307 and no final
/// sigma); F2 = each code point lowercased on its own; F3 = each code point upper- then lowercased on its own.</para>
/// </summary>
internal static class SlamCore
{
    internal const int MAX = 100;
    internal const int SEEN_MAX = 1000;
    internal const int BLOCKS = 1000;
    internal const int TRAP_COALESCE_MS = 60000;
    internal const int TRAP_SOURCES = 5000;
    private const RegexOptions RX = RegexOptions.CultureInvariant;
    internal static readonly Regex UUID = new Regex(@"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z", RX);
    internal static readonly Regex METHOD = new Regex(@"^[A-Z]{3,7}\z", RX);
    /// <summary>the rules that read the request body (rules.json "procedure" names the body)</summary>
    internal static readonly string[] BODY_RULES = { "ssrf.metadata-host", "money.negative-amount" };

    // ---- JS toLowerCase ----------------------------------------------------------------------------------------------

    private static bool cased(Rune r)
    {
        var c = Rune.GetUnicodeCategory(r);
        if (c == UnicodeCategory.UppercaseLetter || c == UnicodeCategory.LowercaseLetter || c == UnicodeCategory.TitlecaseLetter) return true;
        int v = r.Value;
        // Other_Lowercase / Other_Uppercase outside those categories (the common ones)
        return v == 0xAA || v == 0xBA || (v >= 0x2B0 && v <= 0x2B8) || (v >= 0x2C0 && v <= 0x2C1) || (v >= 0x2E0 && v <= 0x2E4)
            || v == 0x345 || v == 0x37A || (v >= 0x1D2C && v <= 0x1D6A) || v == 0x1D78 || (v >= 0x1D9B && v <= 0x1DBF)
            || v == 0x2071 || v == 0x207F || (v >= 0x2090 && v <= 0x209C) || (v >= 0x2160 && v <= 0x217F) || (v >= 0x24B6 && v <= 0x24E9)
            || (v >= 0x2C7C && v <= 0x2C7D) || (v >= 0xA69C && v <= 0xA69D) || v == 0xA770 || (v >= 0xA7F8 && v <= 0xA7F9) || (v >= 0xAB5C && v <= 0xAB5F);
    }

    private static bool caseIgnorable(Rune r)
    {
        var c = Rune.GetUnicodeCategory(r);
        if (c == UnicodeCategory.NonSpacingMark || c == UnicodeCategory.EnclosingMark || c == UnicodeCategory.Format
            || c == UnicodeCategory.ModifierLetter || c == UnicodeCategory.ModifierSymbol) return true;
        switch (r.Value)
        {
            case 0x27: case 0x2E: case 0x3A: case 0xB7: case 0x387: case 0x5F4: case 0x2018: case 0x2019: case 0x2024:
            case 0x2027: case 0xFE13: case 0xFE52: case 0xFE55: case 0xFF07: case 0xFF0E: case 0xFF1A:
                return true;
            default:
                return false;
        }
    }

    /// <summary>Unicode Final_Sigma: a cased letter before (skipping case-ignorables) and none after</summary>
    private static bool finalSigma(string s, int i, int n)
    {
        int j = i;
        bool before = false;
        while (j > 0)
        {
            Rune.DecodeLastFromUtf16(s.AsSpan(0, j), out Rune r, out int m);
            j -= Math.Max(1, m);
            if (caseIgnorable(r)) continue;
            before = cased(r);
            break;
        }
        if (!before) return false;
        j = i + n;
        while (j < s.Length)
        {
            Rune.DecodeFromUtf16(s.AsSpan(j), out Rune r, out int m);
            j += Math.Max(1, m);
            if (caseIgnorable(r)) continue;
            return !cased(r);
        }
        return true;
    }

    /// <summary>JS String.prototype.toLowerCase: full Unicode lowercasing with İ to i + U+0307 and the final sigma rule</summary>
    internal static string jsLower(string s)
    {
        if (Js.isAscii(s)) return Js.asciiLower(s);
        var b = new StringBuilder(s.Length);
        int i = 0;
        while (i < s.Length)
        {
            if (Rune.DecodeFromUtf16(s.AsSpan(i), out Rune r, out int n) != OperationStatus.Done)
            {
                b.Append(s[i]); // a lone surrogate stays as it is (JS keeps it)
                i++;
                continue;
            }
            if (r.Value == 0x130) b.Append("i̇");
            else if (r.Value == 0x3A3) b.Append(finalSigma(s, i, n) ? 'ς' : 'σ');
            else b.Append(Rune.ToLowerInvariant(r).ToString());
            i += n;
        }
        return b.ToString();
    }

    /// <summary>Unicode simple lowercase (Java Character.toLowerCase): .NET's invariant casing leaves the Turkish
    /// İ (U+0130) as it is; Unicode maps it to i</summary>
    private static Rune simpleLower(Rune r) => r.Value == 0x130 ? new Rune('i') : Rune.ToLowerInvariant(r);

    /// <summary>Unicode simple uppercase (Java Character.toUpperCase): .NET's invariant casing leaves the dotless ı
    /// (U+0131) as it is; Unicode maps it to I</summary>
    private static Rune simpleUpper(Rune r) => r.Value == 0x131 ? new Rune('I') : Rune.ToUpperInvariant(r);

    private static string perCodePoint(string p, bool upperFirst)
    {
        var b = new StringBuilder(p.Length);
        int i = 0;
        while (i < p.Length)
        {
            if (Rune.DecodeFromUtf16(p.AsSpan(i), out Rune r, out int n) != OperationStatus.Done)
            {
                b.Append(p[i]);
                i++;
                continue;
            }
            b.Append(simpleLower(upperFirst ? simpleUpper(r) : r).ToString());
            i += n;
        }
        return b.ToString();
    }

    // ---- the canonical form ------------------------------------------------------------------------------------------

    private static bool badChar(string s, bool queryToo)
    {
        foreach (char c in s)
        {
            if (c == '*' || Js.isJsSpace(c) || queryToo && (c == '?' || c == '#')) return true;
        }
        return false;
    }

    /// <summary>
    /// The ONE canonical form a slam compares (guard.js canonPath), on an already percent-decoded path: '\' read as '/',
    /// repeated slashes collapsed, ';params' stripped from every segment, '.' and '..' resolved (clamped at the root), the
    /// trailing slash dropped, lower case (JS toLowerCase) unless caseSensitive.
    /// </summary>
    internal static string canonPath(string p, bool caseSensitive)
    {
        var @out = new List<string>();
        foreach (string raw in Js.split((p ?? "").Replace('\\', '/'), "/"))
        {
            string seg = raw;
            int i = seg.IndexOf(';');
            if (i >= 0) seg = seg.Substring(0, i);
            if (seg.Length == 0 || seg == ".") continue;
            if (seg == "..")
            {
                if (@out.Count != 0) @out.RemoveAt(@out.Count - 1);
                continue;
            }
            @out.Add(seg);
        }
        string c = "/" + string.Join("/", @out);
        return caseSensitive ? c : jsLower(c);
    }

    /// <summary>A slam path in its canonical form; "" = refused ("/" or what canonicalises to it, empty, a wildcard, a
    /// query or fragment, whitespace, over 256 characters). guard.js slamPath.</summary>
    internal static string slamPath(string p, bool caseSensitive)
    {
        try
        {
            if (p == null || p.Length < 2 || p.Length > 256 || !p.StartsWith("/", StringComparison.Ordinal) || badChar(p, true)) return "";
            string n = Rules.context(Info.Of("GET", p), false, 0).path;
            string c = canonPath(n, caseSensitive);
            if (c.Length >= 2 && c.StartsWith("/", StringComparison.Ordinal) && !badChar(c, false)) return c;
            return "";
        }
        catch (Exception)
        {
            return "";
        }
    }

    // ---- the deny comparison -----------------------------------------------------------------------------------------

    /// <summary>the folded forms of a case-kept canonical path: [F1, F2, F3] (case-insensitive) or [p]</summary>
    internal static string[] folds(string p, bool caseSensitive)
    {
        if (caseSensitive) return new[] { p };
        if (Js.isAscii(p))
        {
            string l = Js.asciiLower(p);
            return new[] { l, l, l };
        }
        return new[] { jsLower(p), perCodePoint(p, false), perCodePoint(p, true) };
    }

    /// <summary>the case-kept readings (R1, R2) of an already percent-decoded request path</summary>
    internal static List<string> readings(string p)
    {
        string r1 = canonPath(p, true);
        var kept = new List<string>();
        foreach (string seg in Js.split(p.Replace('\\', '/'), "/"))
        {
            if (seg.Length == 0 || seg == ".") continue;
            if (seg == "..")
            {
                if (kept.Count != 0) kept.RemoveAt(kept.Count - 1);
                continue;
            }
            kept.Add(seg);
        }
        var segs = new List<string>();
        foreach (string s0 in kept)
        {
            string seg = s0;
            int i = seg.IndexOf(';');
            if (i >= 0) seg = seg.Substring(0, i);
            if (seg.Length != 0) segs.Add(seg);
        }
        string r2 = "/" + string.Join("/", segs);
        return r1 == r2 ? new List<string> { r1 } : new List<string> { r1, r2 };
    }

    /// <summary>each segment cut at its first ';' (a raw ';' only: an encoded %3B is not a delimiter here)</summary>
    internal static string stripParams(string p)
    {
        if (p.IndexOf(';') < 0) return p;
        var b = new StringBuilder(p.Length);
        bool skip = false;
        foreach (char c in p)
        {
            if (c == '/') skip = false;
            else if (c == ';') skip = true;
            if (!skip) b.Append(c);
        }
        return b.ToString();
    }

    /// <summary>the raw path of a request target: absolute form resolved, query and fragment cut, never decoded</summary>
    internal static string rawPath(string url)
    {
        string raw = string.IsNullOrEmpty(url) ? "/" : url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (c == '?' || c == '#') return raw.Substring(0, i);
        }
        return raw;
    }

    /// <summary>the RAW path with each segment's ';params' cut (at a literal ';') before decoding; null when it has no ';'</summary>
    internal static string rawParamsReading(string url)
    {
        string raw = rawPath(url);
        if (raw.IndexOf(';') < 0) return null;
        return Js.lenientDecode(stripParams(raw));
    }

    /// <summary>each RAW segment cut at its first raw OR encoded ';' (%3B any case, nested %253B ...), decoded once; null
    /// when the raw path carries no raw or encoded ';' (guard.js slamRawReading)</summary>
    internal static string rawEncodedParamsReading(string url)
    {
        string raw = rawPath(url);
        string cut = cutRawParams(raw);
        return cut == raw ? null : Js.lenientDecode(cut);
    }

    /// <summary>the index of the first raw ';' or encoded one ('%', any number of "25", then "3B" in any case) in s[from..end); -1 when none</summary>
    private static int rawParamAt(string s, int from, int end)
    {
        for (int i = from; i < end; i++)
        {
            char c = s[i];
            if (c == ';') return i;
            if (c != '%') continue;
            int j = i + 1;
            while (j + 1 < end && s[j] == '2' && s[j + 1] == '5') j += 2;
            if (j + 1 < end && s[j] == '3' && (s[j + 1] == 'B' || s[j + 1] == 'b')) return i;
        }
        return -1;
    }

    /// <summary>each RAW segment (only a raw '/' ends one) cut at its first raw or encoded ';' (guard.js cutRawParams),
    /// before any percent-decoding, so an encoded '/' inside a parameter never reads as a segment boundary</summary>
    internal static string cutRawParams(string raw)
    {
        if (raw.IndexOf(';') < 0 && raw.IndexOf('%') < 0) return raw;
        var b = new StringBuilder(raw.Length);
        int start = 0;
        while (start <= raw.Length)
        {
            int end = raw.IndexOf('/', start);
            if (end < 0) end = raw.Length;
            int cut = rawParamAt(raw, start, end);
            b.Append(raw, start, (cut < 0 ? end : cut) - start);
            if (end < raw.Length) b.Append('/');
            start = end + 1;
        }
        return b.ToString();
    }

    /// <summary>
    /// The path a reporter / trap event / decoy touch sends to the console, built from the RAW request target: absolute
    /// form resolved, query and fragment cut, capped at the path cap the rules read, each raw segment cut at its first raw
    /// or encoded ';' BEFORE percent-decoding (an encoded '/' inside a param never leaks), decoded, any decoded ';' cut
    /// too, then the event path shape. A jsessionid or other path parameter never leaves the server.
    /// </summary>
    internal static string reportPath(string target)
    {
        string raw = Rules.slice(rawPath(target), Rules.PATH_MAX);
        return XDefend.eventPath(stripParams(Js.lenientDecode(cutRawParams(raw))));
    }

    /// <summary>every reading of a request under every fold (once per request): the rules' decoded path, each decoded
    /// path view the adapter routes on, and the two raw readings with ';params' cut before decoding</summary>
    internal static List<string[]> requestForms(string decodedPath, IEnumerable<string> views, string rawUrl, bool caseSensitive)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var @out = new List<string[]>();
        var sources = new List<string> { decodedPath };
        if (views != null) sources.AddRange(views);
        string rr = rawParamsReading(rawUrl);
        if (rr != null) sources.Add(rr);
        string re = rawEncodedParamsReading(rawUrl);
        if (re != null && re != rr) sources.Add(re);
        foreach (string s in sources)
        {
            if (s == null) continue;
            foreach (string r in readings(s))
            {
                if (!seen.Add(r)) continue;
                @out.Add(folds(r, caseSensitive));
            }
        }
        return @out;
    }

    internal static bool foldHit(List<string[]> forms, SlamEntry s)
    {
        foreach (string[] f in forms)
        {
            for (int i = 0; i < f.Length && i < s.folds.Length; i++) if (f[i] == s.folds[i]) return true;
        }
        return false;
    }

    internal static bool methodHit(SlamEntry s, string m) => s.Method == m || (s.Method == "GET" && m == "HEAD");

    /// <summary>a raw target a slam cannot read whole: a raw '#' anywhere, or a raw path (absolute form handled, query
    /// removed, before decoding) longer than the path cap the rules read</summary>
    internal static bool unreadable(string url)
    {
        if (url.IndexOf('#') >= 0) return true;
        string raw = url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        int q = raw.IndexOf('?');
        if (q >= 0) raw = raw.Substring(0, q);
        return raw.Length > Rules.PATH_MAX;
    }

    /// <summary>a raw query (absolute form handled, before decoding) longer than the query cap the rules read</summary>
    internal static bool queryLong(string url)
    {
        string raw = url.Length == 0 ? "/" : url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        int h = raw.IndexOf('#');
        if (h >= 0) raw = raw.Substring(0, h);
        int q = raw.IndexOf('?');
        return q >= 0 && raw.Length - q - 1 > Rules.QUERY_MAX;
    }

    /// <summary>an absolute-form target a path slam cannot read one way (guard.js slamAbsoluteSplit): an empty authority,
    /// a '\' in the authority, or a WHATWG path that differs from the raw text after the authority</summary>
    internal static bool absoluteSplit(string url)
    {
        if (!Hosts.isAbsoluteTarget(url)) return false;
        string rest = url.Substring(url.IndexOf("://", StringComparison.Ordinal) + 3);
        int ai = -1;
        for (int i = 0; i < rest.Length; i++)
        {
            char c = rest[i];
            if (c == '/' || c == '?' || c == '#') { ai = i; break; }
        }
        string auth = ai >= 0 ? rest.Substring(0, ai) : rest;
        if (auth.Length == 0 || auth.IndexOf('\\') >= 0) return true;
        string after = ai < 0 ? "/" : rest[ai] == '/' ? rest.Substring(ai) : "/" + rest.Substring(ai);
        string w = Hosts.whatwgPathSearch(url);
        if (w == null) return false;
        return read(w) != read(after);
    }

    private static string read(string s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c == '?' || c == '#') { s = s.Substring(0, i); break; }
        }
        return canonPath(Js.lenientDecode(s), true);
    }

    // ---- decoded answer values (as the console package hands them) ---------------------------------------------------

    /// <summary>key k of a decoded JSON object (any dictionary of string keys); false when not an object or k absent</summary>
    internal static bool get(object map, string k, out object v)
    {
        v = null;
        if (map is IReadOnlyDictionary<string, object> r) return r.TryGetValue(k, out v);
        if (map is IDictionary<string, object> g) return g.TryGetValue(k, out v);
        if (map is IDictionary d)
        {
            if (!d.Contains(k)) return false;
            v = d[k];
            return true;
        }
        if (map is Js.JsObject jo)
        {
            int i = jo.keys.LastIndexOf(k);
            if (i < 0) return false;
            v = jo.get(k);
            return true;
        }
        return false;
    }

    internal static bool isMap(object v) => v is IReadOnlyDictionary<string, object> || v is IDictionary<string, object> || v is IDictionary || v is Js.JsObject;

    /// <summary>a decoded JSON array as a list; null when v is not one</summary>
    internal static IList asList(object v)
    {
        if (v == null || v is string || isMap(v)) return null;
        return v as IList;
    }

    private static bool isNull(object v) => v == null || v == Js.NULL;

    private static readonly Regex DECIMAL = new Regex(@"^[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z", RX);
    private static readonly Regex RADIX = new Regex(@"^0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)\z", RX);

    private static bool isNumber(object v) => v is double || v is float || v is int || v is long || v is short || v is byte
        || v is sbyte || v is uint || v is ulong || v is ushort || v is decimal;

    /// <summary>JS Number(v) for a decoded JSON value; present false is JS undefined (NaN)</summary>
    internal static double jsNum(object v, bool present)
    {
        if (!present) return double.NaN;
        if (isNull(v)) return 0;
        if (v is bool bo) return bo ? 1 : 0;
        if (isNumber(v)) return Convert.ToDouble(v, CultureInfo.InvariantCulture);
        if (v is string s0)
        {
            string s = Js.jsTrim(s0);
            if (s.Length == 0) return 0;
            if (s == "Infinity" || s == "+Infinity") return double.PositiveInfinity;
            if (s == "-Infinity") return double.NegativeInfinity;
            if (RADIX.IsMatch(s))
            {
                int radix = "xX".IndexOf(s[1]) >= 0 ? 16 : "oO".IndexOf(s[1]) >= 0 ? 8 : 2;
                double acc = 0;
                for (int i = 2; i < s.Length; i++) acc = acc * radix + Convert.ToInt32(s[i].ToString(), 16);
                return acc;
            }
            if (!DECIMAL.IsMatch(s)) return double.NaN;
            return double.Parse(s, NumberStyles.Float, CultureInfo.InvariantCulture);
        }
        IList l = asList(v);
        if (l != null)
        {
            if (l.Count == 0) return 0;
            if (l.Count == 1)
            {
                // JS Number([x]) = Number(String([x])): null -> "" (0), a bool -> "true" / "false" (NaN), a number -> its
                // own string (-0 -> "0"), a string as is, a nested list joined (recursion), an object "[object Object]"
                object e = l[0];
                if (isNull(e)) return 0;
                if (e is bool) return double.NaN;
                if (isNumber(e))
                {
                    double d = Convert.ToDouble(e, CultureInfo.InvariantCulture);
                    return d == 0 ? 0 : d;
                }
                if (e is string) return jsNum(e, true);
                if (asList(e) != null) return jsNum(e, true);
            }
            return double.NaN; // two or more elements join with a comma: never a number
        }
        return double.NaN;
    }

    /// <summary>guard.js clamp: a value that is not a finite number takes the default</summary>
    internal static double clamp(object v, bool present, double def, double min, double max)
    {
        double n = jsNum(v, present);
        if (double.IsNaN(n) || double.IsInfinity(n)) return def;
        return Math.Max(min, Math.Min(n, max));
    }

    // ---- the answer's slam list --------------------------------------------------------------------------------------

    /// <summary>Bounds the slam list of a verified answer again (guard.js parseSlams): at most 100, uuid ids, a known rule
    /// id and/or a refused-if-broad path, the one method proven (HEAD read as GET), 1 s .. a day. An entry with anything
    /// wrong is dropped whole.</summary>
    internal static List<SlamEntry> parse(IList list, double t, bool caseSensitive)
    {
        var @out = new List<SlamEntry>();
        int n = Math.Min(list.Count, MAX);
        for (int k = 0; k < n; k++)
        {
            object s = list[k];
            if (!isMap(s)) continue;
            if (!get(s, "id", out object idv) || !(idv is string id) || !UUID.IsMatch(id)) continue;
            bool hs = get(s, "seconds", out object sv);
            double ms = clamp(sv, hs, 0, 0, 86400) * 1000;
            if (!(ms > 0)) continue;
            bool hasRule = get(s, "ruleId", out object rv) && !isNull(rv);
            bool hasPath = get(s, "path", out object pv) && !isNull(pv);
            string ruleId = "", path = "";
            if (hasRule && rv is string rs && Rules.isKnown(rs)) ruleId = rs;
            if (hasPath && pv is string ps) path = slamPath(ps, caseSensitive);
            if ((hasRule && ruleId.Length == 0) || (hasPath && path.Length == 0) || (ruleId.Length == 0 && path.Length == 0)) continue;
            if (!get(s, "method", out object mv) || !(mv is string m0) || !METHOD.IsMatch(m0)) continue;
            string m = m0 == "HEAD" ? "GET" : m0;
            string[] f = path.Length == 0 ? new string[0] : folds(slamPath((string)pv, true), caseSensitive);
            @out.Add(new SlamEntry(id, path, m, ruleId, t + ms, f));
        }
        return @out;
    }
}
