#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace Xtarwall.XDefend;

/// <summary>
/// The XDefend request rules, ported line for line from Rules.java (rules.js is the model, go/rules.go the RE2 route).
/// Regexes are .NET <see cref="Regex"/> with <see cref="RegexOptions.NonBacktracking"/> (linear time, no lookarounds or
/// backreferences): the "portable" forms of rules.json, and the RE2 routes (re2Portable) for the patterns RE2 cannot
/// read. No pattern is compiled case-insensitively: the portable forms spell every letter as a pair. Every rules.json
/// source goes through <see cref="dotnetPattern"/> ($ becomes \z; lookarounds, backreferences and class subtraction are
/// refused at startup) and every pattern with \b matches a word-char-mapped copy of its input (see <see cref="Re"/>).
/// </summary>
internal static class Rules
{
    // ---- the .NET regex layer ----------------------------------------------------------------------------------------

    // every NonBacktracking regex in the package is built with Regex.InfiniteMatchTimeout: the engine is linear, and a host
    // REGEX_DEFAULT_MATCH_TIMEOUT would otherwise throw into failClosed, which follows mode and toggle, so a slam could be
    // ignored in observe mode (REVIEW-XD-PR113 LOW; ConformanceTests.NonBacktrackingRegexesIgnoreTheHostTimeout)
    internal const RegexOptions OPTS = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    /// <summary>
    /// the one fixed character every non-ASCII .NET boundary-word character becomes before a \b pattern runs. It must
    /// be a non-word character for .NET's \b (checked at startup) and appear in no pattern source (checked per pattern).
    /// </summary>
    internal const char NON_WORD = '¤';

    /// <summary>matches when the character after the leading space is a .NET \b word character</summary>
    static readonly Regex WORD_PROBE = new Regex("^ \\b", OPTS, Regex.InfiniteMatchTimeout);

    static bool boundaryWord(char c) => WORD_PROBE.IsMatch(" " + c);

    /*
     * Why the mapping: \b is ASCII in JS (no u flag), Go/RE2 and re2j: only [0-9A-Za-z_] are word characters. In .NET,
     * \b is Unicode-aware: letters, Mn, Nd, Pc and also U+200C/U+200D count as word characters, and RegexOptions
     * .ECMAScript (which would make it ASCII) cannot be combined with NonBacktracking. So "éunion select null" has no
     * boundary before "union" in .NET but does in JS, and sqliUnionSelect would miss it. The fix: for a pattern whose
     * source has \b, match against a copy of the text in which every character >= 0x80 that .NET treats as a \b word
     * character is replaced by NON_WORD (U+00A4, a non-word character). That copy has the same length, so every index,
     * group offset and Match(s, beginning, length) window lines up with the original text. ASCII is left alone (the
     * table build checks that .NET's ASCII word set is exactly [0-9A-Za-z_]). The portable \b patterns only spell ASCII
     * letters, ASCII digits and Unicode whitespace (non-word characters, checked per pattern at startup), and their
     * classes treat a non-ASCII word character the same as U+00A4, so only the \b answers change, to the JS answers.
     * CAUTION: a Match from a mapped pattern carries mapped Value strings: read text from the ORIGINAL string by
     * Index/Length (group(), grp() do).
     */
    static readonly Lazy<bool[]> WORD = new Lazy<bool[]>(buildWordTable, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>
    /// the .NET \b word table for every UTF-16 code unit, built once by the NonBacktracking engine itself: one pass of
    /// " \b" over " c0 c1 c2 ..." (each code unit after a space): a match at index 2c means code unit c is a word char.
    /// </summary>
    static bool[] buildWordTable()
    {
        var sb = new StringBuilder(0x20000);
        for (int c = 0; c <= 0xFFFF; c++) sb.Append(' ').Append((char)c);
        string probe = sb.ToString();
        var t = new bool[0x10000];
        var r = new Regex(" \\b", OPTS, Regex.InfiniteMatchTimeout);
        for (Match m = r.Match(probe); m.Success; m = m.NextMatch())
        {
            if ((m.Index & 1) == 0) t[m.Index >> 1] = true;
        }
        for (int c = 0; c < 0x80; c++)
        {
            if (t[c] != isWord((char)c)) throw new InvalidOperationException("xdefend: .NET's ASCII word characters differ from [0-9A-Za-z_] at U+" + c.ToString("X4", CultureInfo.InvariantCulture));
        }
        if (t[NON_WORD]) throw new InvalidOperationException("xdefend: U+00A4 is a word character for .NET's \\b");
        return t;
    }

    /// <summary>s with every non-ASCII .NET \b word character replaced by NON_WORD (s itself when there is none)</summary>
    internal static string mapWordChars(string s)
    {
        if (s == null) return null;
        bool[] w = null;
        char[] a = null;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c < 0x80) continue;
            if (w == null) w = WORD.Value;
            if (!w[c]) continue;
            if (a == null) a = s.ToCharArray();
            a[i] = NON_WORD;
        }
        return a == null ? s : new string(a);
    }

    /// <summary>
    /// rules.json source (portable dialect) to .NET: every unescaped $ outside a character class becomes \z (.NET's $
    /// also matches before a final \n; portable $ is the end of input only). Refuses (throws) a lookaround, a
    /// backreference or a class subtraction (-[ inside a class), which NonBacktracking cannot run or reads differently.
    /// </summary>
    internal static string dotnetPattern(string src) => translate(src, out _);

    /// <summary>dotnetPattern, plus whether the source has a \b outside a character class (escape-aware)</summary>
    internal static string translate(string src, out bool wordB)
    {
        wordB = false;
        var b = new StringBuilder(src.Length + 8);
        bool inClass = false;
        int classFirst = -1; // index of the first class member (after [ or [^): a ] there is a literal
        for (int i = 0; i < src.Length; i++)
        {
            char c = src[i];
            if (c == '\\')
            {
                if (i + 1 >= src.Length) throw new InvalidOperationException("xdefend: pattern ends in a backslash: " + src);
                char n = src[i + 1];
                if (n >= '1' && n <= '9') throw new InvalidOperationException("xdefend: pattern has a backreference: " + src);
                if (n == 'k') throw new InvalidOperationException("xdefend: pattern has a named backreference: " + src);
                if (!inClass && n == 'b') wordB = true;
                b.Append(c).Append(n);
                i++;
                continue;
            }
            if (inClass)
            {
                if (c == ']' && i != classFirst) inClass = false;
                else if (c == '-' && i + 1 < src.Length && src[i + 1] == '[') throw new InvalidOperationException("xdefend: pattern has -[ in a class (.NET class subtraction): " + src);
                b.Append(c);
                continue;
            }
            if (c == '[')
            {
                inClass = true;
                classFirst = i + 1;
                if (classFirst < src.Length && src[classFirst] == '^') classFirst++;
                b.Append(c);
                continue;
            }
            if (c == '$')
            {
                b.Append("\\z");
                continue;
            }
            if (c == '(')
            {
                string rest = src.Substring(i + 1);
                if (rest.StartsWith("?=", StringComparison.Ordinal) || rest.StartsWith("?!", StringComparison.Ordinal)
                    || rest.StartsWith("?<=", StringComparison.Ordinal) || rest.StartsWith("?<!", StringComparison.Ordinal))
                    throw new InvalidOperationException("xdefend: pattern has a lookaround: " + src);
            }
            b.Append(c);
        }
        if (inClass) throw new InvalidOperationException("xdefend: pattern has an unterminated class: " + src);
        return b.ToString();
    }

    /// <summary>
    /// a compiled rules.json pattern (Java: re2j Pattern). Regex-shaped methods so callers write the usual .NET calls;
    /// every one of them maps the input first when the source has \b (see mapWordChars). Deliberately NOT convertible to
    /// Regex: a raw Regex would skip the mapping.
    /// </summary>
    internal sealed class Re
    {
        internal readonly string source;
        internal readonly Regex regex;
        internal readonly bool wordB;

        internal Re(string src)
        {
            source = src;
            if (src.IndexOf(NON_WORD) >= 0) throw new InvalidOperationException("xdefend: a pattern source contains U+00A4, the \\b mapping character: " + src);
            string net = translate(src, out wordB);
            if (wordB)
            {
                foreach (char c in src)
                {
                    if (c >= 0x80 && boundaryWord(c)) throw new InvalidOperationException("xdefend: a \\b pattern spells a .NET word character U+" + ((int)c).ToString("X4", CultureInfo.InvariantCulture) + ": " + src);
                }
            }
            regex = new Regex(net, OPTS, Regex.InfiniteMatchTimeout);
        }

        string view(string s) => wordB ? mapWordChars(s) : s;

        public bool IsMatch(string s) => regex.IsMatch(view(s));

        public Match Match(string s) => regex.Match(view(s));

        /// <summary>search from startat; anchors and \b still see the whole string</summary>
        public Match Match(string s, int startat) => regex.Match(view(s), startat);

        /// <summary>the slice [beginning, beginning + length) as the whole input (^ anchors at beginning); indices stay absolute</summary>
        public Match Match(string s, int beginning, int length) => regex.Match(view(s), beginning, length);

        public MatchCollection Matches(string s) => regex.Matches(view(s));

        public override string ToString() => source;
    }

    /// <summary>Java's m.group(k) read from the ORIGINAL string s: null when the group did not take part</summary>
    internal static string group(Match m, int k, string s)
    {
        Group g = m.Groups[k];
        return g.Success ? s.Substring(g.Index, g.Length) : null;
    }

    /// <summary>Java's m.start(k): absolute index, -1 when the group did not take part</summary>
    static int gStart(Match m, int k) => m.Groups[k].Success ? m.Groups[k].Index : -1;

    /// <summary>Java's m.end(k): absolute index, -1 when the group did not take part</summary>
    static int gEnd(Match m, int k) => m.Groups[k].Success ? m.Groups[k].Index + m.Groups[k].Length : -1;

    // ---- the patterns ------------------------------------------------------------------------------------------------

    internal sealed class Pats
    {
        internal Re sqliTautology, sqliUnionSelect, sqliStackedQuery, sqliTimeDelay, xssScriptOrJsUrl, bearerPrefix, jwtAlgNone,
                moneyNegativeBody, moneyNegativeQuery, scannerUa, traversal, overlong, metadataNameText, metadataLiteral,
                urlStart, authorityEnd, slashlessEnd, hostParseHint, nonAscii, portTail, wsRun, jsonEscape, ipToken, keyFile,
                handler, backstop;
    }

    internal static readonly Pats pat = new Pats();

    internal static Re compile(string name, bool anchored)
    {
        Js.JsObject p = Spec.obj(Spec.at("patterns").get(name));
        string src = Spec.str(p.get("portable"));
        if (!(p.get("re2") is bool re2 && re2)) src = Spec.str(p.get("re2Portable"));
        if (anchored) src = "^(?:" + src + ")";
        return new Re(src);
    }

    /// <summary>one rule, in match order</summary>
    internal sealed class Rule
    {
        internal readonly string id, family, title;
        internal readonly Predicate<Ctx> test;

        internal Rule(string id, string family, string title, Predicate<Ctx> test)
        {
            this.id = id;
            this.family = family;
            this.title = title;
            this.test = test;
        }
    }

    internal static readonly IReadOnlyList<Rule> ALL;
    internal static readonly HashSet<string> DOT_SEGMENT_OK = new HashSet<string>(StringComparer.Ordinal);
    internal static readonly int JWT_HEADER_MAX, URL_PARSE_MAX, SLASHLESS_MAX, MAX_BODY_DEFAULT, MAX_BODY_CAP, PATH_MAX, QUERY_MAX;

    static Rules()
    {
        if (boundaryWord(NON_WORD)) throw new InvalidOperationException("xdefend: U+00A4 is a word character for .NET's \\b");
        pat.sqliTautology = compile("sqliTautology", true);
        pat.sqliUnionSelect = compile("sqliUnionSelect", false);
        pat.sqliStackedQuery = compile("sqliStackedQuery", false);
        pat.sqliTimeDelay = compile("sqliTimeDelay", false);
        pat.xssScriptOrJsUrl = compile("xssScriptOrJsUrl", false);
        pat.bearerPrefix = compile("bearerPrefix", false);
        pat.jwtAlgNone = compile("jwtAlgNone", false);
        pat.moneyNegativeBody = compile("moneyNegativeBody", false);
        pat.moneyNegativeQuery = compile("moneyNegativeQuery", false);
        pat.scannerUa = compile("scannerUa", false);
        pat.traversal = compile("traversal", false);
        pat.overlong = compile("overlong", false);
        pat.metadataNameText = compile("metadataNameText", false);
        pat.metadataLiteral = compile("metadataLiteral", false);
        pat.urlStart = compile("urlStart", false);
        pat.authorityEnd = compile("authorityEnd", false);
        pat.slashlessEnd = compile("slashlessEnd", false);
        pat.hostParseHint = compile("hostParseHint", false);
        pat.nonAscii = compile("nonAscii", false);
        pat.portTail = compile("portTail", false);
        pat.wsRun = compile("wsRun", false);
        pat.jsonEscape = compile("jsonEscape", false);
        pat.ipToken = compile("ipToken", false);
        pat.keyFile = compile("keyFile", false);
        pat.handler = compile("handler", true);
        pat.backstop = compile("backstop", false);
        compile("decOctet", false);
        Spec.obj(Spec.at("patterns").get("jwtSegment"));
        JWT_HEADER_MAX = Spec.constant("jwtHeaderMax");
        URL_PARSE_MAX = Spec.constant("urlParseMax");
        SLASHLESS_MAX = Spec.constant("slashlessMax");
        MAX_BODY_DEFAULT = Spec.constant("maxBodyDefault");
        MAX_BODY_CAP = Spec.constant("maxBodyCap");
        PATH_MAX = Spec.constant("pathMax");
        QUERY_MAX = Spec.constant("queryMax");
        Hosts.init(Spec.at("constants"));
        foreach (string s in Spec.strings(Spec.at("constants").get("dotSegmentOk"))) DOT_SEGMENT_OK.Add(s);
        Dictionary<string, Predicate<Ctx>> tests = Rules.tests();
        var rs = new List<Js.JsObject>();
        foreach (object o in Spec.list(Spec.ROOT.get("rules"))) rs.Add(Spec.obj(o));
        rs = rs.OrderBy(r => Spec.num(r.get("order"))).ToList(); // stable, as Java's List.sort
        var all = new List<Rule>();
        var missing = new List<string>();
        foreach (Js.JsObject r in rs)
        {
            string id = Spec.str(r.get("id"));
            if (!tests.TryGetValue(id, out Predicate<Ctx> t) || t == null) missing.Add(id);
            else all.Add(new Rule(id, Spec.str(r.get("family")), Spec.str(r.get("title")), t));
        }
        if (missing.Count > 0) throw new InvalidOperationException("xdefend: rules.json names rules this version does not implement: " + string.Join(", ", missing));
        ALL = all.AsReadOnly();
    }

    /// <summary>
    /// Java's CharSequence view of s from an offset (anchored matching at every position). In .NET the same thing is
    /// regex.Match(s, off, s.Length - off): that overload treats the slice as the whole input, so ^ anchors at off; the
    /// Match's indices are absolute (positions in s, NOT relative to off as in Java).
    /// </summary>
    internal sealed class From
    {
        internal readonly string s;
        internal readonly int off;

        internal From(string s, int off) { this.s = s; this.off = off; }

        internal int length() => s.Length - off;

        internal char charAt(int i) => s[off + i];

        internal string subSequence(int a, int b) => s.Substring(off + a, b - a);

        public override string ToString() => s.Substring(off);
    }

    internal static bool find(Re p, string s) => p.Match(s).Success;

    /// <summary>find on a From view: the slice from f.off is the whole input (absolute indices)</summary>
    internal static bool find(Re p, From f) => p.Match(f.s, f.off, f.s.Length - f.off).Success;

    /// <summary>the match on a From view (absolute indices)</summary>
    internal static Match matchFrom(Re p, string s, int off) => p.Match(s, off, s.Length - off);

    // ---- sqliTautology through its RE2 route -------------------------------------------------------------------------

    internal static bool isWord(char c) => c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');

    internal static bool sqliTautology(string s)
    {
        for (int i = s.IndexOf('\''); i >= 0; i = s.IndexOf('\'', i + 1))
        {
            Match m = matchFrom(pat.sqliTautology, s, i);
            if (!m.Success) continue;
            string g1 = grp(m, 1, s), g2 = grp(m, 2, s), g3 = grp(m, 3, s), g5 = grp(m, 5, s);
            int end = gEnd(m, 5); // Java: i + m.end(5) (relative); .NET indices are already absolute
            if (end < 0) end = i - 1; // Java: i + (-1) for an unmatched group (group 5 is not optional)
            if (g1 == g3 && Js.isAscii(g5) && Js.isAscii(g2) && string.Equals(g5, g2, StringComparison.OrdinalIgnoreCase)
                && (end >= s.Length || !isWord(s[end]))) return true;
        }
        return false;
    }

    static string grp(Match m, int k, string s)
    {
        string g = group(m, k, s);
        return g ?? "";
    }

    // ---- the SSRF rule (rules.js ssrfUnits, ssrfHit) -----------------------------------------------------------------

    internal const char MARK = '￿', QUOTE = '￾';

    internal static void walkStrings(object root, List<string> units)
    {
        var stack = new List<object>();
        stack.Add(root);
        while (stack.Count > 0)
        {
            object v = stack[stack.Count - 1];
            stack.RemoveAt(stack.Count - 1);
            if (v is string vs) units.Add(vs);
            else if (v is Js.JsObject o)
            {
                for (int i = 0; i < o.size(); i++)
                { // as the Go port: every key now, the values pushed in order
                    units.Add(o.keys[i]);
                    stack.Add(o.vals[i]);
                }
            }
            else if (v is IList x)
            {
                for (int i = x.Count - 1; i >= 0; i--) stack.Add(x[i]);
            }
        }
    }

    /// <summary>every JSON escape of a body text undone in one pass (rules.js JSON_ESC): \" becomes QUOTE, a bad escape MARK.</summary>
    internal static string undoEscapes(string body)
    {
        var ms = new List<int[]>();
        for (Match m = pat.jsonEscape.Match(body); m.Success; m = m.NextMatch())
            ms.Add(new int[] { m.Index, m.Index + m.Length, gStart(m, 1), gEnd(m, 1), gStart(m, 2), gEnd(m, 2) });
        if (ms.Count == 0) return body;
        var b = new StringBuilder(body.Length);
        int last = 0;
        for (int k = 0; k < ms.Count; k++)
        {
            int[] x = ms[k];
            b.Append(body, last, x[0] - last);
            last = x[1];
            if (x[2] >= 0)
            {
                int v = int.Parse(body.Substring(x[2], x[3] - x[2]), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                b.Append((char)v); // a pair or a lone surrogate stays exactly as JS leaves it
                if (v == '"') b[b.Length - 1] = QUOTE;
            }
            else if (x[4] >= 0)
            {
                char c = body[x[4]];
                switch (c)
                {
                    case '"': b.Append(QUOTE); break;
                    case '\\': b.Append('\\'); break;
                    case '/': b.Append('/'); break;
                    case 'b': b.Append('\b'); break;
                    case 'f': b.Append('\f'); break;
                    case 'n': b.Append('\n'); break;
                    case 'r': b.Append('\r'); break;
                    case 't': b.Append('\t'); break;
                    default: break;
                }
            }
            else b.Append(MARK);
        }
        b.Append(body, last, body.Length - last);
        return b.ToString();
    }

    internal static List<string> ssrfUnits(Ctx c)
    {
        var units = new List<string>();
        units.Add(c.path);
        foreach (string[] p in c.@params)
        {
            units.Add(p[0]);
            if (p[1] != null) units.Add(p[1]);
        }
        if (c.bodyObj != null)
        {
            walkStrings(c.bodyObj, units);
            return units;
        }
        if (c.body.Length == 0) return units;
        try
        {
            walkStrings(Js.jsonParse(c.body), units);
            return units;
        }
        catch (Js.NotJson)
        {
            // read the text below
        }
        string t = undoEscapes(c.body);
        foreach (string raw in Js.split(t, "\""))
        {
            string piece = raw.IndexOf(QUOTE) >= 0 ? raw.Replace(QUOTE, '"') : raw;
            units.Add(piece);
            if (piece.IndexOf('%') >= 0) units.Add(Js.lenientDecode(piece));
            if (piece.IndexOf('&') >= 0)
            {
                foreach (string part in Js.split(piece, "&"))
                {
                    units.Add(part);
                    if (part.IndexOf('%') >= 0) units.Add(Js.lenientDecode(part));
                }
            }
        }
        return units;
    }

    /// <summary>re2j's split with Go semantics (every piece kept)</summary>
    internal static List<string> splitRe(Re p, string s)
    {
        var outs = new List<string>();
        int last = 0;
        for (Match m = p.Match(s); m.Success; m = m.NextMatch())
        {
            int start = m.Index, end = m.Index + m.Length;
            if (end == start && start == last && last != 0) continue;
            outs.Add(s.Substring(last, start - last));
            last = end;
        }
        outs.Add(s.Substring(last));
        return outs;
    }

    internal static bool markInUrl(string u)
    {
        foreach (string run in splitRe(pat.wsRun, u))
        {
            int m = run.LastIndexOf(MARK);
            if (m > 0 && find(pat.urlStart, run.Substring(0, m))) return true;
        }
        return false;
    }

    internal static string dropCrLfTab(string s)
    {
        if (s.IndexOf('\t') < 0 && s.IndexOf('\n') < 0 && s.IndexOf('\r') < 0) return s;
        var b = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c != '\t' && c != '\n' && c != '\r') b.Append(c);
        }
        return b.ToString();
    }

    internal static bool ssrfHit(Ctx c)
    {
        int parses = 0;
        foreach (string raw in ssrfUnits(c))
        {
            if (Hosts.bareHit(raw)) return true;
            if (raw.Length < 3 || (raw.IndexOf(':') < 0 && raw.IndexOf('/') < 0 && raw.IndexOf('\\') < 0)) continue;
            string u = dropCrLfTab(raw);
            if (u.IndexOf(MARK) >= 0 && markInUrl(u)) return true;
            // urlStart has \b: the Match runs on mapped text, so only its indices are read (text comes from u)
            for (Match m = pat.urlStart.Match(u); m.Success; m = m.NextMatch())
            {
                int from = m.Index + m.Length, to = u.Length;
                char last = u[from - 1];
                if (last == '/' || last == '\\')
                {
                    Match e = matchFrom(pat.authorityEnd, u, from);
                    if (e.Success) to = e.Index; // Java: from + e.start() (relative); absolute here
                }
                else
                {
                    Match e = matchFrom(pat.slashlessEnd, u, from);
                    if (e.Success) to = e.Index;
                    if (to - from > SLASHLESS_MAX) return true;
                }
                string authority = Hosts.stripHostIgnored(u.Substring(from, to - from));
                string host = authority.Substring(authority.LastIndexOf('@') + 1);
                if (!find(pat.hostParseHint, host) && !find(pat.nonAscii, host)) continue;
                if (++parses > URL_PARSE_MAX) return true;
                string h = Hosts.whatwgAuthorityHost(authority);
                if (h == null)
                {
                    if (!host.StartsWith("[", StringComparison.Ordinal))
                    {
                        string hh = host;
                        Match pt = pat.portTail.Match(hh);
                        if (pt.Success) hh = hh.Substring(0, pt.Index);
                        if (Hosts.embeddedHit(Js.lower(hh))) return true;
                    }
                    continue;
                }
                h = Js.lower(h);
                if (h.EndsWith(".", StringComparison.Ordinal)) h = h.Substring(0, h.Length - 1);
                if (Hosts.hostHit(h) || Hosts.embeddedHit(h)) return true;
            }
        }
        return false;
    }

    // ---- the secret-file, traversal and XSS rules --------------------------------------------------------------------

    internal static bool secretPath(string p)
    {
        var vs = new List<string>();
        vs.Add(p);
        string twice = Js.lenientDecode(p);
        if (!string.Equals(twice, p, StringComparison.Ordinal)) vs.Add(twice);
        foreach (string v in vs)
        {
            foreach (string seg in Js.splitAny(v, "/\\"))
            {
                if (seg.StartsWith(".", StringComparison.Ordinal) && !DOT_SEGMENT_OK.Contains(Js.lower(seg))) return true;
                if (find(pat.keyFile, seg)) return true;
            }
        }
        return false;
    }

    internal static string travelView(string v)
    {
        List<string> segs = Js.split(Js.lenientDecode(v).Replace('\\', '/'), "/");
        var outs = new List<string>();
        for (int i = 0; i < segs.Count; i++)
        {
            string x = segs[i];
            if ((x.Length != 0 && x != ".") || i == 0) outs.Add(x);
        }
        return string.Join("/", outs);
    }

    internal static bool isAlphaAt(string s, int i)
    {
        if (i >= s.Length) return false;
        char c = s[i];
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    internal static bool isTagSpace(char c) => c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r';

    /// <summary>the one-pass tag tokenizer of rules.js (HTML spec tag states)</summary>
    internal static bool hasEventHandler(string s)
    {
        const int text = 0, tagName = 1, beforeName = 2, name = 3, afterName = 4, beforeValue = 5, dq = 6, sq = 7, unquoted = 8,
                afterQuoted = 9, selfClosing = 10;
        int st = text, i = 0, n = s.Length;
        while (i < n)
        {
            char ch = s[i];
            switch (st)
            {
                case text:
                    if (ch == '<' && isAlphaAt(s, i + 1))
                    {
                        st = tagName;
                        i += 2;
                        continue;
                    }
                    break;
                case tagName:
                    if (isTagSpace(ch)) st = beforeName;
                    else if (ch == '/') st = selfClosing;
                    else if (ch == '>') st = text;
                    break;
                case beforeName:
                    if (isTagSpace(ch)) break;
                    if (ch == '/' || ch == '>')
                    {
                        st = afterName;
                        continue;
                    }
                    if (find(pat.handler, new From(s, i))) return true;
                    st = name;
                    break;
                case name:
                    if (isTagSpace(ch) || ch == '/' || ch == '>')
                    {
                        st = afterName;
                        continue;
                    }
                    if (ch == '=') st = beforeValue;
                    break;
                case afterName:
                    if (isTagSpace(ch)) break;
                    if (ch == '/') st = selfClosing;
                    else if (ch == '=') st = beforeValue;
                    else if (ch == '>') st = text;
                    else
                    {
                        if (find(pat.handler, new From(s, i))) return true;
                        st = name;
                    }
                    break;
                case beforeValue:
                    if (!isTagSpace(ch))
                    {
                        if (ch == '"') st = dq;
                        else if (ch == '\'') st = sq;
                        else if (ch == '>') st = text;
                        else st = unquoted;
                    }
                    break;
                case dq:
                    if (ch == '"') st = afterQuoted;
                    break;
                case sq:
                    if (ch == '\'') st = afterQuoted;
                    break;
                case unquoted:
                    if (isTagSpace(ch)) st = beforeName;
                    else if (ch == '>') st = text;
                    break;
                case afterQuoted:
                    if (isTagSpace(ch)) st = beforeName;
                    else if (ch == '/') st = selfClosing;
                    else if (ch == '>') st = text;
                    else
                    {
                        st = beforeName;
                        continue;
                    }
                    break;
                default: // selfClosing
                    if (ch == '>') st = text;
                    else
                    {
                        st = beforeName;
                        continue;
                    }
                    break;
            }
            i++;
        }
        return false;
    }

    internal static bool handlerBackstop(string s)
    {
        int i = s.IndexOf('<');
        while (i >= 0)
        {
            if (!isAlphaAt(s, i + 1))
            {
                i = s.IndexOf('<', i + 1);
                continue;
            }
            int end = s.IndexOf('>', i);
            string piece = end >= 0 ? s.Substring(i, end - i) : s.Substring(i);
            if (find(pat.backstop, piece)) return true;
            if (end < 0) return false;
            i = s.IndexOf('<', end + 1);
        }
        return false;
    }

    internal static bool xssUnit(string s) => s.IndexOf('<') >= 0 && (hasEventHandler(s) || handlerBackstop(s));

    internal static bool isJwtChar(char c) =>
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '/' || c == '=' || c == '-';

    internal static bool jwtAlgNone(Ctx c)
    {
        string a = c.header("authorization");
        Match p = pat.bearerPrefix.Match(a);
        if (!p.Success || p.Index != 0) return false;
        int start = p.Index + p.Length, max = JWT_HEADER_MAX, end = start;
        while (end < a.Length && end - start <= max && isJwtChar(a[end])) end++;
        string seg = a.Substring(start, end - start);
        if (start - 6 + seg.Length > max) return true;
        string m1 = seg.Replace("=", "");
        if (m1.Length < 2 || end >= a.Length || a[end] != '.') return false;
        string b = m1.Replace('-', '+').Replace('_', '/') + "===".Substring((m1.Length + 3) % 4);
        string text = Js.atob(b);
        if (text == null) return false;
        if (find(pat.jwtAlgNone, text)) return true;
        try
        {
            object h = Js.jsonParse(text);
            if (!(h is Js.JsObject jo)) return false;
            object alg = jo.get("alg");
            return alg is string algS && Js.lower(algS) == "none";
        }
        catch (Js.NotJson)
        {
            return false;
        }
    }

    internal static string pq(Ctx c) => c.path + " " + c.query;

    internal static Dictionary<string, Predicate<Ctx>> tests()
    {
        var t = new Dictionary<string, Predicate<Ctx>>(StringComparer.Ordinal);
        t["probe.secret-file"] = c =>
        {
            if (secretPath(c.path)) return true;
            foreach (string v in c.paths) if (secretPath(v)) return true;
            return false;
        };
        t["sqli.tautology"] = c => sqliTautology(pq(c));
        t["sqli.union-select"] = c => find(pat.sqliUnionSelect, pq(c));
        t["sqli.stacked-query"] = c => find(pat.sqliStackedQuery, pq(c));
        t["sqli.time-delay"] = c => find(pat.sqliTimeDelay, pq(c));
        t["traversal.parent-dir"] = c =>
        {
            if (find(pat.traversal, travelView(c.path))) return true;
            foreach (string v in c.paths) if (find(pat.traversal, travelView(v))) return true;
            foreach (string[] p in c.@params) if (find(pat.traversal, travelView(p[1] != null ? p[1] : p[0]))) return true;
            return false;
        };
        t["ssrf.metadata-host"] = c => Hosts.bareHit(pq(c) + " " + c.body) || ssrfHit(c);
        t["xss.script-tag"] = c =>
        {
            if (find(pat.xssScriptOrJsUrl, c.query)) return true;
            foreach (string x in c.parts) if (xssUnit(x)) return true;
            foreach (string[] p in c.@params) if (xssUnit(p[0]) || (p[1] != null && xssUnit(p[1]))) return true;
            return false;
        };
        t["authz.jwt-alg-none"] = jwtAlgNone;
        t["encoding.overlong"] = c => c.malformed;
        t["money.negative-amount"] = c => find(pat.moneyNegativeBody, c.body) || find(pat.moneyNegativeQuery, c.query);
        t["probe.scanner-ua"] = c => find(pat.scannerUa, c.header("user-agent"));
        return t;
    }

    // ---- the request context -----------------------------------------------------------------------------------------

    internal sealed class Ctx
    {
        internal string method = "GET", path = "/", query = "", body = "";
        internal readonly List<string[]> @params = new List<string[]>();
        internal readonly List<string> parts = new List<string>();
        /// <summary>the adapter's decoded path views (Info.pathView), for the path rules only</summary>
        internal readonly List<string> paths = new List<string>();
        internal bool malformed;
        internal IDictionary<string, string> headers = new Dictionary<string, string>(StringComparer.Ordinal);
        internal object bodyObj; // a parsed JSON object or array, walked whole by the SSRF rule
        /// <summary>the body text was cut at maxBody, or could not be read as text at all (rules.js requestContext truncated)</summary>
        internal bool truncated;

        internal string header(string name)
        {
            string v;
            return headers != null && headers.TryGetValue(name, out v) && v != null ? v : "";
        }
    }

    internal static int clampMaxBody(int mb)
    {
        if (mb == 0) mb = MAX_BODY_DEFAULT;
        return Math.Max(0, Math.Min(mb, MAX_BODY_CAP));
    }

    internal static string slice(string s, int n) => s.Length <= n ? s : s.Substring(0, Math.Max(0, n));

    internal static string decParam(string x) => Js.lenientDecode(x.Replace('+', ' '));

    /// <summary>the body text and, for a parsed object or array, the value the SSRF rule walks</summary>
    internal static object[] normalizeBody(object b, int maxBody)
    {
        if (b == null) return new object[] { "", null };
        if (b is string bs) return new object[] { slice(bs, maxBody), null };
        if (b is byte[] bb) return new object[] { slice(Js.utf8Text(bb), maxBody), null };
        if (b is Info.JsonText jt)
        {
            string t = jt.text;
            try
            {
                return parsedBody(Js.jsonParse(t), maxBody);
            }
            catch (Js.NotJson)
            {
                return new object[] { slice(t, maxBody), null };
            }
        }
        object v = Js.fromJava(b, 0);
        // [2] = true: a parsed value that could not be read as JSON text at all (a cycle, nesting past Js.MAX_DEPTH or the
        // stack, an unsupported type)
        if (v == null) return new object[] { "", null, true };
        return parsedBody(v, maxBody);
    }

    internal static object[] parsedBody(object v, int maxBody)
    {
        if (v is Js.JsObject || (v is IList && !(v is byte[]))) return new object[] { slice(Js.jsonStringify(v), maxBody), v };
        if (v is string s) return new object[] { slice(s, maxBody), null };
        return new object[] { "", null }; // a number, true, false or null: JS inspects no body
    }

    /// <summary>the context the rules read (rules.js requestContext)</summary>
    internal static Ctx context(Info info, bool inspectBody, int maxBody)
    {
        maxBody = clampMaxBody(maxBody);
        string raw = info.url == null || info.url.Length == 0 ? "/" : info.url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        int h = raw.IndexOf('#');
        if (h >= 0) raw = raw.Substring(0, h);
        string rawPath = raw, rawQuery = "";
        int q = raw.IndexOf('?');
        if (q >= 0) { rawPath = raw.Substring(0, q); rawQuery = raw.Substring(q + 1); }
        rawPath = slice(rawPath, PATH_MAX);
        rawQuery = slice(rawQuery, QUERY_MAX);
        var c = new Ctx();
        c.headers = info.headers;
        if (inspectBody)
        {
            object[] nb = normalizeBody(info.body, int.MaxValue);
            string full = (string)nb[0];
            c.body = slice(full, maxBody);
            c.bodyObj = nb[1];
            // a parsed value this port cannot read as JSON text was never read: unread, as a cut body is (rules.js:
            // JSON.stringify threw); a slammed body-reading rule refuses it
            c.truncated = nb.Length > 2 || full.Length > maxBody;
        }
        var qs = new List<string>();
        if (rawQuery.Length != 0)
        {
            foreach (string p in Js.split(rawQuery, "&"))
            {
                int i = p.IndexOf('=');
                if (i >= 0)
                {
                    string k = decParam(p.Substring(0, i)), v = decParam(p.Substring(i + 1));
                    c.@params.Add(new string[] { k, v });
                    qs.Add(k + "=" + v);
                    c.parts.Add(decParam(p));
                }
                else
                {
                    string k = decParam(p);
                    c.@params.Add(new string[] { k, null });
                    qs.Add(k);
                }
            }
        }
        c.method = info.method == null || info.method.Length == 0 ? "GET" : info.method.ToUpperInvariant();
        c.path = Js.lenientDecode(rawPath);
        if (c.path.Length == 0) c.path = "/";
        foreach (string v in info.pathViews) if (v != c.path) c.paths.Add(v);
        c.query = string.Join("&", qs);
        c.malformed = find(pat.overlong, rawPath) || find(pat.overlong, rawQuery);
        return c;
    }

    /// <summary>whether id is a rule this version knows</summary>
    internal static bool isKnown(string id)
    {
        foreach (Rule r in ALL) if (r.id == id) return true;
        return false;
    }

    internal static Rule match(Ctx c, IEnumerable<Rule> rules)
    {
        foreach (Rule r in rules) if (r.test(c)) return r;
        return null;
    }
}
