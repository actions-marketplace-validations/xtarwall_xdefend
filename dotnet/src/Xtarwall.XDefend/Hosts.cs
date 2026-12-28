#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend;

/// <summary>
/// IPv4 / IPv6 parsing (rules.js parseV4, parseV6), the metadata-host checks, and the WHATWG URL host parser (what
/// new URL("http://" + authority + "/").hostname gives, or a failure where it throws). Host mapping: UTS 46 as the Go
/// and Python ports approximate it, from idna.txt (generated from go/idna_table.go by scripts/gen-jvm-idna.py).
/// </summary>
internal static class Hosts
{
    internal const string DEC = "0123456789", HEXALL = "0123456789abcdefABCDEF";

    private const RegexOptions RX = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    // ---- number parsing (Java Integer.parseInt / Long.parseLong on already-checked digit strings) -----------------------

    private static long parseLongRadix(string s, int radix)
    {
        if (s.Length == 0) throw new FormatException("xdefend: empty number");
        long v = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (!Js.isHex(c) || Js.hexVal(c) >= radix) throw new FormatException("xdefend: not a number");
            v = checked(v * radix + Js.hexVal(c));
        }
        return v;
    }

    private static int parseIntRadix(string s, int radix) { return checked((int)parseLongRadix(s, radix)); }

    private static int parseDec(string s) { return int.Parse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture); }

    private static string toHex(int v) { return v.ToString("x", CultureInfo.InvariantCulture); }

    // ---- code point ranges -------------------------------------------------------------------------------------------

    internal sealed class Ranges
    {
        internal readonly int[] lo, hi;

        internal Ranges(List<int[]> r)
        {
            List<int[]> sorted = r.OrderBy(a => a[0]).ToList(); // stable, as Java's List.sort
            lo = new int[sorted.Count];
            hi = new int[sorted.Count];
            for (int i = 0; i < sorted.Count; i++) { lo[i] = sorted[i][0]; hi[i] = sorted[i][1]; }
        }

        internal bool has(int cp)
        {
            int a = 0, b = lo.Length;
            while (a < b)
            {
                int m = (a + b) >>> 1;
                if (hi[m] >= cp) b = m; else a = m + 1;
            }
            return a < lo.Length && lo[a] <= cp;
        }
    }

    internal static readonly Dictionary<int, int[]> IDNA_MAP = new Dictionary<int, int[]>();
    internal static readonly Ranges IDNA_BAD, IDNA_MARKS;

    static Hosts()
    {
        List<int[]> bad = new List<int[]>(), marks = new List<int[]>();
        try
        {
            using (Stream in_ = typeof(Hosts).Assembly.GetManifestResourceStream("Xtarwall.XDefend.idna.txt"))
            {
                if (in_ == null) throw new InvalidOperationException("xdefend: idna.txt is missing");
                using (StreamReader r = new StreamReader(in_, Encoding.ASCII))
                {
                    string line;
                    while ((line = r.ReadLine()) != null)
                    {
                        // Java String.split(" "): trailing empty pieces dropped
                        List<string> fl = new List<string>(line.Split(' '));
                        while (fl.Count > 1 && fl[fl.Count - 1].Length == 0) fl.RemoveAt(fl.Count - 1);
                        string[] f = fl.ToArray();
                        switch (f[0])
                        {
                            case "M":
                                int[] m = new int[f.Length - 2];
                                for (int i = 2; i < f.Length; i++) m[i - 2] = parseIntRadix(f[i], 16);
                                IDNA_MAP[parseIntRadix(f[1], 16)] = m;
                                break;
                            case "B":
                                bad.Add(new int[] { parseIntRadix(f[1], 16), parseIntRadix(f[2], 16) });
                                break;
                            case "K":
                                marks.Add(new int[] { parseIntRadix(f[1], 16), parseIntRadix(f[2], 16) });
                                break;
                            default:
                                break;
                        }
                    }
                }
            }
        }
        catch (IOException e)
        {
            throw new InvalidOperationException("xdefend: idna.txt does not read", e);
        }
        IDNA_BAD = new Ranges(bad);
        IDNA_MARKS = new Ranges(marks);
    }

    // set by init() from rules.json
    internal static Ranges hostIgnored;
    internal static HashSet<string> metadataNames;
    internal static HashSet<long> metadataV4;
    internal static long linkLocalBase, linkLocalSize;
    internal static int[] metadataV6, metadataV6Net;
    internal static int metadataV6Bits;

    internal static void init(Js.JsObject c)
    {
        List<int[]> ig = new List<int[]>();
        foreach (object o in Spec.list(c.get("hostIgnored")))
        {
            List<object> p = Spec.list(o);
            ig.Add(new int[] { Spec.num(p[0]), Spec.num(p[1]) });
        }
        hostIgnored = new Ranges(ig);
        metadataNames = new HashSet<string>(Spec.strings(c.get("metadataNames")), StringComparer.Ordinal);
        metadataV4 = new HashSet<long>();
        foreach (string a in Spec.strings(c.get("metadataV4"))) metadataV4.Add(parseV4(a));
        string[] ab = ((string)c.get("linkLocalV4")).Split('/', 2);
        linkLocalBase = parseV4(ab[0]);
        linkLocalSize = 1L << (32 - parseDec(ab[1]));
        metadataV6 = parseV6((string)c.get("metadataV6"));
        string[] nb = ((string)c.get("metadataV6Net")).Split('/', 2);
        metadataV6Net = parseV6(nb[0]);
        metadataV6Bits = parseDec(nb[1]);
    }

    /// <summary>s without the hostIgnored code points (rules.js HOST_IGNORED_RE).</summary>
    internal static string stripHostIgnored(string s)
    {
        if (Js.isAscii(s)) return s;
        StringBuilder b = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; )
        {
            int cp = Js.codePointAt(s, i);
            int n = Js.charCount(cp);
            if (!hostIgnored.has(cp)) b.Append(s, i, n);
            i += n;
        }
        return b.ToString();
    }

    // ---- IPv4 / IPv6 -------------------------------------------------------------------------------------------------

    /// <summary>IPv4 the way URL parsers and inet_aton read it; the 32-bit value or -1.</summary>
    internal static long parseV4(string s)
    {
        if (s.EndsWith(".", StringComparison.Ordinal)) s = s.Substring(0, s.Length - 1);
        List<string> parts = Js.split(s, ".");
        if (parts.Count == 0 || parts.Count > 4) return -1;
        long[] n = new long[parts.Count];
        int k = 0;
        foreach (string p in parts)
        {
            if (p.Length >= 2 && p.Length <= 10 && (p.StartsWith("0x", StringComparison.Ordinal) || p.StartsWith("0X", StringComparison.Ordinal)) && Js.allIn(p.Substring(2), HEXALL))
            {
                n[k++] = p.Length > 2 ? parseLongRadix(p.Substring(2), 16) : 0;
            }
            else if (p.Length >= 2 && p.Length <= 12 && p[0] == '0' && Js.allIn(p.Substring(1), "01234567"))
            {
                n[k++] = parseLongRadix(p, 8);
            }
            else if (p == "0" || (p.Length >= 1 && p.Length <= 10 && p[0] >= '1' && p[0] <= '9' && Js.allIn(p, DEC)))
            {
                n[k++] = parseLongRadix(p, 10);
            }
            else return -1;
        }
        long last = n[k - 1];
        for (int i = 0; i < k - 1; i++) if (n[i] > 255) return -1;
        if (last >= 1L << (8 * (4 - (k - 1)))) return -1;
        long sum = 0;
        for (int i = 0; i < k - 1; i++) sum += n[i] << (8 * (3 - i));
        return sum + last;
    }

    internal static readonly Regex V4_TAIL = new Regex(@":([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z", RX, Regex.InfiniteMatchTimeout);

    internal static List<string> splitNonEmpty(string s, string sep)
    {
        return s.Length == 0 ? new List<string>() : Js.split(s, sep);
    }

    /// <summary>An IPv6 address (brackets and a zone id allowed, a dotted IPv4 tail too) as 8 numbers, or null.</summary>
    internal static int[] parseV6(string s)
    {
        if (s.StartsWith("[", StringComparison.Ordinal) && s.EndsWith("]", StringComparison.Ordinal) && s.Length >= 2) s = s.Substring(1, s.Length - 2);
        int z = s.IndexOf('%');
        if (z >= 0) s = s.Substring(0, z);
        if (s.Length > 45 || s.IndexOf(':') < 0) return null;
        Match d = V4_TAIL.Match(s);
        if (d.Success)
        {
            string[] o = d.Groups[1].Value.Split('.');
            int[] v = new int[4];
            for (int i = 0; i < 4; i++)
            {
                v[i] = parseDec(o[i]);
                if (v[i] > 255) return null;
            }
            s = s.Substring(0, d.Index + 1) + toHex(v[0] << 8 | v[1]) + ":" + toHex(v[2] << 8 | v[3]);
        }
        List<string> halves = Js.split(s, "::");
        if (halves.Count > 2) return null;
        List<string> head = splitNonEmpty(halves[0], ":");
        List<string> groups;
        if (halves.Count == 2)
        {
            List<string> rest = splitNonEmpty(halves[1], ":");
            if (head.Count + rest.Count > 7) return null;
            groups = new List<string>(head);
            for (int i = 0; i < 8 - head.Count - rest.Count; i++) groups.Add("0");
            groups.AddRange(rest);
        }
        else groups = head;
        if (groups.Count != 8) return null;
        int[] out_ = new int[8];
        for (int i = 0; i < 8; i++)
        {
            string g = groups[i];
            if (g.Length < 1 || g.Length > 4 || !Js.allIn(g, HEXALL)) return null;
            out_[i] = parseIntRadix(g, 16);
        }
        return out_;
    }

    internal static bool linkLocalV4(long v) { return v >= linkLocalBase && v < linkLocalBase + linkLocalSize; }

    internal static bool v4Hit(long v) { return v >= 0 && (linkLocalV4(v) || metadataV4.Contains(v)); }

    internal static long embeddedV4(int[] g)
    {
        long v4 = (long)g[6] * 65536 + g[7];
        if (zero(g, 0, 5) && g[5] == 0xFFFF) return v4;
        if (zero(g, 0, 4) && g[4] == 0xFFFF && g[5] == 0) return v4;
        if (zero(g, 0, 6)) return v4;
        if (g[0] == 0x64 && g[1] == 0xFF9B && zero(g, 2, 6)) return v4;
        return -1;
    }

    private static bool zero(int[] g, int a, int b)
    {
        for (int i = a; i < b; i++) if (g[i] != 0) return false;
        return true;
    }

    internal static bool inV6Net(int[] g)
    {
        for (int bit = 0; bit < metadataV6Bits; bit += 16)
        {
            int take = Math.Min(16, metadataV6Bits - bit), i = bit / 16;
            int mask = (0xFFFF << (16 - take)) & 0xFFFF;
            if ((g[i] & mask) != (metadataV6Net[i] & mask)) return false;
        }
        return true;
    }

    internal static bool hostHit(string h)
    {
        if (metadataNames.Contains(h)) return true;
        if (h.StartsWith("[", StringComparison.Ordinal))
        {
            int[] g = parseV6(h);
            if (g == null) return false;
            return inV6Net(g) || v4Hit(embeddedV4(g));
        }
        return v4Hit(parseV4(h));
    }

    internal static int atoi(string s)
    {
        return int.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int v) ? v : 0;
    }

    internal static bool isDecOctet(string s)
    {
        return s == "0" || (s.Length >= 1 && s.Length <= 3 && s[0] >= '1' && s[0] <= '9' && Js.allIn(s, DEC));
    }

    internal static bool embeddedHit(string h)
    {
        if (h.Length == 0 || h.StartsWith("[", StringComparison.Ordinal)) return false;
        List<string> labels = Js.splitAny(h, ".-");
        int run = 0;
        for (int i = 0; i < labels.Count; i++)
        {
            string lab = labels[i];
            if (isDecOctet(lab) && atoi(lab) <= 255) run++; else run = 0;
            if (run >= 4)
            {
                long v = (((long)atoi(labels[i - 3]) * 256 + atoi(labels[i - 2])) * 256 + atoi(labels[i - 1])) * 256 + atoi(lab);
                if (v4Hit(v)) return true;
            }
        }
        foreach (string label in Js.split(h, "."))
        {
            if (label.Length > 45 || (!label.Contains("--", StringComparison.Ordinal) && Js.split(label, "-").Count < 8)) continue;
            if (label.Length == 0 || !Js.allIn(label, "0123456789abcdef-")) continue;
            int[] g = parseV6(label.Replace('-', ':'));
            if (g == null) continue;
            if (inV6Net(g) || v4Hit(embeddedV4(g))) return true;
        }
        return false;
    }

    internal static readonly Regex PORT_END = new Regex(@":[0-9]{1,5}\z", RX, Regex.InfiniteMatchTimeout);

    private static bool arrayEquals(int[] a, int[] b)
    {
        if (a == b) return true;
        if (a == null || b == null || a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    internal static bool bareHit(string u)
    {
        if (Rules.pat.metadataNameText.IsMatch(u) || Rules.pat.metadataLiteral.IsMatch(u)) return true;
        for (Match m = Rules.pat.ipToken.Match(u); m.Success; m = m.NextMatch())
        {
            string t = Rules.group(m, 0, u); // read from the original string (Rules.Re may match a \b-mapped copy)
            bool digit = false;
            for (int i = 0; i < t.Length && !digit; i++) digit = t[i] >= '0' && t[i] <= '9';
            if (!digit) continue;
            if (t.StartsWith("[", StringComparison.Ordinal))
            {
                int e = t.IndexOf(']');
                t = e > 0 ? t.Substring(1, e - 1) : t.Substring(1);
            }
            if (Js.count(t, ':') >= 2)
            {
                int[] g = parseV6(t);
                if (g == null) continue;
                if (arrayEquals(g, metadataV6)) return true;
                long v4 = embeddedV4(g);
                if (v4 >= 0 && metadataV4.Contains(v4)) return true;
                continue;
            }
            t = Js.trimLeft(t, ":.");
            Match pe = PORT_END.Match(t);
            if (pe.Success) t = t.Substring(0, pe.Index);
            if (t.IndexOf(':') >= 0 || (t.IndexOf('.') < 0 && !(t.Length >= 2 && Js.lower(t.Substring(0, 2)) == "0x"))) continue;
            long w4 = parseV4(t);
            if (w4 >= 0 && metadataV4.Contains(w4)) return true;
        }
        return false;
    }

    // ---- the WHATWG URL host parser ----------------------------------------------------------------------------------

    internal const string FORBIDDEN_DOMAIN = " #%/:<>?@[\\]^|\u007f";

    /// <summary>UTS 46 mapping as the Go port applies it (hostIgnored dropped, idnaMap per code point, full stops as '.').</summary>
    internal static string mapHost(string s)
    {
        StringBuilder b = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; )
        {
            int r = Js.codePointAt(s, i);
            i += Js.charCount(r);
            if (r < 0x80)
            {
                if (r >= 'A' && r <= 'Z') r += 32;
                b.Append((char)r);
                continue;
            }
            if (hostIgnored.has(r)) continue;
            if (!IDNA_MAP.TryGetValue(r, out int[] m)) m = new int[] { r };
            foreach (int x0 in m)
            {
                int x = x0;
                if (x == 0x3002 || x == 0xFF0E || x == 0xFF61) x = '.';
                Js.appendCodePoint(b, x);
            }
        }
        return b.ToString();
    }

    internal static string domainToAscii(string domain)
    {
        string s = mapHost(domain);
        List<string> out_ = new List<string>();
        foreach (string label in Js.split(s, "."))
        {
            if (Js.isAscii(label)) { out_.Add(label); continue; }
            int[] rs = Js.codePoints(label);
            foreach (int r in rs) if (r > 0x7F && IDNA_BAD.has(r)) return null;
            if (IDNA_MARKS.has(rs[0])) return null;
            string p = punycode(rs);
            if (p == null) return null;
            out_.Add("xn--" + p);
        }
        return string.Join(".", out_);
    }

    /// <summary>RFC 3492 encoding (the Python "punycode" codec); null on overflow.</summary>
    internal static string punycode(int[] input)
    {
        const int @base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
        StringBuilder out_ = new StringBuilder();
        foreach (int r in input) if (r < 0x80) out_.Append((char)r);
        int b = out_.Length, h = b;
        if (b > 0) out_.Append('-');
        int n = 128, bias = 72;
        long delta = 0;
        while (h < input.Length)
        {
            int m = int.MaxValue;
            foreach (int r in input) if (r >= n && r < m) m = r;
            if ((long)(m - n) * (h + 1) > (1L << 30)) return null;
            delta += (long)(m - n) * (h + 1);
            n = m;
            foreach (int r in input)
            {
                if (r < n) delta++;
                if (r == n)
                {
                    long q = delta;
                    for (int k = @base; ; k += @base)
                    {
                        int t = k - bias;
                        if (t < tmin) t = tmin; else if (t > tmax) t = tmax;
                        if (q < t) break;
                        out_.Append(digit((int)(t + (q - t) % (@base - t))));
                        q = (q - t) / (@base - t);
                    }
                    out_.Append(digit((int)q));
                    bias = adapt((int)delta, h + 1, h == b, @base, tmin, tmax, skew, damp);
                    delta = 0;
                    h++;
                }
            }
            delta++;
            n++;
        }
        return out_.ToString();
    }

    private static char digit(int d) { return (char)(d < 26 ? 'a' + d : '0' + d - 26); }

    private static int adapt(int delta, int numPoints, bool first, int @base, int tmin, int tmax, int skew, int damp)
    {
        delta = first ? delta / damp : delta / 2;
        delta += delta / numPoints;
        int k = 0;
        while (delta > ((@base - tmin) * tmax) / 2)
        {
            delta /= @base - tmin;
            k += @base;
        }
        return k + (@base - tmin + 1) * delta / (delta + skew);
    }

    internal static bool endsInNumber(string s)
    {
        List<string> parts = Js.split(s, ".");
        if (parts[parts.Count - 1].Length == 0)
        {
            if (parts.Count == 1) return false;
            parts.RemoveAt(parts.Count - 1);
        }
        string last = parts[parts.Count - 1];
        if (last.Length != 0 && Js.allIn(last, DEC)) return true;
        return last.Length >= 2 && (last.StartsWith("0x", StringComparison.Ordinal) || last.StartsWith("0X", StringComparison.Ordinal)) && Js.allIn(last.Substring(2), HEXALL);
    }

    /// <summary>the WHATWG IPv4 parser: the value, or -1 on failure.</summary>
    internal static long whatwgV4(string s)
    {
        List<string> parts = Js.split(s, ".");
        if (parts[parts.Count - 1].Length == 0 && parts.Count > 1) parts.RemoveAt(parts.Count - 1);
        if (parts.Count > 4) return -1;
        long[] nums = new long[parts.Count];
        int k = 0;
        foreach (string p0 in parts)
        {
            string p = p0;
            if (p.Length == 0) return -1;
            int r = 10;
            string set = DEC;
            if (p.Length >= 2 && (p.StartsWith("0x", StringComparison.Ordinal) || p.StartsWith("0X", StringComparison.Ordinal))) { p = p.Substring(2); r = 16; set = HEXALL; }
            else if (p.Length >= 2 && p[0] == '0') { p = p.Substring(1); r = 8; set = "01234567"; }
            if (p.Length == 0) { nums[k++] = 0; continue; }
            if (!Js.allIn(p, set)) return -1;
            long v = 0;
            for (int i = 0; i < p.Length; i++)
            {
                v = v * r + Js.hexVal(p[i]);
                if (v > 1L << 40) { v = 1L << 40; break; }
            }
            nums[k++] = v;
        }
        for (int i = 0; i < k - 1; i++) if (nums[i] > 255) return -1;
        if (nums[k - 1] >= 1L << (8 * (5 - k))) return -1;
        long sum = 0;
        for (int i = 0; i < k - 1; i++) sum += nums[i] << (8 * (3 - i));
        return sum + nums[k - 1];
    }

    /// <summary>the WHATWG IPv6 parser: 8 numbers, or null.</summary>
    internal static int[] whatwgV6(string s)
    {
        int[] a = new int[8];
        int piece = 0, compress = -1, i = 0, n = s.Length;
        if (i < n && s[i] == ':')
        {
            if (i + 1 >= n || s[i + 1] != ':') return null;
            i += 2;
            piece++;
            compress = piece;
        }
        while (i < n)
        {
            if (piece == 8) return null;
            if (s[i] == ':')
            {
                if (compress >= 0) return null;
                i++;
                piece++;
                compress = piece;
                continue;
            }
            int value = 0, length = 0;
            while (length < 4 && i < n && Js.isHex(s[i]))
            {
                value = value * 16 + Js.hexVal(s[i]);
                i++;
                length++;
            }
            if (i < n && s[i] == '.')
            {
                if (length == 0) return null;
                i -= length;
                if (piece > 6) return null;
                int seen = 0;
                while (i < n)
                {
                    int v4 = -1;
                    if (seen > 0)
                    {
                        if (s[i] == '.' && seen < 4) i++;
                        else return null;
                    }
                    if (i >= n || s[i] < '0' || s[i] > '9') return null;
                    while (i < n && s[i] >= '0' && s[i] <= '9')
                    {
                        int num = s[i] - '0';
                        if (v4 < 0) v4 = num;
                        else if (v4 == 0) return null;
                        else v4 = v4 * 10 + num;
                        if (v4 > 255) return null;
                        i++;
                    }
                    a[piece] = a[piece] * 0x100 + v4;
                    seen++;
                    if (seen == 2 || seen == 4) piece++;
                }
                if (seen != 4) return null;
                break;
            }
            else if (i < n && s[i] == ':')
            {
                i++;
                if (i >= n) return null;
            }
            else if (i < n) return null;
            a[piece] = value;
            piece++;
        }
        if (compress >= 0)
        {
            int swaps = piece - compress;
            piece = 7;
            while (piece != 0 && swaps > 0)
            {
                int t = a[piece];
                a[piece] = a[compress + swaps - 1];
                a[compress + swaps - 1] = t;
                piece--;
                swaps--;
            }
        }
        else if (piece != 8) return null;
        return a;
    }

    internal static string serializeV6(int[] a)
    {
        int best = -1, bestLen = 1, cur = -1, curLen = 0;
        for (int i = 0; i <= 8; i++)
        {
            if (i < 8 && a[i] == 0)
            {
                if (cur < 0) { cur = i; curLen = 0; }
                curLen++;
            }
            else
            {
                if (cur >= 0 && curLen > bestLen) { best = cur; bestLen = curLen; }
                cur = -1;
            }
        }
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < 8; )
        {
            if (i == best)
            {
                b.Append(i == 0 ? "::" : ":");
                i += bestLen;
                continue;
            }
            b.Append(toHex(a[i]));
            if (i < 7) b.Append(':');
            i++;
        }
        return b.Append(']').ToString();
    }

    /// <summary>the WHATWG percent-decode of s's UTF-8 bytes, then UTF-8 decode (no BOM strip) with replacement.</summary>
    internal static string percentDecodeUtf8(string s)
    {
        if (s.IndexOf('%') < 0) return s;
        byte[] inb = Js.utf8(s);
        MemoryStream out_ = new MemoryStream(inb.Length);
        for (int i = 0; i < inb.Length; i++)
        {
            if (inb[i] == '%' && i + 2 < inb.Length && Js.isHex(inb[i + 1]) && Js.isHex(inb[i + 2]))
            {
                out_.WriteByte((byte)(Js.hexVal(inb[i + 1]) << 4 | Js.hexVal(inb[i + 2])));
                i += 2;
                continue;
            }
            out_.WriteByte(inb[i]);
        }
        byte[] b = out_.ToArray();
        return Js.utf8Decode(b, 0, b.Length, false);
    }

    /// <summary>the host part of an authority (no user-info, no port) as WHATWG serializes it; null on failure.</summary>
    internal static string whatwgHost(string host)
    {
        if (host.StartsWith("[", StringComparison.Ordinal))
        {
            if (!host.EndsWith("]", StringComparison.Ordinal) || host.Length < 2) return null;
            int[] a = whatwgV6(host.Substring(1, host.Length - 2));
            return a == null ? null : serializeV6(a);
        }
        if (host.Length == 0) return null;
        string ascii = domainToAscii(percentDecodeUtf8(host));
        if (ascii == null || ascii.Length == 0) return null;
        for (int i = 0; i < ascii.Length; i++)
        {
            char c = ascii[i];
            if (c < 0x20 || FORBIDDEN_DOMAIN.IndexOf(c) >= 0) return null;
        }
        if (endsInNumber(ascii))
        {
            long v = whatwgV4(ascii);
            if (v < 0) return null;
            return string.Create(CultureInfo.InvariantCulture, $"{v >> 24 & 255}.{v >> 16 & 255}.{v >> 8 & 255}.{v & 255}");
        }
        return ascii;
    }

    /// <summary>new URL("http://" + authority + "/").hostname, or null where it throws.</summary>
    internal static string whatwgAuthorityHost(string authority)
    {
        string rest = authority;
        int at = authority.LastIndexOf('@');
        if (at >= 0)
        {
            rest = authority.Substring(at + 1);
            if (rest.Length == 0) return null;
        }
        bool inside = false;
        int cut = rest.Length;
        for (int i = 0; i < rest.Length && cut == rest.Length; i++)
        {
            char c = rest[i];
            if (c == '[') inside = true;
            else if (c == ']') inside = false;
            else if (c == ':' && !inside) cut = i;
        }
        string host = rest.Substring(0, cut), port = cut < rest.Length ? rest.Substring(cut + 1) : "";
        if (host.Length == 0) return null;
        if (port.Length != 0)
        {
            if (!Js.allIn(port, DEC)) return null;
            string p = Js.trimLeft(port, "0");
            if (p.Length > 5) return null;
            if (parseDec("0" + p) > 65535) return null;
        }
        return whatwgHost(host);
    }

    // ---- absolute URLs: what new URL(raw).pathname + .search give ------------------------------------------------------

    internal const string PATH_ENCODE = " \"#<>?`{}", QUERY_ENCODE = " \"#<>'";

    internal static string pctEncode(string s, string extra)
    {
        StringBuilder b = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; )
        {
            int r = Js.codePointAt(s, i);
            int n = Js.charCount(r);
            // r is 0x20..0x7E when extra is searched, so the char cast is exact (Java: String.indexOf(int))
            if (r < 0x20 || r > 0x7E || extra.IndexOf((char)r) >= 0)
            {
                foreach (byte c in Js.utf8(s.Substring(i, n)))
                {
                    b.Append('%').Append("0123456789ABCDEF"[(c >> 4) & 15]).Append("0123456789ABCDEF"[c & 15]);
                }
            }
            else b.Append((char)r);
            i += n;
        }
        return b.ToString();
    }

    internal static bool isAbsoluteTarget(string s) { return Js.hasPrefixFold(s, "http://") || Js.hasPrefixFold(s, "https://"); }

    /// <summary>pathname + search of an http(s) URL; null where new URL(raw) throws.</summary>
    internal static string whatwgPathSearch(string raw)
    {
        int a = 0, z = raw.Length;
        while (a < z && raw[a] <= 0x20) a++;
        while (z > a && raw[z - 1] <= 0x20) z--;
        StringBuilder sb = new StringBuilder();
        for (int i = a; i < z; i++)
        {
            char c = raw[i];
            if (c != '\t' && c != '\n' && c != '\r') sb.Append(c);
        }
        string s = sb.ToString();
        if (Js.hasPrefixFold(s, "http:")) s = s.Substring(5);
        else if (Js.hasPrefixFold(s, "https:")) s = s.Substring(6);
        else return null;
        s = Js.trimLeft(s, "/\\");
        int end = s.Length;
        for (int i = 0; i < s.Length; i++)
        {
            if ("/\\?#".IndexOf(s[i]) >= 0) { end = i; break; }
        }
        if (whatwgAuthorityHost(s.Substring(0, end)) == null) return null;
        s = s.Substring(end);
        int h = s.IndexOf('#');
        if (h >= 0) s = s.Substring(0, h);
        string pathStr = s, query = "";
        bool hasQuery = false;
        int q = s.IndexOf('?');
        if (q >= 0) { pathStr = s.Substring(0, q); query = s.Substring(q + 1); hasQuery = true; }
        if (pathStr.StartsWith("/", StringComparison.Ordinal) || pathStr.StartsWith("\\", StringComparison.Ordinal)) pathStr = pathStr.Substring(1);
        List<string> pieces = Js.splitAny(pathStr, "/\\");
        List<string> path = new List<string>();
        for (int k = 0; k < pieces.Count; k++)
        {
            string piece = pieces[k];
            bool last = k == pieces.Count - 1;
            string l = Js.asciiLower(piece);
            if (l == ".." || l == ".%2e" || l == "%2e." || l == "%2e%2e")
            {
                if (path.Count > 0) path.RemoveAt(path.Count - 1);
                if (last) path.Add("");
            }
            else if (l == "." || l == "%2e")
            {
                if (last) path.Add("");
            }
            else path.Add(pctEncode(piece, PATH_ENCODE));
        }
        string search = hasQuery && query.Length != 0 ? "?" + pctEncode(query, QUERY_ENCODE) : "";
        return "/" + string.Join("/", path) + search;
    }

    /// <summary>pathname + search of an absolute-form target; where WHATWG rejects the host, the text after the authority.</summary>
    internal static string absolutePathSearch(string raw)
    {
        string p = whatwgPathSearch(raw);
        if (p != null) return p;
        string rest = raw;
        int i = rest.IndexOf("://", StringComparison.Ordinal);
        if (i >= 0) rest = rest.Substring(i + 3);
        rest = Js.trimLeft(rest, "/");
        int j = -1;
        for (int k = 0; k < rest.Length; k++)
        {
            if ("/?#\\".IndexOf(rest[k]) >= 0) { j = k; break; }
        }
        if (j < 0) return "/";
        char c = rest[j];
        if (c == '?' || c == '#') return "/" + rest.Substring(j);
        return rest.Substring(j);
    }
}
