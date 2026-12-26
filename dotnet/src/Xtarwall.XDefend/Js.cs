#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>
/// JavaScript behaviour the rules depend on (see rules/README.md): the WHATWG UTF-8 decoder, lenient percent decoding,
/// String.prototype.trim, JSON.parse with JS key order, JSON.stringify with JS number output, and forgiving base64
/// (atob). .NET strings are UTF-16 like JS strings, so lengths and slices are the JS ones and a lone surrogate stays one.
/// </summary>
internal static class Js
{
    // ---- code point helpers (Java's String.codePointAt / Character.charCount / StringBuilder.appendCodePoint) -------------

    /// <summary>Java String.codePointAt: a surrogate pair as one code point, a lone surrogate as itself.</summary>
    internal static int codePointAt(string s, int i)
    {
        char c = s[i];
        if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) return char.ConvertToUtf32(c, s[i + 1]);
        return c;
    }

    internal static int charCount(int cp) { return cp >= 0x10000 ? 2 : 1; }

    /// <summary>Java StringBuilder.appendCodePoint (a surrogate value is appended as one char, never thrown on).</summary>
    internal static void appendCodePoint(StringBuilder b, int cp)
    {
        if (cp < 0x10000) { b.Append((char)cp); return; }
        cp -= 0x10000;
        b.Append((char)(0xD800 + (cp >> 10)));
        b.Append((char)(0xDC00 + (cp & 0x3FF)));
    }

    /// <summary>Java String.codePoints().toArray().</summary>
    internal static int[] codePoints(string s)
    {
        List<int> out_ = new List<int>(s.Length);
        for (int i = 0; i < s.Length; )
        {
            int cp = codePointAt(s, i);
            i += charCount(cp);
            out_.Add(cp);
        }
        return out_.ToArray();
    }

    /// <summary>Java s.startsWith(p, i), ordinal.</summary>
    internal static bool startsWithAt(string s, string p, int i)
    {
        return i >= 0 && i + p.Length <= s.Length && string.CompareOrdinal(s, i, p, 0, p.Length) == 0;
    }

    // ---- small string helpers (Go semantics: literal separators, trailing empty pieces kept) ---------------------------

    internal static List<string> split(string s, string sep)
    {
        List<string> out_ = new List<string>();
        int start = 0;
        for (int i = s.IndexOf(sep, StringComparison.Ordinal); i >= 0; i = s.IndexOf(sep, start, StringComparison.Ordinal))
        {
            out_.Add(s.Substring(start, i - start));
            start = i + sep.Length;
        }
        out_.Add(s.Substring(start));
        return out_;
    }

    internal static List<string> splitAny(string s, string seps)
    {
        List<string> out_ = new List<string>();
        int start = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (seps.IndexOf(s[i]) >= 0)
            {
                out_.Add(s.Substring(start, i - start));
                start = i + 1;
            }
        }
        out_.Add(s.Substring(start));
        return out_;
    }

    internal static bool isAscii(string s)
    {
        for (int i = 0; i < s.Length; i++) if (s[i] >= 0x80) return false;
        return true;
    }

    internal static bool allIn(string s, string set)
    {
        for (int i = 0; i < s.Length; i++) if (set.IndexOf(s[i]) < 0) return false;
        return true;
    }

    internal static bool hasPrefixFold(string s, string lowerPrefix)
    {
        if (s.Length < lowerPrefix.Length) return false;
        for (int i = 0; i < lowerPrefix.Length; i++)
        {
            char c = s[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
            if (c != lowerPrefix[i]) return false;
        }
        return true;
    }

    internal static string lower(string s) { return s.ToLowerInvariant(); }

    internal static string asciiLower(string s)
    {
        StringBuilder b = null;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c >= 'A' && c <= 'Z')
            {
                if (b == null) b = new StringBuilder(s);
                b[i] = (char)(c + 32);
            }
        }
        return b == null ? s : b.ToString();
    }

    internal static string trimLeft(string s, string chars)
    {
        int i = 0;
        while (i < s.Length && chars.IndexOf(s[i]) >= 0) i++;
        return s.Substring(i);
    }

    internal static string trimSet(string s, string chars)
    {
        int i = 0, j = s.Length;
        while (i < j && chars.IndexOf(s[i]) >= 0) i++;
        while (j > i && chars.IndexOf(s[j - 1]) >= 0) j--;
        return s.Substring(i, j - i);
    }

    internal static int count(string s, char c)
    {
        int n = 0;
        for (int i = 0; i < s.Length; i++) if (s[i] == c) n++;
        return n;
    }

    // ---- UTF-8 -------------------------------------------------------------------------------------------------------

    /// <summary>UTF-8 bytes of s; a lone surrogate is written as U+FFFD (what a USVString conversion does).</summary>
    internal static byte[] utf8(string s)
    {
        MemoryStream o = new MemoryStream(s.Length + 8);
        for (int i = 0; i < s.Length; )
        {
            int cp = codePointAt(s, i);
            i += charCount(cp);
            if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;
            writeUtf8(o, cp);
        }
        return o.ToArray();
    }

    internal static void writeUtf8(MemoryStream o, int cp)
    {
        if (cp < 0x80) o.WriteByte((byte)cp);
        else if (cp < 0x800) { o.WriteByte((byte)(0xC0 | cp >> 6)); o.WriteByte((byte)(0x80 | cp & 63)); }
        else if (cp < 0x10000) { o.WriteByte((byte)(0xE0 | cp >> 12)); o.WriteByte((byte)(0x80 | cp >> 6 & 63)); o.WriteByte((byte)(0x80 | cp & 63)); }
        else { o.WriteByte((byte)(0xF0 | cp >> 18)); o.WriteByte((byte)(0x80 | cp >> 12 & 63)); o.WriteByte((byte)(0x80 | cp >> 6 & 63)); o.WriteByte((byte)(0x80 | cp & 63)); }
    }

    /// <summary>The WHATWG UTF-8 decoder: each maximal invalid subpart becomes U+FFFD.</summary>
    internal static string utf8Decode(byte[] b, int off, int len, bool stripBOM)
    {
        int end = off + len;
        if (stripBOM && len >= 3 && b[off] == 0xEF && b[off + 1] == 0xBB && b[off + 2] == 0xBF) off += 3;
        StringBuilder out_ = new StringBuilder(end - off);
        int need = 0, seen = 0, cp = 0, lower = 0x80, upper = 0xBF;
        for (int i = off; i < end; i++)
        {
            int c = b[i];
            if (need == 0)
            {
                if (c <= 0x7F) out_.Append((char)c);
                else if (c >= 0xC2 && c <= 0xDF) { need = 1; cp = c & 0x1F; }
                else if (c >= 0xE0 && c <= 0xEF)
                {
                    if (c == 0xE0) lower = 0xA0;
                    if (c == 0xED) upper = 0x9F;
                    need = 2; cp = c & 0x0F;
                }
                else if (c >= 0xF0 && c <= 0xF4)
                {
                    if (c == 0xF0) lower = 0x90;
                    if (c == 0xF4) upper = 0x8F;
                    need = 3; cp = c & 0x07;
                }
                else out_.Append('�');
                continue;
            }
            if (c < lower || c > upper)
            {
                need = 0; seen = 0; cp = 0; lower = 0x80; upper = 0xBF;
                out_.Append('�');
                i--;
                continue;
            }
            lower = 0x80; upper = 0xBF;
            cp = cp << 6 | (c & 0x3F);
            if (++seen == need)
            {
                appendCodePoint(out_, cp);
                need = 0; seen = 0; cp = 0;
            }
        }
        if (need != 0) out_.Append('�');
        return out_.ToString();
    }

    /// <summary>TextDecoder("utf-8").decode(b): a leading BOM dropped, invalid bytes as U+FFFD.</summary>
    internal static string utf8Text(byte[] b) { return utf8Decode(b, 0, b.Length, true); }

    internal static string utf8Text(byte[] b, int off, int len) { return utf8Decode(b, off, len, true); }

    internal static bool isHex(int c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

    internal static int hexVal(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

    /// <summary>Every run of valid %XX decoded as UTF-8 (TextDecoder, per run); anything else stays literal.</summary>
    internal static string lenientDecode(string s)
    {
        if (s.IndexOf('%') < 0) return s;
        StringBuilder out_ = new StringBuilder(s.Length);
        int i = 0, n = s.Length;
        while (i < n)
        {
            if (s[i] == '%' && i + 2 < n && isHex(s[i + 1]) && isHex(s[i + 2]))
            {
                MemoryStream run = new MemoryStream();
                while (i + 2 < n && s[i] == '%' && isHex(s[i + 1]) && isHex(s[i + 2]))
                {
                    run.WriteByte((byte)(hexVal(s[i + 1]) << 4 | hexVal(s[i + 2])));
                    i += 3;
                }
                out_.Append(utf8Text(run.ToArray()));
                continue;
            }
            out_.Append(s[i++]);
        }
        return out_.ToString();
    }

    /// <summary>JS \s and the characters String.prototype.trim removes.</summary>
    internal static bool isJsSpace(int r)
    {
        return (r >= 0x09 && r <= 0x0D) || r == ' ' || r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A)
                || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000 || r == 0xFEFF;
    }

    internal static string jsTrim(string s)
    {
        int i = 0, j = s.Length;
        while (i < j && isJsSpace(s[i])) i++;
        while (j > i && isJsSpace(s[j - 1])) j--;
        return s.Substring(i, j - i);
    }

    /// <summary>Python's str.isspace (Go port: unicode.IsSpace plus 0x1c..0x1f).</summary>
    internal static bool isPySpace(int r)
    {
        return (r >= 0x09 && r <= 0x0D) || (r >= 0x1C && r <= 0x20) || r == 0x85 || r == 0xA0 || r == 0x1680
                || (r >= 0x2000 && r <= 0x200A) || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000;
    }

    internal static string pyTrim(string s)
    {
        int i = 0, j = s.Length;
        while (i < j && isPySpace(s[i])) i++;
        while (j > i && isPySpace(s[j - 1])) j--;
        return s.Substring(i, j - i);
    }

    // ---- forgiving base64 (atob): the bytes as a Latin-1 string; null where atob throws ---------------------------------

    internal static int b64val(int c)
    {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    }

    internal static string atob(string s)
    {
        StringBuilder t = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' ') continue;
            t.Append(c);
        }
        if (t.Length % 4 == 0)
        {
            if (t.Length >= 2 && t[t.Length - 1] == '=' && t[t.Length - 2] == '=') t.Length = t.Length - 2;
            else if (t.Length >= 1 && t[t.Length - 1] == '=') t.Length = t.Length - 1;
        }
        if (t.Length % 4 == 1) return null;
        StringBuilder out_ = new StringBuilder();
        int buf = 0, bits = 0;
        for (int i = 0; i < t.Length; i++)
        {
            int v = b64val(t[i]);
            if (v < 0) return null;
            buf = (buf << 6 | v) & 0xFFFFFF;
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                out_.Append((char)((buf >> bits) & 0xFF));
            }
        }
        return out_.ToString();
    }

    // ---- JSON values in JS order -------------------------------------------------------------------------------------
    // A parsed JSON value is NULL, bool, double, string, List<object> or JsObject. A JsObject keeps JS property order:
    // array-index keys first (ascending), then the other keys in first-written order; a repeated key keeps its first
    // place and its last value, as JSON.parse does.

    private sealed class JsNull
    {
        public override string ToString() { return "null"; }
    }

    internal static readonly object NULL = new JsNull();

    internal sealed class JsObject
    {
        internal readonly List<string> keys;
        internal readonly List<object> vals;

        internal JsObject(List<string> k, List<object> v) { keys = k; vals = v; }

        internal object get(string k)
        {
            int i = keys.IndexOf(k);
            return i < 0 ? null : vals[i];
        }

        internal int size() { return keys.Count; }
    }

    internal static bool isArrayIndex(string k)
    {
        if (k.Length == 0 || k.Length > 10) return false;
        if (k == "0") return true;
        if (k[0] < '1' || k[0] > '9') return false;
        for (int i = 1; i < k.Length; i++) if (k[i] < '0' || k[i] > '9') return false;
        return long.Parse(k, NumberStyles.None, CultureInfo.InvariantCulture) < 4294967295L;
    }

    internal sealed class ObjBuilder
    {
        internal readonly Dictionary<string, int> idx = new Dictionary<string, int>(StringComparer.Ordinal);
        internal readonly List<string> keys = new List<string>();
        internal readonly List<object> vals = new List<object>();

        internal bool has(string k) { return idx.ContainsKey(k); }

        internal void set(string k, object v)
        {
            if (idx.TryGetValue(k, out int i)) { vals[i] = v; return; }
            idx[k] = keys.Count;
            keys.Add(k);
            vals.Add(v);
        }

        /// <summary>set k, turning a repeated key into an array of its values (express.urlencoded()).</summary>
        internal void add(string k, object v)
        {
            if (!idx.TryGetValue(k, out int i)) { set(k, v); return; }
            object cur = vals[i];
            if (cur is List<object> l) l.Add(v);
            else
            {
                List<object> arr = new List<object>();
                arr.Add(cur);
                arr.Add(v);
                vals[i] = arr;
            }
        }

        internal JsObject done()
        {
            List<int> ix = new List<int>(), rest = new List<int>();
            for (int i = 0; i < keys.Count; i++) (isArrayIndex(keys[i]) ? ix : rest).Add(i);
            if (ix.Count == 0) return new JsObject(new List<string>(keys), new List<object>(vals));
            // stable, as Java's List.sort
            ix = ix.OrderBy(a => long.Parse(keys[a], NumberStyles.None, CultureInfo.InvariantCulture)).ToList();
            List<string> k = new List<string>();
            List<object> v = new List<object>();
            foreach (int i in ix) { k.Add(keys[i]); v.Add(vals[i]); }
            foreach (int i in rest) { k.Add(keys[i]); v.Add(vals[i]); }
            return new JsObject(k, v);
        }
    }

    internal sealed class NotJson : Exception
    {
        internal NotJson() : base("not JSON") { }
    }

    internal const int MAX_DEPTH = 10000; // as Go's encoding/json: deeper is not JSON (the raw text is still inspected)

    /// <summary>JSON.parse: the value, or NotJson where JSON.parse throws.</summary>
    internal static object jsonParse(string s)
    {
        Parser p = new Parser(s);
        object v = p.value();
        p.ws();
        if (p.i != s.Length) throw new NotJson();
        return v;
    }

    /// <summary>The first JSON value of s (after JSON whitespace), bytes after it allowed (Go's json.Decoder); null if none.</summary>
    internal static object jsonFirst(string s)
    {
        try
        {
            return new Parser(s).value();
        }
        catch (NotJson)
        {
            return null;
        }
    }

    private sealed class Frame
    {
        internal readonly List<object> arr;
        internal readonly ObjBuilder obj;
        internal string key;

        internal Frame(List<object> a, ObjBuilder o) { arr = a; obj = o; }
    }

    private sealed class Parser
    {
        internal readonly string s;
        internal int i;

        internal Parser(string s) { this.s = s; }

        internal void ws()
        {
            while (i < s.Length)
            {
                char c = s[i];
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return;
                i++;
            }
        }

        internal char peek()
        {
            ws();
            if (i >= s.Length) throw new NotJson();
            return s[i];
        }

        /// <summary>an iterative parser: no stack overflow however deep the input nests.</summary>
        internal object value()
        {
            List<Frame> stack = new List<Frame>();
            object v;
            while (true)
            {
                char c = peek();
                if (c == '[' || c == '{')
                {
                    if (stack.Count >= MAX_DEPTH) throw new NotJson();
                    i++;
                    Frame f = c == '[' ? new Frame(new List<object>(), null) : new Frame(null, new ObjBuilder());
                    if (peek() == (c == '[' ? ']' : '}'))
                    {
                        i++;
                        v = f.arr != null ? f.arr : f.obj.done();
                    }
                    else
                    {
                        stack.Add(f);
                        if (f.obj != null) readKey(f);
                        continue;
                    }
                }
                else v = scalar(c);
                // hand v to the open containers, closing every one that ends here
                while (true)
                {
                    if (stack.Count == 0) return v;
                    Frame f = stack[stack.Count - 1];
                    if (f.arr != null) f.arr.Add(v);
                    else f.obj.set(f.key, v);
                    char d = peek();
                    if (d == ',')
                    {
                        i++;
                        if (f.obj != null) readKey(f);
                        break;
                    }
                    if (d != (f.arr != null ? ']' : '}')) throw new NotJson();
                    i++;
                    stack.RemoveAt(stack.Count - 1);
                    v = f.arr != null ? f.arr : f.obj.done();
                }
            }
        }

        internal void readKey(Frame f)
        {
            if (peek() != '"') throw new NotJson();
            f.key = @string();
            if (peek() != ':') throw new NotJson();
            i++;
        }

        internal object scalar(char c)
        {
            if (c == '"') return @string();
            if (startsWithAt(s, "true", i)) { i += 4; return true; }
            if (startsWithAt(s, "false", i)) { i += 5; return false; }
            if (startsWithAt(s, "null", i)) { i += 4; return NULL; }
            if (c == '-' || (c >= '0' && c <= '9')) return number();
            throw new NotJson();
        }

        internal bool digit() { return i < s.Length && s[i] >= '0' && s[i] <= '9'; }

        internal object number()
        {
            int st = i;
            if (s[i] == '-') i++;
            if (!digit()) throw new NotJson();
            if (s[i] == '0') i++;
            else while (digit()) i++;
            if (i < s.Length && s[i] == '.')
            {
                i++;
                if (!digit()) throw new NotJson();
                while (digit()) i++;
            }
            if (i < s.Length && (s[i] == 'e' || s[i] == 'E'))
            {
                i++;
                if (i < s.Length && (s[i] == '+' || s[i] == '-')) i++;
                if (!digit()) throw new NotJson();
                while (digit()) i++;
            }
            // .NET Core 3.0+: IEEE correctly rounded, overflow gives +/-Infinity (as Double.parseDouble)
            return double.Parse(s.Substring(st, i - st), NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        internal string @string()
        {
            i++; // the opening quote
            StringBuilder b = null;
            int st = i;
            while (true)
            {
                if (i >= s.Length) throw new NotJson();
                char c = s[i];
                if (c == '"')
                {
                    string out_ = b == null ? s.Substring(st, i - st) : b.Append(s, st, i - st).ToString();
                    i++;
                    return out_;
                }
                if (c < 0x20) throw new NotJson();
                if (c != '\\') { i++; continue; }
                if (b == null) b = new StringBuilder();
                b.Append(s, st, i - st);
                if (i + 1 >= s.Length) throw new NotJson();
                char e = s[i + 1];
                i += 2;
                switch (e)
                {
                    case '"': b.Append('"'); break;
                    case '\\': b.Append('\\'); break;
                    case '/': b.Append('/'); break;
                    case 'b': b.Append('\b'); break;
                    case 'f': b.Append('\f'); break;
                    case 'n': b.Append('\n'); break;
                    case 'r': b.Append('\r'); break;
                    case 't': b.Append('\t'); break;
                    case 'u':
                        {
                            if (i + 4 > s.Length) throw new NotJson();
                            int v = 0;
                            for (int k = 0; k < 4; k++)
                            {
                                char h = s[i + k];
                                if (!isHex(h)) throw new NotJson();
                                v = v << 4 | hexVal(h);
                            }
                            b.Append((char)v);
                            i += 4;
                            break;
                        }
                    default:
                        throw new NotJson();
                }
                st = i;
            }
        }
    }

    // ---- JSON.stringify ----------------------------------------------------------------------------------------------

    /// <summary>Number.prototype.toString (NaN and the infinities are written null, as JSON.stringify does).</summary>
    internal static string jsNumber(double x)
    {
        if (double.IsNaN(x) || double.IsInfinity(x)) return "null";
        if (x == 0) return "0";
        string sign = "";
        if (x < 0) { sign = "-"; x = -x; }
        // new BigDecimal(x): the exact value as unscaled * 10^-scale
        long bits = BitConverter.DoubleToInt64Bits(x);
        int be = (int)((bits >> 52) & 0x7FF);
        long mant = bits & 0xFFFFFFFFFFFFFL;
        if (be == 0) be = 1; else mant |= 1L << 52;
        int e2 = be - 1075;
        BigInteger unscaled;
        int scale;
        if (e2 >= 0) { unscaled = new BigInteger(mant) << e2; scale = 0; }
        else { unscaled = new BigInteger(mant) * BigInteger.Pow(5, -e2); scale = -e2; }
        string exact = unscaled.ToString(CultureInfo.InvariantCulture);
        // exact.round(new MathContext(p, HALF_EVEN)) for p = 1..17 until it reads back as x; then stripTrailingZeros
        string digits = null;
        int n = 0;
        for (int p = 1; p <= 17; p++)
        {
            string q;
            int exp;
            if (exact.Length <= p) { q = exact; exp = -scale; }
            else
            {
                q = exact.Substring(0, p);
                exp = exact.Length - p - scale;
                char c = exact[p];
                bool up;
                if (c > '5') up = true;
                else if (c < '5') up = false;
                else
                {
                    bool more = false;
                    for (int j = p + 1; j < exact.Length && !more; j++) more = exact[j] != '0';
                    up = more || ((q[q.Length - 1] - '0') & 1) == 1;
                }
                if (up) q = (BigInteger.Parse(q, NumberStyles.None, CultureInfo.InvariantCulture) + 1).ToString(CultureInfo.InvariantCulture);
            }
            n = q.Length + exp; // digits before the decimal point; unchanged by stripping trailing zeros
            digits = q.TrimEnd('0');
            double back = double.Parse(digits + "E" + (n - digits.Length).ToString(CultureInfo.InvariantCulture),
                NumberStyles.Float, CultureInfo.InvariantCulture);
            if (back == x) break;
        }
        int k = digits.Length;
        if (k <= n && n <= 21) return sign + digits + new string('0', n - k);
        if (0 < n && n <= 21) return sign + digits.Substring(0, n) + "." + digits.Substring(n);
        if (-6 < n && n <= 0) return sign + "0." + new string('0', -n) + digits;
        int ee = n - 1;
        string es = ee < 0 ? "-" + (-ee).ToString(CultureInfo.InvariantCulture) : "+" + ee.ToString(CultureInfo.InvariantCulture);
        if (k == 1) return sign + digits + "e" + es;
        return sign + digits[0] + "." + digits.Substring(1) + "e" + es;
    }

    private const string HEX = "0123456789abcdef";

    internal static void jsQuote(StringBuilder b, string s)
    {
        b.Append('"');
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    {
                        bool lone = char.IsHighSurrogate(c) ? !(i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                                : char.IsLowSurrogate(c) && !(i > 0 && char.IsHighSurrogate(s[i - 1]));
                        if (c < 0x20 || lone)
                        {
                            b.Append("\\u").Append(HEX[c >> 12]).Append(HEX[c >> 8 & 15])
                                    .Append(HEX[c >> 4 & 15]).Append(HEX[c & 15]);
                        }
                        else b.Append(c);
                        break;
                    }
            }
        }
        b.Append('"');
    }

    /// <summary>JSON.stringify(v) (no spaces) of a parsed JSON value; iterative, so any depth is safe.</summary>
    internal static string jsonStringify(object root)
    {
        StringBuilder b = new StringBuilder();
        List<object[]> stack = new List<object[]>(); // {container, next index}
        object v = root;
        while (true)
        {
            if (v is List<object> || v is JsObject)
            {
                bool arr = v is List<object>;
                int size = arr ? ((List<object>)v).Count : ((JsObject)v).size();
                b.Append(arr ? '[' : '{');
                if (size == 0) b.Append(arr ? ']' : '}');
                else
                {
                    stack.Add(new object[] { v, 0 });
                }
            }
            else scalarJson(b, v);
            // next value
            v = null;
            while (stack.Count > 0)
            {
                object[] top = stack[stack.Count - 1];
                int idx = (int)top[1];
                bool arr = top[0] is List<object>;
                int size = arr ? ((List<object>)top[0]).Count : ((JsObject)top[0]).size();
                if (idx >= size)
                {
                    b.Append(arr ? ']' : '}');
                    stack.RemoveAt(stack.Count - 1);
                    continue;
                }
                if (idx > 0) b.Append(',');
                top[1] = idx + 1;
                if (arr) v = ((List<object>)top[0])[idx];
                else
                {
                    jsQuote(b, ((JsObject)top[0]).keys[idx]);
                    b.Append(':');
                    v = ((JsObject)top[0]).vals[idx];
                }
                break;
            }
            if (v == null && stack.Count == 0) return b.ToString();
        }
    }

    private static void scalarJson(StringBuilder b, object v)
    {
        if (v is bool bv) b.Append(bv ? "true" : "false");
        else if (v is double d) b.Append(jsNumber(d));
        else if (v is string str) jsQuote(b, str);
        else b.Append("null");
    }

    private static bool isNumber(object v)
    {
        if (v is BigInteger) return true;
        switch (Type.GetTypeCode(v.GetType()))
        {
            case TypeCode.SByte:
            case TypeCode.Byte:
            case TypeCode.Int16:
            case TypeCode.UInt16:
            case TypeCode.Int32:
            case TypeCode.UInt32:
            case TypeCode.Int64:
            case TypeCode.UInt64:
            case TypeCode.Single:
            case TypeCode.Double:
            case TypeCode.Decimal:
                return !(v is Enum);
            default:
                return false;
        }
    }

    /// <summary>A .NET value (IDictionary, IEnumerable/array, string, number, bool, null) as a parsed JSON value; null when unsupported.</summary>
    internal static object fromJava(object v, int depth)
    {
        if (depth > MAX_DEPTH || !System.Runtime.CompilerServices.RuntimeHelpers.TryEnsureSufficientExecutionStack()) return null;
        if (v == null || v == NULL) return NULL;
        if (v is string || v is bool || v is JsObject) return v;
        if (isNumber(v))
        {
            double d = v is BigInteger bi ? (double)bi : Convert.ToDouble(v, CultureInfo.InvariantCulture);
            return double.IsNaN(d) || double.IsInfinity(d) ? NULL : (object)d;
        }
        if (v is StringBuilder || v is char || v is Enum) return v.ToString();
        if (v is IDictionary map)
        {
            ObjBuilder o = new ObjBuilder();
            foreach (DictionaryEntry e in map)
            {
                object x = fromJava(e.Value, depth + 1);
                if (x == null) return null;
                o.set(e.Key == null ? "null" : Convert.ToString(e.Key, CultureInfo.InvariantCulture), x);
            }
            return o.done();
        }
        if (v is IEnumerable seq)
        {
            List<object> out_ = new List<object>();
            foreach (object e in seq)
            {
                object x = fromJava(e, depth + 1);
                if (x == null) return null;
                out_.Add(x);
            }
            return out_;
        }
        return null;
    }
}
