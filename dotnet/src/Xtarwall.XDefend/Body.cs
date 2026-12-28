#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend;

/// <summary>
/// The shared body policy (python/xdefend/adapters.py and go/body.go, held by conformance/http-cases.json): every reading
/// ("view") an app may take of a body, each checked whole and on its own, never joined to another view and cut.
/// </summary>
internal static class Body
{
    internal const int MAX_PARTS = 1000, SNIFF_BYTES = 4096, PART_HEADER_MAX = 16384, MAX_CHARSETS = 4;
    internal const string TOO_MANY_CHARSETS = "x-xdefend-too-many-charsets";
    internal const string WS = @"[ \t\n\r\f\x0B]";
    /// <summary>Java's ASCII \b after a word character, for a yes/no find only (never inside a case-insensitive scope)</summary>
    private const string WB = @"(?:[^0-9A-Za-z_]|\z)";

    internal static Regex re(string src) => new Regex(src, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, Regex.InfiniteMatchTimeout);

    internal static readonly Regex JSON_CT = re(@"^(?i:application/(?:[!#$&^_.+0-9a-z-]*\+)?json)" + WB);
    internal static readonly Regex FORM_CT = re(@"^(?i:application/x-www-form-urlencoded)" + WB);
    internal static readonly Regex MULTIPART_CT = re(@"(?i)^multipart/");
    internal static readonly Regex BINARY_CT = re(@"^(?:(?i:(?:image|audio|video|font|model)/)|(?i:application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm))" + WB + ")");
    internal static readonly Regex TEXT_CT = re(@"^(?:(?i:text/)|(?i:application/(?:[!#$&^_.+0-9a-z-]*\+)?(?:json|xml))" + WB + @"|(?i:application/x-www-form-urlencoded)" + WB + ")");
    internal static readonly Regex CHARSET = re(@"(?i);" + WS + "*charset" + WS + "*=" + WS + @"*""?([^""; \t\n\r\f\x0B]*)");
    internal static readonly Regex BOUNDARY = re(@"(?i);" + WS + "*boundary" + WS + "*=" + WS + @"*(?:""([^""]{1,200})""|([^""; \t\n\r\f\x0B]{1,200}))");
    internal static readonly Regex HIGH_ESCAPE = re(@"%[89a-fA-F][0-9a-fA-F]");
    internal static readonly Regex CTL = re(@"[\x00-\x08\x0b\x0e-\x1f\x7f]");

    /// <summary>views in order, without empty or repeated ones</summary>
    internal sealed class ViewSet
    {
        internal readonly List<object> list = new List<object>();
        internal readonly HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);

        internal void add(object v)
        {
            string key;
            if (v is string s)
            {
                if (s.Length == 0) return;
                key = "s" + s;
            }
            else if (v is Js.JsObject || v is List<object>) key = "j" + Js.jsonStringify(v);
            else return;
            if (seen.Add(key)) list.Add(v);
        }
    }

    // ---- small Java helpers ------------------------------------------------------------------------------------------

    /// <summary>Java's String.codePointAt: a lone surrogate is returned as itself</summary>
    internal static int codePointAt(string s, int i)
    {
        char c = s[i];
        if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) return char.ConvertToUtf32(c, s[i + 1]);
        return c;
    }

    /// <summary>Java's Character.charCount</summary>
    internal static int charCount(int r) => r >= 0x10000 ? 2 : 1;

    /// <summary>Java's StringBuilder.appendCodePoint for a valid code point (a surrogate value is appended as one char)</summary>
    internal static void appendCodePoint(StringBuilder b, int cp)
    {
        if (cp < 0x10000) b.Append((char)cp);
        else
        {
            cp -= 0x10000;
            b.Append((char)(0xD800 + (cp >> 10))).Append((char)(0xDC00 + (cp & 0x3FF)));
        }
    }

    /// <summary>Java's Arrays.copyOf for bytes</summary>
    internal static byte[] copyOf(byte[] a, int len)
    {
        byte[] r = new byte[len];
        Array.Copy(a, 0, r, 0, Math.Min(a.Length, len));
        return r;
    }

    /// <summary>Java's Arrays.copyOfRange for bytes</summary>
    internal static byte[] copyOfRange(byte[] a, int from, int to)
    {
        byte[] r = new byte[to - from];
        Array.Copy(a, from, r, 0, Math.Min(a.Length - from, to - from));
        return r;
    }

    private static bool isLetter(int r)
    {
        switch (CharUnicodeInfo.GetUnicodeCategory(r))
        {
            case UnicodeCategory.UppercaseLetter: case UnicodeCategory.LowercaseLetter: case UnicodeCategory.TitlecaseLetter:
            case UnicodeCategory.ModifierLetter: case UnicodeCategory.OtherLetter:
                return true;
            default:
                return false;
        }
    }

    private static bool isDigit(int r) => CharUnicodeInfo.GetUnicodeCategory(r) == UnicodeCategory.DecimalDigitNumber;

    // ---- kinds and plans ---------------------------------------------------------------------------------------------

    internal static string bodyKind(string contentType)
    {
        string ct = Js.trimSet(contentType == null ? "" : contentType, " \t\n\r\u000b\f");
        if (BINARY_CT.IsMatch(ct)) return "binary";
        if (JSON_CT.IsMatch(ct)) return "json";
        if (FORM_CT.IsMatch(ct)) return "form";
        if (MULTIPART_CT.IsMatch(ct)) return "multipart";
        return "any";
    }

    /// <summary>{kind, encoding to inflate ("" none), unread ("encoding" when it cannot be undone, else "")}</summary>
    internal static string[] bodyPlan(string contentType, string contentEncoding)
    {
        string kind = bodyKind(contentType);
        string e = Js.lower(Js.trimSet(contentEncoding == null ? "" : contentEncoding, " \t\n\r\u000b\f"));
        if (e.Length == 0 || e == "identity") return new string[] { kind, "", "" };
        if ((e == "gzip" || e == "x-gzip" || e == "deflate") && kind != "multipart") return new string[] { kind, e, "" };
        return new string[] { kind, "", "encoding" };
    }

    // ---- inflate -----------------------------------------------------------------------------------------------------

    private static readonly uint[] CRC_TABLE = makeCrcTable();

    private static uint[] makeCrcTable()
    {
        uint[] t = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            uint c = n;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[n] = c;
        }
        return t;
    }

    /// <summary>java.util.zip.CRC32.update</summary>
    private static uint crc32(uint crc, byte[] b, int off, int len)
    {
        crc = ~crc;
        for (int i = off; i < off + len; i++) crc = CRC_TABLE[(crc ^ b[i]) & 0xFF] ^ (crc >> 8);
        return ~crc;
    }

    /// <summary>
    /// The compressed bytes handed to the decompressor ONE byte per read, so that what it consumed is known exactly
    /// (Java's Inflater.getRemaining) and a read past the end (eofHit) tells a cut stream from a finished one.
    /// </summary>
    private sealed class ByteFeed : Stream
    {
        private readonly byte[] src;
        private readonly int start;
        private int pos;
        internal bool eofHit;

        internal ByteFeed(byte[] src, int start)
        {
            this.src = src;
            this.start = start;
            pos = start;
        }

        internal int consumed => pos - start;

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0) return 0;
            if (pos >= src.Length)
            {
                eofHit = true;
                return 0;
            }
            buffer[offset] = src[pos++];
            return 1;
        }

        public override int Read(Span<byte> buffer)
        {
            if (buffer.Length == 0) return 0;
            if (pos >= src.Length)
            {
                eofHit = true;
                return 0;
            }
            buffer[0] = src[pos++];
            return 1;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>{out bytes, whole, ok} of a gzip / deflate body: at most max bytes; one gzip member, no trailing bytes.</summary>
    internal static object[] inflate(byte[] raw, string enc, int max, bool complete)
    {
        object[] cut = new object[] { new byte[0], false, !complete };
        int pos = 0;
        bool gzip = enc != "deflate";
        if (gzip)
        {
            if (raw.Length < 10) return cut;
            if (raw[0] != 0x1f || raw[1] != 0x8b || raw[2] != 8) return new object[] { null, false, false };
            int flg = raw[3];
            pos = 10;
            if ((flg & 4) != 0)
            {
                if (pos + 2 > raw.Length) return cut;
                int xlen = raw[pos] | raw[pos + 1] << 8;
                pos += 2 + xlen;
                if (pos > raw.Length) return cut;
            }
            foreach (int bit in new int[] { 8, 16 })
            {
                if ((flg & bit) != 0)
                {
                    while (pos < raw.Length && raw[pos] != 0) pos++;
                    if (pos >= raw.Length) return cut;
                    pos++;
                }
            }
            if ((flg & 2) != 0)
            {
                pos += 2;
                if (pos > raw.Length) return cut;
            }
        }
        else if (raw.Length < 2) return cut;
        // gzip: the raw deflate data after the header Java parsed by hand (never GZipStream: it reads a second member);
        // deflate: the zlib format (header, Adler-32), as Java's Inflater(false)
        ByteFeed feed = new ByteFeed(raw, pos);
        MemoryStream outs = new MemoryStream();
        byte[] buf = new byte[16 << 10];
        uint crc = 0;
        long written = 0;
        bool finished = false;
        try
        {
            using (Stream inf = gzip
                       ? (Stream)new DeflateStream(feed, CompressionMode.Decompress, true)
                       : new ZLibStream(feed, CompressionMode.Decompress, true))
            {
                while (outs.Length <= max)
                {
                    int n = inf.Read(buf, 0, buf.Length);
                    if (n == 0)
                    {
                        finished = !feed.eofHit; // it stopped without asking for more input: the stream ended
                        break;
                    }
                    outs.Write(buf, 0, n);
                    crc = crc32(crc, buf, 0, n);
                    written += n;
                }
            }
        }
        catch (Exception e) when (e is InvalidDataException || e is IOException)
        {
            // corrupt data, a bad checksum or a preset dictionary (Java: DataFormatException / needsDictionary)
            if (!feed.eofHit) return new object[] { null, false, false };
            finished = false; // a cut stream, where .NET's strict validation throws
        }
        byte[] o = outs.ToArray();
        if (o.Length > max) return new object[] { copyOf(o, max), false, true };
        if (!finished) return complete ? new object[] { null, false, false } : new object[] { o, false, true };
        int rest = pos + feed.consumed;
        if (gzip)
        {
            if (raw.Length - rest < 8) return complete ? new object[] { null, false, false } : new object[] { o, false, true };
            long c = (long)raw[rest] | (long)raw[rest + 1] << 8 | (long)raw[rest + 2] << 16 | (long)raw[rest + 3] << 24;
            long size = (long)raw[rest + 4] | (long)raw[rest + 5] << 8 | (long)raw[rest + 6] << 16 | (long)raw[rest + 7] << 24;
            if (c != crc || size != (written & 0xFFFFFFFFL)) return new object[] { null, false, false };
            rest += 8;
        }
        if (!complete) return new object[] { o, false, true };
        if (rest < raw.Length) return new object[] { null, false, false };
        return new object[] { o, true, true };
    }

    // ---- forms -------------------------------------------------------------------------------------------------------

    /// <summary>text that is strictly k=v(&amp;k=v)* (prose is never a form); whitespace as Python's \s</summary>
    internal static bool formish(string t)
    {
        if (t.Length == 0) return false;
        foreach (string p in Js.split(t, "&"))
        {
            if (p.IndexOf('=') <= 0) return false;
            for (int i = 0; i < p.Length; i++) if (Js.isPySpace(p[i])) return false;
        }
        return true;
    }

    /// <summary>express.urlencoded() (Node querystring): a flat object, a repeated key an array, '+' a space</summary>
    internal static Js.JsObject parseForm(string text)
    {
        Js.ObjBuilder o = new Js.ObjBuilder();
        foreach (string piece in Js.split(text, "&"))
        {
            if (piece.Length == 0) continue;
            int i = piece.IndexOf('=');
            string k = i >= 0 ? piece.Substring(0, i) : piece, v = i >= 0 ? piece.Substring(i + 1) : "";
            o.add(Rules.decParam(k), Rules.decParam(v));
        }
        return o.done();
    }

    /// <summary>a parsed form, then (when a key repeats) the first and the last value of every key</summary>
    internal static List<object> formViews(Js.JsObject d)
    {
        List<object> outv = new List<object>();
        outv.Add(d);
        bool repeated = false;
        foreach (object v in d.vals) if (v is List<object>) repeated = true;
        if (repeated)
        {
            Js.ObjBuilder first = new Js.ObjBuilder(), last = new Js.ObjBuilder();
            for (int i = 0; i < d.keys.Count; i++)
            {
                object v = d.vals[i];
                if (v is List<object> arr && arr.Count > 0)
                {
                    first.set(d.keys[i], arr[0]);
                    last.set(d.keys[i], arr[arr.Count - 1]);
                }
                else
                {
                    first.set(d.keys[i], v);
                    last.set(d.keys[i], v);
                }
            }
            outv.Add(first.done());
            outv.Add(last.done());
        }
        return outv;
    }

    // ---- charsets ----------------------------------------------------------------------------------------------------

    internal static readonly Dictionary<string, string> PY_CODECS = makePyCodecs();

    private static Dictionary<string, string> makePyCodecs()
    {
        string[] kv = {"1252", "cp1252", "646", "ascii", "8859", "iso8859-1", "ansi_x3.4_1968", "ascii", "ansi_x3.4_1986", "ascii",
            "ansi_x3_4_1968", "ascii", "ascii", "ascii", "cp1252", "cp1252", "cp367", "ascii", "cp65001", "utf-8", "cp819", "iso8859-1",
            "csascii", "ascii", "csisolatin1", "iso8859-1", "ibm367", "ascii", "ibm819", "iso8859-1", "iso646_us", "ascii",
            "iso8859", "iso8859-1", "iso8859_1", "iso8859-1", "iso_646.irv_1991", "ascii", "iso_8859_1", "iso8859-1",
            "iso_8859_1_1987", "iso8859-1", "iso_ir_100", "iso8859-1", "iso_ir_6", "ascii", "l1", "iso8859-1", "latin", "iso8859-1",
            "latin1", "iso8859-1", "latin_1", "iso8859-1", "u16", "utf-16", "u32", "utf-32", "u8", "utf-8",
            "unicodebigunmarked", "utf-16-be", "unicodelittleunmarked", "utf-16-le", "us", "ascii", "us_ascii", "ascii",
            "utf", "utf-8", "utf16", "utf-16", "utf32", "utf-32", "utf8", "utf-8", "utf8_ucs2", "utf-8", "utf8_ucs4", "utf-8",
            "utf_16", "utf-16", "utf_16_be", "utf-16-be", "utf_16_le", "utf-16-le", "utf_16be", "utf-16-be", "utf_16le", "utf-16-le",
            "utf_32", "utf-32", "utf_32_be", "utf-32-be", "utf_32_le", "utf-32-le", "utf_32be", "utf-32-be", "utf_32le", "utf-32-le",
            "utf_8", "utf-8", "utf_8_sig", "utf-8-sig", "windows_1252", "cp1252"};
        Dictionary<string, string> m = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < kv.Length; i += 2) m[kv[i]] = kv[i + 1];
        return m;
    }

    /// <summary>Python's codecs.lookup(label).name for the codecs this port decodes, "" otherwise</summary>
    internal static string codecName(string label)
    {
        StringBuilder b = new StringBuilder();
        bool punct = false;
        string l = Js.lower(label);
        for (int i = 0; i < l.Length;)
        {
            int r = codePointAt(l, i);
            i += charCount(r);
            if (isLetter(r) || isDigit(r) || r == '.')
            {
                if (punct && b.Length > 0) b.Append('_');
                if (r < 0x80) b.Append((char)r);
                punct = false;
            }
            else punct = true;
        }
        string n = b.ToString();
        if (PY_CODECS.TryGetValue(n, out string c)) return c;
        return PY_CODECS.TryGetValue(n.Replace('.', '_'), out c) ? c : "";
    }

    internal static bool utf8Family(string name) => name == "utf-8" || name == "utf-8-sig" || name == "ascii";

    /// <summary>every charset parameter, in order, one per codec; [TOO_MANY_CHARSETS] past MAX_CHARSETS</summary>
    internal static List<string> declaredCharsets(string contentType)
    {
        List<string> outv = new List<string>();
        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
        for (Match m = CHARSET.Match(contentType == null ? "" : contentType); m.Success; m = m.NextMatch())
        {
            string e = Js.lower(Js.pyTrim(m.Groups[1].Value));
            string k = codecName(e);
            if (k.Length == 0) k = e;
            if (seen.Add(k)) outv.Add(e);
        }
        if (outv.Count > MAX_CHARSETS)
        {
            outv.Clear();
            outv.Add(TOO_MANY_CHARSETS);
        }
        return outv;
    }

    private static bool startsWith(byte[] b, params int[] p)
    {
        if (b.Length < p.Length) return false;
        for (int i = 0; i < p.Length; i++) if (b[i] != p[i]) return false;
        return true;
    }

    /// <summary>Python's json.detect_encoding</summary>
    internal static string detectEncoding(byte[] b)
    {
        if (startsWith(b, 0, 0, 0xfe, 0xff) || startsWith(b, 0xff, 0xfe, 0, 0)) return "utf-32";
        if (startsWith(b, 0xfe, 0xff) || startsWith(b, 0xff, 0xfe)) return "utf-16";
        if (startsWith(b, 0xef, 0xbb, 0xbf)) return "utf-8-sig";
        if (b.Length >= 4)
        {
            if (b[0] == 0) return b[1] != 0 ? "utf-16-be" : "utf-32-be";
            if (b[1] == 0) return b[2] != 0 || b[3] != 0 ? "utf-16-le" : "utf-32-le";
        }
        else if (b.Length == 2)
        {
            if (b[0] == 0) return "utf-16-be";
            if (b[1] == 0) return "utf-16-le";
        }
        return "utf-8";
    }

    internal static readonly int[] CP1252_HIGH = {0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
        0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
        0x0153, 0, 0x017E, 0x0178};

    internal const int STRICT_PASS = 0, STRICT = 1, REPLACE = 2;

    /// <summary>data decoded with the codec name (not the utf-8 family); null on an error in a strict mode</summary>
    internal static string decodeAs(string name, byte[] data, int mode, bool fin)
    {
        StringBuilder b = new StringBuilder();
        switch (name)
        {
            case "iso8859-1":
                foreach (byte c in data) b.Append((char)c);
                return b.ToString();
            case "cp1252":
                foreach (byte x in data)
                {
                    int c = x, r = c;
                    if (c >= 0x80 && c < 0xa0)
                    {
                        r = CP1252_HIGH[c - 0x80];
                        if (r == 0)
                        {
                            if (mode != REPLACE) return null;
                            r = 0xFFFD;
                        }
                    }
                    b.Append((char)r);
                }
                return b.ToString();
            case "utf-16":
            case "utf-16-le":
            case "utf-16-be":
            {
                bool be = name == "utf-16-be";
                int off = 0;
                if (name == "utf-16" && data.Length >= 2)
                {
                    if (data[0] == 0xff && data[1] == 0xfe) off = 2;
                    else if (data[0] == 0xfe && data[1] == 0xff) { off = 2; be = true; }
                    else if (!fin) return null;
                }
                int len = data.Length - off, n = len / 2;
                if (len % 2 != 0 && fin && mode != REPLACE) return null;
                char[] u = new char[n];
                for (int i = 0; i < n; i++)
                {
                    int a = data[off + 2 * i], c = data[off + 2 * i + 1];
                    u[i] = (char)(be ? (a << 8 | c) : (c << 8 | a));
                }
                if (!fin && n > 0 && u[n - 1] >= 0xd800 && u[n - 1] < 0xdc00) n--;
                for (int i = 0; i < n; i++)
                {
                    char c = u[i];
                    if (char.IsHighSurrogate(c) && i + 1 < n && char.IsLowSurrogate(u[i + 1]))
                    {
                        b.Append(c).Append(u[++i]);
                    }
                    else if (char.IsSurrogate(c))
                    {
                        if (mode == STRICT) return null;
                        b.Append('�');
                    }
                    else b.Append(c);
                }
                return b.ToString();
            }
            case "utf-32":
            case "utf-32-le":
            case "utf-32-be":
            {
                bool be = name == "utf-32-be";
                int off = 0;
                if (name == "utf-32" && data.Length >= 4)
                {
                    if (startsWith(data, 0xff, 0xfe, 0, 0)) off = 4;
                    else if (startsWith(data, 0, 0, 0xfe, 0xff)) { off = 4; be = true; }
                    else if (!fin) return null;
                }
                if ((data.Length - off) % 4 != 0 && fin && mode != REPLACE) return null;
                for (int i = off; i + 4 <= data.Length; i += 4)
                {
                    long cp = be ? ((long)data[i] << 24 | (long)data[i + 1] << 16 | (long)data[i + 2] << 8 | (long)data[i + 3])
                            : ((long)data[i + 3] << 24 | (long)data[i + 2] << 16 | (long)data[i + 1] << 8 | (long)data[i]);
                    bool surrogate = cp >= 0xd800 && cp < 0xe000;
                    if (cp > 0x10ffff || (surrogate && mode == STRICT))
                    {
                        if (mode != REPLACE) return null;
                        cp = 0xFFFD;
                    }
                    if (cp >= 0xd800 && cp < 0xe000) cp = 0xFFFD; // a passed surrogate, as the Go port writes it
                    appendCodePoint(b, (int)cp);
                }
                return b.ToString();
            }
            default:
                return null;
        }
    }

    /// <summary>data read with the charset label as the app would; null when the label is unknown or the bytes do not decode</summary>
    internal static string decodeText(string label, byte[] data, bool complete)
    {
        string name = codecName(label);
        if (name.Length == 0) return null;
        if (utf8Family(name)) return Js.utf8Text(data);
        return complete ? decodeAs(name, data, STRICT_PASS, true) : decodeAs(name, data, REPLACE, false);
    }

    /// <summary>the text every label reads from data; null when two read differently or one cannot (multipart fields)</summary>
    internal static string oneText(byte[] data, List<string> labels, bool complete)
    {
        bool all8 = true;
        foreach (string l in labels)
        {
            string n = codecName(l);
            if (n != "utf-8" && n != "utf-8-sig") all8 = false;
        }
        if (all8) return Js.utf8Text(data);
        string first = null;
        for (int i = 0; i < labels.Count; i++)
        {
            string t = decodeText(labels[i], data, complete);
            if (t == null || (i > 0 && t != first)) return null;
            first = t;
        }
        return first;
    }

    /// <summary>every text an app may read from these bytes; null = uninspectable</summary>
    internal static List<string> textViews(string kind, byte[] data, bool complete, string contentType)
    {
        ViewSet vs = new ViewSet();
        string u = Js.utf8Text(data);
        vs.add(u);
        if (u.IndexOf('\0') >= 0) vs.add(u.Replace("\0", "", StringComparison.Ordinal));
        if (kind != "form")
        {
            string det = detectEncoding(data);
            if (!utf8Family(det))
            {
                string t = decodeText(det, data, complete);
                if (t == null) return null;
                vs.add(t);
            }
        }
        foreach (string e in declaredCharsets(contentType))
        {
            if (utf8Family(codecName(e))) continue;
            string t = decodeText(e, data, complete);
            if (t == null || (kind == "form" && HIGH_ESCAPE.IsMatch(t))) return null;
            vs.add(t);
        }
        List<string> outv = new List<string>();
        foreach (object v in vs.list) outv.Add((string)v);
        return outv;
    }

    /// <summary>every raw text, then (when whole) each text parsed as JSON (or its first value) and as a form; null = uninspectable</summary>
    internal static List<object> bodyViewsOf(string kind, byte[] data, bool complete, string contentType)
    {
        List<string> texts = textViews(kind, data, complete, contentType);
        if (texts == null) return null;
        ViewSet vs = new ViewSet();
        foreach (string t in texts) vs.add(t);
        if (complete)
        {
            foreach (string t in texts)
            {
                object doc = null;
                bool err = false;
                try
                {
                    doc = Js.jsonParse(t);
                }
                catch (Js.NotJson)
                {
                    err = true;
                }
                if (doc is Js.JsObject || doc is List<object>) vs.add(doc);
                else if (err || object.ReferenceEquals(doc, Js.NULL)) vs.add(firstValue(t));
                if (kind == "form" || formish(t)) foreach (object v in formViews(parseForm(t))) vs.add(v);
            }
        }
        return vs.list;
    }

    /// <summary>the first JSON object or array in t when bytes follow it, as Go's json.Decoder reads it; null else</summary>
    internal static object firstValue(string t)
    {
        string s = Js.trimLeft(t, " \t\r\n");
        if (s.Length == 0 || (s[0] != '{' && s[0] != '[')) return null;
        object v = Js.jsonFirst(s);
        return v is Js.JsObject || v is List<object> ? v : null;
    }

    /// <summary>Go's utf8.Valid: strict UTF-8 (no surrogates, no overlongs, nothing cut)</summary>
    internal static bool sniffValidUtf8(byte[] data)
    {
        for (int k = 0; k < data.Length;)
        {
            int c = data[k];
            if (c < 0x80) { k++; continue; }
            int need, lo = 0x80, hi = 0xBF;
            if (c >= 0xC2 && c <= 0xDF) need = 1;
            else if (c >= 0xE0 && c <= 0xEF) { need = 2; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
            else if (c >= 0xF0 && c <= 0xF4) { need = 3; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
            else return false;
            for (int j = 1; j <= need; j++)
            {
                if (k + j >= data.Length) return false;
                int d = data[k + j];
                if (d < (j == 1 ? lo : 0x80) || d > (j == 1 ? hi : 0xBF)) return false;
            }
            k += need + 1;
        }
        return true;
    }

    private static bool ctlByte(int c) => c <= 0x08 || c == 0x0b || (c >= 0x0e && c <= 0x1f) || c == 0x7f;

    /// <summary>"json", "text" or "" (binary) for the bytes of a declared-binary body or a file part</summary>
    internal static string sniff(byte[] data)
    {
        string det = detectEncoding(data);
        if (!utf8Family(det))
        {
            string t = decodeAs(det, data, STRICT, false);
            if (t != null)
            {
                string s = Js.trimLeft(t, "﻿ \t\r\n");
                if (s.Length == 0 || s[0] == '{' || s[0] == '[' || s[0] == '"') return "json";
                if (!CTL.IsMatch(t)) return "text";
            }
        }
        int off = startsWith(data, 0xef, 0xbb, 0xbf) ? 3 : 0, i = off;
        while (i < data.Length && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n')) i++;
        if (i == data.Length) return "text";
        if (data[i] == '{' || data[i] == '[' || data[i] == '"') return "json";
        // strict UTF-8, an incomplete sequence at the end allowed (an incremental decoder's buffer)
        for (int k = off; k < data.Length;)
        {
            int c = data[k];
            if (c < 0x80) { k++; continue; }
            int need, lo = 0x80, hi = 0xBF;
            if (c >= 0xC2 && c <= 0xDF) need = 1;
            else if (c >= 0xE0 && c <= 0xEF) { need = 2; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
            else if (c >= 0xF0 && c <= 0xF4) { need = 3; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
            else return "";
            bool cut = false;
            for (int j = 1; j <= need; j++)
            {
                if (k + j >= data.Length) { cut = true; break; }
                int d = data[k + j];
                if (d < (j == 1 ? lo : 0x80) || d > (j == 1 ? hi : 0xBF)) return "";
            }
            if (cut) break;
            k += need + 1;
        }
        for (int k = off; k < data.Length; k++) if (ctlByte(data[k])) return "";
        return "text";
    }

    internal sealed class Info
    {
        internal readonly List<object> views;
        internal readonly bool ok;
        internal readonly string unread;
        /// <summary>real binary bytes (the sniff found no text): never inspected (a slammed body-reading rule refuses them)</summary>
        internal readonly bool opaque;

        internal Info(List<object> v, bool ok, string unread) : this(v, ok, unread, false) { }

        internal Info(List<object> v, bool ok, string unread, bool opaque)
        {
            views = v;
            this.ok = ok;
            this.unread = unread;
            this.opaque = opaque;
        }
    }

    /// <summary>the views (ok false = uninspectable) and the unread mark for the first bytes (at most max + 1) of a non-multipart body</summary>
    internal static Info bodyInfo(string kind, string enc, byte[] data, bool complete, string contentType, int max)
    {
        if (enc.Length != 0)
        {
            object[] r = inflate(data, enc, max, complete);
            if (!(bool)r[2]) return new Info(null, true, "encoding");
            data = (byte[])r[0];
            complete = (bool)r[1];
        }
        complete = complete && data.Length <= max;
        if (data.Length > max) data = copyOf(data, max);
        string unread = complete ? "" : "too-large";
        if (data.Length == 0) return new Info(null, true, unread);
        if (kind == "binary")
        {
            if (sniff(data).Length == 0) return new Info(null, true, "", true); // real binary bytes: never inspected nor size-limited
            kind = "any";
        }
        if (kind == "multipart") kind = "any";
        List<object> views = bodyViewsOf(kind, data, complete, contentType);
        return new Info(views, views != null, unread);
    }

    /// <summary>Python's binascii.a2b_qp (quopri.decodestring): lenient, a bad '=' is kept</summary>
    internal static byte[] qpDecode(byte[] @in)
    {
        MemoryStream outs = new MemoryStream(@in.Length);
        int i = 0;
        while (i < @in.Length)
        {
            byte c = @in[i];
            if (c != '=') { outs.WriteByte(c); i++; continue; }
            i++;
            if (i >= @in.Length) break;
            if (@in[i] == '\n' || @in[i] == '\r')
            {
                if (@in[i] != '\n') while (i < @in.Length && @in[i] != '\n') i++;
                if (i < @in.Length) i++;
            }
            else if (@in[i] == '=')
            {
                outs.WriteByte((byte)'=');
                i++;
            }
            else if (i + 1 < @in.Length && Js.isHex(@in[i]) && Js.isHex(@in[i + 1]))
            {
                outs.WriteByte((byte)(Js.hexVal(@in[i]) << 4 | Js.hexVal(@in[i + 1])));
                i += 2;
            }
            else outs.WriteByte((byte)'=');
        }
        return outs.ToArray();
    }
}
