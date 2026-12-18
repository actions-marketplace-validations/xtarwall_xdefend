#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend;

/// <summary>
/// multipart/*: one strict streaming scanner, the same as go/multipart.go and python/xdefend/adapters.py MultipartScan.
/// Anything the frameworks read differently makes the body uninspectable. The app still gets the original bytes.
/// </summary>
internal static class Multipart
{
    internal static readonly Regex CD_HEAD = Body.re(@"(?i)^[ \t]*form-data[ \t]*");
    internal static readonly Regex CD_PARAM = Body.re(@"^;[ \t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*=[ \t]*(?:""([^""\\]*)""|([!#$%&'*+.^_`|~0-9A-Za-z-]+))[ \t]*");
    internal static readonly Regex RFC2231 = Body.re(@"^(?i:utf-8|us-ascii)'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_`|~-]|%[0-9A-Fa-f]{2})*\z");

    private static readonly byte[] CRLF = { (byte)'\r', (byte)'\n' };
    private static readonly byte[] CRLFCRLF = { (byte)'\r', (byte)'\n', (byte)'\r', (byte)'\n' };

    /// <summary>Java's Map.get: null when absent</summary>
    private static string get(Dictionary<string, string> m, string k) => m != null && m.TryGetValue(k, out string v) ? v : null;

    /// <summary>Java's Map.getOrDefault</summary>
    private static string getOrDefault(Dictionary<string, string> m, string k, string d) => m.TryGetValue(k, out string v) ? v : d;

    /// <summary>Java's Integer.parseInt(s, 16) for the two hex digits of a %XX (throws on anything else)</summary>
    private static int hex2(string s) => int.Parse(s, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

    /// <summary>the parameters of a part's Content-Disposition (lower-case names), or null when not plain form-data</summary>
    internal static Dictionary<string, string> dispositionParams(string v)
    {
        Match m = CD_HEAD.Match(v);
        if (!m.Success) return null;
        int pos = m.Index + m.Length;
        Dictionary<string, string> @params = new Dictionary<string, string>(StringComparer.Ordinal);
        while (pos < v.Length)
        {
            Match p = CD_PARAM.Match(v, pos, v.Length - pos); // the slice is the whole input: ^ anchors at pos
            if (!p.Success) return null;
            string k = p.Groups[1].Value.ToLowerInvariant();
            if (@params.ContainsKey(k)) return null;
            @params[k] = p.Groups[2].Success ? p.Groups[2].Value : p.Groups[3].Value;
            pos = p.Index + p.Length; // Index is absolute
        }
        return @params;
    }

    /// <summary>{name, "file" or "field"}, or null when it is not plain form-data every framework reads the same way</summary>
    internal static string[] disposition(string v)
    {
        Dictionary<string, string> @params = dispositionParams(v);
        if (@params == null || !@params.ContainsKey("name")) return null;
        string fs = get(@params, "filename*");
        if (fs != null && !rfc2231Clean(fs)) return null;
        int n = 0;
        bool isFile = true;
        foreach (string k in new string[] { "filename", "filename*" })
        {
            string f = get(@params, k);
            if (f != null)
            {
                n++;
                isFile = isFile && fileName(f);
            }
        }
        return new string[] { get(@params, "name"), n > 0 && isFile ? "file" : "field" };
    }

    /// <summary>the file name a file part was submitted with: filename, else filename* decoded (never null for a file)</summary>
    internal static string submittedName(Dictionary<string, string> @params)
    {
        string f = @params == null ? null : get(@params, "filename");
        if (f != null) return f;
        string fs = @params == null ? null : get(@params, "filename*");
        if (fs == null) return "";
        string[] parts = fs.Split('\'', 3);
        if (parts.Length < 3) return fs;
        MemoryStream raw = new MemoryStream();
        string val = parts[2];
        for (int k = 0; k < val.Length;)
        {
            if (val[k] == '%' && k + 3 <= val.Length)
            {
                raw.WriteByte((byte)hex2(val.Substring(k + 1, 2)));
                k += 3;
            }
            else raw.WriteByte((byte)val[k++]);
        }
        byte[] bytes = raw.ToArray();
        if (string.Equals(parts[0], "us-ascii", StringComparison.OrdinalIgnoreCase))
        {
            // Java's US_ASCII decoder: a byte >= 0x80 reads as U+FFFD (.NET's Encoding.ASCII would give '?')
            StringBuilder b = new StringBuilder(bytes.Length);
            foreach (byte c in bytes) b.Append(c < 0x80 ? (char)c : '�');
            return b.ToString();
        }
        return Encoding.UTF8.GetString(bytes);
    }

    /// <summary>the filename* shape matches AND its %XX bytes decode strictly in the declared charset</summary>
    internal static bool rfc2231Clean(string v)
    {
        if (!RFC2231.IsMatch(v)) return false;
        string[] parts = v.Split('\'', 3);
        string val = parts[2];
        MemoryStream raw = new MemoryStream();
        for (int k = 0; k < val.Length;)
        {
            if (val[k] == '%')
            {
                raw.WriteByte((byte)hex2(val.Substring(k + 1, 2)));
                k += 3;
            }
            else raw.WriteByte((byte)val[k++]);
        }
        byte[] b = raw.ToArray();
        if (string.Equals(parts[0], "us-ascii", StringComparison.OrdinalIgnoreCase))
        {
            foreach (byte c in b) if (c >= 0x80) return false;
            return true;
        }
        return Body.sniffValidUtf8(b);
    }

    internal static readonly Regex ENTITY = Body.re(@"&(?:#[xX][0-9a-fA-F]+|#[0-9]+|[A-Za-z][A-Za-z0-9]*);?");
    internal static readonly Dictionary<string, string> NAMED = makeNamed();

    private static Dictionary<string, string> makeNamed()
    {
        string[] kv = {"sol", "/", "bsol", "\\", "period", ".", "amp", "&", "lt", "<", "gt", ">", "quot", "\"", "apos", "'",
            "nbsp", " ", "NonBreakingSpace", " ", "Tab", "\t", "NewLine", "\n", "num", "#", "semi", ";", "colon", ":"};
        Dictionary<string, string> m = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < kv.Length; i += 2) m[kv[i]] = kv[i + 1];
        return m;
    }

    /// <summary>Java's Long.parseLong(s, radix) for digit-only s: false where Java throws (empty or past Long.MAX_VALUE)</summary>
    private static bool parseLong(string s, int radix, out long v)
    {
        v = 0;
        if (s.Length == 0) return false;
        foreach (char ch in s)
        {
            int d = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'z' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'Z' ? ch - 'A' + 10 : 99;
            if (d >= radix) return false;
            if (v > (long.MaxValue - d) / radix) return false;
            v = v * radix + d;
        }
        return true;
    }

    /// <summary>html.unescape for the entities that can change the outcome; any other entity is dropped (the safe side: a field)</summary>
    internal static string unescape(string v, bool dropUnknown)
    {
        if (v.IndexOf('&') < 0) return v;
        StringBuilder b = new StringBuilder();
        int last = 0;
        for (Match m = ENTITY.Match(v); m.Success; m = m.NextMatch())
        {
            b.Append(v, last, m.Index - last);
            last = m.Index + m.Length;
            string e = m.Value;
            string body = e.EndsWith(';') ? e.Substring(1, e.Length - 2) : e.Substring(1);
            string rep = null;
            if (body.Length > 0 && body[0] == '#')
            {
                long cp;
                bool parsed = body.Length > 1 && (body[1] == 'x' || body[1] == 'X')
                        ? parseLong(body.Substring(2), 16, out cp) : parseLong(body.Substring(1), 10, out cp);
                if (!parsed) rep = "�";
                else rep = cp == 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp < 0xE000) ? "�" : char.ConvertFromUtf32((int)cp);
            }
            else rep = get(NAMED, body);
            if (rep == null) rep = dropUnknown ? "" : e;
            b.Append(rep);
        }
        return b.Append(v.Substring(last)).ToString();
    }

    internal static bool isPrint(int r)
    {
        if (r == ' ') return true;
        switch (CharUnicodeInfo.GetUnicodeCategory(r))
        {
            case UnicodeCategory.UppercaseLetter: case UnicodeCategory.LowercaseLetter: case UnicodeCategory.TitlecaseLetter:
            case UnicodeCategory.ModifierLetter: case UnicodeCategory.OtherLetter: case UnicodeCategory.NonSpacingMark:
            case UnicodeCategory.EnclosingMark: case UnicodeCategory.SpacingCombiningMark: case UnicodeCategory.DecimalDigitNumber:
            case UnicodeCategory.LetterNumber: case UnicodeCategory.OtherNumber: case UnicodeCategory.ConnectorPunctuation:
            case UnicodeCategory.DashPunctuation: case UnicodeCategory.OpenPunctuation: case UnicodeCategory.ClosePunctuation:
            case UnicodeCategory.InitialQuotePunctuation: case UnicodeCategory.FinalQuotePunctuation: case UnicodeCategory.OtherPunctuation:
            case UnicodeCategory.MathSymbol: case UnicodeCategory.CurrencySymbol: case UnicodeCategory.ModifierSymbol: case UnicodeCategory.OtherSymbol:
                return true;
            default:
                return false;
        }
    }

    /// <summary>whether Django keeps a file name; true only when both entity readings give one (an unknown entity may be invisible)</summary>
    internal static bool fileName(string v) => fileName1(v, false) && fileName1(v, true);

    internal static bool fileName1(string v, bool dropUnknown)
    {
        int i = v.IndexOf("''", StringComparison.Ordinal);
        if (i >= 0) v = Js.lenientDecode(v.Substring(i + 2));
        v = unescape(v, dropUnknown).Replace('\\', '/');
        int j = v.LastIndexOf('/');
        if (j >= 0) v = v.Substring(j + 1);
        StringBuilder b = new StringBuilder();
        for (int k = 0; k < v.Length;)
        {
            int r = Body.codePointAt(v, k);
            k += Body.charCount(r);
            if (isPrint(r)) Body.appendCodePoint(b, r);
        }
        string s = Js.pyTrim(b.ToString());
        return s.Length != 0 && s != "." && s != "..";
    }

    // ---- the scanner -------------------------------------------------------------------------------------------------

    internal sealed class Part
    {
        internal string name, cte, ct;
        internal bool file, over;
        internal readonly MemoryStream raw = new MemoryStream();
    }

    internal sealed class Result
    {
        internal readonly List<object> views;
        internal readonly bool bad, tooLarge;

        internal Result(List<object> v, bool bad, bool tooLarge)
        {
            views = v;
            this.bad = bad;
            this.tooLarge = tooLarge;
        }
    }

    internal static readonly Scan BAD = new Scan(new byte[0], 0, 0, null);

    /// <summary>a scanner for this Content-Type; null when it names no boundary (read like any body); BAD when it names two</summary>
    internal static Scan start(string contentType, int max, int limit)
    {
        List<string> found = new List<string>();
        for (Match m = Body.BOUNDARY.Match(contentType == null ? "" : contentType); m.Success; m = m.NextMatch())
            found.Add(m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value);
        if (found.Count == 0) return null;
        if (found.Count > 1) return BAD;
        string b = found[0];
        // a quoted boundary with a backslash (boundary="a\"b") reads as a\ here but as a\"b in HeaderUtilities
        // (Microsoft's MultipartReader): RFC 2046 bchars never hold one, so the two parsers can never disagree
        if (b.IndexOf('\\') >= 0) return BAD;
        byte[] d = new byte[b.Length + 2];
        d[0] = (byte)'-';
        d[1] = (byte)'-';
        int k = 2;
        for (int i = 0; i < b.Length;)
        {
            int r = Body.codePointAt(b, i);
            i += Body.charCount(r);
            d[k++] = (byte)(r > 0xff ? '?' : r);
        }
        return new Scan(Body.copyOf(d, k), max, limit, Body.declaredCharsets(contentType));
    }

    internal static int indexOf(byte[] h, int hLen, byte[] n, int from)
    {
        for (int i = from; i + n.Length <= hLen; i++)
        {
            bool match = true;
            for (int j = 0; j < n.Length; j++)
            {
                if (h[i + j] != n[j])
                {
                    match = false;
                    break;
                }
            }
            if (match) return i;
        }
        return -1;
    }

    internal sealed class Scan
    {
        internal readonly byte[] d;
        internal readonly int max, limit;
        internal readonly List<string> declared;
        internal byte[] buf = new byte[0];
        internal int blen;
        internal long seen;
        internal string state = "start";
        internal bool bad, tooLarge;
        // a part the guard could not fully inspect (opaque binary); XDefend.strictUploads turns this into body.unscanned
        internal bool unscanned;
        internal readonly List<string> fieldNames = new List<string>();
        internal readonly List<List<string>> fieldTexts = new List<List<string>>();
        internal readonly Body.ViewSet docs = new Body.ViewSet();
        internal int used, nfields, nfiles;
        internal Part part;
        /// <summary>every part as scanned, in order: what the adapter hands the app (never a second parse)</summary>
        internal readonly List<XDefend.BodyPart> slices = new List<XDefend.BodyPart>();
        internal XDefend.BodyPart cur;

        internal Scan(byte[] d, int max, int limit, List<string> declared)
        {
            this.d = d;
            this.max = max;
            this.limit = limit;
            this.declared = declared;
        }

        internal bool overLimit() => seen > limit;

        internal void feed(byte[] chunk, int n, bool fin)
        {
            seen += n;
            if (bad) return;
            if (blen + n > buf.Length) buf = Body.copyOf(buf, Math.Max(blen + n, buf.Length * 2));
            Array.Copy(chunk, 0, buf, blen, n);
            blen += n;
            run(fin);
            if (fin && !bad && state != "epilogue" && state != "after") bad = true;
        }

        private void drop(int k)
        {
            Array.Copy(buf, k, buf, 0, blen - k);
            blen -= k;
        }

        private bool prefixOfD(int k)
        {
            for (int i = 0; i < k; i++) if (buf[i] != d[i]) return false;
            return true;
        }

        internal void run(bool fin)
        {
            int n = d.Length;
            while (!bad)
            {
                switch (state)
                {
                    case "start":
                    {
                        if (blen < n + 2)
                        {
                            if (fin || !prefixOfD(Math.Min(blen, n))) bad = true;
                            return;
                        }
                        if (!prefixOfD(n)) { bad = true; return; }
                        byte a = buf[n], b = buf[n + 1];
                        drop(n + 2);
                        next(a, b);
                        break;
                    }
                    case "headers":
                    {
                        int i = indexOf(buf, blen, CRLFCRLF, 0);
                        if (i < 0)
                        {
                            if (blen > Body.PART_HEADER_MAX || fin) bad = true;
                            return;
                        }
                        if (!headers(Body.copyOf(buf, i))) { bad = true; return; }
                        drop(i + 4);
                        if (cur != null) cur.start = seen - blen; // buf[0] sits at seen - blen in the stream (and the spool)
                        state = "body";
                        break;
                    }
                    case "body":
                    {
                        int i = indexOf(buf, blen, d, 0);
                        if (i < 0)
                        {
                            int keep = n + 2;
                            if (blen > keep)
                            {
                                content(buf, 0, blen - keep);
                                drop(blen - keep);
                            }
                            return;
                        }
                        if (i < 2 || buf[i - 2] != '\r' || buf[i - 1] != '\n') { bad = true; return; }
                        if (blen < i + n + 2)
                        {
                            if (fin) bad = true;
                            return;
                        }
                        if (cur != null)
                        {
                            cur.end = seen - blen + i - 2;
                            cur = null;
                        }
                        content(buf, 0, i - 2);
                        endPart();
                        byte a = buf[i + n], b = buf[i + n + 1];
                        drop(i + n + 2);
                        next(a, b);
                        break;
                    }
                    case "epilogue":
                    {
                        if (blen < 2)
                        {
                            if (fin && blen > 0) bad = true;
                            return;
                        }
                        if (buf[0] != '\r' || buf[1] != '\n') { bad = true; return; }
                        drop(2);
                        state = "after";
                        break;
                    }
                    default: // "after": a plain epilogue holds no delimiter
                        if (indexOf(buf, blen, d, 0) >= 0) bad = true;
                        if (blen > n) drop(blen - n);
                        return;
                }
            }
        }

        internal void next(byte a, byte b)
        {
            if (a == '\r' && b == '\n') state = "headers";
            else if (a == '-' && b == '-') state = "epilogue";
            else bad = true;
        }

        internal bool headers(byte[] block)
        {
            for (int i = 0; i < block.Length; i++)
            {
                if (block[i] == '\r' && i + 1 < block.Length && block[i + 1] == '\n') { i++; continue; }
                if (block[i] == '\r' || block[i] == '\n') return false;
            }
            // insertion order kept (Java's LinkedHashMap): a Dictionary with no removals enumerates in insertion order
            Dictionary<string, string> h = new Dictionary<string, string>(StringComparer.Ordinal);
            int start = 0;
            while (start <= block.Length)
            {
                int e = indexOf(block, block.Length, CRLF, start);
                int end = e < 0 ? block.Length : e;
                if (end == start || block[start] == ' ' || block[start] == '\t') return false;
                int colon = -1;
                for (int i = start; i < end; i++) if (block[i] == ':') { colon = i; break; }
                if (colon < 0) return false;
                StringBuilder kb = new StringBuilder();
                for (int i = start; i < colon; i++) kb.Append((char)block[i]);
                string k = kb.ToString().ToLowerInvariant();
                if (k.Length == 0 || k != Js.pyTrim(k) || h.ContainsKey(k)) return false;
                int vs = colon + 1, ve = end;
                while (vs < ve && " \t\n\r\u000b\f".IndexOf((char)block[vs]) >= 0) vs++;
                while (ve > vs && " \t\n\r\u000b\f".IndexOf((char)block[ve - 1]) >= 0) ve--;
                h[k] = Js.utf8Text(Body.copyOfRange(block, vs, ve));
                if (e < 0) break;
                start = e + 2;
            }
            string[] disp = disposition(getOrDefault(h, "content-disposition", ""));
            string cte = Js.lower(Js.pyTrim(getOrDefault(h, "content-transfer-encoding", "")));
            bool ok = disp != null;
            switch (cte)
            {
                case "": case "7bit": case "8bit": case "binary": case "base64": case "quoted-printable": break;
                default: ok = false; break;
            }
            if (!ok) return false;
            bool isFile = disp[1] == "file";
            if (isFile) nfiles++; else nfields++;
            if (nfields > Body.MAX_PARTS || nfiles > Body.MAX_PARTS) return false;
            part = new Part();
            part.name = disp[0];
            part.file = isFile;
            part.cte = cte;
            part.ct = getOrDefault(h, "content-type", "");
            cur = new XDefend.BodyPart(disp[0], isFile ? submittedName(dispositionParams(get(h, "content-disposition"))) : null, h, cte, part.ct);
            slices.Add(cur);
            return true;
        }

        /// <summary>every part was closed by a delimiter (offsets known)</summary>
        internal bool complete()
        {
            foreach (XDefend.BodyPart p in slices) if (p.start < 0 || p.end < p.start) return false;
            return true;
        }

        internal void content(byte[] b, int off, int len)
        {
            Part p = part;
            if (p == null || len == 0) return;
            int room = 2 * max + 8 - (int)p.raw.Length;
            if (room > 0) p.raw.Write(b, off, Math.Min(len, room));
            if (len > room) p.over = true;
        }

        internal void endPart()
        {
            Part p = part;
            part = null;
            if (p == null) return;
            byte[] raw = p.raw.ToArray();
            List<byte[]> variants = new List<byte[]>();
            variants.Add(raw);
            if (p.cte == "base64")
            {
                MemoryStream v = new MemoryStream();
                foreach (byte c in raw) if (c != ' ' && c != '\t' && c != '\r' && c != '\n') v.WriteByte(c);
                byte[] vb = v.ToArray();
                if (p.over) vb = Body.copyOf(vb, vb.Length / 4 * 4);
                if (vb.Length % 4 != 0) { bad = true; return; }
                try
                {
                    char[] chars = new char[vb.Length];
                    for (int i = 0; i < vb.Length; i++) chars[i] = (char)vb[i];
                    variants.Insert(0, Convert.FromBase64CharArray(chars, 0, chars.Length));
                }
                catch (FormatException)
                {
                    bad = true;
                    return;
                }
            }
            else if (p.cte == "quoted-printable") variants.Insert(0, Body.qpDecode(raw));
            if (p.file && !Body.TEXT_CT.IsMatch(Js.pyTrim(p.ct)))
            {
                byte[] head = variants[0];
                if (head.Length > Body.SNIFF_BYTES) head = Body.copyOf(head, Body.SNIFF_BYTES);
                if (Body.sniff(head).Length == 0)
                {
                    unscanned = true; // opaque binary bytes: a scanning blind spot (StrictUploads can refuse it)
                    return; // a real binary upload: never inspected nor size-limited
                }
            }
            if (p.over) tooLarge = true;
            Body.ViewSet texts = new Body.ViewSet();
            List<string> fieldTextList = new List<string>();
            for (int vi = 0; vi < variants.Count; vi++)
            {
                byte[] v = variants[vi];
                int room = max - used;
                if (v.Length > room) tooLarge = true;
                if (room <= 0) break;
                bool whole = !p.over && v.Length <= room;
                if (v.Length > room) v = Body.copyOf(v, room);
                used += v.Length;
                if (p.file)
                {
                    List<object> views = Body.bodyViewsOf("any", v, whole, p.ct);
                    if (views == null) { bad = true; return; }
                    foreach (object x in views)
                    {
                        if (x is string) texts.add(x);
                        else docs.add(x);
                    }
                    continue;
                }
                List<string> labels = new List<string>();
                labels.Add("utf-8");
                labels.AddRange(declared);
                labels.AddRange(Body.declaredCharsets(p.ct));
                string t = Body.oneText(v, labels, whole);
                if (t == null) { bad = true; return; }
                fieldTextList.Add(t);
            }
            foreach (object t in texts.list) fieldTextList.Add((string)t);
            if (fieldTextList.Count > 0)
            {
                fieldNames.Add(p.name);
                fieldTexts.Add(fieldTextList);
            }
        }

        internal Result result()
        {
            if (bad) return new Result(null, true, false);
            Body.ViewSet vs = new Body.ViewSet();
            if (fieldNames.Count > 0)
            {
                Js.ObjBuilder all = new Js.ObjBuilder();
                int most = 0;
                for (int i = 0; i < fieldNames.Count; i++)
                {
                    foreach (string t in fieldTexts[i]) all.add(fieldNames[i], t);
                    most = Math.Max(most, fieldTexts[i].Count);
                }
                vs.add(all.done());
                for (int vi = 0; vi < most; vi++)
                {
                    Js.ObjBuilder first = new Js.ObjBuilder(), last = new Js.ObjBuilder();
                    for (int i = 0; i < fieldNames.Count; i++)
                    {
                        List<string> ts = fieldTexts[i];
                        string t = vi < ts.Count ? ts[vi] : ts[0];
                        if (!first.has(fieldNames[i])) first.set(fieldNames[i], t);
                        last.set(fieldNames[i], t);
                    }
                    vs.add(first.done());
                    vs.add(last.done());
                }
            }
            if (docs.list.Count > 0) vs.add(new List<object>(docs.list)); // every parsed JSON file in one view
            return new Result(vs.list, false, tooLarge);
        }
    }

    // ---- the copy of a multipart body the app is replayed from -------------------------------------------------------

    /// <summary>in memory up to 1 MiB, then in a temporary file (deleted when closed)</summary>
    internal sealed class Spool
    {
        internal const int MEM = 1 << 20;
        private const int CHUNK = 64 << 10;

        /// <summary>the memory tail, read in place by slice()</summary>
        internal sealed class Mem : MemoryStream
        {
            internal byte[] buf() => GetBuffer();

            internal int count() => (int)Length;
        }

        internal Mem mem = new Mem();
        internal FileStream file;
        internal long fileN;
        internal bool noFile;

        internal void write(byte[] p, int n)
        {
            if (file == null && !noFile && mem.Length + n > MEM)
            {
                try
                {
                    file = openPrivate();
                    byte[] mb = mem.buf();
                    int mc = mem.count();
                    for (int at = 0; at < mc;)
                    {
                        int k = Math.Min(CHUNK, mc - at);
                        RandomAccess.Write(file.SafeFileHandle, new ReadOnlySpan<byte>(mb, at, k), fileN);
                        fileN += k;
                        at += k;
                    }
                    mem = new Mem();
                }
                catch (Exception)
                {
                    noFile = true;
                    closeFile();
                    fileN = 0; // everything is still in memory
                }
            }
            if (file != null && !noFile)
            {
                int written = 0;
                try
                {
                    while (written < n)
                    {
                        int k = Math.Min(CHUNK, n - written);
                        RandomAccess.Write(file.SafeFileHandle, new ReadOnlySpan<byte>(p, written, k), fileN);
                        fileN += k;
                        written += k;
                    }
                    return;
                }
                catch (IOException)
                {
                    noFile = true; // what was written stays in the file; only the rest goes to memory, in order
                }
                mem.Write(p, written, n - written);
                return;
            }
            mem.Write(p, 0, n);
        }

        /// <summary>
        /// A temporary file only this process's user can read (0600 on Linux and macOS, set at creation, never widened by
        /// the umask). On Unix its name is removed at once, so nothing is left behind even if the process dies; on Windows
        /// it is a private file (FileShare.None) in the user's own temp folder, deleted when closed.
        /// </summary>
        internal static FileStream openPrivate() => openPrivate(Path.Combine(Path.GetTempPath(), "xdefend-" + Path.GetRandomFileName()), true);

        internal static FileStream openPrivate(string path, bool unlink)
        {
            var fo = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None,
                BufferSize = 4096,
            };
            if (OperatingSystem.IsWindows())
            {
                fo.Options = FileOptions.DeleteOnClose;
                return new FileStream(path, fo);
            }
            fo.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            var f = new FileStream(path, fo);
            if (!unlink) return f;
            try
            {
                File.Delete(path); // the open handle keeps the data; no name left on disk
            }
            catch (Exception)
            {
                f.Dispose();
                throw;
            }
            return f;
        }

        internal long size() => fileN + mem.Length;

        internal Stream reader() => slice(0, size());

        /// <summary>bytes [from, to) of the spooled body, read in place: the file part, then the memory tail</summary>
        internal Stream slice(long from, long to) => new SliceStream(file, mem, fileN, from, to);

        private sealed class SliceStream : Stream
        {
            private const string CLOSED = "xdefend: the request's body copy is closed (the request is done)";
            private readonly FileStream f;
            private readonly Mem m;
            private readonly long fn, to;
            private long pos;

            internal SliceStream(FileStream f, Mem m, long fn, long from, long to)
            {
                this.f = f;
                this.m = m;
                this.fn = fn;
                this.to = to;
                pos = from;
            }

            public override int Read(byte[] b, int off, int len)
            {
                if (len == 0) return 0;
                if (pos >= to) return 0;
                int want = (int)Math.Min(len, to - pos);
                if (pos < fn)
                {
                    if (f == null || !f.CanRead) throw new IOException(CLOSED);
                    int k;
                    try
                    {
                        k = RandomAccess.Read(f.SafeFileHandle, new Span<byte>(b, off, (int)Math.Min(want, fn - pos)), pos);
                    }
                    catch (ObjectDisposedException)
                    {
                        throw new IOException(CLOSED);
                    }
                    if (k <= 0) return 0;
                    pos += k;
                    return k;
                }
                int at = (int)(pos - fn);
                int n = Math.Min(want, m.count() - at);
                if (n <= 0) return 0;
                Array.Copy(m.buf(), at, b, off, n);
                pos += n;
                return n;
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

        private void closeFile()
        {
            if (file != null)
            {
                try
                {
                    file.Dispose();
                }
                catch (IOException)
                {
                    // nothing to do
                }
                file = null;
            }
        }

        internal void close() => closeFile();
    }
}
