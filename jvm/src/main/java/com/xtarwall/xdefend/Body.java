package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * The shared body policy (python/xdefend/adapters.py and go/body.go, held by conformance/http-cases.json): every reading
 * ("view") an app may take of a body, each checked whole and on its own, never joined to another view and cut.
 */
final class Body {
    private Body() {}

    static final int MAX_PARTS = 1000, SNIFF_BYTES = 4096, PART_HEADER_MAX = 16384, MAX_CHARSETS = 4;
    static final String TOO_MANY_CHARSETS = "x-xdefend-too-many-charsets";
    static final String WS = "[ \\t\\n\\r\\f\\x0B]";

    static final Pattern JSON_CT = Pattern.compile("(?i)^application/(?:[!#$&^_.+0-9a-z-]*\\+)?json\\b");
    static final Pattern FORM_CT = Pattern.compile("(?i)^application/x-www-form-urlencoded\\b");
    static final Pattern MULTIPART_CT = Pattern.compile("(?i)^multipart/");
    static final Pattern BINARY_CT = Pattern.compile("(?i)^(?:(?:image|audio|video|font|model)/|application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\\b)");
    static final Pattern TEXT_CT = Pattern.compile("(?i)^(?:text/|application/(?:[!#$&^_.+0-9a-z-]*\\+)?(?:json|xml)\\b|application/x-www-form-urlencoded\\b)");
    static final Pattern CHARSET = Pattern.compile("(?i);" + WS + "*charset" + WS + "*=" + WS + "*\"?([^\"; \\t\\n\\r\\f\\x0B]*)");
    static final Pattern BOUNDARY = Pattern.compile("(?i);" + WS + "*boundary" + WS + "*=" + WS + "*(?:\"([^\"]{1,200})\"|([^\"; \\t\\n\\r\\f\\x0B]{1,200}))");
    static final Pattern HIGH_ESCAPE = Pattern.compile("%[89a-fA-F][0-9a-fA-F]");
    static final Pattern CTL = Pattern.compile("[\\x00-\\x08\\x0b\\x0e-\\x1f\\x7f]");

    /** views in order, without empty or repeated ones */
    static final class ViewSet {
        final List<Object> list = new ArrayList<>();
        final Set<String> seen = new HashSet<>();

        void add(Object v) {
            String key;
            if (v instanceof String) {
                if (((String) v).isEmpty()) return;
                key = "s" + v;
            } else if (v instanceof Js.JsObject || v instanceof List) key = "j" + Js.jsonStringify(v);
            else return;
            if (seen.add(key)) list.add(v);
        }
    }

    static String bodyKind(String contentType) {
        String ct = Js.trimSet(contentType == null ? "" : contentType, " \t\n\r\u000b\f");
        if (BINARY_CT.matcher(ct).find()) return "binary";
        if (JSON_CT.matcher(ct).find()) return "json";
        if (FORM_CT.matcher(ct).find()) return "form";
        if (MULTIPART_CT.matcher(ct).find()) return "multipart";
        return "any";
    }

    /** {kind, encoding to inflate ("" none), unread ("encoding" when it cannot be undone, else "")} */
    static String[] bodyPlan(String contentType, String contentEncoding) {
        String kind = bodyKind(contentType);
        String e = Js.lower(Js.trimSet(contentEncoding == null ? "" : contentEncoding, " \t\n\r\u000b\f"));
        if (e.isEmpty() || e.equals("identity")) return new String[] {kind, "", ""};
        if ((e.equals("gzip") || e.equals("x-gzip") || e.equals("deflate")) && !kind.equals("multipart")) return new String[] {kind, e, ""};
        return new String[] {kind, "", "encoding"};
    }

    /** {out bytes, whole, ok} of a gzip / deflate body: at most max bytes; one gzip member, no trailing bytes. */
    static Object[] inflate(byte[] raw, String enc, int max, boolean complete) {
        Object[] cut = new Object[] {new byte[0], false, !complete};
        int pos = 0;
        boolean gzip = !enc.equals("deflate");
        if (gzip) {
            if (raw.length < 10) return cut;
            if ((raw[0] & 0xFF) != 0x1f || (raw[1] & 0xFF) != 0x8b || raw[2] != 8) return new Object[] {null, false, false};
            int flg = raw[3] & 0xFF;
            pos = 10;
            if ((flg & 4) != 0) {
                if (pos + 2 > raw.length) return cut;
                int xlen = (raw[pos] & 0xFF) | (raw[pos + 1] & 0xFF) << 8;
                pos += 2 + xlen;
                if (pos > raw.length) return cut;
            }
            for (int bit : new int[] {8, 16}) {
                if ((flg & bit) != 0) {
                    while (pos < raw.length && raw[pos] != 0) pos++;
                    if (pos >= raw.length) return cut;
                    pos++;
                }
            }
            if ((flg & 2) != 0) {
                pos += 2;
                if (pos > raw.length) return cut;
            }
        } else if (raw.length < 2) return cut;
        Inflater inf = new Inflater(gzip);
        try {
            inf.setInput(raw, pos, raw.length - pos);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16 << 10];
            CRC32 crc = new CRC32();
            while (!inf.finished() && out.size() <= max) {
                int n = inf.inflate(buf);
                if (n == 0) {
                    if (inf.needsInput() || inf.needsDictionary()) break;
                    continue;
                }
                out.write(buf, 0, n);
                crc.update(buf, 0, n);
            }
            byte[] o = out.toByteArray();
            if (o.length > max) return new Object[] {Arrays.copyOf(o, max), false, true};
            if (inf.needsDictionary()) return new Object[] {null, false, false};
            if (!inf.finished()) return complete ? new Object[] {null, false, false} : new Object[] {o, false, true};
            int rest = raw.length - inf.getRemaining();
            if (gzip) {
                if (raw.length - rest < 8) return complete ? new Object[] {null, false, false} : new Object[] {o, false, true};
                long c = (raw[rest] & 0xFFL) | (raw[rest + 1] & 0xFFL) << 8 | (raw[rest + 2] & 0xFFL) << 16 | (raw[rest + 3] & 0xFFL) << 24;
                long size = (raw[rest + 4] & 0xFFL) | (raw[rest + 5] & 0xFFL) << 8 | (raw[rest + 6] & 0xFFL) << 16 | (raw[rest + 7] & 0xFFL) << 24;
                if (c != crc.getValue() || size != (inf.getBytesWritten() & 0xFFFFFFFFL)) return new Object[] {null, false, false};
                rest += 8;
            }
            if (!complete) return new Object[] {o, false, true};
            if (rest < raw.length) return new Object[] {null, false, false};
            return new Object[] {o, true, true};
        } catch (DataFormatException e) {
            return new Object[] {null, false, false};
        } finally {
            inf.end();
        }
    }

    /** text that is strictly k=v(&k=v)* (prose is never a form); whitespace as Python's \s */
    static boolean formish(String t) {
        if (t.isEmpty()) return false;
        for (String p : Js.split(t, "&")) {
            if (p.indexOf('=') <= 0) return false;
            for (int i = 0; i < p.length(); i++) if (Js.isPySpace(p.charAt(i))) return false;
        }
        return true;
    }

    /** express.urlencoded() (Node querystring): a flat object, a repeated key an array, '+' a space */
    static Js.JsObject parseForm(String text) {
        Js.ObjBuilder o = new Js.ObjBuilder();
        for (String piece : Js.split(text, "&")) {
            if (piece.isEmpty()) continue;
            int i = piece.indexOf('=');
            String k = i >= 0 ? piece.substring(0, i) : piece, v = i >= 0 ? piece.substring(i + 1) : "";
            o.add(Rules.decParam(k), Rules.decParam(v));
        }
        return o.done();
    }

    /** a parsed form, then (when a key repeats) the first and the last value of every key */
    @SuppressWarnings("unchecked")
    static List<Object> formViews(Js.JsObject d) {
        List<Object> out = new ArrayList<>();
        out.add(d);
        boolean repeated = false;
        for (Object v : d.vals) if (v instanceof List) repeated = true;
        if (repeated) {
            Js.ObjBuilder first = new Js.ObjBuilder(), last = new Js.ObjBuilder();
            for (int i = 0; i < d.size(); i++) {
                Object v = d.vals.get(i);
                if (v instanceof List && !((List<Object>) v).isEmpty()) {
                    List<Object> arr = (List<Object>) v;
                    first.set(d.keys.get(i), arr.get(0));
                    last.set(d.keys.get(i), arr.get(arr.size() - 1));
                } else {
                    first.set(d.keys.get(i), v);
                    last.set(d.keys.get(i), v);
                }
            }
            out.add(first.done());
            out.add(last.done());
        }
        return out;
    }

    // ---- charsets ----------------------------------------------------------------------------------------------------

    static final Map<String, String> PY_CODECS = new HashMap<>();

    static {
        String[] kv = {"1252", "cp1252", "646", "ascii", "8859", "iso8859-1", "ansi_x3.4_1968", "ascii", "ansi_x3.4_1986", "ascii",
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
        for (int i = 0; i < kv.length; i += 2) PY_CODECS.put(kv[i], kv[i + 1]);
    }

    /** Python's codecs.lookup(label).name for the codecs this port decodes, "" otherwise */
    static String codecName(String label) {
        StringBuilder b = new StringBuilder();
        boolean punct = false;
        String l = Js.lower(label);
        for (int i = 0; i < l.length(); ) {
            int r = l.codePointAt(i);
            i += Character.charCount(r);
            if (Character.isLetter(r) || Character.isDigit(r) || r == '.') {
                if (punct && b.length() > 0) b.append('_');
                if (r < 0x80) b.append((char) r);
                punct = false;
            } else punct = true;
        }
        String n = b.toString();
        String c = PY_CODECS.get(n);
        if (c != null) return c;
        c = PY_CODECS.get(n.replace('.', '_'));
        return c == null ? "" : c;
    }

    static boolean utf8Family(String name) { return name.equals("utf-8") || name.equals("utf-8-sig") || name.equals("ascii"); }

    /** every charset parameter, in order, one per codec; [TOO_MANY_CHARSETS] past MAX_CHARSETS */
    static List<String> declaredCharsets(String contentType) {
        List<String> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        Matcher m = CHARSET.matcher(contentType == null ? "" : contentType);
        while (m.find()) {
            String e = Js.lower(Js.pyTrim(m.group(1)));
            String k = codecName(e);
            if (k.isEmpty()) k = e;
            if (seen.add(k)) out.add(e);
        }
        if (out.size() > MAX_CHARSETS) {
            out.clear();
            out.add(TOO_MANY_CHARSETS);
        }
        return out;
    }

    private static boolean startsWith(byte[] b, int... p) {
        if (b.length < p.length) return false;
        for (int i = 0; i < p.length; i++) if ((b[i] & 0xFF) != p[i]) return false;
        return true;
    }

    /** Python's json.detect_encoding */
    static String detectEncoding(byte[] b) {
        if (startsWith(b, 0, 0, 0xfe, 0xff) || startsWith(b, 0xff, 0xfe, 0, 0)) return "utf-32";
        if (startsWith(b, 0xfe, 0xff) || startsWith(b, 0xff, 0xfe)) return "utf-16";
        if (startsWith(b, 0xef, 0xbb, 0xbf)) return "utf-8-sig";
        if (b.length >= 4) {
            if (b[0] == 0) return b[1] != 0 ? "utf-16-be" : "utf-32-be";
            if (b[1] == 0) return b[2] != 0 || b[3] != 0 ? "utf-16-le" : "utf-32-le";
        } else if (b.length == 2) {
            if (b[0] == 0) return "utf-16-be";
            if (b[1] == 0) return "utf-16-le";
        }
        return "utf-8";
    }

    static final int[] CP1252_HIGH = {0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
        0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
        0x0153, 0, 0x017E, 0x0178};

    static final int STRICT_PASS = 0, STRICT = 1, REPLACE = 2;

    /** data decoded with the codec name (not the utf-8 family); null on an error in a strict mode */
    static String decodeAs(String name, byte[] data, int mode, boolean fin) {
        StringBuilder b = new StringBuilder();
        switch (name) {
            case "iso8859-1":
                for (byte c : data) b.append((char) (c & 0xFF));
                return b.toString();
            case "cp1252":
                for (byte x : data) {
                    int c = x & 0xFF, r = c;
                    if (c >= 0x80 && c < 0xa0) {
                        r = CP1252_HIGH[c - 0x80];
                        if (r == 0) {
                            if (mode != REPLACE) return null;
                            r = 0xFFFD;
                        }
                    }
                    b.append((char) r);
                }
                return b.toString();
            case "utf-16": case "utf-16-le": case "utf-16-be": {
                boolean be = name.equals("utf-16-be");
                int off = 0;
                if (name.equals("utf-16") && data.length >= 2) {
                    if ((data[0] & 0xFF) == 0xff && (data[1] & 0xFF) == 0xfe) off = 2;
                    else if ((data[0] & 0xFF) == 0xfe && (data[1] & 0xFF) == 0xff) { off = 2; be = true; }
                    else if (!fin) return null;
                }
                int len = data.length - off, n = len / 2;
                if (len % 2 != 0 && fin && mode != REPLACE) return null;
                char[] u = new char[n];
                for (int i = 0; i < n; i++) {
                    int a = data[off + 2 * i] & 0xFF, c = data[off + 2 * i + 1] & 0xFF;
                    u[i] = (char) (be ? a << 8 | c : c << 8 | a);
                }
                if (!fin && n > 0 && u[n - 1] >= 0xd800 && u[n - 1] < 0xdc00) n--;
                for (int i = 0; i < n; i++) {
                    char c = u[i];
                    if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(u[i + 1])) {
                        b.append(c).append(u[++i]);
                    } else if (Character.isSurrogate(c)) {
                        if (mode == STRICT) return null;
                        b.append('�');
                    } else b.append(c);
                }
                return b.toString();
            }
            case "utf-32": case "utf-32-le": case "utf-32-be": {
                boolean be = name.equals("utf-32-be");
                int off = 0;
                if (name.equals("utf-32") && data.length >= 4) {
                    if (startsWith(data, 0xff, 0xfe, 0, 0)) off = 4;
                    else if (startsWith(data, 0, 0, 0xfe, 0xff)) { off = 4; be = true; }
                    else if (!fin) return null;
                }
                if ((data.length - off) % 4 != 0 && fin && mode != REPLACE) return null;
                for (int i = off; i + 4 <= data.length; i += 4) {
                    long cp = be ? (data[i] & 0xFFL) << 24 | (data[i + 1] & 0xFFL) << 16 | (data[i + 2] & 0xFFL) << 8 | (data[i + 3] & 0xFFL)
                            : (data[i + 3] & 0xFFL) << 24 | (data[i + 2] & 0xFFL) << 16 | (data[i + 1] & 0xFFL) << 8 | (data[i] & 0xFFL);
                    boolean surrogate = cp >= 0xd800 && cp < 0xe000;
                    if (cp > 0x10ffff || surrogate && mode == STRICT) {
                        if (mode != REPLACE) return null;
                        cp = 0xFFFD;
                    }
                    if (cp >= 0xd800 && cp < 0xe000) cp = 0xFFFD; // a passed surrogate, as the Go port writes it
                    b.appendCodePoint((int) cp);
                }
                return b.toString();
            }
            default:
                return null;
        }
    }

    /** data read with the charset label as the app would; null when the label is unknown or the bytes do not decode */
    static String decodeText(String label, byte[] data, boolean complete) {
        String name = codecName(label);
        if (name.isEmpty()) return null;
        if (utf8Family(name)) return Js.utf8Text(data);
        return complete ? decodeAs(name, data, STRICT_PASS, true) : decodeAs(name, data, REPLACE, false);
    }

    /** the text every label reads from data; null when two read differently or one cannot (multipart fields) */
    static String oneText(byte[] data, List<String> labels, boolean complete) {
        boolean all8 = true;
        for (String l : labels) {
            String n = codecName(l);
            if (!n.equals("utf-8") && !n.equals("utf-8-sig")) all8 = false;
        }
        if (all8) return Js.utf8Text(data);
        String first = null;
        for (int i = 0; i < labels.size(); i++) {
            String t = decodeText(labels.get(i), data, complete);
            if (t == null || i > 0 && !t.equals(first)) return null;
            first = t;
        }
        return first;
    }

    /** every text an app may read from these bytes; null = uninspectable */
    static List<String> textViews(String kind, byte[] data, boolean complete, String contentType) {
        ViewSet vs = new ViewSet();
        String u = Js.utf8Text(data);
        vs.add(u);
        if (u.indexOf('\0') >= 0) vs.add(u.replace("\0", ""));
        if (!kind.equals("form")) {
            String det = detectEncoding(data);
            if (!utf8Family(det)) {
                String t = decodeText(det, data, complete);
                if (t == null) return null;
                vs.add(t);
            }
        }
        for (String e : declaredCharsets(contentType)) {
            if (utf8Family(codecName(e))) continue;
            String t = decodeText(e, data, complete);
            if (t == null || kind.equals("form") && HIGH_ESCAPE.matcher(t).find()) return null;
            vs.add(t);
        }
        List<String> out = new ArrayList<>();
        for (Object v : vs.list) out.add((String) v);
        return out;
    }

    /** every raw text, then (when whole) each text parsed as JSON (or its first value) and as a form; null = uninspectable */
    static List<Object> bodyViewsOf(String kind, byte[] data, boolean complete, String contentType) {
        List<String> texts = textViews(kind, data, complete, contentType);
        if (texts == null) return null;
        ViewSet vs = new ViewSet();
        for (String t : texts) vs.add(t);
        if (complete) {
            for (String t : texts) {
                Object doc = null;
                boolean err = false;
                try {
                    doc = Js.jsonParse(t);
                } catch (Js.NotJson e) {
                    err = true;
                }
                if (doc instanceof Js.JsObject || doc instanceof List) vs.add(doc);
                else if (err || doc == Js.NULL) vs.add(firstValue(t));
                if (kind.equals("form") || formish(t)) for (Object v : formViews(parseForm(t))) vs.add(v);
            }
        }
        return vs.list;
    }

    /** the first JSON object or array in t when bytes follow it, as Go's json.Decoder reads it; null else */
    static Object firstValue(String t) {
        String s = Js.trimLeft(t, " \t\r\n");
        if (s.isEmpty() || s.charAt(0) != '{' && s.charAt(0) != '[') return null;
        Object v = Js.jsonFirst(s);
        return v instanceof Js.JsObject || v instanceof List ? v : null;
    }

    /** Go's utf8.Valid: strict UTF-8 (no surrogates, no overlongs, nothing cut) */
    static boolean sniffValidUtf8(byte[] data) {
        for (int k = 0; k < data.length; ) {
            int c = data[k] & 0xFF;
            if (c < 0x80) { k++; continue; }
            int need, lo = 0x80, hi = 0xBF;
            if (c >= 0xC2 && c <= 0xDF) need = 1;
            else if (c >= 0xE0 && c <= 0xEF) { need = 2; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
            else if (c >= 0xF0 && c <= 0xF4) { need = 3; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
            else return false;
            for (int j = 1; j <= need; j++) {
                if (k + j >= data.length) return false;
                int d = data[k + j] & 0xFF;
                if (d < (j == 1 ? lo : 0x80) || d > (j == 1 ? hi : 0xBF)) return false;
            }
            k += need + 1;
        }
        return true;
    }

    private static boolean ctlByte(int c) { return c <= 0x08 || c == 0x0b || (c >= 0x0e && c <= 0x1f) || c == 0x7f; }

    /** "json", "text" or "" (binary) for the bytes of a declared-binary body or a file part */
    static String sniff(byte[] data) {
        String det = detectEncoding(data);
        if (!utf8Family(det)) {
            String t = decodeAs(det, data, STRICT, false);
            if (t != null) {
                String s = Js.trimLeft(t, "﻿ \t\r\n");
                if (s.isEmpty() || s.charAt(0) == '{' || s.charAt(0) == '[' || s.charAt(0) == '"') return "json";
                if (!CTL.matcher(t).find()) return "text";
            }
        }
        int off = startsWith(data, 0xef, 0xbb, 0xbf) ? 3 : 0, i = off;
        while (i < data.length && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n')) i++;
        if (i == data.length) return "text";
        if (data[i] == '{' || data[i] == '[' || data[i] == '"') return "json";
        // strict UTF-8, an incomplete sequence at the end allowed (an incremental decoder's buffer)
        for (int k = off; k < data.length; ) {
            int c = data[k] & 0xFF;
            if (c < 0x80) { k++; continue; }
            int need, lo = 0x80, hi = 0xBF;
            if (c >= 0xC2 && c <= 0xDF) need = 1;
            else if (c >= 0xE0 && c <= 0xEF) { need = 2; if (c == 0xE0) lo = 0xA0; if (c == 0xED) hi = 0x9F; }
            else if (c >= 0xF0 && c <= 0xF4) { need = 3; if (c == 0xF0) lo = 0x90; if (c == 0xF4) hi = 0x8F; }
            else return "";
            boolean cut = false;
            for (int j = 1; j <= need; j++) {
                if (k + j >= data.length) { cut = true; break; }
                int d = data[k + j] & 0xFF;
                if (d < (j == 1 ? lo : 0x80) || d > (j == 1 ? hi : 0xBF)) return "";
            }
            if (cut) break;
            k += need + 1;
        }
        for (int k = off; k < data.length; k++) if (ctlByte(data[k] & 0xFF)) return "";
        return "text";
    }

    static final class Info {
        final List<Object> views;
        final boolean ok;
        final String unread;
        /** real binary bytes (the sniff found no text): never inspected (a slammed body-reading rule refuses them) */
        final boolean opaque;

        Info(List<Object> v, boolean ok, String unread) { this(v, ok, unread, false); }

        Info(List<Object> v, boolean ok, String unread, boolean opaque) {
            views = v;
            this.ok = ok;
            this.unread = unread;
            this.opaque = opaque;
        }
    }

    /** the views (ok false = uninspectable) and the unread mark for the first bytes (at most max + 1) of a non-multipart body */
    static Info bodyInfo(String kind, String enc, byte[] data, boolean complete, String contentType, int max) {
        if (!enc.isEmpty()) {
            Object[] r = inflate(data, enc, max, complete);
            if (!(Boolean) r[2]) return new Info(null, true, "encoding");
            data = (byte[]) r[0];
            complete = (Boolean) r[1];
        }
        complete = complete && data.length <= max;
        if (data.length > max) data = Arrays.copyOf(data, max);
        String unread = complete ? "" : "too-large";
        if (data.length == 0) return new Info(null, true, unread);
        if (kind.equals("binary")) {
            if (sniff(data).isEmpty()) return new Info(null, true, "", true); // real binary bytes: never inspected nor size-limited
            kind = "any";
        }
        if (kind.equals("multipart")) kind = "any";
        List<Object> views = bodyViewsOf(kind, data, complete, contentType);
        return new Info(views, views != null, unread);
    }

    /** Python's binascii.a2b_qp (quopri.decodestring): lenient, a bad '=' is kept */
    static byte[] qpDecode(byte[] in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
        int i = 0;
        while (i < in.length) {
            int c = in[i];
            if (c != '=') { out.write(c); i++; continue; }
            i++;
            if (i >= in.length) break;
            if (in[i] == '\n' || in[i] == '\r') {
                if (in[i] != '\n') while (i < in.length && in[i] != '\n') i++;
                if (i < in.length) i++;
            } else if (in[i] == '=') {
                out.write('=');
                i++;
            } else if (i + 1 < in.length && Js.isHex(in[i]) && Js.isHex(in[i + 1])) {
                out.write(Js.hexVal(in[i]) << 4 | Js.hexVal(in[i + 1]));
                i += 2;
            } else out.write('=');
        }
        return out.toByteArray();
    }
}
