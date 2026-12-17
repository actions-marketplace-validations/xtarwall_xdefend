package com.xtarwall.xdefend;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * JavaScript behaviour the rules depend on (see rules/README.md): the WHATWG UTF-8 decoder, lenient percent decoding,
 * String.prototype.trim, JSON.parse with JS key order, JSON.stringify with JS number output, and forgiving base64
 * (atob). Java strings are UTF-16 like JS strings, so lengths and slices are the JS ones and a lone surrogate stays one.
 */
final class Js {
    private Js() {}

    // ---- small string helpers (Go semantics: literal separators, trailing empty pieces kept) ---------------------------

    static List<String> split(String s, String sep) {
        List<String> out = new ArrayList<>();
        int start = 0;
        for (int i = s.indexOf(sep); i >= 0; i = s.indexOf(sep, start)) {
            out.add(s.substring(start, i));
            start = i + sep.length();
        }
        out.add(s.substring(start));
        return out;
    }

    static List<String> splitAny(String s, String seps) {
        List<String> out = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < s.length(); i++) {
            if (seps.indexOf(s.charAt(i)) >= 0) {
                out.add(s.substring(start, i));
                start = i + 1;
            }
        }
        out.add(s.substring(start));
        return out;
    }

    static boolean isAscii(String s) {
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) >= 0x80) return false;
        return true;
    }

    static boolean allIn(String s, String set) {
        for (int i = 0; i < s.length(); i++) if (set.indexOf(s.charAt(i)) < 0) return false;
        return true;
    }

    static boolean hasPrefixFold(String s, String lowerPrefix) {
        if (s.length() < lowerPrefix.length()) return false;
        for (int i = 0; i < lowerPrefix.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (c != lowerPrefix.charAt(i)) return false;
        }
        return true;
    }

    static String lower(String s) { return s.toLowerCase(java.util.Locale.ROOT); }

    static String asciiLower(String s) {
        StringBuilder b = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                if (b == null) b = new StringBuilder(s);
                b.setCharAt(i, (char) (c + 32));
            }
        }
        return b == null ? s : b.toString();
    }

    static String trimLeft(String s, String chars) {
        int i = 0;
        while (i < s.length() && chars.indexOf(s.charAt(i)) >= 0) i++;
        return s.substring(i);
    }

    static String trimSet(String s, String chars) {
        int i = 0, j = s.length();
        while (i < j && chars.indexOf(s.charAt(i)) >= 0) i++;
        while (j > i && chars.indexOf(s.charAt(j - 1)) >= 0) j--;
        return s.substring(i, j);
    }

    static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }

    // ---- UTF-8 -------------------------------------------------------------------------------------------------------

    /** UTF-8 bytes of s; a lone surrogate is written as U+FFFD (what a USVString conversion does). */
    static byte[] utf8(String s) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(s.length() + 8);
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;
            writeUtf8(o, cp);
        }
        return o.toByteArray();
    }

    static void writeUtf8(ByteArrayOutputStream o, int cp) {
        if (cp < 0x80) o.write(cp);
        else if (cp < 0x800) { o.write(0xC0 | cp >> 6); o.write(0x80 | cp & 63); }
        else if (cp < 0x10000) { o.write(0xE0 | cp >> 12); o.write(0x80 | cp >> 6 & 63); o.write(0x80 | cp & 63); }
        else { o.write(0xF0 | cp >> 18); o.write(0x80 | cp >> 12 & 63); o.write(0x80 | cp >> 6 & 63); o.write(0x80 | cp & 63); }
    }

    /** The WHATWG UTF-8 decoder: each maximal invalid subpart becomes U+FFFD. */
    static String utf8Decode(byte[] b, int off, int len, boolean stripBOM) {
        int end = off + len;
        if (stripBOM && len >= 3 && (b[off] & 0xFF) == 0xEF && (b[off + 1] & 0xFF) == 0xBB && (b[off + 2] & 0xFF) == 0xBF) off += 3;
        StringBuilder out = new StringBuilder(end - off);
        int need = 0, seen = 0, cp = 0, lower = 0x80, upper = 0xBF;
        for (int i = off; i < end; i++) {
            int c = b[i] & 0xFF;
            if (need == 0) {
                if (c <= 0x7F) out.append((char) c);
                else if (c >= 0xC2 && c <= 0xDF) { need = 1; cp = c & 0x1F; }
                else if (c >= 0xE0 && c <= 0xEF) {
                    if (c == 0xE0) lower = 0xA0;
                    if (c == 0xED) upper = 0x9F;
                    need = 2; cp = c & 0x0F;
                } else if (c >= 0xF0 && c <= 0xF4) {
                    if (c == 0xF0) lower = 0x90;
                    if (c == 0xF4) upper = 0x8F;
                    need = 3; cp = c & 0x07;
                } else out.append('�');
                continue;
            }
            if (c < lower || c > upper) {
                need = 0; seen = 0; cp = 0; lower = 0x80; upper = 0xBF;
                out.append('�');
                i--;
                continue;
            }
            lower = 0x80; upper = 0xBF;
            cp = cp << 6 | (c & 0x3F);
            if (++seen == need) {
                out.appendCodePoint(cp);
                need = 0; seen = 0; cp = 0;
            }
        }
        if (need != 0) out.append('�');
        return out.toString();
    }

    /** TextDecoder("utf-8").decode(b): a leading BOM dropped, invalid bytes as U+FFFD. */
    static String utf8Text(byte[] b) { return utf8Decode(b, 0, b.length, true); }

    static String utf8Text(byte[] b, int off, int len) { return utf8Decode(b, off, len, true); }

    static boolean isHex(int c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

    static int hexVal(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

    /** Every run of valid %XX decoded as UTF-8 (TextDecoder, per run); anything else stays literal. */
    static String lenientDecode(String s) {
        if (s.indexOf('%') < 0) return s;
        StringBuilder out = new StringBuilder(s.length());
        int i = 0, n = s.length();
        while (i < n) {
            if (s.charAt(i) == '%' && i + 2 < n && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2))) {
                ByteArrayOutputStream run = new ByteArrayOutputStream();
                while (i + 2 < n && s.charAt(i) == '%' && isHex(s.charAt(i + 1)) && isHex(s.charAt(i + 2))) {
                    run.write(hexVal(s.charAt(i + 1)) << 4 | hexVal(s.charAt(i + 2)));
                    i += 3;
                }
                out.append(utf8Text(run.toByteArray()));
                continue;
            }
            out.append(s.charAt(i++));
        }
        return out.toString();
    }

    /** JS \s and the characters String.prototype.trim removes. */
    static boolean isJsSpace(int r) {
        return (r >= 0x09 && r <= 0x0D) || r == ' ' || r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A)
                || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000 || r == 0xFEFF;
    }

    static String jsTrim(String s) {
        int i = 0, j = s.length();
        while (i < j && isJsSpace(s.charAt(i))) i++;
        while (j > i && isJsSpace(s.charAt(j - 1))) j--;
        return s.substring(i, j);
    }

    /** Python's str.isspace (Go port: unicode.IsSpace plus 0x1c..0x1f). */
    static boolean isPySpace(int r) {
        return (r >= 0x09 && r <= 0x0D) || (r >= 0x1C && r <= 0x20) || r == 0x85 || r == 0xA0 || r == 0x1680
                || (r >= 0x2000 && r <= 0x200A) || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000;
    }

    static String pyTrim(String s) {
        int i = 0, j = s.length();
        while (i < j && isPySpace(s.charAt(i))) i++;
        while (j > i && isPySpace(s.charAt(j - 1))) j--;
        return s.substring(i, j);
    }

    // ---- forgiving base64 (atob): the bytes as a Latin-1 string; null where atob throws ---------------------------------

    static int b64val(int c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    }

    static String atob(String s) {
        StringBuilder t = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' ') continue;
            t.append(c);
        }
        if (t.length() % 4 == 0) {
            if (t.length() >= 2 && t.charAt(t.length() - 1) == '=' && t.charAt(t.length() - 2) == '=') t.setLength(t.length() - 2);
            else if (t.length() >= 1 && t.charAt(t.length() - 1) == '=') t.setLength(t.length() - 1);
        }
        if (t.length() % 4 == 1) return null;
        StringBuilder out = new StringBuilder();
        int buf = 0, bits = 0;
        for (int i = 0; i < t.length(); i++) {
            int v = b64val(t.charAt(i));
            if (v < 0) return null;
            buf = (buf << 6 | v) & 0xFFFFFF;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.append((char) ((buf >> bits) & 0xFF));
            }
        }
        return out.toString();
    }

    // ---- JSON values in JS order -------------------------------------------------------------------------------------
    // A parsed JSON value is NULL, Boolean, Double, String, List<Object> or JsObject. A JsObject keeps JS property order:
    // array-index keys first (ascending), then the other keys in first-written order; a repeated key keeps its first
    // place and its last value, as JSON.parse does.

    static final Object NULL = new Object() {
        @Override public String toString() { return "null"; }
    };

    static final class JsObject {
        final List<String> keys;
        final List<Object> vals;

        JsObject(List<String> k, List<Object> v) { keys = k; vals = v; }

        Object get(String k) {
            int i = keys.indexOf(k);
            return i < 0 ? null : vals.get(i);
        }

        int size() { return keys.size(); }
    }

    static boolean isArrayIndex(String k) {
        if (k.isEmpty() || k.length() > 10) return false;
        if (k.equals("0")) return true;
        if (k.charAt(0) < '1' || k.charAt(0) > '9') return false;
        for (int i = 1; i < k.length(); i++) if (k.charAt(i) < '0' || k.charAt(i) > '9') return false;
        return Long.parseLong(k) < 4294967295L;
    }

    static final class ObjBuilder {
        final Map<String, Integer> idx = new HashMap<>();
        final List<String> keys = new ArrayList<>();
        final List<Object> vals = new ArrayList<>();

        boolean has(String k) { return idx.containsKey(k); }

        void set(String k, Object v) {
            Integer i = idx.get(k);
            if (i != null) { vals.set(i, v); return; }
            idx.put(k, keys.size());
            keys.add(k);
            vals.add(v);
        }

        /** set k, turning a repeated key into an array of its values (express.urlencoded()). */
        @SuppressWarnings("unchecked")
        void add(String k, Object v) {
            Integer i = idx.get(k);
            if (i == null) { set(k, v); return; }
            Object cur = vals.get(i);
            if (cur instanceof List) ((List<Object>) cur).add(v);
            else {
                List<Object> arr = new ArrayList<>();
                arr.add(cur);
                arr.add(v);
                vals.set(i, arr);
            }
        }

        JsObject done() {
            List<Integer> ix = new ArrayList<>(), rest = new ArrayList<>();
            for (int i = 0; i < keys.size(); i++) (isArrayIndex(keys.get(i)) ? ix : rest).add(i);
            if (ix.isEmpty()) return new JsObject(new ArrayList<>(keys), new ArrayList<>(vals));
            ix.sort((a, b) -> Long.compare(Long.parseLong(keys.get(a)), Long.parseLong(keys.get(b))));
            List<String> k = new ArrayList<>();
            List<Object> v = new ArrayList<>();
            for (int i : ix) { k.add(keys.get(i)); v.add(vals.get(i)); }
            for (int i : rest) { k.add(keys.get(i)); v.add(vals.get(i)); }
            return new JsObject(k, v);
        }
    }

    static final class NotJson extends Exception {
        NotJson() { super("not JSON", null, false, false); }
    }

    static final int MAX_DEPTH = 10000; // as Go's encoding/json: deeper is not JSON (the raw text is still inspected)

    /** JSON.parse: the value, or NotJson where JSON.parse throws. */
    static Object jsonParse(String s) throws NotJson {
        Parser p = new Parser(s);
        Object v = p.value();
        p.ws();
        if (p.i != s.length()) throw new NotJson();
        return v;
    }

    /** The first JSON value of s (after JSON whitespace), bytes after it allowed (Go's json.Decoder); null if none. */
    static Object jsonFirst(String s) {
        try {
            return new Parser(s).value();
        } catch (NotJson e) {
            return null;
        }
    }

    private static final class Frame {
        final List<Object> arr;
        final ObjBuilder obj;
        String key;

        Frame(List<Object> a, ObjBuilder o) { arr = a; obj = o; }
    }

    private static final class Parser {
        final String s;
        int i;

        Parser(String s) { this.s = s; }

        void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return;
                i++;
            }
        }

        char peek() throws NotJson {
            ws();
            if (i >= s.length()) throw new NotJson();
            return s.charAt(i);
        }

        /** an iterative parser: no stack overflow however deep the input nests. */
        Object value() throws NotJson {
            List<Frame> stack = new ArrayList<>();
            Object v;
            while (true) {
                char c = peek();
                if (c == '[' || c == '{') {
                    if (stack.size() >= MAX_DEPTH) throw new NotJson();
                    i++;
                    Frame f = c == '[' ? new Frame(new ArrayList<>(), null) : new Frame(null, new ObjBuilder());
                    if (peek() == (c == '[' ? ']' : '}')) {
                        i++;
                        v = f.arr != null ? f.arr : f.obj.done();
                    } else {
                        stack.add(f);
                        if (f.obj != null) readKey(f);
                        continue;
                    }
                } else v = scalar(c);
                // hand v to the open containers, closing every one that ends here
                while (true) {
                    if (stack.isEmpty()) return v;
                    Frame f = stack.get(stack.size() - 1);
                    if (f.arr != null) f.arr.add(v);
                    else f.obj.set(f.key, v);
                    char d = peek();
                    if (d == ',') {
                        i++;
                        if (f.obj != null) readKey(f);
                        break;
                    }
                    if (d != (f.arr != null ? ']' : '}')) throw new NotJson();
                    i++;
                    stack.remove(stack.size() - 1);
                    v = f.arr != null ? f.arr : f.obj.done();
                }
            }
        }

        void readKey(Frame f) throws NotJson {
            if (peek() != '"') throw new NotJson();
            f.key = string();
            if (peek() != ':') throw new NotJson();
            i++;
        }

        Object scalar(char c) throws NotJson {
            if (c == '"') return string();
            if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (s.startsWith("null", i)) { i += 4; return NULL; }
            if (c == '-' || (c >= '0' && c <= '9')) return number();
            throw new NotJson();
        }

        boolean digit() { return i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9'; }

        Object number() throws NotJson {
            int st = i;
            if (s.charAt(i) == '-') i++;
            if (!digit()) throw new NotJson();
            if (s.charAt(i) == '0') i++;
            else while (digit()) i++;
            if (i < s.length() && s.charAt(i) == '.') {
                i++;
                if (!digit()) throw new NotJson();
                while (digit()) i++;
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                if (!digit()) throw new NotJson();
                while (digit()) i++;
            }
            return Double.parseDouble(s.substring(st, i));
        }

        String string() throws NotJson {
            i++; // the opening quote
            StringBuilder b = null;
            int st = i;
            while (true) {
                if (i >= s.length()) throw new NotJson();
                char c = s.charAt(i);
                if (c == '"') {
                    String out = b == null ? s.substring(st, i) : b.append(s, st, i).toString();
                    i++;
                    return out;
                }
                if (c < 0x20) throw new NotJson();
                if (c != '\\') { i++; continue; }
                if (b == null) b = new StringBuilder();
                b.append(s, st, i);
                if (i + 1 >= s.length()) throw new NotJson();
                char e = s.charAt(i + 1);
                i += 2;
                switch (e) {
                    case '"': b.append('"'); break;
                    case '\\': b.append('\\'); break;
                    case '/': b.append('/'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u':
                        if (i + 4 > s.length()) throw new NotJson();
                        int v = 0;
                        for (int k = 0; k < 4; k++) {
                            char h = s.charAt(i + k);
                            if (!isHex(h)) throw new NotJson();
                            v = v << 4 | hexVal(h);
                        }
                        b.append((char) v);
                        i += 4;
                        break;
                    default:
                        throw new NotJson();
                }
                st = i;
            }
        }
    }

    // ---- JSON.stringify ----------------------------------------------------------------------------------------------

    /** Number.prototype.toString (NaN and the infinities are written null, as JSON.stringify does). */
    static String jsNumber(double x) {
        if (Double.isNaN(x) || Double.isInfinite(x)) return "null";
        if (x == 0) return "0";
        String sign = "";
        if (x < 0) { sign = "-"; x = -x; }
        BigDecimal exact = new BigDecimal(x);
        BigDecimal r = null;
        for (int p = 1; p <= 17; p++) {
            r = exact.round(new MathContext(p, RoundingMode.HALF_EVEN));
            if (r.doubleValue() == x) break;
        }
        r = r.stripTrailingZeros();
        String digits = r.unscaledValue().toString();
        int k = digits.length(), n = k - r.scale();
        if (k <= n && n <= 21) return sign + digits + "0".repeat(n - k);
        if (0 < n && n <= 21) return sign + digits.substring(0, n) + "." + digits.substring(n);
        if (-6 < n && n <= 0) return sign + "0." + "0".repeat(-n) + digits;
        int ee = n - 1;
        String es = ee < 0 ? "-" + (-ee) : "+" + ee;
        if (k == 1) return sign + digits + "e" + es;
        return sign + digits.charAt(0) + "." + digits.substring(1) + "e" + es;
    }

    private static final String HEX = "0123456789abcdef";

    static void jsQuote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    boolean lone = Character.isHighSurrogate(c) ? !(i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1)))
                            : Character.isLowSurrogate(c) && !(i > 0 && Character.isHighSurrogate(s.charAt(i - 1)));
                    if (c < 0x20 || lone) {
                        b.append("\\u").append(HEX.charAt(c >> 12)).append(HEX.charAt(c >> 8 & 15))
                                .append(HEX.charAt(c >> 4 & 15)).append(HEX.charAt(c & 15));
                    } else b.append(c);
            }
        }
        b.append('"');
    }

    /** JSON.stringify(v) (no spaces) of a parsed JSON value; iterative, so any depth is safe. */
    @SuppressWarnings("unchecked")
    static String jsonStringify(Object root) {
        StringBuilder b = new StringBuilder();
        List<Object[]> stack = new ArrayList<>(); // {container, next index}
        Object v = root;
        while (true) {
            if (v instanceof List || v instanceof JsObject) {
                boolean arr = v instanceof List;
                int size = arr ? ((List<Object>) v).size() : ((JsObject) v).size();
                b.append(arr ? '[' : '{');
                if (size == 0) b.append(arr ? ']' : '}');
                else {
                    stack.add(new Object[] {v, 0});
                }
            } else scalarJson(b, v);
            // next value
            v = null;
            while (!stack.isEmpty()) {
                Object[] top = stack.get(stack.size() - 1);
                int idx = (Integer) top[1];
                boolean arr = top[0] instanceof List;
                int size = arr ? ((List<Object>) top[0]).size() : ((JsObject) top[0]).size();
                if (idx >= size) {
                    b.append(arr ? ']' : '}');
                    stack.remove(stack.size() - 1);
                    continue;
                }
                if (idx > 0) b.append(',');
                top[1] = idx + 1;
                if (arr) v = ((List<Object>) top[0]).get(idx);
                else {
                    jsQuote(b, ((JsObject) top[0]).keys.get(idx));
                    b.append(':');
                    v = ((JsObject) top[0]).vals.get(idx);
                }
                break;
            }
            if (v == null && stack.isEmpty()) return b.toString();
        }
    }

    private static void scalarJson(StringBuilder b, Object v) {
        if (v instanceof Boolean) b.append(((Boolean) v) ? "true" : "false");
        else if (v instanceof Double) b.append(jsNumber((Double) v));
        else if (v instanceof String) jsQuote(b, (String) v);
        else b.append("null");
    }

    /** A Java value (Map, List/array, String, Number, Boolean, null) as a parsed JSON value; null when unsupported. */
    @SuppressWarnings("unchecked")
    static Object fromJava(Object v, int depth) {
        if (depth > MAX_DEPTH) return null;
        if (v == null || v == NULL) return NULL;
        if (v instanceof String || v instanceof Boolean || v instanceof JsObject) return v;
        if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            return Double.isNaN(d) || Double.isInfinite(d) ? NULL : (Object) d;
        }
        if (v instanceof CharSequence || v instanceof Character || v instanceof Enum) return v.toString();
        if (v instanceof Map) {
            ObjBuilder o = new ObjBuilder();
            for (Map.Entry<Object, Object> e : ((Map<Object, Object>) v).entrySet()) {
                Object x = fromJava(e.getValue(), depth + 1);
                if (x == null) return null;
                o.set(String.valueOf(e.getKey()), x);
            }
            return o.done();
        }
        if (v instanceof Iterable || v instanceof Object[]) {
            List<Object> out = new ArrayList<>();
            for (Object e : v instanceof Object[] ? java.util.Arrays.asList((Object[]) v) : (Iterable<Object>) v) {
                Object x = fromJava(e, depth + 1);
                if (x == null) return null;
                out.add(x);
            }
            return out;
        }
        return null;
    }
}
