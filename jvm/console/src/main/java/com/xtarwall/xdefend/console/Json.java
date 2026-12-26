package com.xtarwall.xdefend.console;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The console artifact's own small JSON (no dependency): {@link #write} is JSON.stringify for the report bodies (no
 * spaces, '/' and non-ASCII kept, lone surrogates escaped as ES2019 does), {@link #parse} reads an answer the way
 * JSON.parse does (RFC 8259 only) into Map (last duplicate key wins) / List / String / Double / Boolean / null, bounded:
 * at most {@link #MAX_DEPTH} nested arrays or objects (a deep answer is refused, never a stack overflow).
 */
final class Json {
    private Json() {}

    static final int MAX_DEPTH = 64;

    /** thrown for anything JSON.parse would refuse, or past the depth bound */
    static final class NotJson extends Exception {
        private static final long serialVersionUID = 1L;

        NotJson(String m) { super(m, null, false, false); }
    }

    // ---- write ----------------------------------------------------------------------------------------------------

    static byte[] write(Object v) {
        StringBuilder b = new StringBuilder(256);
        writeTo(b, v);
        return b.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void writeTo(StringBuilder b, Object v) {
        if (v == null) {
            b.append("null");
        } else if (v instanceof String) {
            str(b, (String) v);
        } else if (v instanceof Boolean) {
            b.append(((Boolean) v) ? "true" : "false");
        } else if (v instanceof Integer || v instanceof Long) {
            b.append(v.toString());
        } else if (v instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) b.append(',');
                first = false;
                str(b, String.valueOf(e.getKey()));
                b.append(':');
                writeTo(b, e.getValue());
            }
            b.append('}');
        } else if (v instanceof List) {
            b.append('[');
            boolean first = true;
            for (Object x : (List<?>) v) {
                if (!first) b.append(',');
                first = false;
                writeTo(b, x);
            }
            b.append(']');
        } else {
            throw new IllegalArgumentException("json: cannot write " + v.getClass().getName());
        }
    }

    private static void str(StringBuilder b, String s) {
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
                    boolean lone = Character.isHighSurrogate(c) && !(i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1)))
                            || Character.isLowSurrogate(c) && !(i > 0 && Character.isHighSurrogate(s.charAt(i - 1)));
                    if (c < 0x20 || lone) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    // ---- parse ----------------------------------------------------------------------------------------------------

    static Object parse(String s) throws NotJson {
        Json.Parser p = new Json.Parser(s);
        p.ws();
        Object v = p.value(0);
        p.ws();
        if (p.i != s.length()) throw new NotJson("trailing data at " + p.i);
        return v;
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

        NotJson bad() { return new NotJson("not JSON at " + i); }

        Object value(int depth) throws NotJson {
            if (i >= s.length()) throw bad();
            char c = s.charAt(i);
            switch (c) {
                case '{': return object(depth + 1);
                case '[': return array(depth + 1);
                case '"': return string();
                case 't': return word("true", Boolean.TRUE);
                case 'f': return word("false", Boolean.FALSE);
                case 'n': return word("null", null);
                default:
                    if (c == '-' || c >= '0' && c <= '9') return number();
                    throw bad();
            }
        }

        Object word(String w, Object v) throws NotJson {
            if (!s.startsWith(w, i)) throw bad();
            i += w.length();
            return v;
        }

        Map<String, Object> object(int depth) throws NotJson {
            if (depth > MAX_DEPTH) throw new NotJson("nested deeper than " + MAX_DEPTH);
            i++;
            Map<String, Object> m = new LinkedHashMap<>();
            ws();
            if (i < s.length() && s.charAt(i) == '}') {
                i++;
                return m;
            }
            while (true) {
                ws();
                if (i >= s.length() || s.charAt(i) != '"') throw bad();
                String k = string();
                ws();
                if (i >= s.length() || s.charAt(i) != ':') throw bad();
                i++;
                ws();
                m.remove(k); // JSON.parse: the last duplicate wins (and takes the later position)
                m.put(k, value(depth));
                ws();
                if (i >= s.length()) throw bad();
                char c = s.charAt(i++);
                if (c == '}') return m;
                if (c != ',') throw bad();
            }
        }

        List<Object> array(int depth) throws NotJson {
            if (depth > MAX_DEPTH) throw new NotJson("nested deeper than " + MAX_DEPTH);
            i++;
            List<Object> l = new ArrayList<>();
            ws();
            if (i < s.length() && s.charAt(i) == ']') {
                i++;
                return l;
            }
            while (true) {
                ws();
                l.add(value(depth));
                ws();
                if (i >= s.length()) throw bad();
                char c = s.charAt(i++);
                if (c == ']') return l;
                if (c != ',') throw bad();
            }
        }

        String string() throws NotJson {
            i++;
            StringBuilder b = null;
            int start = i;
            while (true) {
                if (i >= s.length()) throw bad();
                char c = s.charAt(i);
                if (c == '"') {
                    String out = b == null ? s.substring(start, i) : b.append(s, start, i).toString();
                    i++;
                    return out;
                }
                if (c < 0x20) throw bad();
                if (c != '\\') {
                    i++;
                    continue;
                }
                if (b == null) b = new StringBuilder();
                b.append(s, start, i);
                if (i + 1 >= s.length()) throw bad();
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
                        if (i + 4 > s.length()) throw bad();
                        int v = 0;
                        for (int k = 0; k < 4; k++) {
                            int d = Character.digit(s.charAt(i + k), 16);
                            if (d < 0 || s.charAt(i + k) > 'f') throw bad();
                            v = v << 4 | d;
                        }
                        b.append((char) v);
                        i += 4;
                        break;
                    default: throw bad();
                }
                start = i;
            }
        }

        Double number() throws NotJson {
            int st = i;
            if (s.charAt(i) == '-') i++;
            if (i >= s.length()) throw bad();
            if (s.charAt(i) == '0') i++;
            else if (s.charAt(i) >= '1' && s.charAt(i) <= '9') { while (i < s.length() && isDigit(s.charAt(i))) i++; }
            else throw bad();
            if (i < s.length() && s.charAt(i) == '.') {
                i++;
                if (i >= s.length() || !isDigit(s.charAt(i))) throw bad();
                while (i < s.length() && isDigit(s.charAt(i))) i++;
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                if (i >= s.length() || !isDigit(s.charAt(i))) throw bad();
                while (i < s.length() && isDigit(s.charAt(i))) i++;
            }
            return Double.valueOf(s.substring(st, i));
        }

        static boolean isDigit(char c) { return c >= '0' && c <= '9'; }
    }
}
