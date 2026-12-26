package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * The XDefend request rules, ported from rules.js (the Go port, go/rules.go, is the model). Regexes are RE2 (re2j:
 * linear time, the same dialect as Go's regexp): the "portable" forms of rules.json, and the RE2 routes for the four
 * patterns RE2 cannot read. No pattern is compiled case-insensitively: the portable forms spell every letter as a pair.
 */
final class Rules {
    private Rules() {}

    static final class Pats {
        Pattern sqliTautology, sqliUnionSelect, sqliStackedQuery, sqliTimeDelay, xssScriptOrJsUrl, bearerPrefix, jwtAlgNone,
                moneyNegativeBody, moneyNegativeQuery, scannerUa, traversal, overlong, metadataNameText, metadataLiteral,
                urlStart, authorityEnd, slashlessEnd, hostParseHint, nonAscii, portTail, wsRun, jsonEscape, ipToken, keyFile,
                handler, backstop;
    }

    static final Pats pat = new Pats();

    static Pattern compile(String name, boolean anchored) {
        Js.JsObject p = Spec.obj(Spec.at("patterns").get(name));
        String src = Spec.str(p.get("portable"));
        if (!Boolean.TRUE.equals(p.get("re2"))) src = Spec.str(p.get("re2Portable"));
        if (anchored) src = "^(?:" + src + ")";
        return Pattern.compile(src);
    }

    /** one rule, in match order */
    static final class Rule {
        final String id, family, title;
        final Predicate<Ctx> test;

        Rule(String id, String family, String title, Predicate<Ctx> test) {
            this.id = id;
            this.family = family;
            this.title = title;
            this.test = test;
        }
    }

    static final List<Rule> ALL;
    static final Set<String> DOT_SEGMENT_OK = new HashSet<>();
    static final int JWT_HEADER_MAX, URL_PARSE_MAX, SLASHLESS_MAX, MAX_BODY_DEFAULT, MAX_BODY_CAP, PATH_MAX, QUERY_MAX;

    static {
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
        for (String s : Spec.strings(Spec.at("constants").get("dotSegmentOk"))) DOT_SEGMENT_OK.add(s);
        Map<String, Predicate<Ctx>> tests = tests();
        List<Js.JsObject> rs = new ArrayList<>();
        for (Object o : Spec.list(Spec.ROOT.get("rules"))) rs.add(Spec.obj(o));
        rs.sort((a, b) -> Integer.compare(Spec.num(a.get("order")), Spec.num(b.get("order"))));
        List<Rule> all = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        for (Js.JsObject r : rs) {
            String id = Spec.str(r.get("id"));
            Predicate<Ctx> t = tests.get(id);
            if (t == null) missing.add(id);
            else all.add(new Rule(id, Spec.str(r.get("family")), Spec.str(r.get("title")), t));
        }
        if (!missing.isEmpty()) throw new IllegalStateException("xdefend: rules.json names rules this version does not implement: " + String.join(", ", missing));
        ALL = Collections.unmodifiableList(all);
    }

    /** a CharSequence view of s from an offset, with no copy (anchored matching at every position). */
    static final class From implements CharSequence {
        final String s;
        final int off;

        From(String s, int off) { this.s = s; this.off = off; }

        @Override public int length() { return s.length() - off; }

        @Override public char charAt(int i) { return s.charAt(off + i); }

        @Override public CharSequence subSequence(int a, int b) { return s.substring(off + a, off + b); }

        @Override public String toString() { return s.substring(off); }
    }

    static boolean find(Pattern p, CharSequence s) { return p.matcher(s).find(); }

    // ---- sqliTautology through its RE2 route -------------------------------------------------------------------------

    static boolean isWord(char c) { return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

    static boolean sqliTautology(String s) {
        for (int i = s.indexOf('\''); i >= 0; i = s.indexOf('\'', i + 1)) {
            Matcher m = pat.sqliTautology.matcher(new From(s, i));
            if (!m.find()) continue;
            String g1 = grp(m, 1), g2 = grp(m, 2), g3 = grp(m, 3), g5 = grp(m, 5);
            int end = i + m.end(5);
            if (g1.equals(g3) && Js.isAscii(g5) && Js.isAscii(g2) && g5.equalsIgnoreCase(g2) && (end >= s.length() || !isWord(s.charAt(end)))) return true;
        }
        return false;
    }

    private static String grp(Matcher m, int k) {
        String g = m.group(k);
        return g == null ? "" : g;
    }

    // ---- the SSRF rule (rules.js ssrfUnits, ssrfHit) -----------------------------------------------------------------

    static final char MARK = '￿', QUOTE = '￾';

    @SuppressWarnings("unchecked")
    static void walkStrings(Object root, List<String> units) {
        List<Object> stack = new ArrayList<>();
        stack.add(root);
        while (!stack.isEmpty()) {
            Object v = stack.remove(stack.size() - 1);
            if (v instanceof String) units.add((String) v);
            else if (v instanceof List) {
                List<Object> x = (List<Object>) v;
                for (int i = x.size() - 1; i >= 0; i--) stack.add(x.get(i));
            } else if (v instanceof Js.JsObject) {
                Js.JsObject o = (Js.JsObject) v;
                for (int i = 0; i < o.size(); i++) { // as the Go port: every key now, the values pushed in order
                    units.add(o.keys.get(i));
                    stack.add(o.vals.get(i));
                }
            }
        }
    }

    /** every JSON escape of a body text undone in one pass (rules.js JSON_ESC): \" becomes QUOTE, a bad escape MARK. */
    static String undoEscapes(String body) {
        Matcher m = pat.jsonEscape.matcher(body);
        List<int[]> ms = new ArrayList<>();
        while (m.find()) ms.add(new int[] {m.start(), m.end(), m.start(1), m.end(1), m.start(2), m.end(2)});
        if (ms.isEmpty()) return body;
        StringBuilder b = new StringBuilder(body.length());
        int last = 0;
        for (int k = 0; k < ms.size(); k++) {
            int[] x = ms.get(k);
            b.append(body, last, x[0]);
            last = x[1];
            if (x[2] >= 0) {
                int v = Integer.parseInt(body.substring(x[2], x[3]), 16);
                b.append((char) v); // a pair or a lone surrogate stays exactly as JS leaves it
                if (v == '"') b.setCharAt(b.length() - 1, QUOTE);
            } else if (x[4] >= 0) {
                char c = body.charAt(x[4]);
                switch (c) {
                    case '"': b.append(QUOTE); break;
                    case '\\': b.append('\\'); break;
                    case '/': b.append('/'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    default:
                }
            } else b.append(MARK);
        }
        b.append(body, last, body.length());
        return b.toString();
    }

    static List<String> ssrfUnits(Ctx c) {
        List<String> units = new ArrayList<>();
        units.add(c.path);
        for (String[] p : c.params) {
            units.add(p[0]);
            if (p[1] != null) units.add(p[1]);
        }
        if (c.bodyObj != null) {
            walkStrings(c.bodyObj, units);
            return units;
        }
        if (c.body.isEmpty()) return units;
        try {
            walkStrings(Js.jsonParse(c.body), units);
            return units;
        } catch (Js.NotJson e) {
            // read the text below
        }
        String t = undoEscapes(c.body);
        for (String raw : Js.split(t, "\"")) {
            String piece = raw.indexOf(QUOTE) >= 0 ? raw.replace(QUOTE, '"') : raw;
            units.add(piece);
            if (piece.indexOf('%') >= 0) units.add(Js.lenientDecode(piece));
            if (piece.indexOf('&') >= 0) {
                for (String part : Js.split(piece, "&")) {
                    units.add(part);
                    if (part.indexOf('%') >= 0) units.add(Js.lenientDecode(part));
                }
            }
        }
        return units;
    }

    /** re2j's split with Go semantics (every piece kept) */
    static List<String> splitRe(Pattern p, String s) {
        List<String> out = new ArrayList<>();
        Matcher m = p.matcher(s);
        int last = 0;
        while (m.find()) {
            if (m.end() == m.start() && m.start() == last && last != 0) continue;
            out.add(s.substring(last, m.start()));
            last = m.end();
        }
        out.add(s.substring(last));
        return out;
    }

    static boolean markInUrl(String u) {
        for (String run : splitRe(pat.wsRun, u)) {
            int m = run.lastIndexOf(MARK);
            if (m > 0 && find(pat.urlStart, run.substring(0, m))) return true;
        }
        return false;
    }

    static String dropCrLfTab(String s) {
        if (s.indexOf('\t') < 0 && s.indexOf('\n') < 0 && s.indexOf('\r') < 0) return s;
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\t' && c != '\n' && c != '\r') b.append(c);
        }
        return b.toString();
    }

    static boolean ssrfHit(Ctx c) {
        int parses = 0;
        for (String raw : ssrfUnits(c)) {
            if (Hosts.bareHit(raw)) return true;
            if (raw.length() < 3 || (raw.indexOf(':') < 0 && raw.indexOf('/') < 0 && raw.indexOf('\\') < 0)) continue;
            String u = dropCrLfTab(raw);
            if (u.indexOf(MARK) >= 0 && markInUrl(u)) return true;
            Matcher m = pat.urlStart.matcher(u);
            while (m.find()) {
                int from = m.end(), to = u.length();
                char last = u.charAt(m.end() - 1);
                if (last == '/' || last == '\\') {
                    Matcher e = pat.authorityEnd.matcher(new From(u, from));
                    if (e.find()) to = from + e.start();
                } else {
                    Matcher e = pat.slashlessEnd.matcher(new From(u, from));
                    if (e.find()) to = from + e.start();
                    if (to - from > SLASHLESS_MAX) return true;
                }
                String authority = Hosts.stripHostIgnored(u.substring(from, to));
                String host = authority.substring(authority.lastIndexOf('@') + 1);
                if (!find(pat.hostParseHint, host) && !find(pat.nonAscii, host)) continue;
                if (++parses > URL_PARSE_MAX) return true;
                String h = Hosts.whatwgAuthorityHost(authority);
                if (h == null) {
                    if (!host.startsWith("[")) {
                        String hh = host;
                        Matcher pt = pat.portTail.matcher(hh);
                        if (pt.find()) hh = hh.substring(0, pt.start());
                        if (Hosts.embeddedHit(Js.lower(hh))) return true;
                    }
                    continue;
                }
                h = Js.lower(h);
                if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
                if (Hosts.hostHit(h) || Hosts.embeddedHit(h)) return true;
            }
        }
        return false;
    }

    // ---- the secret-file, traversal and XSS rules --------------------------------------------------------------------

    static boolean secretPath(String p) {
        List<String> vs = new ArrayList<>();
        vs.add(p);
        String twice = Js.lenientDecode(p);
        if (!twice.equals(p)) vs.add(twice);
        for (String v : vs) {
            for (String seg : Js.splitAny(v, "/\\")) {
                if (seg.startsWith(".") && !DOT_SEGMENT_OK.contains(Js.lower(seg))) return true;
                if (find(pat.keyFile, seg)) return true;
            }
        }
        return false;
    }

    static String travelView(String v) {
        List<String> segs = Js.split(Js.lenientDecode(v).replace('\\', '/'), "/");
        List<String> out = new ArrayList<>();
        for (int i = 0; i < segs.size(); i++) {
            String x = segs.get(i);
            if ((!x.isEmpty() && !x.equals(".")) || i == 0) out.add(x);
        }
        return String.join("/", out);
    }

    static boolean isAlphaAt(String s, int i) {
        if (i >= s.length()) return false;
        char c = s.charAt(i);
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    static boolean isTagSpace(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'; }

    /** the one-pass tag tokenizer of rules.js (HTML spec tag states) */
    static boolean hasEventHandler(String s) {
        final int text = 0, tagName = 1, beforeName = 2, name = 3, afterName = 4, beforeValue = 5, dq = 6, sq = 7, unquoted = 8,
                afterQuoted = 9, selfClosing = 10;
        int st = text, i = 0, n = s.length();
        while (i < n) {
            char ch = s.charAt(i);
            switch (st) {
                case text:
                    if (ch == '<' && isAlphaAt(s, i + 1)) {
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
                    if (ch == '/' || ch == '>') {
                        st = afterName;
                        continue;
                    }
                    if (find(pat.handler, new From(s, i))) return true;
                    st = name;
                    break;
                case name:
                    if (isTagSpace(ch) || ch == '/' || ch == '>') {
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
                    else {
                        if (find(pat.handler, new From(s, i))) return true;
                        st = name;
                    }
                    break;
                case beforeValue:
                    if (!isTagSpace(ch)) {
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
                    else {
                        st = beforeName;
                        continue;
                    }
                    break;
                default: // selfClosing
                    if (ch == '>') st = text;
                    else {
                        st = beforeName;
                        continue;
                    }
            }
            i++;
        }
        return false;
    }

    static boolean handlerBackstop(String s) {
        int i = s.indexOf('<');
        while (i >= 0) {
            if (!isAlphaAt(s, i + 1)) {
                i = s.indexOf('<', i + 1);
                continue;
            }
            int end = s.indexOf('>', i);
            String piece = end >= 0 ? s.substring(i, end) : s.substring(i);
            if (find(pat.backstop, piece)) return true;
            if (end < 0) return false;
            i = s.indexOf('<', end + 1);
        }
        return false;
    }

    static boolean xssUnit(String s) { return s.indexOf('<') >= 0 && (hasEventHandler(s) || handlerBackstop(s)); }

    static boolean isJwtChar(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '/' || c == '=' || c == '-';
    }

    static boolean jwtAlgNone(Ctx c) {
        String a = c.header("authorization");
        Matcher p = pat.bearerPrefix.matcher(a);
        if (!p.find() || p.start() != 0) return false;
        int start = p.end(), max = JWT_HEADER_MAX, end = start;
        while (end < a.length() && end - start <= max && isJwtChar(a.charAt(end))) end++;
        String seg = a.substring(start, end);
        if (start - 6 + seg.length() > max) return true;
        String m1 = seg.replace("=", "");
        if (m1.length() < 2 || end >= a.length() || a.charAt(end) != '.') return false;
        String b = m1.replace('-', '+').replace('_', '/') + "===".substring((m1.length() + 3) % 4);
        String text = Js.atob(b);
        if (text == null) return false;
        if (find(pat.jwtAlgNone, text)) return true;
        try {
            Object h = Js.jsonParse(text);
            if (!(h instanceof Js.JsObject)) return false;
            Object alg = ((Js.JsObject) h).get("alg");
            return alg instanceof String && Js.lower((String) alg).equals("none");
        } catch (Js.NotJson e) {
            return false;
        }
    }

    static String pq(Ctx c) { return c.path + " " + c.query; }

    static Map<String, Predicate<Ctx>> tests() {
        Map<String, Predicate<Ctx>> t = new HashMap<>();
        t.put("probe.secret-file", c -> {
            if (secretPath(c.path)) return true;
            for (String v : c.paths) if (secretPath(v)) return true;
            return false;
        });
        t.put("sqli.tautology", c -> sqliTautology(pq(c)));
        t.put("sqli.union-select", c -> find(pat.sqliUnionSelect, pq(c)));
        t.put("sqli.stacked-query", c -> find(pat.sqliStackedQuery, pq(c)));
        t.put("sqli.time-delay", c -> find(pat.sqliTimeDelay, pq(c)));
        t.put("traversal.parent-dir", c -> {
            if (find(pat.traversal, travelView(c.path))) return true;
            for (String v : c.paths) if (find(pat.traversal, travelView(v))) return true;
            for (String[] p : c.params) if (find(pat.traversal, travelView(p[1] != null ? p[1] : p[0]))) return true;
            return false;
        });
        t.put("ssrf.metadata-host", c -> Hosts.bareHit(pq(c) + " " + c.body) || ssrfHit(c));
        t.put("xss.script-tag", c -> {
            if (find(pat.xssScriptOrJsUrl, c.query)) return true;
            for (String x : c.parts) if (xssUnit(x)) return true;
            for (String[] p : c.params) if (xssUnit(p[0]) || (p[1] != null && xssUnit(p[1]))) return true;
            return false;
        });
        t.put("authz.jwt-alg-none", Rules::jwtAlgNone);
        t.put("encoding.overlong", c -> c.malformed);
        t.put("money.negative-amount", c -> find(pat.moneyNegativeBody, c.body) || find(pat.moneyNegativeQuery, c.query));
        t.put("probe.scanner-ua", c -> find(pat.scannerUa, c.header("user-agent")));
        return t;
    }

    // ---- the request context -----------------------------------------------------------------------------------------

    static final class Ctx {
        String method = "GET", path = "/", query = "", body = "";
        final List<String[]> params = new ArrayList<>();
        final List<String> parts = new ArrayList<>();
        /** the adapter's decoded path views (Info.pathView), for the path rules only */
        final List<String> paths = new ArrayList<>();
        boolean malformed;
        Map<String, String> headers = Collections.emptyMap();
        Object bodyObj; // a parsed JSON object or array, walked whole by the SSRF rule
        /** the body text was cut at maxBody, or could not be read as text at all (rules.js requestContext truncated) */
        boolean truncated;

        String header(String name) {
            String v = headers.get(name);
            return v == null ? "" : v;
        }
    }

    static int clampMaxBody(int mb) {
        if (mb == 0) mb = MAX_BODY_DEFAULT;
        return Math.max(0, Math.min(mb, MAX_BODY_CAP));
    }

    static String slice(String s, int n) { return s.length() <= n ? s : s.substring(0, Math.max(0, n)); }

    static String decParam(String x) { return Js.lenientDecode(x.replace('+', ' ')); }

    /**
     * the body text and, for a parsed object or array, the value the SSRF rule walks; [2] = Boolean.TRUE when a parsed
     * value could not be read as JSON text at all (a cycle, nesting past Js.MAX_DEPTH or the stack, an unsupported type)
     */
    static Object[] normalizeBody(Object b, int maxBody) {
        if (b == null) return new Object[] {"", null};
        if (b instanceof String) return new Object[] {slice((String) b, maxBody), null};
        if (b instanceof byte[]) return new Object[] {slice(Js.utf8Text((byte[]) b), maxBody), null};
        if (b instanceof Info.JsonText) {
            String t = ((Info.JsonText) b).text;
            try {
                return parsedBody(Js.jsonParse(t), maxBody);
            } catch (Js.NotJson e) {
                return new Object[] {slice(t, maxBody), null};
            }
        }
        Object v;
        try {
            v = Js.fromJava(b, 0);
        } catch (StackOverflowError e) {
            v = null;
        }
        if (v == null) return new Object[] {"", null, Boolean.TRUE};
        return parsedBody(v, maxBody);
    }

    static Object[] parsedBody(Object v, int maxBody) {
        if (v instanceof Js.JsObject || v instanceof List) return new Object[] {slice(Js.jsonStringify(v), maxBody), v};
        if (v instanceof String) return new Object[] {slice((String) v, maxBody), null};
        return new Object[] {"", null}; // a number, true, false or null: JS inspects no body
    }

    /** the context the rules read (rules.js requestContext) */
    static Ctx context(Info info, boolean inspectBody, int maxBody) {
        maxBody = clampMaxBody(maxBody);
        String raw = info.url == null || info.url.isEmpty() ? "/" : info.url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        int h = raw.indexOf('#');
        if (h >= 0) raw = raw.substring(0, h);
        String rawPath = raw, rawQuery = "";
        int q = raw.indexOf('?');
        if (q >= 0) { rawPath = raw.substring(0, q); rawQuery = raw.substring(q + 1); }
        rawPath = slice(rawPath, PATH_MAX);
        rawQuery = slice(rawQuery, QUERY_MAX);
        Ctx c = new Ctx();
        c.headers = info.headers;
        if (inspectBody) {
            Object[] nb = normalizeBody(info.body, Integer.MAX_VALUE);
            String full = (String) nb[0];
            c.body = slice(full, maxBody);
            c.bodyObj = nb[1];
            // a parsed value this port cannot read as JSON text was never read: unread, as a cut body is (rules.js:
            // JSON.stringify threw); a slammed body-reading rule refuses it
            c.truncated = nb.length > 2 || full.length() > maxBody;
        }
        List<String> qs = new ArrayList<>();
        if (!rawQuery.isEmpty()) {
            for (String p : Js.split(rawQuery, "&")) {
                int i = p.indexOf('=');
                if (i >= 0) {
                    String k = decParam(p.substring(0, i)), v = decParam(p.substring(i + 1));
                    c.params.add(new String[] {k, v});
                    qs.add(k + "=" + v);
                    c.parts.add(decParam(p));
                } else {
                    String k = decParam(p);
                    c.params.add(new String[] {k, null});
                    qs.add(k);
                }
            }
        }
        c.method = info.method == null || info.method.isEmpty() ? "GET" : info.method.toUpperCase(java.util.Locale.ROOT);
        c.path = Js.lenientDecode(rawPath);
        if (c.path.isEmpty()) c.path = "/";
        for (String v : info.pathViews) if (!v.equals(c.path)) c.paths.add(v);
        c.query = String.join("&", qs);
        c.malformed = find(pat.overlong, rawPath) || find(pat.overlong, rawQuery);
        return c;
    }

    /** whether id is a rule this version knows */
    static boolean isKnown(String id) {
        for (Rule r : ALL) if (r.id.equals(id)) return true;
        return false;
    }

    static Rule match(Ctx c, List<Rule> rules) {
        for (Rule r : rules) if (r.test.test(c)) return r;
        return null;
    }
}
