package com.xtarwall.xdefend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * SLAM, ported from guard.js (slamPath, canonPath, parseSlams, slamReadings / slamFolds) and go/reporter.go +
 * go/slamdeny.go: a path (or a rule) Xtarwall proved for your org, sent in a VERIFIED console answer, is denied. Only
 * with a {@link Reporter} and {@link Trap#slam(boolean) Trap.slam(true)}, never with allowBlock false. Still no network
 * code: the answer reaches the guard through the reporter's {@link Reporter.Sink}.
 *
 * <p>{@link #canonPath} / {@link #slamPath} are the ONE canonical form every port reports. The deny comparison is wider
 * on purpose (a slam only ever denies more): a request is denied when ANY of its readings, under ANY of the folds, equals
 * the slam's path under the same fold. Readings (case kept): R1 = canonPath (';params' stripped BEFORE dots resolve);
 * R2 = dots resolved with ';params' KEPT, then params stripped from the surviving segments. Folds: F1 = JS toLowerCase
 * (Java's {@code toLowerCase(Locale.ROOT)} applies the same special casing: İ to i + U+0307, final sigma); F2 = each
 * code point lowercased on its own; F3 = each code point upper- then lowercased on its own.
 */
public final class Slam {
    private Slam() {}

    static final int MAX = 100;
    static final int SEEN_MAX = 1000;
    static final Pattern UUID = Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    static final Pattern METHOD = Pattern.compile("^[A-Z]{3,7}$");
    /** the rules that read the request body (rules.json "procedure" names the body) */
    static final List<String> BODY_RULES = List.of("ssrf.metadata-host", "money.negative-amount");

    /** One slam in force ({@link XDefend#slam()}). path "" = a rule slam only; ruleId "" = a path slam only. */
    public static final class Entry {
        final String id, path, method, ruleId;
        final double until;
        final String[] folds; // the deny comparison's folded forms of the case-kept path (never reported)

        Entry(String id, String path, String method, String ruleId, double until, String[] folds) {
            this.id = id;
            this.path = path;
            this.method = method;
            this.ruleId = ruleId;
            this.until = until;
            this.folds = folds;
        }

        public String id() { return id; }
        /** the canonical slam path ("" = a rule slam only) */
        public String path() { return path; }
        /** the one method the slam covers (HEAD is stored as GET and a GET slam covers HEAD) */
        public String method() { return method; }
        /** the slammed rule id ("" = a path slam only) */
        public String ruleId() { return ruleId; }
        /** until when, on the guard's clock (milliseconds) */
        public double until() { return until; }

        @Override public String toString() { return "Slam{" + id + " " + method + " " + path + " " + ruleId + "}"; }
    }

    /** Whether slams are switched on (Trap.slam) and the slams in force now. */
    public static final class State {
        final boolean on;
        final List<Entry> slams;

        State(boolean on, List<Entry> slams) {
            this.on = on;
            this.slams = Collections.unmodifiableList(new ArrayList<>(slams));
        }

        public boolean on() { return on; }
        public List<Entry> slams() { return slams; }
    }

    private static boolean badChar(String s, boolean queryToo) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '*' || Js.isJsSpace(c) || queryToo && (c == '?' || c == '#')) return true;
        }
        return false;
    }

    /**
     * The ONE canonical form a slam compares (guard.js canonPath), on an already percent-decoded path: '\' read as '/',
     * repeated slashes collapsed, ';params' stripped from every segment, '.' and '..' resolved (clamped at the root), the
     * trailing slash dropped, lower case (JS toLowerCase) unless caseSensitive.
     */
    public static String canonPath(String p, boolean caseSensitive) {
        List<String> out = new ArrayList<>();
        for (String raw : Js.split(p == null ? "" : p.replace('\\', '/'), "/")) {
            String seg = raw;
            int i = seg.indexOf(';');
            if (i >= 0) seg = seg.substring(0, i);
            if (seg.isEmpty() || seg.equals(".")) continue;
            if (seg.equals("..")) {
                if (!out.isEmpty()) out.remove(out.size() - 1);
                continue;
            }
            out.add(seg);
        }
        String c = "/" + String.join("/", out);
        return caseSensitive ? c : c.toLowerCase(Locale.ROOT);
    }

    /**
     * A slam path in its canonical form; "" = refused ("/" or anything that canonicalises to it, empty, a wildcard, a
     * query or fragment, whitespace, over 256 characters). guard.js slamPath.
     */
    public static String slamPath(String p, boolean caseSensitive) {
        try {
            if (p == null || p.length() < 2 || p.length() > 256 || !p.startsWith("/") || badChar(p, true)) return "";
            String n = Rules.context(Info.of("GET", p), false, 0).path;
            String c = canonPath(n, caseSensitive);
            if (c.length() >= 2 && c.startsWith("/") && !badChar(c, false)) return c;
            return "";
        } catch (RuntimeException | StackOverflowError e) {
            return "";
        }
    }

    // ---- the deny comparison -----------------------------------------------------------------------------------------

    private static String perCodePoint(String p, boolean upperFirst) {
        StringBuilder b = new StringBuilder(p.length());
        p.codePoints().forEach(cp -> b.appendCodePoint(Character.toLowerCase(upperFirst ? Character.toUpperCase(cp) : cp)));
        return b.toString();
    }

    /** the folded forms of a case-kept canonical path: [F1, F2, F3] (case-insensitive) or [p] */
    static String[] folds(String p, boolean caseSensitive) {
        if (caseSensitive) return new String[] {p};
        if (Js.isAscii(p)) {
            String l = Js.asciiLower(p);
            return new String[] {l, l, l};
        }
        return new String[] {p.toLowerCase(Locale.ROOT), perCodePoint(p, false), perCodePoint(p, true)};
    }

    /** the case-kept readings (R1, R2) of an already percent-decoded request path */
    static List<String> readings(String p) {
        String r1 = canonPath(p, true);
        List<String> kept = new ArrayList<>();
        for (String seg : Js.split(p.replace('\\', '/'), "/")) {
            if (seg.isEmpty() || seg.equals(".")) continue;
            if (seg.equals("..")) {
                if (!kept.isEmpty()) kept.remove(kept.size() - 1);
                continue;
            }
            kept.add(seg);
        }
        List<String> segs = new ArrayList<>();
        for (String seg : kept) {
            int i = seg.indexOf(';');
            if (i >= 0) seg = seg.substring(0, i);
            if (!seg.isEmpty()) segs.add(seg);
        }
        String r2 = "/" + String.join("/", segs);
        return r1.equals(r2) ? List.of(r1) : List.of(r1, r2);
    }

    /** every reading of a request path under every fold, computed once per request */
    static List<String[]> requestForms(String p, boolean caseSensitive) {
        List<String[]> out = new ArrayList<>();
        for (String r : readings(p)) out.add(folds(r, caseSensitive));
        return out;
    }

    /** each segment cut at its first ';' (a raw ';' only: an encoded %3B is not a delimiter here) */
    static String stripParams(String p) {
        if (p.indexOf(';') < 0) return p;
        StringBuilder b = new StringBuilder(p.length());
        boolean skip = false;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c == '/') skip = false;
            else if (c == ';') skip = true;
            if (!skip) b.append(c);
        }
        return b.toString();
    }

    /**
     * The extra reading a servlet container routes on (REVIEW-AUTO-XD034 1): the RAW path (absolute form handled, query
     * and fragment removed) with each segment's ';params' cut BEFORE percent-decoding, so {@code /admin;%2Fx} reads as
     * {@code /admin} (decoding first makes it {@code /admin;/x} -> {@code /admin/x}). null when the target has no ';'.
     */
    static String rawParamsReading(String url) {
        String raw = rawPath(url);
        if (raw.indexOf(';') < 0) return null;
        return Js.lenientDecode(stripParams(raw));
    }

    /**
     * The second raw reading (guard.js slamRawReading, REVIEW-AUTO-XD035 1): each RAW segment cut at its first raw OR
     * encoded ';' ({@code %3B} in any case, also nested {@code %253B}, {@code %25253B}, ...) before decoding, then decoded
     * once, so {@code /admin%3B%2Fx} reads as {@code /admin}. null when the raw path carries no raw or encoded ';'.
     */
    static String rawEncodedParamsReading(String url) {
        String raw = rawPath(url);
        String cut = cutRawParams(raw);
        return cut.equals(raw) ? null : Js.lenientDecode(cut);
    }

    /** the raw path of a request target: absolute form resolved, query and fragment cut, never decoded */
    static String rawPath(String url) {
        String raw = url == null || url.isEmpty() ? "/" : url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '?' || c == '#') { raw = raw.substring(0, i); break; }
        }
        return raw;
    }

    /**
     * The index in raw segment {@code s} (from {@code from}, before {@code end}) of the first raw ';' or encoded one
     * ({@code %} then any number of {@code 25}, then {@code 3B} in any case); -1 when there is none.
     */
    private static int rawParamAt(String s, int from, int end) {
        for (int i = from; i < end; i++) {
            char c = s.charAt(i);
            if (c == ';') return i;
            if (c != '%') continue;
            int j = i + 1;
            while (j + 1 < end && s.charAt(j) == '2' && s.charAt(j + 1) == '5') j += 2;
            if (j + 1 < end && s.charAt(j) == '3' && (s.charAt(j + 1) == 'B' || s.charAt(j + 1) == 'b')) return i;
        }
        return -1;
    }

    /**
     * Each RAW segment (only a raw '/' ends one) cut at its first raw or encoded ';' (guard.js cutRawParams), before any
     * percent-decoding, so an encoded '/' inside a parameter can never read as a segment boundary.
     */
    static String cutRawParams(String raw) {
        if (raw.indexOf(';') < 0 && raw.indexOf('%') < 0) return raw;
        StringBuilder b = new StringBuilder(raw.length());
        int start = 0;
        while (start <= raw.length()) {
            int end = raw.indexOf('/', start);
            if (end < 0) end = raw.length();
            int cut = rawParamAt(raw, start, end);
            b.append(raw, start, cut < 0 ? end : cut);
            if (end < raw.length()) b.append('/');
            start = end + 1;
        }
        return b.toString();
    }

    /**
     * Every reading of a request under every fold (once per request): the rules' decoded path, each decoded path view
     * the adapter routes on (Info.pathView), and the two raw readings with ';params' cut before decoding (at a literal
     * ';' only, and at a raw or encoded one). A slam only ever denies more, so the union is compared (REVIEW-AUTO-XD034 1,
     * REVIEW-AUTO-XD035 1).
     */
    static List<String[]> requestForms(String decodedPath, List<String> views, String rawUrl, boolean caseSensitive) {
        List<String> seen = new ArrayList<>();
        List<String[]> out = new ArrayList<>();
        List<String> sources = new ArrayList<>();
        sources.add(decodedPath);
        if (views != null) sources.addAll(views);
        String rr = rawParamsReading(rawUrl);
        if (rr != null) sources.add(rr);
        String re = rawEncodedParamsReading(rawUrl);
        if (re != null && !re.equals(rr)) sources.add(re);
        for (String s : sources) {
            if (s == null) continue;
            for (String r : readings(s)) {
                if (seen.contains(r)) continue;
                seen.add(r);
                out.add(folds(r, caseSensitive));
            }
        }
        return out;
    }

    static boolean foldHit(List<String[]> forms, Entry s) {
        for (String[] f : forms) {
            for (int i = 0; i < f.length && i < s.folds.length; i++) if (f[i].equals(s.folds[i])) return true;
        }
        return false;
    }

    static boolean methodHit(Entry s, String m) { return s.method.equals(m) || (s.method.equals("GET") && m.equals("HEAD")); }

    /**
     * A raw target a slam cannot read whole: a raw '#' anywhere, or a raw path (absolute form handled, query removed,
     * before decoding) longer than the path cap the rules read. Refused while any slam is active.
     */
    static boolean unreadable(String url) {
        if (url.indexOf('#') >= 0) return true;
        String raw = url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        int q = raw.indexOf('?');
        if (q >= 0) raw = raw.substring(0, q);
        return raw.length() > Rules.PATH_MAX;
    }

    /** a raw query (absolute form handled, before decoding) longer than the query cap the rules read */
    static boolean queryLong(String url) {
        String raw = url.isEmpty() ? "/" : url;
        if (Hosts.isAbsoluteTarget(raw)) raw = Hosts.absolutePathSearch(raw);
        int h = raw.indexOf('#');
        if (h >= 0) raw = raw.substring(0, h);
        int q = raw.indexOf('?');
        return q >= 0 && raw.length() - q - 1 > Rules.QUERY_MAX;
    }

    /**
     * An absolute-form target a path slam cannot read one way (guard.js slamAbsoluteSplit): an empty authority, a '\' in
     * the authority, or a WHATWG path that differs from the raw text after the authority (each decoded once, then
     * canonPath with case kept). A target the WHATWG parser rejects is read by its raw text alone, so it cannot disagree.
     */
    static boolean absoluteSplit(String url) {
        if (!Hosts.isAbsoluteTarget(url)) return false;
        String rest = url.substring(url.indexOf("://") + 3);
        int ai = -1;
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#') { ai = i; break; }
        }
        String auth = ai >= 0 ? rest.substring(0, ai) : rest;
        if (auth.isEmpty() || auth.indexOf('\\') >= 0) return true;
        String after = ai < 0 ? "/" : rest.charAt(ai) == '/' ? rest.substring(ai) : "/" + rest.substring(ai);
        String w = Hosts.whatwgPathSearch(url);
        if (w == null) return false;
        return !read(w).equals(read(after));
    }

    private static String read(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '?' || c == '#') { s = s.substring(0, i); break; }
        }
        return canonPath(Js.lenientDecode(s), true);
    }

    // ---- the answer's slam list --------------------------------------------------------------------------------------

    /**
     * Bounds the slam list of a verified answer again (guard.js parseSlams): at most 100, uuid ids, a known rule id
     * and/or a refused-if-broad path, the one method proven (HEAD read as GET), 1 s .. a day. An entry with anything
     * wrong is dropped whole.
     */
    static List<Entry> parse(List<?> list, double t, boolean caseSensitive) {
        List<Entry> out = new ArrayList<>();
        int n = Math.min(list.size(), MAX);
        for (int k = 0; k < n; k++) {
            Object x = list.get(k);
            if (!(x instanceof Map)) continue;
            Map<?, ?> s = (Map<?, ?>) x;
            Object idv = s.get("id");
            if (!(idv instanceof String) || !UUID.matcher((String) idv).matches()) continue;
            double ms = Console.clamp(s.get("seconds"), s.containsKey("seconds"), 0, 0, 86400) * 1000;
            if (!(ms > 0)) continue;
            Object rv = s.get("ruleId"), pv = s.get("path");
            boolean hasRule = rv != null, hasPath = pv != null;
            String ruleId = "", path = "";
            if (hasRule && rv instanceof String && Rules.isKnown((String) rv)) ruleId = (String) rv;
            if (hasPath && pv instanceof String) path = slamPath((String) pv, caseSensitive);
            if ((hasRule && ruleId.isEmpty()) || (hasPath && path.isEmpty()) || (ruleId.isEmpty() && path.isEmpty())) continue;
            Object mv = s.get("method");
            if (!(mv instanceof String) || !METHOD.matcher((String) mv).matches()) continue;
            String m = mv.equals("HEAD") ? "GET" : (String) mv;
            String[] f = path.isEmpty() ? new String[0] : folds(slamPath((String) pv, true), caseSensitive);
            out.add(new Entry((String) idv, path, m, ruleId, t + ms, f));
        }
        return out;
    }
}
