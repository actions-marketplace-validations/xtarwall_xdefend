package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.DoubleSupplier;

/**
 * Your decoys, as in JavaScript: decoy routes (a touch answers 404), canary keys (a credential header carrying one
 * answers 401; only the SHA-256 of each planted value is kept) and honey records. Give it to {@link Options#decoys}.
 *
 * <pre>{@code
 * DecoyGuard d = DecoyGuard.builder().route("d1", "/admin-old").canary("d2", DecoyGuard.canarySha256("ck_live_...")).build();
 * }</pre>
 */
public final class DecoyGuard {
    static final List<String> CREDENTIAL_HEADERS;
    static final double BLOCK_SECONDS_MAX;
    static final int BLOCK_TABLE_MAX;

    static {
        Js.JsObject d = Spec.at("decoys");
        CREDENTIAL_HEADERS = Spec.strings(d.get("credentialHeaders"));
        BLOCK_SECONDS_MAX = Spec.dbl(d.get("blockSecondsMax"));
        BLOCK_TABLE_MAX = Spec.num(d.get("blockTableMax"));
    }

    /** WHERE a canary was planted (operator config, never read from a request), so a hit says where the value was
     *  stolen from. A closed list, exactly as client.js has it: anything else is refused when the decoy guard is built
     *  (docs/CANARY-LOCATIONS.md). {@link Avad#PLACEMENTS} keeps its own copy; a test keeps the copies equal. */
    public static final List<String> CANARY_LOCATIONS = Collections.unmodifiableList(Arrays.asList(
            "env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"));

    /** a decoy that was touched: its id and "route" or "canary" */
    public static final class Hit {
        public final String decoyId, kind;

        /** the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie) */
        public final boolean basic;

        /** a canary configured with a location: where it was planted (one of {@link #CANARY_LOCATIONS}); null otherwise */
        public final String location;

        /** a canary hit: the configured header name that presented it, ASCII-lowercased (client.js inspect() hit.header);
         *  null for a route */
        public final String header;

        /** a canary hit: how it was presented, "bearer", "token", "basic" or "plain" (client.js hit.scheme); null for a route */
        public final String scheme;

        Hit(String id, String kind) { this(id, kind, false, null); }

        Hit(String id, String kind, boolean basic) { this(id, kind, basic, null); }

        Hit(String id, String kind, boolean basic, String location) { this(id, kind, basic, location, null, null); }

        Hit(String id, String kind, boolean basic, String location, String header, String scheme) {
            decoyId = id; this.kind = kind; this.basic = basic; this.location = location; this.header = header; this.scheme = scheme;
        }
    }

    /** Builds a DecoyGuard. */
    public static final class Builder {
        final Map<String, String> routes = new HashMap<>(), records = new HashMap<>();
        // {decoyId, sha256, location (null = none)} in order; validated by build(), at config time
        final List<String[]> canaries = new ArrayList<>();
        List<String> cred;
        double blockSeconds;
        DoubleSupplier now;

        /** a decoy route: the exact path (no query) */
        public Builder route(String decoyId, String path) { routes.put(path, decoyId); return this; }

        /** a canary key, by the SHA-256 hex of the planted value */
        public Builder canary(String decoyId, String sha256Hex) { return canary(decoyId, sha256Hex, null); }

        /** a canary key planted in {@code location} (one of {@link #CANARY_LOCATIONS}; null = no location). A location
         *  not on the list (wrong case, empty) or one sha256 given two different locations makes {@link #build} throw. */
        public Builder canary(String decoyId, String sha256Hex, String location) {
            canaries.add(new String[] {decoyId, sha256Hex.toLowerCase(Locale.ROOT), location});
            return this;
        }

        /** every canary {@link #mintCanaries} returned */
        public Builder canaries(List<MintedCanary> minted) {
            for (MintedCanary c : minted) canary(c.decoyId, c.sha256, c.location);
            return this;
        }

        /** a honey record, by its reference */
        public Builder record(String decoyId, String ref) { records.put(ref, decoyId); return this; }

        /** the headers a canary is looked for in (default: authorization, x-api-key) */
        public Builder credentialHeaders(List<String> names) { cred = new ArrayList<>(names); return this; }

        /** how long {@link #report} blocks a source in this decoy guard (default 0 = never; at most a day) */
        public Builder blockSeconds(double s) { blockSeconds = s; return this; }

        public Builder now(DoubleSupplier clock) { now = clock; return this; }

        /** @throws IllegalArgumentException a canary location not on {@link #CANARY_LOCATIONS}, or one sha256 given two
         *  different locations (a typo stops the app at start-up, never at request time) */
        public DecoyGuard build() { return new DecoyGuard(this); }
    }

    public static Builder builder() { return new Builder(); }

    final Map<String, String> routes, canaries, records;
    /** the routes by their canonical spelling (XD042, canonicalPath) */
    final Map<String, String> canon = new HashMap<>();
    /** sha256 -> location, only for canaries configured with one (each value is the list's own string) */
    final Map<String, String> canaryLocations;
    final List<String> cred;
    final double blockMs;
    final DoubleSupplier now;
    private final Map<String, Double> blocked = new HashMap<>();

    private DecoyGuard(Builder b) {
        for (String r : b.routes.keySet()) refuseNonCanonicalRoute(r);
        routes = new HashMap<>(b.routes);
        for (Map.Entry<String, String> e : b.routes.entrySet()) canon.put(canonicalPath(e.getKey()), e.getValue());
        // refused HERE, at config time: a location not on the list, and the same sha256 given two different locations
        // (none counts as one: a hit would be ambiguous). The same sha256 with the same location again is fine.
        canaries = new HashMap<>();
        canaryLocations = new HashMap<>();
        for (String[] c : b.canaries) {
            String loc = c[2];
            if (loc != null) {
                int at = CANARY_LOCATIONS.indexOf(loc);
                if (at < 0) throw new IllegalArgumentException("decoy guard: canary " + Js.jsonStringify(String.valueOf(c[0])) + " location "
                        + Js.jsonStringify(loc) + " is not one of " + String.join(", ", CANARY_LOCATIONS) + " (leave it out for no location)");
                loc = CANARY_LOCATIONS.get(at);
            }
            if (canaries.containsKey(c[1])) {
                String prev = canaryLocations.get(c[1]);
                if (prev == null ? loc != null : !prev.equals(loc)) throw new IllegalArgumentException("decoy guard: canary sha256 "
                        + c[1].substring(0, Math.min(12, c[1].length())) + "... is given two different locations (" + (prev == null ? "none" : prev)
                        + ", " + (loc == null ? "none" : loc) + "): mint one value per location (mintCanaries)");
            }
            canaries.put(c[1], c[0]);
            if (loc != null) canaryLocations.put(c[1], loc);
        }
        records = new HashMap<>(b.records);
        cred = b.cred != null ? b.cred : CREDENTIAL_HEADERS;
        double bs = Double.isNaN(b.blockSeconds) ? 0 : b.blockSeconds;
        blockMs = Math.max(0, Math.min(bs, BLOCK_SECONDS_MAX)) * 1000;
        now = b.now != null ? b.now : () -> System.currentTimeMillis();
    }

    /** the SHA-256 hex of a planted canary value (its UTF-8 bytes) */
    public static String canarySha256(String value) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(Js.utf8(value));
            StringBuilder b = new StringBuilder();
            for (byte x : d) b.append(String.format("%02x", x & 0xFF));
            return b.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static final String JS_WS = "[\\x09-\\x0d \\x{a0}\\x{1680}\\x{2000}-\\x{200a}\\x{2028}\\x{2029}\\x{202f}\\x{205f}\\x{3000}\\x{feff}]";
    static final Pattern BEARER = Pattern.compile("^((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))" + JS_WS + "+([^\\n\\r\\x{2028}\\x{2029}]+)$");
    static final Pattern BASIC = Pattern.compile("^[bB][aA][sS][iI][cC]" + JS_WS + "+([A-Za-z0-9+/=]+)$");

    static String pathOnly(String url) {
        String s = url == null || url.isEmpty() ? "/" : url;
        String p;
        if (Hosts.isAbsoluteTarget(s)) p = Hosts.absolutePathSearch(s);
        else p = s;
        int i = -1;
        for (int k = 0; k < p.length(); k++) {
            if (p.charAt(k) == '?' || p.charAt(k) == '#') { i = k; break; }
        }
        if (i >= 0) p = p.substring(0, i);
        return p.isEmpty() ? "/" : p;
    }

    static List<String> credential(String v) { return credential(v, null); }

    /** the keys in one credential header value (a Bearer / Token value, both halves of Basic, or the value); scheme[0]
     *  (when given) is set to how they were presented, from the same match that yields them: the scheme word
     *  ASCII-lowercased ("bearer" | "token"), "basic" or "plain" (client.js credentialsOf) */
    static List<String> credential(String v, String[] scheme) {
        List<String> out = new ArrayList<>();
        if (v == null || v.isEmpty() || v.length() > 4096) return out;
        Matcher m = BEARER.matcher(v);
        if (m.find()) {
            out.add(Js.jsTrim(m.group(2)));
            if (scheme != null) scheme[0] = Js.asciiLower(m.group(1));
            return out;
        }
        m = BASIC.matcher(v);
        if (m.find()) {
            String t = Js.atob(m.group(1));
            if (t != null) {
                int c = t.indexOf(':');
                out.add(c < 0 ? t : t.substring(0, c));
                out.add(c < 0 ? "" : t.substring(c + 1));
            }
            if (scheme != null) scheme[0] = "basic";
            return out;
        }
        out.add(Js.jsTrim(v));
        if (scheme != null) scheme[0] = "plain";
        return out;
    }

    /** headers a cross-site page can make a browser send without a preflight the app allows (cookies, the
     *  CORS-safelisted request headers): client.js BROWSER_SENDABLE */
    static final List<String> BROWSER_SENDABLE = Collections.unmodifiableList(Arrays.asList("cookie", "accept", "accept-language", "content-language", "content-type"));

    /** how strongly a canary match proves a scripted use (client.js presentationRank): 0 = a header a browser cannot send
     *  on its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie / CORS-safelisted
     *  header. The lowest rank wins; a tie keeps the first match in credentialHeaders order. */
    static int presentationRank(String scheme, String header) {
        return "basic".equals(scheme) ? 1 : BROWSER_SENDABLE.contains(header) ? 2 : 0;
    }

    List<String> credentials(Info info) {
        List<String> out = new ArrayList<>();
        for (String n : cred) {
            String ln = n.toLowerCase(Locale.ROOT);
            out.addAll(credential(info.headers.get(ln)));
            List<String> raw = info.rawHeaders.get(ln);
            if (raw != null) for (String v : raw) out.addAll(credential(v));
        }
        out.removeIf(String::isEmpty);
        return out;
    }

    /** the decoy this request touched, or null */
    public Hit inspect(Info info) {
        String p = pathOnly(info.url);
        String r = routes.get(p);
        if (r == null && p.length() > 1 && p.endsWith("/")) r = routes.get(p.substring(0, p.length() - 1));
        // each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
        String cutP = Slam.cutRawParams(p);
        if (r == null && !cutP.equals(p)) {
            r = routes.get(cutP);
            if (r == null && cutP.length() > 1 && cutP.endsWith("/")) r = routes.get(cutP.substring(0, cutP.length() - 1));
        }
        // the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
        if (r == null) {
            String k = canonicalPath(p);
            r = canon.get(k);
            if (r == null && k.length() > 1 && k.endsWith("/")) r = canon.get(k.substring(0, k.length() - 1));
        }
        if (r != null) return new Hit(r, "route");
        for (String v : info.pathViews) {
            String rv = routes.get(v);
            if (rv == null && v.length() > 1 && v.endsWith("/")) rv = routes.get(v.substring(0, v.length() - 1));
            if (rv != null) return new Hit(rv, "route");
        }
        if (!canaries.isEmpty()) {
            // every presented credential is checked and the strongest match is reported (presentationRank), so a canary
            // also sent in a header a browser cannot send on its own (x-api-key, Bearer) is never reported as its cookie /
            // Basic copy; a tie keeps the first match in credentialHeaders order
            Hit best = null;
            int bestRank = 3;
            for (String n : cred) {
                String ln = n.toLowerCase(Locale.ROOT);
                // the reported name: ASCII-only lowercase, as client.js asciiLower (toLowerCase would fold a Kelvin sign)
                String header = Js.asciiLower(n);
                List<String> vals = new ArrayList<>();
                String joined = info.headers.get(ln);
                if (joined != null) vals.add(joined);
                List<String> raw = info.rawHeaders.get(ln);
                if (raw != null) vals.addAll(raw);
                for (String v : vals) {
                    String[] scheme = new String[1];
                    List<String> keys = credential(v, scheme);
                    boolean basic = "basic".equals(scheme[0]);
                    for (String c : keys) {
                        if (c.isEmpty()) continue;
                        String h = canarySha256(c);
                        String id = canaries.get(h);
                        if (id == null) continue;
                        int rank = presentationRank(scheme[0], header);
                        if (rank < bestRank) {
                            // location only when one was configured: an existing config gets exactly today's hit
                            best = new Hit(id, "canary", basic, canaryLocations.get(h), header, scheme[0]);
                            bestRank = rank;
                        }
                    }
                }
            }
            if (best != null) return best;
        }
        return null;
    }

    /** whether ip's source was blocked by {@link #report} */
    public synchronized boolean isBlocked(String ip) {
        String k = XDefend.sourceKey(ip);
        if (k.isEmpty() || blockMs == 0) return false;
        Double until = blocked.get(k);
        if (until == null) return false;
        if (until <= now.getAsDouble()) {
            blocked.remove(k);
            return false;
        }
        return true;
    }

    /** reports a decoy touched outside the guard (a honey record read, a canary seen elsewhere); blocks the source here */
    public synchronized void report(String decoyId, Info info) {
        String k = XDefend.sourceKey(info.ip);
        if (k.isEmpty() || blockMs <= 0) return;
        double t = now.getAsDouble();
        if (!blocked.containsKey(k) && blocked.size() >= BLOCK_TABLE_MAX) {
            String soonest = null;
            double first = 0;
            Iterator<Map.Entry<String, Double>> it = blocked.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Double> e = it.next();
                if (e.getValue() <= t) { it.remove(); continue; }
                if (soonest == null || e.getValue() < first) { soonest = e.getKey(); first = e.getValue(); }
            }
            if (blocked.size() >= BLOCK_TABLE_MAX && soonest != null) blocked.remove(soonest);
        }
        blocked.put(k, t + blockMs);
    }

    /** a honey record was read: reports its decoy; true when ref is one of yours */
    public boolean recordRead(String ref, Info info) {
        String id = records.get(ref);
        if (id == null || id.isEmpty()) return false;
        report(id, info);
        return true;
    }

    /** real vendor key shapes a canary must never imitate (secret scanners and push protection act on them); the same
     *  list as client.js VENDOR_KEY_PREFIXES */
    static final List<String> VENDOR_KEY_PREFIXES = Collections.unmodifiableList(Arrays.asList("sk_live_", "sk_test_", "rk_live_", "rk_test_",
            "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
            "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_", "sg.", "sq0", "dop_v1_", "hf_"));
    static final String B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    private static final SecureRandom RNG = new SecureRandom();

    /** one value to plant: put {@code value} in {@code location}, then throw it away (shown once; never kept by the guard) */
    public static final class PlantedCanary {
        public final String decoyId, location, value;

        PlantedCanary(String decoyId, String location, String value) { this.decoyId = decoyId; this.location = location; this.value = value; }
    }

    /** what the decoy guard is given ({@link Builder#canaries}): the decoy id, the SHA-256 hex of the value, the location */
    public static final class MintedCanary {
        public final String decoyId, sha256, location;

        MintedCanary(String decoyId, String sha256, String location) { this.decoyId = decoyId; this.sha256 = sha256; this.location = location; }
    }

    /** {@link #mintCanaries}: {@code plant} (the values, shown once) and {@code canaries} (no value, for the decoy guard) */
    public static final class Minted {
        public final List<PlantedCanary> plant;
        public final List<MintedCanary> canaries;

        Minted(List<PlantedCanary> plant, List<MintedCanary> canaries) {
            this.plant = Collections.unmodifiableList(plant);
            this.canaries = Collections.unmodifiableList(canaries);
        }
    }

    static boolean prefixOk(String p) {
        // the whole string, by hand (no regex anchoring to get wrong): ^[A-Za-z][A-Za-z0-9_-]{1,15}$
        if (p == null || p.length() < 2 || p.length() > 16) return false;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            boolean letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            if (i == 0 ? !letter : !(letter || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
        }
        return true;
    }

    /** {@link #mintCanaries(List, String, String, int)} with idPrefix "canary-" and 32 random characters */
    public static Minted mintCanaries(List<String> locations, String prefix) { return mintCanaries(locations, prefix, "canary-", 32); }

    /**
     * Mint one DISTINCT canary per location (so one hit names one location), once, in a setup script, never on the request
     * path. {@code prefix} is REQUIRED (no default: a default shape would be public): 2-16 characters, a letter first, then
     * letters, digits, _ or -, never a real vendor key shape. {@code idPrefix} (null = "canary-") + the location is each
     * decoyId; {@code length} random base62 characters (16 to 128) from {@link SecureRandom}, bytes >= 248 drawn again.
     * @throws IllegalArgumentException empty locations, a location not on the list or listed twice, a bad prefix or length
     */
    public static Minted mintCanaries(List<String> locations, String prefix, String idPrefix, int length) {
        if (locations == null || locations.isEmpty()) throw new IllegalArgumentException("mintCanaries: locations must be a non-empty array");
        if (!prefixOk(prefix)) throw new IllegalArgumentException("mintCanaries: opts.prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)");
        String lower = prefix.toLowerCase(Locale.ROOT);
        for (String v : VENDOR_KEY_PREFIXES) {
            if (lower.startsWith(v)) throw new IllegalArgumentException("mintCanaries: prefix " + Js.jsonStringify(prefix) + " looks like a real vendor key (" + v + "); use a prefix of your own");
        }
        String idp = idPrefix == null ? "canary-" : idPrefix;
        if (length < 16 || length > 128) throw new IllegalArgumentException("mintCanaries: length must be an integer from 16 to 128");
        List<String> seen = new ArrayList<>();
        List<PlantedCanary> plant = new ArrayList<>();
        List<MintedCanary> canaries = new ArrayList<>();
        byte[] buf = new byte[length];
        for (String location : locations) {
            int at = location == null ? -1 : CANARY_LOCATIONS.indexOf(location);
            if (at < 0) throw new IllegalArgumentException("mintCanaries: location " + (location == null ? "null" : Js.jsonStringify(location)) + " is not one of " + String.join(", ", CANARY_LOCATIONS));
            String loc = CANARY_LOCATIONS.get(at);
            if (seen.contains(loc)) throw new IllegalArgumentException("mintCanaries: location " + loc + " is listed twice (one canary per location)");
            seen.add(loc);
            StringBuilder value = new StringBuilder(prefix);
            int want = prefix.length() + length;
            while (value.length() < want) {
                RNG.nextBytes(buf);
                for (byte x : buf) {
                    int b = x & 0xFF;
                    // 62 does not divide 256: bytes >= 248 are drawn again (no modulo bias)
                    if (b < 248 && value.length() < want) value.append(B62.charAt(b % 62));
                }
            }
            String decoyId = idp + loc;
            plant.add(new PlantedCanary(decoyId, loc, value.toString()));
            canaries.add(new MintedCanary(decoyId, canarySha256(value.toString()), loc));
        }
        return new Minted(plant, canaries);
    }

    /**
     * XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
     * replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the first RAW ';'
     * (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "." segments, ".."
     * pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "." or "..".
     * %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept.
     */
    /** XD042B: a decoy route whose canonical form is not the route itself is refused at config time: the canonical lookup
     *  would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and message in all 8
     *  ports and the front door (conformance/decoy-path-cases.json routeChecks). */
    static void refuseNonCanonicalRoute(String r) {
        // XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
        if (r.equals("/")) throw new IllegalArgumentException("decoy guard: route \"/\" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as \"/admin-old\"");
        String c = canonicalPath(r);
        if (!c.equals(r)) throw new IllegalArgumentException("decoy guard: route " + Js.jsonStringify(r) + " is not a plain path: it resolves to "
                + Js.jsonStringify(c) + " (dot segments, ';' parameters, repeated '/' and %XX of unreserved characters are resolved before matching), so requests to "
                + Js.jsonStringify(c) + " would be trapped; configure the resolved path itself");
    }

    static String canonicalPath(String p) {
        if (!p.startsWith("/")) return p;
        List<String> out = new ArrayList<>();
        boolean trailing = false;
        String[] segs = p.split("/", -1);
        for (int n = 1; n < segs.length; n++) {
            String raw = segs[n];
            int semi = raw.indexOf(';');
            if (semi >= 0) raw = raw.substring(0, semi);
            String seg = decodeUnreserved(raw);
            if (seg.isEmpty() || seg.equals(".")) { trailing = true; continue; }
            if (seg.equals("..")) { if (!out.isEmpty()) out.remove(out.size() - 1); trailing = true; continue; }
            out.add(seg);
            trailing = false;
        }
        return "/" + String.join("/", out) + (trailing && !out.isEmpty() ? "/" : "");
    }

    private static String decodeUnreserved(String s) {
        if (s.indexOf('%') < 0) return s;
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '%' && i + 2 < s.length()) {
                int h = Character.digit(s.charAt(i + 1), 16), l = Character.digit(s.charAt(i + 2), 16);
                if (h >= 0 && l >= 0 && s.charAt(i + 1) < 128 && s.charAt(i + 2) < 128) {
                    char v = (char) (h * 16 + l);
                    if ((v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') || (v >= '0' && v <= '9') || v == '-' || v == '.' || v == '_' || v == '~') b.append(v);
                    else b.append(s, i, i + 3);
                    i += 2;
                    continue;
                }
            }
            b.append(ch);
        }
        return b.toString();
    }
}
