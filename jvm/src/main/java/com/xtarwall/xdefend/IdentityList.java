package com.xtarwall.xdefend;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.DoubleSupplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * ONE opaque-token identity list that every guard you run can share, OFF by default (a port of identity-list.js, the
 * reference; conformance/avad-l2-l3-cases.json is replayed on it). Nothing uses it unless you build one and hand the
 * SAME list to each guard as {@link Options#identityList} (with that guard's {@link Options#identityOf}). No network
 * code; only the JDK's {@code javax.crypto} for the one HMAC check.
 *
 * <p>What it holds: only keyed identity hashes, the 64 lower-case hex HMAC-SHA-256 tokens {@link Identity#hashIdentity}
 * makes (AVAD 0.2 section 4.2). Anything else is refused, so a raw identity can never sit on the list.
 *
 * <p>Bounds (AVAD section 4.4 and section 6 identity_quarantine): at most maxEntries tokens (the one that expires soonest
 * makes room, but never a live console-order entry: when the list is full of those, a local catch is refused and
 * {@link #add} returns false, so the guard tells onError), every entry has an expiry and none lives longer than
 * maxTtlSeconds. A signed order from your console must verify (HMAC-SHA-256 over "&lt;unix seconds&gt;.&lt;raw
 * body&gt;", header "t=&lt;s&gt;,v1=&lt;hex&gt;"), name your org, be at most 300 s old or ahead and be newer than the last
 * order applied; anything else is dropped and the list keeps its last verified state (fail open).
 *
 * <p>Three sources, kept apart so one never wipes another: {@link #add} (a guard that caught an identity on a
 * near-certain decoy trigger, or your own code), {@link #applySignedOrder} (your console's full list; an empty list
 * clears the console's entries only) and {@link #load} (THIS process's own restart cache). The ONLY cross-guard path is
 * your console's signed order. Orders are sequenced per org by issuedAt (whole seconds): one at or below the last applied
 * is a replay and is dropped. {@link #snapshot} / {@link #load} are a LOCAL restart cache: load takes only a snapshot this
 * list's own origin made, merges it (an empty or older copy never erases newer state) and refuses a snapshot whose
 * generation is not above one this list already made or loaded. A release ({@link #remove}) keeps a tombstone for
 * maxTtlSeconds, so no copy made before the release can bring the identity back.
 *
 * <p>Every method takes the list's own lock: one list is safe to share between threads. The order key is never
 * printed ({@link #toString} shows the origin only).
 */
public final class IdentityList {
    /** the snapshot format name every port writes and reads */
    public static final String FORMAT = "xdefend-identity-list/1";
    static final int ORDER_SKEW_SECONDS = 300;
    static final int MAX_ORDER_BYTES = 4 * 1024 * 1024;
    static final double MAX_SAFE_INT = 9007199254740991.0;

    /** What {@link #applySignedOrder} returns: ok with applied (tokens taken), or not ok with a reason
     *  ("not_configured", "bad_body", "bad_signature", "stale", "wrong_org", "replay", "error"). */
    public static final class OrderResult {
        private final boolean ok;
        private final int applied;
        private final String reason;

        OrderResult(boolean ok, int applied, String reason) { this.ok = ok; this.applied = applied; this.reason = reason; }

        public boolean ok() { return ok; }
        public int applied() { return applied; }
        /** null when ok */
        public String reason() { return reason; }
        @Override public String toString() { return ok ? "OrderResult[ok, applied=" + applied + "]" : "OrderResult[" + reason + "]"; }
    }

    /** Options for a list. Unset numbers take the defaults: maxEntries 10000 (1..100000), maxTtlSeconds 86400
     *  (60..604800), defaultTtlSeconds 3600 (1..604800, never above maxTtlSeconds). orgId + orderKey are needed only for
     *  {@link #applySignedOrder} (orderKey: the key that signs your console's orders, at least 16 characters; never the
     *  report key). originId names this list for its restart cache (random by default; give a stable one, unique per
     *  worker process, to load the cache after a restart): 1-64 of A-Z a-z 0-9 . _ : -. now returns ms since the epoch
     *  (tests); it is called under the list's lock, so it must not call back into the list. */
    public static final class Options {
        Double maxEntries, maxTtlSeconds, defaultTtlSeconds;
        String orgId, orderKey, originId;
        DoubleSupplier now;

        public Options maxEntries(double v) { maxEntries = v; return this; }
        public Options maxTtlSeconds(double v) { maxTtlSeconds = v; return this; }
        public Options defaultTtlSeconds(double v) { defaultTtlSeconds = v; return this; }
        public Options orgId(String v) { orgId = v; return this; }
        public Options orderKey(String v) { orderKey = v; return this; }
        public Options originId(String v) { originId = v; return this; }
        public Options now(DoubleSupplier v) { now = v; return this; }
        @Override public String toString() { return "IdentityList.Options[originId=" + originId + "]"; } // never the order key
    }

    private final int maxEntries;
    private final double maxTtl, defTtl;
    private final String orgId, orderKey, origin;
    private final DoubleSupplier now;
    // token -> {local, localAt, order} (ms; 0 = none); a LinkedHashMap iterates in insertion order like a JS Map, so a
    // strict "<" breaks eviction ties toward the earlier entry exactly as the reference does
    private final LinkedHashMap<String, double[]> entries = new LinkedHashMap<>();
    // token -> {at, until}: a release made here, held for maxTtlSeconds
    private final LinkedHashMap<String, double[]> tombs = new LinkedHashMap<>();
    private volatile double lastOrderAt = Double.NEGATIVE_INFINITY; // issuedAt (s) of the last order applied (written under the lock)
    private long generation; // the highest snapshot generation this list made or loaded

    /** a list with every default (no console orders, a random origin) */
    public IdentityList() { this(new Options()); }

    /** Build one shared list. Hand the SAME list to every guard. An orderKey shorter than 16 characters, an empty orgId
     *  or an originId outside 1-64 of A-Z a-z 0-9 . _ : - throws IllegalArgumentException. */
    public IdentityList(Options o) {
        Options opts = o == null ? new Options() : o;
        if (opts.orderKey != null && opts.orderKey.length() < 16) throw new IllegalArgumentException("identity list: orderKey must be a string of at least 16 characters");
        if (opts.orgId != null && opts.orgId.isEmpty()) throw new IllegalArgumentException("identity list: orgId must be a non-empty string");
        if (opts.originId != null && !isOrigin(opts.originId)) throw new IllegalArgumentException("identity list: originId must be 1-64 characters of A-Z a-z 0-9 . _ : -");
        maxEntries = (int) clampInt(opts.maxEntries, 10_000, 1, 100_000);
        maxTtl = clampInt(opts.maxTtlSeconds, 86_400, 60, 604_800);
        defTtl = Math.min(maxTtl, clampInt(opts.defaultTtlSeconds, 3_600, 1, 604_800));
        orgId = opts.orgId;
        orderKey = opts.orderKey;
        origin = opts.originId != null ? opts.originId : randomOrigin();
        now = opts.now != null ? opts.now : () -> (double) System.currentTimeMillis();
    }

    /** true for a token this list accepts: 64 lower-case hex (an HMAC-SHA-256 from Identity.hashIdentity). */
    public static boolean isIdentityToken(String t) {
        if (t == null || t.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = t.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    static boolean isOrigin(String s) {
        if (s == null || s.isEmpty() || s.length() > 64) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-')) return false;
        }
        return true;
    }

    private static double clampInt(Double v, double d, double lo, double hi) {
        if (v == null || !Double.isFinite(v)) return d;
        return Math.min(hi, Math.max(lo, Math.floor(v)));
    }

    private static String randomOrigin() {
        byte[] b = new byte[8];
        new SecureRandom().nextBytes(b);
        StringBuilder s = new StringBuilder("o-");
        for (byte x : b) s.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        return s.toString();
    }

    /** this list's origin id: its snapshots carry it and load takes only its own. */
    public String origin() { return origin; }

    @Override public String toString() { return "IdentityList[origin=" + origin + "]"; }

    private double capAt(double t) { return t + maxTtl * 1000; }

    private static double expiry(double[] e) { return Math.max(e[0], e[2]); }

    private void purge(double t) {
        for (Iterator<double[]> it = entries.values().iterator(); it.hasNext(); ) {
            double[] e = it.next();
            if (e[0] <= t) { e[0] = 0; e[1] = 0; }
            if (e[2] <= t) e[2] = 0;
            if (expiry(e) == 0) it.remove();
        }
        tombs.values().removeIf(x -> x[1] <= t);
    }

    /** room for one more token: expired entries first, then the entry that expires soonest among those with NO live
     *  console-order part. A live console-order entry is never evicted to make room; false = no room. */
    private boolean makeRoom(double t) {
        if (entries.size() < maxEntries) return true;
        purge(t);
        if (entries.size() < maxEntries) return true;
        String worst = null;
        double w = Double.POSITIVE_INFINITY;
        for (Map.Entry<String, double[]> en : entries.entrySet()) {
            double[] e = en.getValue();
            if (e[2] > t) continue;
            double x = expiry(e);
            if (x < w) { w = x; worst = en.getKey(); }
        }
        if (worst == null) return false;
        entries.remove(worst);
        return true;
    }

    private double[] entry(String token, double t) {
        double[] e = entries.get(token);
        if (e == null) {
            if (!makeRoom(t)) return null;
            e = new double[3];
            entries.put(token, e);
        }
        return e;
    }

    private double ttlOf(Object v) {
        if (v instanceof Double && Double.isFinite((Double) v)) return Math.min(maxTtl, Math.max(1, Math.floor((Double) v)));
        return defTtl;
    }

    private void tomb(String token, double at, double until, double t) {
        double[] old = tombs.get(token);
        if (old != null) { old[0] = Math.max(old[0], at); old[1] = Math.max(old[1], until); return; }
        if (tombs.size() >= maxEntries) {
            tombs.values().removeIf(x -> x[1] <= t);
            if (tombs.size() >= maxEntries) {
                String worst = null;
                double w = Double.POSITIVE_INFINITY;
                for (Map.Entry<String, double[]> en : tombs.entrySet()) if (en.getValue()[1] < w) { w = en.getValue()[1]; worst = en.getKey(); }
                if (worst != null) tombs.remove(worst);
            }
        }
        tombs.put(token, new double[] {at, until});
    }

    /** a release drops this list's own entry when it was caught at or before {@code at}; console orders stay */
    private void honour(String token, double at) {
        double[] e = entries.get(token);
        if (e == null) return;
        if (e[0] != 0 && e[1] <= at) { e[0] = 0; e[1] = 0; }
        if (expiry(e) == 0) entries.remove(token);
    }

    private void clearOrder() {
        for (Iterator<double[]> it = entries.values().iterator(); it.hasNext(); ) {
            double[] e = it.next();
            e[2] = 0;
            if (expiry(e) == 0) it.remove();
        }
    }

    /** put one token on the list for defaultTtlSeconds. false = refused (not a keyed token, or the list is full of live
     *  console-order entries). */
    public boolean add(String token) { return addTtl(token, null); }

    /** put one token on the list for ttlSeconds (capped at maxTtlSeconds; NaN or an infinity = the default). A release
     *  (tombstone) of that token stays; the new catch is stamped strictly after it, so it survives a reload. false =
     *  refused (not a keyed token, or the list is full of live console-order entries: a local catch never evicts one). */
    public boolean add(String token, double ttlSeconds) { return addTtl(token, ttlSeconds); }

    private synchronized boolean addTtl(String token, Double ttl) {
        if (!isIdentityToken(token)) return false;
        double t = now.getAsDouble();
        double[] e = entry(token, t);
        if (e == null) return false;
        double[] d = tombs.get(token);
        e[0] = Math.max(e[0], t + ttlOf(ttl) * 1000);
        e[1] = Math.max(e[1], Math.max(t, d != null ? d[0] + 1 : 0));
        return true;
    }

    /** true while the token is on the list (any source) and not expired. Never throws. */
    public synchronized boolean has(String token) {
        if (token == null) return false;
        double[] e = entries.get(token);
        if (e == null) return false;
        if (expiry(e) > now.getAsDouble()) return true;
        entries.remove(token);
        return false;
    }

    /** when the token comes off the list (ms since the epoch), or null when it is not on it */
    public synchronized Double expiresAt(String token) {
        if (token == null) return null;
        double[] e = entries.get(token);
        if (e == null) return null;
        double x = expiry(e);
        return x > now.getAsDouble() ? x : null;
    }

    /** take one token off every source (your release step: AVAD section 6 "a one-step release") and keep a tombstone for
     *  maxTtlSeconds: a restart cache made before the release never brings that catch back. true = it was on the list. */
    public synchronized boolean remove(String token) {
        if (!isIdentityToken(token)) return false;
        double t = now.getAsDouble();
        double[] e = entries.remove(token);
        double x = e != null ? expiry(e) : 0;
        tomb(token, t, capAt(t), t);
        return x > t;
    }

    /** how many tokens are on the list now (expired ones dropped first) */
    public synchronized int size() {
        purge(now.getAsDouble());
        return entries.size();
    }

    /** A LOCAL restart cache of this list, JSON-safe (Strings, Doubles, Lists, Maps in the reference key order):
     *  {format, origin, generation, entries: [{token, expires, at}], removed: [{token, at, until}], orderAt, orders:
     *  [{token, expires}]} (ms; orderAt = issuedAt of the last console order applied, null when none). Each call numbers
     *  its snapshot above any this list made or loaded. {@link #snapshotJson} writes it as JSON. */
    public synchronized Map<String, Object> snapshot() {
        double t = now.getAsDouble();
        purge(t);
        List<String> keys = new ArrayList<>(entries.keySet());
        keys.sort(null);
        List<Object> out = new ArrayList<>(), ord = new ArrayList<>(), gone = new ArrayList<>();
        for (String token : keys) {
            double[] e = entries.get(token);
            if (e[0] > t) out.add(row("token", token, "expires", e[0], "at", e[1]));
        }
        for (String token : keys) {
            double[] e = entries.get(token);
            if (e[2] > t) ord.add(row("token", token, "expires", e[2], null, 0));
        }
        List<String> tk = new ArrayList<>(tombs.keySet());
        tk.sort(null);
        for (String token : tk) {
            double[] x = tombs.get(token);
            if (x[1] > t) gone.add(row("token", token, "at", x[0], "until", x[1]));
        }
        generation += 1;
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("format", FORMAT);
        s.put("origin", origin);
        s.put("generation", (double) generation);
        s.put("entries", out);
        s.put("removed", gone);
        s.put("orderAt", lastOrderAt == Double.NEGATIVE_INFINITY ? null : (Object) lastOrderAt);
        s.put("orders", ord);
        return s;
    }

    /** {@link #snapshot} as JSON text (what {@link #load} reads back) */
    public String snapshotJson() { return Js.jsonStringify(Js.fromJava(snapshot(), 0)); }

    private static Map<String, Object> row(String k1, String v1, String k2, double v2, String k3, double v3) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(k1, v1);
        m.put(k2, v2);
        if (k3 != null) m.put(k3, v3);
        return m;
    }

    private static boolean isTime(Object v) { return v instanceof Double && Double.isFinite((Double) v); }

    private static boolean isCount(Object v) {
        if (!isTime(v)) return false;
        double d = (Double) v;
        return d == Math.floor(d) && d >= 0 && d <= MAX_SAFE_INT;
    }

    private static Object field(Object o, String k) { return o instanceof Js.JsObject ? ((Js.JsObject) o).get(k) : null; }

    private static boolean present(Js.JsObject o, String k) { return o.keys.contains(k); }

    private static List<?> slice(Object v, int n) {
        if (!(v instanceof List)) return new ArrayList<>();
        List<?> l = (List<?>) v;
        return l.size() > n ? l.subList(0, n) : l;
    }

    /**
     * Restore this list's OWN snapshot (the JSON of {@link #snapshotJson}; after a restart give the list the same
     * originId). Bad JSON, another origin, a bad format, a missing generation or one not above every generation this list
     * made or loaded (so each copy is taken at most once) throws IllegalArgumentException, nothing changed. It MERGES:
     * nothing the list holds is erased; its releases drop only entries caught at or before them; an entry caught at or
     * before a known release is skipped; the console part is taken only when its orderAt is newer than the last order
     * applied here (and not more than 300 s ahead), skipping a token released here after that order was issued. A bad
     * entry is skipped; an entry's at more than 300 s ahead is skipped, and a release dated after now is skipped;
     * expiries are capped at now + maxTtlSeconds. Returns how many entries were taken.
     */
    public int load(String json) {
        Object v;
        try {
            v = json == null ? null : Js.jsonParse(json);
        } catch (Js.NotJson | RuntimeException | StackOverflowError e) {
            throw new IllegalArgumentException("identity list: load needs a " + FORMAT + " snapshot");
        }
        if (!(v instanceof Js.JsObject) || !FORMAT.equals(field(v, "format")) || !(field(v, "entries") instanceof List)) {
            throw new IllegalArgumentException("identity list: load needs a " + FORMAT + " snapshot");
        }
        Js.JsObject snap = (Js.JsObject) v;
        Object org = snap.get("origin");
        if (!(org instanceof String) || !isOrigin((String) org)) throw new IllegalArgumentException("identity list: load needs a snapshot with an origin");
        if (!org.equals(origin)) throw new IllegalArgumentException("identity list: load takes only this list's own snapshot (same originId); share across guards with signed console orders");
        if (present(snap, "removed") && !(snap.get("removed") instanceof List)) throw new IllegalArgumentException("identity list: snapshot removed must be a list");
        if (present(snap, "orders") && !(snap.get("orders") instanceof List)) throw new IllegalArgumentException("identity list: snapshot orders must be a list");
        Object genV = snap.get("generation");
        if (!isCount(genV)) throw new IllegalArgumentException("identity list: snapshot generation must be a whole number");
        Object oa = snap.get("orderAt");
        boolean oaNull = !present(snap, "orderAt") || oa == Js.NULL || oa == null;
        if (!oaNull && !isCount(oa)) throw new IllegalArgumentException("identity list: snapshot orderAt must be a whole number or null");
        synchronized (this) {
            double gen = (Double) genV;
            if (gen <= generation) throw new IllegalArgumentException("identity list: snapshot is not newer than one this list already made or loaded");
            double t = now.getAsDouble();
            List<Object[]> gone = new ArrayList<>(), take = new ArrayList<>(), ord = new ArrayList<>();
            for (Object r : slice(snap.get("removed"), maxEntries)) {
                Object tok = field(r, "token"), at = field(r, "at"), until = field(r, "until");
                // a release dated after now (the clock moved back) is skipped, never clamped
                if (!(tok instanceof String) || !isIdentityToken((String) tok) || !isTime(at) || !isTime(until) || (Double) until <= t || (Double) at > t) continue;
                gone.add(new Object[] {tok, at, Math.min((Double) until, capAt(t))});
            }
            double skew = ORDER_SKEW_SECONDS * 1000.0;
            for (Object x : slice(snap.get("entries"), maxEntries)) {
                Object tok = field(x, "token"), exp = field(x, "expires"), at = field(x, "at");
                if (!(tok instanceof String) || !isIdentityToken((String) tok) || !isTime(exp) || (Double) exp <= t || !isTime(at) || (Double) at > t + skew) continue;
                take.add(new Object[] {tok, Math.min((Double) exp, capAt(t)), at});
            }
            double orderAt = oaNull ? Double.NaN : (Double) oa;
            boolean newerOrder = !oaNull && orderAt > lastOrderAt && orderAt <= Math.floor(t / 1000) + ORDER_SKEW_SECONDS;
            if (newerOrder) {
                for (Object x : slice(snap.get("orders"), maxEntries)) {
                    Object tok = field(x, "token"), exp = field(x, "expires");
                    if (!(tok instanceof String) || !isIdentityToken((String) tok) || !isTime(exp) || (Double) exp <= t) continue;
                    double[] d = tombs.get(tok);
                    if (d != null && orderAt * 1000 <= d[0]) continue; // released here after that order was issued (s vs ms): stale
                    ord.add(new Object[] {tok, Math.min((Double) exp, capAt(t))});
                }
            }
            // validated: now mutate
            generation = (long) gen;
            for (Object[] g : gone) {
                tomb((String) g[0], (Double) g[1], (Double) g[2], t);
                honour((String) g[0], (Double) g[1]);
            }
            int n = 0;
            for (Object[] x : take) {
                double[] d = tombs.get(x[0]);
                double at = (Double) x[2];
                if (d != null && at <= d[0]) continue; // caught before a release we know of: stale
                double[] e = entry((String) x[0], t);
                if (e == null) continue; // full of live console-order entries: a cached local catch never evicts one
                e[0] = Math.max(e[0], (Double) x[1]);
                e[1] = Math.max(e[1], at);
                n++;
            }
            if (newerOrder) {
                clearOrder();
                for (Object[] x : ord) {
                    double[] e = entry((String) x[0], t);
                    if (e != null) e[2] = Math.max(e[2], (Double) x[1]);
                }
                lastOrderAt = orderAt;
            }
            return n;
        }
    }

    /** "t=&lt;1-12 ASCII digits&gt;,v1=&lt;64 lower-case hex&gt;" exactly (whole string, already JS-trimmed); null if not */
    static String[] parseOrderHeader(String h) {
        if (h.length() < 2 || !h.startsWith("t=")) return null;
        int i = 2;
        while (i < h.length() && h.charAt(i) >= '0' && h.charAt(i) <= '9') i++;
        String digits = h.substring(2, i);
        if (digits.isEmpty() || digits.length() > 12 || !h.startsWith(",v1=", i)) return null;
        String mac = h.substring(i + 4);
        return isIdentityToken(mac) ? new String[] {digits, mac} : null;
    }

    private static int utf8Length(String s) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x80) n += 1;
            else if (c < 0x800) n += 2;
            else if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) { n += 4; i++; }
            else n += 3; // a lone surrogate is written as U+FFFD (3 bytes), as TextEncoder does
        }
        return n;
    }

    /**
     * Apply your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]} with the header
     * "t=&lt;unix s&gt;,v1=&lt;hex HMAC-SHA-256(orderKey, t + "." + rawBody)&gt;". Never throws; on any failure the list
     * is unchanged. The signed order is your console's word: it is applied even over a local release (tombstone).
     * The header, clock skew, HMAC, JSON parse and validation run OUTSIDE the list's lock: only the replay re-check and
     * the change itself hold it, so a lookup is never stuck behind an order being checked (a timed-out lookup fails open).
     */
    public OrderResult applySignedOrder(String rawBody, String header) {
        try {
            if (orderKey == null || orgId == null) return bad("not_configured");
            if (rawBody == null || rawBody.length() > MAX_ORDER_BYTES || utf8Length(rawBody) > MAX_ORDER_BYTES) return bad("bad_body");
            String[] m = parseOrderHeader(Js.jsTrim(header == null ? "" : header));
            if (m == null) return bad("bad_signature");
            double ts = Double.parseDouble(m[0]);
            double nowS = Math.floor(now.getAsDouble() / 1000);
            if (Math.abs(nowS - ts) > ORDER_SKEW_SECONDS) return bad("stale");
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(orderKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] sum = mac.doFinal((m[0] + "." + rawBody).getBytes(StandardCharsets.UTF_8));
            StringBuilder want = new StringBuilder(64);
            for (byte b : sum) want.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
            if (!MessageDigest.isEqual(want.toString().getBytes(StandardCharsets.US_ASCII), m[1].getBytes(StandardCharsets.US_ASCII))) return bad("bad_signature");
            Object j;
            try {
                j = Js.jsonParse(rawBody);
            } catch (Js.NotJson | RuntimeException | StackOverflowError e) {
                return bad("bad_body");
            }
            if (!(j instanceof Js.JsObject) || !orgId.equals(field(j, "orgId"))) return bad("wrong_org");
            Object issued = field(j, "issuedAt");
            if (!isTime(issued) || (Double) issued != Math.floor((Double) issued) || (Double) issued != ts) return bad("bad_body");
            if ((Double) issued <= lastOrderAt) return bad("replay");
            Object ids = field(j, "identities");
            if (!(ids instanceof List)) return bad("bad_body");
            List<Object[]> take = new ArrayList<>();
            for (Object x : slice(ids, maxEntries)) {
                Object tok = field(x, "token");
                if (tok instanceof String && isIdentityToken((String) tok)) take.add(new Object[] {tok, ttlOf(field(x, "ttlSeconds"))});
            }
            synchronized (this) {
                if ((Double) issued <= lastOrderAt) return bad("replay"); // another order landed while this one was checked
                double t = now.getAsDouble();
                clearOrder();
                for (Object[] x : take) {
                    double[] e = entry((String) x[0], t);
                    if (e != null) e[2] = Math.max(e[2], t + (Double) x[1] * 1000);
                }
                lastOrderAt = (Double) issued;
                // applied = the distinct tokens of the order now on the list (a listed-twice token counts once, a token
                // with no room counts none), as identity-list.js, PHP and Ruby
                java.util.Set<String> seen = new java.util.HashSet<>();
                int applied = 0;
                for (Object[] x : take) {
                    double[] e = entries.get((String) x[0]);
                    if (seen.add((String) x[0]) && e != null && e[2] > t) applied++;
                }
                return new OrderResult(true, applied, null);
            }
        } catch (Throwable e) {
            return bad("error");
        }
    }

    private static OrderResult bad(String reason) { return new OrderResult(false, 0, reason); }
}
