package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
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

    /** a decoy that was touched: its id and "route" or "canary" */
    public static final class Hit {
        public final String decoyId, kind;

        /** the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie) */
        public final boolean basic;

        Hit(String id, String kind) { this(id, kind, false); }

        Hit(String id, String kind, boolean basic) { decoyId = id; this.kind = kind; this.basic = basic; }
    }

    /** Builds a DecoyGuard. */
    public static final class Builder {
        final Map<String, String> routes = new HashMap<>(), canaries = new HashMap<>(), records = new HashMap<>();
        List<String> cred;
        double blockSeconds;
        DoubleSupplier now;

        /** a decoy route: the exact path (no query) */
        public Builder route(String decoyId, String path) { routes.put(path, decoyId); return this; }

        /** a canary key, by the SHA-256 hex of the planted value */
        public Builder canary(String decoyId, String sha256Hex) { canaries.put(sha256Hex.toLowerCase(Locale.ROOT), decoyId); return this; }

        /** a honey record, by its reference */
        public Builder record(String decoyId, String ref) { records.put(ref, decoyId); return this; }

        /** the headers a canary is looked for in (default: authorization, x-api-key) */
        public Builder credentialHeaders(List<String> names) { cred = new ArrayList<>(names); return this; }

        /** how long {@link #report} blocks a source in this decoy guard (default 0 = never; at most a day) */
        public Builder blockSeconds(double s) { blockSeconds = s; return this; }

        public Builder now(DoubleSupplier clock) { now = clock; return this; }

        public DecoyGuard build() { return new DecoyGuard(this); }
    }

    public static Builder builder() { return new Builder(); }

    final Map<String, String> routes, canaries, records;
    final List<String> cred;
    final double blockMs;
    final DoubleSupplier now;
    private final Map<String, Double> blocked = new HashMap<>();

    private DecoyGuard(Builder b) {
        routes = new HashMap<>(b.routes);
        canaries = new HashMap<>(b.canaries);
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

    static List<String> credential(String v) {
        List<String> out = new ArrayList<>();
        if (v == null || v.isEmpty() || v.length() > 4096) return out;
        Matcher m = BEARER.matcher(v);
        if (m.find()) {
            out.add(Js.jsTrim(m.group(2)));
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
            return out;
        }
        out.add(Js.jsTrim(v));
        return out;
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
        if (r != null) return new Hit(r, "route");
        for (String v : info.pathViews) {
            String rv = routes.get(v);
            if (rv == null && v.length() > 1 && v.endsWith("/")) rv = routes.get(v.substring(0, v.length() - 1));
            if (rv != null) return new Hit(rv, "route");
        }
        if (!canaries.isEmpty()) {
            for (String n : cred) {
                String ln = n.toLowerCase(Locale.ROOT);
                List<String> vals = new ArrayList<>();
                String joined = info.headers.get(ln);
                if (joined != null) vals.add(joined);
                List<String> raw = info.rawHeaders.get(ln);
                if (raw != null) vals.addAll(raw);
                for (String v : vals) {
                    boolean basic = v != null && v.length() <= 4096 && !BEARER.matcher(v).find() && BASIC.matcher(v).find();
                    for (String c : credential(v)) {
                        if (c.isEmpty()) continue;
                        String id = canaries.get(canarySha256(c));
                        if (id != null) return new Hit(id, "canary", basic);
                    }
                }
            }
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
}
