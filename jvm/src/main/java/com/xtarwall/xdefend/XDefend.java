package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.SequenceInputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;

/**
 * The XDefend in-app guard for the JVM, ported from guard.js: local-only (no reporter, no console, no network code).
 * Every request is checked in your own process against the rules of rules.json. In observe mode (the default) a match
 * lets the request through and records the rule; in block mode it is answered 403, a source that keeps matching gets
 * 429 for a while, and a source that touched one of your decoys gets 403 for blockSeconds. Any error inside the guard
 * lets the request through (fail open; onError is told). Nothing ever leaves the process. Safe for concurrent use.
 *
 * <pre>{@code
 * XDefend guard = XDefend.create(new Options().mode(Mode.BLOCK));
 * Decision d = guard.decide(Info.of("GET", "/.env?x=1").ip("203.0.113.5"));
 * if (d.respond() != null) { ... answer d.respond().status() ... }
 * }</pre>
 */
public final class XDefend {
    static final String CONTENT_TYPE;
    static final Response BLOCKED, DECOY_ROUTE, DECOY_CANARY;
    static final int LIMITED_STATUS;
    static final String LIMITED_TEXT, RETRY_AFTER;
    static final int NET_CAP, WIDE_CAP, BODY_READ_CAP;
    static final double[] BLOCK_SECONDS, RL_MATCHES, RL_PER, RL_HOLD, PROXY_HOPS, MAX_SOURCES;
    static final String HINT_LINE, HINT_OBSERVED, HINT_BLOCKED;
    static final int DEFAULT_MAX_UPLOAD = 25 << 20;
    static final Response PAYLOAD_TOO_LARGE = new Response(413, "Payload Too Large", null);
    static final Response UNSUPPORTED_ENCODING = new Response(415, "Unsupported Media Type", null);
    static final String TOO_LARGE = "body.too-large", ENCODING = "body.encoding", UNINSPECTABLE = "body.uninspectable";
    static final String UNSCANNED = "body.unscanned";

    static {
        Js.JsObject g = Spec.at("guard"), r = Spec.obj(g.get("responses")), rl = Spec.obj(g.get("rateLimit"));
        CONTENT_TYPE = Spec.str(r.get("contentType"));
        BLOCKED = resp(r, "blocked");
        DECOY_ROUTE = resp(r, "decoyRoute");
        DECOY_CANARY = resp(r, "decoyCanary");
        Js.JsObject lim = Spec.obj(r.get("limited"));
        LIMITED_STATUS = Spec.num(lim.get("status"));
        LIMITED_TEXT = Spec.str(lim.get("text"));
        RETRY_AFTER = Spec.str(lim.get("retryAfterHeader"));
        NET_CAP = Spec.num(g.get("netCap"));
        WIDE_CAP = Spec.num(g.get("wideCap"));
        BODY_READ_CAP = Spec.num(g.get("bodyReadCap"));
        BLOCK_SECONDS = Spec.clamp(g, "blockSeconds");
        RL_MATCHES = Spec.clamp(rl, "matches");
        RL_PER = Spec.clamp(rl, "perSeconds");
        RL_HOLD = Spec.clamp(rl, "holdSeconds");
        PROXY_HOPS = Spec.clamp(g, "proxyHops");
        MAX_SOURCES = Spec.clamp(g, "maxSources");
        Js.JsObject h = Spec.at("hint");
        HINT_LINE = Spec.str(h.get("line"));
        HINT_OBSERVED = Spec.str(h.get("observed"));
        HINT_BLOCKED = Spec.str(h.get("blocked"));
        if (Rules.ALL.isEmpty()) throw new IllegalStateException("xdefend: no rules");
    }

    private static Response resp(Js.JsObject r, String name) {
        Js.JsObject o = Spec.obj(r.get(name));
        return new Response(Spec.num(o.get("status")), Spec.str(o.get("text")), null);
    }

    static final Rules.Rule UNINSPECTABLE_RULE = new Rules.Rule(UNINSPECTABLE, "evasion",
            "a body the guard cannot read the way the app would (a charset that reads two ways or that this port cannot decode, a multipart body the frameworks read differently)", c -> false);

    // ---- options in force --------------------------------------------------------------------------------------------

    final Mode localMode;
    final boolean allowBlock, hints, inspectBody, rlOn, tooLargeOn, encodingOn, uninspectOn, unscannedOn, strictUploads;
    final List<Rules.Rule> rules = new ArrayList<>();
    final DecoyGuard decoys;
    final double blockMs, rlMatches, rlPerMs, rlHoldMs, maxSources;
    final int maxBody, maxRead, maxUpload, proxyHops;
    final DoubleSupplier clock;
    final Consumer<Throwable> onErr;
    final java.util.function.Function<Object, String> ipOf;

    // ---- tables (guarded by this) ------------------------------------------------------------------------------------

    private double lastNow;
    private final Map<String, Double> blocked = new HashMap<>();
    private final PriorityQueue<Object[]> bheap = new PriorityQueue<>((a, b) -> Double.compare((Double) a[0], (Double) b[0]));
    private final LinkedHashMap<String, Double> holds = new LinkedHashMap<>();
    private final LinkedHashMap<String, Window> counts = new LinkedHashMap<>();
    private final Map<String, LinkedHashMap<String, Boolean>> nets = new HashMap<>();
    private double bucketT, bucketAt;

    private static final class Window {
        double ws, prev, cur;
        final String[] nets;

        Window(double ws, String a, String b) { this.ws = ws; nets = new String[] {a, b}; }
    }

    private XDefend(Options o) {
        localMode = o.mode == Mode.BLOCK ? Mode.BLOCK : Mode.OBSERVE;
        allowBlock = o.allowBlock;
        hints = o.hints;
        decoys = o.decoys;
        blockMs = clamp(o.blockSeconds, BLOCK_SECONDS) * 1000;
        inspectBody = o.inspectBody;
        maxBody = o.maxBody;
        proxyHops = (int) clampInt(o.proxyHops, PROXY_HOPS);
        maxSources = clampInt(o.maxSources, MAX_SOURCES);
        Set<String> off = new HashSet<>(o.disable);
        tooLargeOn = !off.contains(TOO_LARGE);
        encodingOn = !off.contains(ENCODING);
        uninspectOn = !off.contains(UNINSPECTABLE);
        unscannedOn = !off.contains(UNSCANNED);
        strictUploads = o.strictUploads;
        for (Rules.Rule r : Rules.ALL) if (!off.contains(r.id)) rules.add(r);
        rlOn = !o.rateLimitOff;
        rlMatches = clamp(o.rlMatches, RL_MATCHES);
        rlPerMs = clamp(o.rlPerSeconds, RL_PER) * 1000;
        rlHoldMs = clamp(o.rlHoldSeconds, RL_HOLD) * 1000;
        maxRead = o.maxRead <= 0 ? BODY_READ_CAP : Math.min(o.maxRead, 64 << 20);
        maxUpload = o.maxUpload <= 0 ? DEFAULT_MAX_UPLOAD : o.maxUpload;
        clock = o.now != null ? o.now : () -> System.currentTimeMillis();
        onErr = o.onError;
        ipOf = o.ipOf;
    }

    /** A guard. It never contacts anything: there is no network code in this library. */
    public static XDefend create(Options o) { return new XDefend(o == null ? new Options() : o); }

    /** An observe-mode guard with every default. */
    public static XDefend create() { return create(new Options()); }

    private static double clamp(Double v, double[] c) {
        if (v == null || v.isNaN() || v.isInfinite()) return c[0];
        return Math.max(c[1], Math.min(v, c[2]));
    }

    private static double clampInt(int v, double[] c) { return v == 0 ? c[0] : Math.max(c[1], Math.min(v, c[2])); }

    /** The mode in force: OBSERVE when allowBlock is false, else the mode option. */
    public Mode mode() { return allowBlock ? localMode : Mode.OBSERVE; }

    /** The ids of the rules in force, in match order. */
    public List<String> rules() {
        List<String> out = new ArrayList<>();
        for (Rules.Rule r : rules) out.add(r.id);
        return out;
    }

    /** The id of every rule this version knows, in match order. */
    public static List<String> ruleIds() {
        List<String> out = new ArrayList<>();
        for (Rules.Rule r : Rules.ALL) out.add(r.id);
        return Collections.unmodifiableList(out);
    }

    /** The version of the JavaScript rules this library carries (rules.json xdefendVersion). */
    public static String rulesVersion() { return Spec.str(Spec.ROOT.get("xdefendVersion")); }

    /** hands an error to Options.onError (an adapter's own failure included); never throws */
    public void onError(Throwable e) {
        if (onErr == null) return;
        try {
            onErr.accept(e);
        } catch (RuntimeException ignored) {
            // a broken onError never touches the request
        }
    }

    private double now() {
        double v = clock.getAsDouble();
        if (!Double.isNaN(v) && !Double.isInfinite(v)) lastNow = v;
        return lastNow;
    }

    // ---- source keys -------------------------------------------------------------------------------------------------

    static final Pattern IP_RE = Pattern.compile("^[0-9a-fA-F:.]{2,45}$");
    static final Pattern V4_RE = Pattern.compile("^[0-9]{1,3}(?:\\.[0-9]{1,3}){3}$");
    static final Pattern MAPPED_RE = Pattern.compile("^::ffff:([0-9]{1,3}(?:\\.[0-9]{1,3}){3})$");

    private static List<String> v4Keys(String s) {
        String[] o = s.split("\\.");
        List<String> k = new ArrayList<>();
        k.add(s);
        k.add(o[0] + "." + o[1] + "." + o[2] + ".0/24");
        k.add(o[0] + "." + o[1] + ".0.0/16");
        return k;
    }

    /** The source key of an IP and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32; null when ip is not an address. */
    public static List<String> sourceKeys(String ip) {
        if (ip == null || !IP_RE.matcher(ip).find()) return null;
        String s = Js.asciiLower(ip);
        if (s.indexOf(':') < 0) return V4_RE.matcher(s).find() ? v4Keys(s) : null;
        Matcher m = MAPPED_RE.matcher(s);
        if (m.find()) return v4Keys(m.group(1));
        String v = s;
        Matcher d = Hosts.V4_TAIL.matcher(v);
        if (d.find()) {
            String[] o = d.group(1).split("\\.");
            int a = Hosts.atoi(o[0]), b = Hosts.atoi(o[1]), c = Hosts.atoi(o[2]), e = Hosts.atoi(o[3]);
            v = v.substring(0, d.start() + 1) + Integer.toHexString(a << 8 | b) + ":" + Integer.toHexString(c << 8 | e);
        }
        List<String> halves = Js.split(v, "::");
        if (halves.size() > 2) return null;
        List<String> head = Hosts.splitNonEmpty(halves.get(0), ":");
        List<String> groups = head;
        if (halves.size() == 2) {
            List<String> rest = Hosts.splitNonEmpty(halves.get(1), ":");
            groups = new ArrayList<>(head);
            for (int i = 0; i < 8 - head.size() - rest.size(); i++) groups.add("0");
            groups.addAll(rest);
        }
        if (groups.size() != 8) return null;
        for (String g : groups) if (g.length() < 1 || g.length() > 4 || !Js.allIn(g, "0123456789abcdef")) return null;
        boolean mapped = true;
        for (int i = 0; i < 6; i++) {
            String g = groups.get(i);
            if (i < 5 && !Js.trimSet(g, "0").isEmpty()) mapped = false;
            if (i == 5 && !g.equals("ffff")) mapped = false;
        }
        if (mapped) {
            int a = Integer.parseInt(groups.get(6), 16), b = Integer.parseInt(groups.get(7), 16);
            return v4Keys((a >> 8) + "." + (a & 255) + "." + (b >> 8) + "." + (b & 255));
        }
        String[] g = new String[8];
        for (int i = 0; i < 8; i++) g[i] = Integer.toHexString(Integer.parseInt(groups.get(i), 16));
        List<String> k = new ArrayList<>();
        k.add(g[0] + ":" + g[1] + ":" + g[2] + ":" + g[3] + "::/64");
        k.add(g[0] + ":" + g[1] + ":" + g[2] + "::/48");
        k.add(g[0] + ":" + g[1] + "::/32");
        return k;
    }

    static String sourceKey(String ip) {
        List<String> k = sourceKeys(ip);
        return k == null ? "" : k.get(0);
    }

    // ---- the one-time hint -------------------------------------------------------------------------------------------

    static final AtomicBoolean HINTED = new AtomicBoolean();
    static volatile PrintStream hintOut = System.err;
    static final Pattern RULE_ID_CHARS = Pattern.compile("[^0-9A-Za-z_.:-]");

    static void hintOnce(String ruleId, boolean blocking) {
        if (!HINTED.compareAndSet(false, true)) return;
        try {
            String id = RULE_ID_CHARS.matcher(ruleId).replaceAll("");
            if (id.length() > 64) id = id.substring(0, 64);
            String what = (blocking ? HINT_BLOCKED : HINT_OBSERVED).replace("{id}", id);
            hintOut.println(HINT_LINE.replace("{what}", what).replace("{off}", "new Options().hints(false)"));
        } catch (RuntimeException ignored) {
            // a broken stderr never touches the request
        }
    }

    // ---- block table and rate limit (callers hold the lock) ----------------------------------------------------------

    private boolean blockRoom(String k, double until) {
        if (blocked.containsKey(k) || blocked.size() < maxSources) return true;
        double t = now();
        while (!bheap.isEmpty()) {
            Object[] top = bheap.peek();
            Double u = blocked.get((String) top[1]);
            if (u == null || u.doubleValue() != (Double) top[0]) {
                bheap.poll();
                continue;
            }
            if ((Double) top[0] <= t || (Double) top[0] < until) {
                bheap.poll();
                blocked.remove((String) top[1]);
                return true;
            }
            return false;
        }
        return false;
    }

    private void blockIp(String ip, double ms) {
        String k = sourceKey(ip);
        if (k.isEmpty() || ms <= 0) return;
        double until = now() + ms;
        Double u = blocked.get(k);
        if (u != null && u >= until) return;
        if (!blockRoom(k, until)) {
            onError(new IllegalStateException("live guard: block table full of longer blocks; block not added"));
            return;
        }
        blocked.put(k, until);
        bheap.add(new Object[] {until, k});
        if (bheap.size() > 4 * blocked.size() + 1024) {
            bheap.clear();
            for (Map.Entry<String, Double> e : blocked.entrySet()) bheap.add(new Object[] {e.getValue(), e.getKey()});
        }
    }

    private boolean isBlockedLocked(String ip) {
        String k = sourceKey(ip);
        if (k.isEmpty()) return false;
        Double u = blocked.get(k);
        if (u == null) return false;
        if (u <= now()) {
            blocked.remove(k);
            return false;
        }
        return true;
    }

    /** Whether ip's source is blocked (a decoy toucher, in block mode). */
    public synchronized boolean isBlocked(String ip) { return isBlockedLocked(ip); }

    /** Whether ip's source is held by the rate limit (answered 429). */
    public synchronized boolean isHeld(String ip) {
        String k = sourceKey(ip);
        if (k.isEmpty()) return false;
        Double h = holds.get(k);
        return h != null && h > now();
    }

    private void purgeHolds(double t) {
        Iterator<Map.Entry<String, Double>> it = holds.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue() > t) return;
            it.remove();
        }
    }

    private void uncount(String k) {
        Window w = counts.remove(k);
        if (w == null) return;
        for (String p : w.nets) {
            LinkedHashMap<String, Boolean> s = nets.get(p);
            if (s == null) continue;
            s.remove(k);
            if (s.isEmpty()) nets.remove(p);
        }
    }

    private double refill(double t) {
        if (bucketAt == 0) {
            bucketT = rlMatches;
            bucketAt = t;
        }
        if (t > bucketAt) {
            bucketT = Math.min(rlMatches, bucketT + ((t - bucketAt) * rlMatches) / rlPerMs);
            bucketAt = t;
        }
        return bucketT;
    }

    private static <V> void toEnd(LinkedHashMap<String, V> m, String k) {
        V v = m.remove(k);
        if (v != null) m.put(k, v);
    }

    private static <V> String first(LinkedHashMap<String, V> m) {
        Iterator<String> it = m.keySet().iterator();
        return it.hasNext() ? it.next() : null;
    }

    private void noteMatch(String ip) {
        List<String> keys = sourceKeys(ip);
        if (!rlOn || keys == null) return;
        double t = now();
        String k = keys.get(0);
        purgeHolds(t);
        Double h = holds.get(k);
        if (h != null) {
            if (h > t) return;
            holds.remove(k);
        }
        Window w = counts.get(k);
        if (w != null) {
            toEnd(counts, k);
            for (String p : w.nets) {
                LinkedHashMap<String, Boolean> s = nets.get(p);
                if (s != null) toEnd(s, k);
            }
        } else {
            for (int i = 1; i <= 2; i++) {
                int capN = i == 2 ? WIDE_CAP : NET_CAP;
                LinkedHashMap<String, Boolean> s = nets.get(keys.get(i));
                if (s != null && s.size() >= capN) {
                    String old = first(s);
                    if (old != null) uncount(old);
                }
            }
            if (counts.size() + holds.size() >= maxSources) {
                if (counts.isEmpty()) {
                    refill(t);
                    bucketT = Math.max(0, bucketT - 1);
                    return;
                }
                uncount(first(counts));
            }
            w = new Window(t, keys.get(1), keys.get(2));
            counts.put(k, w);
            for (String p : w.nets) nets.computeIfAbsent(p, x -> new LinkedHashMap<>()).put(k, Boolean.TRUE);
        }
        double d = t - w.ws;
        if (d >= 2 * rlPerMs) {
            w.prev = 0;
            w.cur = 0;
            w.ws = t;
        } else if (d >= rlPerMs) {
            w.prev = w.cur;
            w.cur = 0;
            w.ws = w.ws + rlPerMs;
        }
        w.cur++;
        double inside = Math.min(1, Math.max(0, 1 - (t - w.ws) / rlPerMs));
        if (w.prev * inside + w.cur >= rlMatches) {
            uncount(k);
            holds.remove(k);
            holds.put(k, t + rlHoldMs);
        }
    }

    private double limitedFor(String ip) {
        if (!rlOn) return 0;
        String k = sourceKey(ip);
        if (k.isEmpty()) return 0;
        double t = now();
        Double h = holds.get(k);
        if (h != null) {
            if (h > t) return h - t;
            holds.remove(k);
        }
        if (counts.containsKey(k)) return 0;
        if (holds.size() < maxSources) return 0;
        purgeHolds(t);
        if (holds.size() < maxSources) return 0;
        double tokens = refill(t);
        if (tokens < 1) return Math.ceil(((1 - tokens) * rlPerMs) / rlMatches);
        return 0;
    }

    /** The sizes of the block and rate-limit tables: blocked, held, counting, networks, heap nodes. */
    public synchronized Map<String, Number> sources() {
        Map<String, Number> m = new LinkedHashMap<>();
        m.put("blocked", blocked.size());
        m.put("held", holds.size());
        m.put("counting", counts.size());
        m.put("networks", nets.size());
        m.put("heapNodes", bheap.size());
        m.put("overflowTokens", bucketT);
        return m;
    }

    // ---- decide ------------------------------------------------------------------------------------------------------

    /** the body views an adapter hands decide: each checked whole and on its own; uninspectable = read the wrong way */
    static final class BodyViews {
        final List<Object> views;
        final boolean uninspectable;

        BodyViews(List<Object> views, boolean uninspectable) {
            this.views = views == null ? new ArrayList<>() : views;
            this.uninspectable = uninspectable;
        }
    }

    /** Decides one request. It never throws: any error inside the guard lets the request through (onError is told). */
    public Decision decide(Info info) {
        try {
            return decideOrThrow(info);
        } catch (RuntimeException | StackOverflowError e) {
            onError(e);
            return Decision.PASS;
        }
    }

    private Decision decideOrThrow(Info info) {
        boolean blocking = mode() == Mode.BLOCK;
        double wait = 0;
        synchronized (this) {
            if (blocking && isBlockedLocked(info.ip)) return new Decision(BLOCKED, null);
            if (blocking) wait = limitedFor(info.ip);
        }
        if (wait > 0) {
            Map<String, String> h = new HashMap<>();
            h.put(RETRY_AFTER, String.valueOf((long) Math.ceil(wait / 1000)));
            return new Decision(new Response(LIMITED_STATUS, LIMITED_TEXT, h), null);
        }
        if (decoys != null) {
            DecoyGuard.Hit hit = null;
            try {
                hit = decoys.inspect(info);
            } catch (RuntimeException e) {
                onError(e);
            }
            if (hit != null) {
                synchronized (this) {
                    blockIp(info.ip, blockMs);
                }
                return new Decision(hit.kind.equals("route") ? DECOY_ROUTE : DECOY_CANARY, null);
            }
        }
        Rules.Rule r = null;
        if (info.body instanceof BodyViews && inspectBody) {
            BodyViews bv = (BodyViews) info.body;
            Rules.Ctx c = Rules.context(info, false, maxBody);
            if (bv.views.isEmpty()) r = Rules.match(c, rules);
            for (Object v : bv.views) {
                if (v instanceof String) {
                    c.body = (String) v;
                    c.bodyObj = null;
                } else {
                    c.body = Js.jsonStringify(v);
                    c.bodyObj = v;
                }
                if ((r = Rules.match(c, rules)) != null) break;
            }
            if (r == null && bv.uninspectable && uninspectOn) r = UNINSPECTABLE_RULE;
        } else {
            r = Rules.match(Rules.context(info, inspectBody && !(info.body instanceof BodyViews), maxBody), rules);
        }
        if (r == null) return Decision.PASS;
        if (hints && !HINTED.get()) hintOnce(r.id, blocking);
        if (!blocking) return new Decision(null, r.id);
        synchronized (this) {
            try {
                noteMatch(info.ip);
            } catch (RuntimeException e) {
                onError(e); // a failure there never turns the 403 into a pass
            }
        }
        return new Decision(BLOCKED, r.id);
    }

    // ---- adapters: read a request the way the app will, put the body back --------------------------------------------

    /** the request an adapter hands {@link #inspect}: the framework's own values, nothing decoded */
    public static final class Request {
        String method = "GET", target = "/", peer = "", contentType = "";
        final Map<String, List<String>> headers = new LinkedHashMap<>();
        InputStream body;
        long contentLength = -1;
        Object native_;
        String charset;
        final List<String> pathViews = new ArrayList<>();

        /**
         * The charset the app's framework decodes this body with when the Content-Type names none (a servlet container:
         * ISO-8859-1, or what setCharacterEncoding set). The guard then also reads the body in it, under the shared policy
         * (a form in a charset other than UTF-8 with %80-%FF escapes is uninspectable).
         */
        public Request bodyCharset(String label) {
            charset = label == null || label.trim().isEmpty() ? null : label.trim();
            return this;
        }

        /** a DECODED path the framework routes on (see {@link Info#pathView}) */
        public Request pathView(String decodedPath) {
            if (decodedPath != null) pathViews.add(decodedPath);
            return this;
        }

        /** the method and the RAW request target (path and query as sent; never a decoded path) */
        public Request(String method, String rawTarget) {
            this.method = method == null ? "GET" : method;
            this.target = rawTarget == null || rawTarget.isEmpty() ? "/" : rawTarget;
        }

        /** every value of one header, in order (call once per name; the name in any case) */
        public Request header(String name, List<String> values) {
            if (name != null && values != null && !values.isEmpty()) {
                headers.computeIfAbsent(name.toLowerCase(java.util.Locale.ROOT), k -> new ArrayList<>()).addAll(values);
            }
            return this;
        }

        /** the socket peer's address */
        public Request peer(String ip) { this.peer = ip == null ? "" : ip; return this; }

        /** the body stream and its declared length (-1 unknown, 0 = no body) */
        public Request body(InputStream in, long contentLength) { body = in; this.contentLength = contentLength; return this; }

        /** the framework's request object, handed to Options.ipOf */
        public Request nativeRequest(Object r) { native_ = r; return this; }

        String first(String lowerName) {
            List<String> v = headers.get(lowerName);
            return v == null || v.isEmpty() ? "" : v.get(0);
        }
    }

    /**
     * One request read by {@link #inspect}: the Info the guard decides, the unread mark, and the body your app reads
     * (every byte the guard read, then the rest of the stream). Close it when the request is done (a multipart copy may
     * sit in a temporary file).
     */
    public static final class Inspection implements AutoCloseable {
        final Info info;
        String unread = "";
        InputStream replay;
        Multipart.Spool spool;
        byte[] head;
        boolean whole;
        String kind = "", enc = "", contentType = "", charset;
        boolean read, uninspectable;
        List<BodyPart> parts;

        Inspection(Info info) { this.info = info; }

        /** the guard's reading of the body's type: "form", "multipart", "json", "binary" or "any" ("" = no body read) */
        public String bodyKind() { return kind; }

        /** the first Content-Type value, the one the guard read */
        public String contentType() { return contentType; }

        /** the charset the adapter said the app decodes the body with (null = none given) */
        public String charset() { return charset; }

        /**
         * The urlencoded form body the guard read WHOLE and inspected (no Content-Encoding, not over maxRead, readable),
         * else null. An adapter that parses form parameters itself parses these bytes and nothing else.
         */
        public byte[] formBody() {
            if (!read || !whole || uninspectable || !unread.isEmpty() || !kind.equals("form") || !enc.isEmpty() || head == null) return null;
            return head.clone();
        }

        /**
         * The parts of a multipart body exactly as the guard's scanner read them (name, file or field, headers, where each
         * sits in the spooled copy), when it read the whole body and it was readable; else null. Hand the app these parts
         * and never a second parse of the bytes.
         */
        public List<BodyPart> parts() {
            // "unscanned" from an opaque part means the body WAS read whole (that part was just left un-scanned), so the
            // parts still stand; too-large / encoding (an unread body) withhold them. Since F5, "unscanned" can also stand
            // in for a strict-mode too-large scan (bytes past the budget), where parts was never set (parts == null below
            // withholds them, as it should).
            if (!read || uninspectable || (!unread.isEmpty() && !unread.equals("unscanned")) || parts == null) return null;
            return parts;
        }

        /** the size of the spooled multipart copy (0 when none) */
        public long spooledSize() { return spool == null ? 0 : spool.size(); }

        /** one part's content as sent (no transfer decoding, as servlet containers hand it), from the spooled copy */
        public InputStream open(BodyPart p) throws IOException {
            if (spool == null || p == null || p.start < 0 || p.end < p.start) throw new IOException("xdefend: no such part");
            return spool.slice(p.start, p.end);
        }

        public Info info() { return info; }

        /** "" when the body was read whole or not wanted; "too-large" or "encoding" otherwise */
        public String unread() { return unread; }

        /** the body your app reads (null when the guard did not touch it: read the framework's own stream) */
        public InputStream body() { return replay; }

        @Override public void close() {
            if (spool != null) spool.close();
        }
    }

    /** one part of a multipart body as the guard's scanner read it */
    public static final class BodyPart {
        final String name, fileName, cte, contentType;
        final Map<String, String> headers;
        long start = -1, end = -1;

        BodyPart(String name, String fileName, Map<String, String> headers, String cte, String contentType) {
            this.name = name;
            this.fileName = fileName;
            this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
            this.cte = cte;
            this.contentType = contentType;
        }

        public String name() { return name; }

        /** the submitted file name (filename, else filename* decoded); null = a field */
        public String fileName() { return fileName; }

        public boolean isFile() { return fileName != null; }

        /** the part's headers, lower-case names (the scanner refuses a repeated one) */
        public Map<String, String> headers() { return headers; }

        /** the Content-Type ("" when none) */
        public String contentType() { return contentType; }

        /** the Content-Transfer-Encoding, lower-case ("" when none) */
        public String transferEncoding() { return cte; }

        public long size() { return end - start; }
    }

    static final com.google.re2j.Pattern CHARSET_LABEL = com.google.re2j.Pattern.compile("^[A-Za-z0-9._:+-]{1,64}$");

    /** ipFrom: the proxyHops-th X-Forwarded-For entry from the RIGHT when proxyHops is set, else the peer. */
    String ipFrom(String peer, String xff) {
        if (proxyHops > 0) {
            List<String> parts = new ArrayList<>();
            for (String x : Js.split(xff, ",")) {
                x = Js.trimSet(x, " \t\n\r\u000b\f");
                if (!x.isEmpty()) parts.add(x);
            }
            if (parts.size() >= proxyHops) {
                String ip = parts.get(parts.size() - proxyHops);
                if (IP_RE.matcher(ip).find()) return ip;
            }
        }
        return peer;
    }

    /**
     * Reads one request the way the app will (the shared body policy of conformance/http-cases.json): the raw target,
     * the headers (joined as Node joins them for the rules, every raw value kept for decoy canaries), the source IP and,
     * with body inspection on, every view of the body. The body is put back: read {@link Inspection#body()}.
     */
    public Inspection inspect(Request r) {
        Info info = Info.of(r.method, r.target);
        for (Map.Entry<String, List<String>> e : r.headers.entrySet()) info.headerValues(e.getKey(), e.getValue());
        for (String v : r.pathViews) info.pathView(v);
        Inspection ins = new Inspection(info);
        if (ipOf != null) {
            try {
                info.ip(ipOf.apply(r.native_));
            } catch (RuntimeException e) {
                onError(e);
                info.ip("");
            }
        } else {
            List<String> xff = r.headers.get("x-forwarded-for");
            info.ip(ipFrom(stripPort(r.peer), xff == null ? "" : String.join(", ", xff)));
        }
        if (!inspectBody || r.body == null || r.contentLength == 0) return ins;
        String ct = r.first("content-type");
        List<String> ce = r.headers.get("content-encoding");
        String[] plan = Body.bodyPlan(ct, ce == null ? "" : String.join(", ", ce));
        String kind = plan[0], enc = plan[1], unread = plan[2];
        ins.kind = kind;
        ins.enc = enc;
        ins.contentType = ct;
        ins.charset = r.charset;
        String bodyCt = ct; // the charset the app decodes with is read too, as if declared
        if (r.charset != null) {
            String label = CHARSET_LABEL.matcher(r.charset).find() ? r.charset : "invalid-label";
            String want = Body.codecName(label);
            boolean have = !want.isEmpty() && Body.utf8Family(want);
            for (String d : Body.declaredCharsets(ct)) if (!want.isEmpty() && Body.codecName(d).equals(want)) have = true;
            if (!have) bodyCt = ct + "; charset=" + label;
        }
        BodyViews bv = null;
        try {
            if (!unread.isEmpty()) {
                // not read: the app reads the live stream
            } else if (kind.equals("multipart")) {
                Multipart.Scan scan = Multipart.start(bodyCt, maxRead, maxUpload);
                if (scan == Multipart.BAD) bv = new BodyViews(null, true);
                else if (scan == null) {
                    Object[] x = readPlain(ins, "any", "", r.body, bodyCt);
                    bv = (BodyViews) x[0];
                    unread = (String) x[1];
                } else if (r.contentLength > maxUpload) unread = (strictUploads && !tooLargeOn && unscannedOn) ? "unscanned" : "too-large"; // hard cap, never read: strict + body.too-large off still fails closed (F5 sibling)
                else {
                    Object[] x = readMultipart(ins, scan, r.body);
                    bv = (BodyViews) x[0];
                    unread = (String) x[1];
                }
            } else if (!kind.equals("binary") && r.contentLength > maxRead && tooLargeOn && mode() == Mode.BLOCK) {
                unread = "too-large"; // answered without reading it
            } else {
                Object[] x = readPlain(ins, kind, enc, r.body, bodyCt);
                bv = (BodyViews) x[0];
                unread = (String) x[1];
            }
            ins.read = true;
        } catch (RuntimeException | StackOverflowError e) {
            onError(e); // fail open: the body is put back whatever happened
            bv = null;
            unread = "";
        }
        ins.uninspectable = bv != null && bv.uninspectable;
        if (bv != null && (!bv.views.isEmpty() || bv.uninspectable)) info.body = bv;
        if (unread.equals("too-large") && !tooLargeOn || unread.equals("encoding") && !encodingOn
                || unread.equals("unscanned") && !unscannedOn) unread = "";
        ins.unread = unread;
        return ins;
    }

    static String stripPort(String s) {
        if (s.startsWith("[")) {
            int e = s.indexOf(']');
            return e > 0 ? s.substring(1, e) : s;
        }
        if (Js.count(s, ':') == 1) return s.substring(0, s.indexOf(':'));
        return s;
    }

    private static InputStream failing(IOException e) {
        return new InputStream() {
            @Override public int read() throws IOException { throw e; }
        };
    }

    private Object[] readPlain(Inspection ins, String kind, String enc, InputStream in, String ct) {
        byte[] buf = new byte[Math.min(maxRead + 1, 64 << 10)];
        int n = 0;
        InputStream rest = in;
        IOException err = null;
        try {
            while (n < maxRead + 1) {
                if (n == buf.length) buf = java.util.Arrays.copyOf(buf, Math.min(maxRead + 1, buf.length * 2));
                int k = in.read(buf, n, buf.length - n);
                if (k < 0) break;
                n += k;
            }
        } catch (IOException e) {
            err = e;
            rest = failing(e);
            onError(e);
        }
        byte[] data = java.util.Arrays.copyOf(buf, n);
        boolean whole = err == null && n <= maxRead;
        ins.head = data;
        ins.whole = whole;
        ins.replay = new SequenceInputStream(new ByteArrayInputStream(data), rest);
        Body.Info bi = Body.bodyInfo(kind, enc, data, whole, ct, maxRead);
        return new Object[] {new BodyViews(bi.views, !bi.ok), bi.unread};
    }

    private Object[] readMultipart(Inspection ins, Multipart.Scan scan, InputStream in) {
        Multipart.Spool sp = new Multipart.Spool();
        ins.spool = sp;
        byte[] buf = new byte[32 << 10];
        InputStream rest = in;
        boolean over = false;
        try {
            while (true) {
                int n = in.read(buf);
                if (n < 0) break;
                if (n == 0) continue;
                sp.write(buf, n);
                scan.feed(buf, n, false);
                if (scan.overLimit()) {
                    over = true;
                    break;
                }
            }
        } catch (IOException e) {
            onError(e);
            rest = failing(e);
        }
        ins.replay = new SequenceInputStream(sp.reader(), rest);
        if (over) return new Object[] {new BodyViews(null, false), (strictUploads && !tooLargeOn && unscannedOn) ? "unscanned" : "too-large"}; // stopped at maxUpload: strict + body.too-large off still fails closed (F5 sibling)
        scan.feed(buf, 0, true);
        if (scan.seen == 0) return new Object[] {new BodyViews(null, false), ""};
        Multipart.Result res = scan.result();
        if (!res.bad && !res.tooLarge && scan.complete()) ins.parts = Collections.unmodifiableList(new ArrayList<>(scan.slices));
        // strict uploads, enabled-aware so the downstream gate cannot drop the block (F5). A part the guard could not
        // fully inspect — an opaque binary part (scan.unscanned) OR a scanned field past the read budget (res.tooLarge,
        // within maxUpload) — fails closed as body.unscanned (403) when that rule is on; when it is off the too-large
        // signal keeps its own answer, so disabling body.unscanned loses no too-large block. Outside strict unchanged.
        String unread = (strictUploads && !res.bad && (scan.unscanned || res.tooLarge))
                ? (unscannedOn ? "unscanned" : (res.tooLarge ? "too-large" : ""))
                : (res.tooLarge ? "too-large" : "");
        return new Object[] {new BodyViews(res.views, res.bad), unread};
    }

    /**
     * The answer for an inspected request: the guard's decision, or in block mode 413 / 415 for a body it could not
     * read whole (after every rule and view); null = let it through.
     */
    public Response answer(Inspection ins) {
        try {
            Decision d = decide(ins.info);
            Response resp = d.respond();
            if (resp == null && !ins.unread.isEmpty() && mode() == Mode.BLOCK) {
                // body.unscanned -> 403 Forbidden (matching body.uninspectable), encoding -> 415, else 413
                resp = ins.unread.equals("encoding") ? UNSUPPORTED_ENCODING
                        : ins.unread.equals("unscanned") ? BLOCKED : PAYLOAD_TOO_LARGE;
            }
            return resp;
        } catch (RuntimeException e) {
            onError(e);
            return null;
        }
    }

    /** what the guard reports for an inspected request in observe mode: the rule, else the unread mark, else null */
    public String reported(Inspection ins) {
        Decision d = decide(ins.info);
        if (d.rule() != null) return d.rule();
        return ins.unread.isEmpty() ? null : ins.unread;
    }
}
