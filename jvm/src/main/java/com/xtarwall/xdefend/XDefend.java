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
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;
import java.util.function.Supplier;

/**
 * The XDefend in-app guard for the JVM, ported from guard.js: local-only (no reporter, no console, no network code).
 * Every request is checked in your own process against the rules of rules.json. In observe mode (the default) a match
 * lets the request through and records the rule; in block mode it is answered 403, a source that keeps matching gets
 * 429 for a while, and a source that touched one of your decoys gets 403 for blockSeconds. Any error inside the guard
 * lets the request through (fail open; onError is told). Nothing ever leaves the process. Safe for concurrent use.
 *
 * <p>Two opt-in, default-OFF extras (both local, no network): {@link Options#onEvent} is a sink called once per
 * security event with a minimal, PII-light {@link Event} (shape it for a SIEM/SOAR with the pure {@link Feeds}
 * formatters, OUTSIDE the guard); {@link Options#identityOf} + {@link Options#denyList} block a request whose opaque
 * identity token (see {@link Identity#hashIdentity}) is on your local deny-list, failing OPEN on any error or timeout.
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
    /** contain hooks (null = off) and the contain tarpit (null = off); see {@link Trap} */
    final Contain.Hooks contain;
    final Contain.Tarpit tarpit;
    final double blockMs, rlMatches, rlPerMs, rlHoldMs, maxSources;
    final int maxBody, maxRead, maxUpload, proxyHops;
    final DoubleSupplier clock;
    final Consumer<Throwable> onErr;
    final java.util.function.Function<Object, String> ipOf;

    // ---- the local event sink and the identity deny-list (opt-in, default OFF) ---------------------------------------

    /** deny-set membership is tested during iteration (identityHit), short-circuiting on the first hit, bounded by this
     *  many EXAMINED values so a hostile, order-dependent identityOf cannot push a real deny-listed token past a small
     *  index and skip the check, while the scan still stays bounded. Set membership is O(1). guard.js:192. */
    static final int IDENTITY_SCAN_CAP = 1024;
    /** identityOf is run bounded by this many ms on the request path (default 50, min 1, max 5000); a timeout fails OPEN
     *  (treated as no identity, onError told). Overridable per guard via identityTimeoutMs; deliberately NOT a rules.json
     *  key, so no port's rules change. guard.js:196 (IDENTITY_TIMEOUT_MS). */
    static final double[] IDENTITY_TIMEOUT = {50, 1, 5000};
    /** Java-only bound (like Python's IDENTITY_THREAD_SLOTS): identityOf is driven on a worker thread so a hung one
     *  cannot stall the request. This caps how many such workers may be in flight at once, so a downed identity backend
     *  plus a hung identityOf cannot leak one blocked OS thread per request without limit. A full set fails OPEN. */
    static final int IDENTITY_THREAD_SLOTS = 64;

    final Consumer<Event> onEvent;
    final java.util.function.Function<Info, List<String>> identityOf;
    final Set<String> denySet;
    final boolean identityDeny;
    final double identityTimeoutMs;
    final Semaphore identitySlots;
    final Tripwire trip; // the response tripwire; null = off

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
        // CONTAIN (opt-in): needs contain(true), mode BLOCK and allowBlock not false; else configured hooks are reported off
        Contain.Hooks ch = null;
        Contain.Tarpit tp = null;
        if (o.trap != null) {
            boolean on = o.contain && localMode == Mode.BLOCK && allowBlock;
            if (o.trap.wants() && !on) {
                onError(new IllegalStateException("live guard: contain hooks / tarpit are configured but off (they need contain(true), mode BLOCK and allowBlock not false); nothing will be called"));
            } else if (on) {
                ch = new Contain.Hooks(o.trap, this::onError, this::stamp);
                if (o.trap.tarpit) tp = new Contain.Tarpit(o.trap.tarpitDelayMs, o.trap.tarpitMaxConcurrent, o.trap.tarpitSyncMax);
            }
        }
        contain = ch;
        tarpit = tp;
        ipOf = o.ipOf;
        onEvent = o.onEvent;
        // IDENTITY DENY-LIST (opt-in, default OFF): a request whose opaque identity token is on the operator's own local
        // deny-list is blocked (block mode) / recorded (observe mode). The guard does no crypto and never sees a raw
        // identity: identityOf returns the already-opaque token(s) (hash them with Identity.hashIdentity). OFF unless
        // BOTH an identityOf and a non-empty denyList are given.
        identityOf = o.identityOf;
        Set<String> deny = null;
        if (o.denyList != null) {
            int seen = 0;
            deny = new HashSet<>();
            for (String x : o.denyList) {
                seen++;
                if (x != null && !x.isEmpty()) deny.add(x);
            }
            // fail LOUD on a misconfigured list: a non-empty denyList that yields no usable token (all null / empty
            // strings) is almost certainly a bug. An absent or empty denyList does NOT throw (the default-OFF state).
            if (seen > 0 && deny.isEmpty()) {
                throw new IllegalArgumentException("live guard: denyList must be an iterable of non-empty strings (received a non-empty list with no valid string tokens)");
            }
        }
        denySet = deny;
        identityDeny = identityOf != null && denySet != null && !denySet.isEmpty();
        identityTimeoutMs = clamp(o.identityTimeoutMs, IDENTITY_TIMEOUT);
        identitySlots = identityDeny ? new Semaphore(IDENTITY_THREAD_SLOTS) : null;
        trip = Tripwire.parse(this, o);
    }

    /** The response tripwire (opt-in, Options.responseTripwire), or null when it is off. */
    public Tripwire tripwire() { return trip; }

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

    /** reads the guard's clock for an event timestamp under the lock (now() writes lastNow, mutated under the lock) */
    private double stamp() {
        synchronized (this) {
            return now();
        }
    }

    // ---- the local event sink (opt-in) -------------------------------------------------------------------------------

    static final Pattern EVENT_NONPRINT = Pattern.compile("[^!-~]");

    /** the one path shape every event carries: leading-slash, every non-printable byte dropped, cut to 512, "/" when empty */
    static String eventPath(String p) {
        if (p == null || !p.startsWith("/")) p = "/";
        p = EVENT_NONPRINT.matcher(p).replaceAll("");
        if (p.length() > 512) p = p.substring(0, 512);
        return p.isEmpty() ? "/" : p;
    }

    /**
     * Hands one security event to the local onEvent sink (if set). When no sink is set, {@code build} is NEVER called —
     * no event is allocated, no clock is read and no request field is touched, so the match path has zero overhead.
     * BOTH building the event and calling the sink are inside this method's own broad catch: a throw while building it
     * (a hostile clock) or inside the sink is reported to onError and can NEVER flip a decision open (the decision is
     * already computed before emit runs). The sink is called outside any lock.
     */
    void emit(Supplier<Event> build) {
        if (onEvent == null) return;
        try {
            onEvent.accept(build.get());
        } catch (Throwable e) {
            onError(e); // both build() and the sink are covered; a throw here can never flip the decision (already computed)
        }
    }

    /**
     * The one builder every guard event goes through: it parses the request once (no body) to recover the method, the
     * path (no query) and the user-agent, applies the same PII-light cleaning the JS/Go/Python guards apply, and stamps
     * the guard's own clock. ip / asn / country ride straight from Info.
     */
    Event buildEvent(String type, String action, String ruleId, String ref, Info info) {
        String method, path, ua;
        Rules.Ctx c = null;
        try {
            c = Rules.context(info, false, maxBody);
        } catch (RuntimeException e) {
            c = null;
        }
        if (c != null) {
            method = c.method;
            path = eventPath(c.path);
            ua = Rules.slice(c.header("user-agent"), 512);
        } else {
            method = info.method == null || info.method.isEmpty() ? "GET" : info.method.toUpperCase(java.util.Locale.ROOT);
            path = "/";
            String h = info.headers.get("user-agent");
            ua = h == null ? "" : Rules.slice(h, 512);
        }
        return new Event(type, action, ruleId, ref, method, path, info.ip, info.asn, info.country, ua, stamp());
    }

    // ---- the identity deny-list (opt-in) -----------------------------------------------------------------------------

    /**
     * Whether any token identityOf returned is on the deny-set. Membership is tested DURING iteration and
     * short-circuits on the first hit, so a deny-listed token is caught regardless of its position up to
     * IDENTITY_SCAN_CAP examined values; null / empty strings are skipped but still count toward the cap, so padding
     * cannot make the scan unbounded. Tokens are compared WHOLE (no truncation), so a prefix never matches.
     */
    static boolean identityHit(List<String> tokens, Set<String> deny) {
        if (tokens == null) return false;
        int end = Math.min(tokens.size(), IDENTITY_SCAN_CAP);
        for (int i = 0; i < end; i++) {
            String t = tokens.get(i);
            if (t != null && !t.isEmpty() && deny.contains(t)) return true;
        }
        return false;
    }

    /**
     * Runs the operator's identityOf bounded by identityTimeoutMs and reports whether a returned token is on the
     * deny-set. identityOf is synchronous in Java, so a hostile implementation could hang the request; it is driven on
     * a daemon worker thread and raced against a timer. Any timeout, throw or Error inside identityOf fails OPEN
     * (returns false, onError told), so an identity error can never flip a request shut. The number of in-flight
     * workers is bounded by identitySlots: when the set is full, identityOf runs INLINE on the
     * calling thread (no timer, JS/Python sync parity) instead of starting a thread, so a hung identity backend cannot
     * leak OS threads without limit AND load can never switch the deny-list off. A timed-out worker is interrupted. The slot a started worker takes is released EXACTLY once, in the worker's
     * own finally, so neither a timeout nor a start failure can leak the capacity (fail-open-forever).
     */
    private boolean identityDeniedToken(Info info) {
        final Info ci = info.copyWithoutBody(); // a snapshot: a leaked worker still reading after the timeout sees its own copy
        if (!identitySlots.tryAcquire()) {
            // Every worker slot is busy (a flood of concurrent requests, or hung identityOf calls holding slots). The
            // deny-list is NEVER skipped for load: identityOf runs INLINE on the calling thread with no timer, exactly
            // like JS's synchronous identityOf path (guard.js raceIdentity returns a non-thenable as-is) and Python's
            // sync path. An inline throw still fails OPEN with onError told. No permit was taken, so none can leak.
            try {
                return identityHit(identityOf.apply(ci), denySet);
            } catch (Throwable e) {
                onError(e instanceof RuntimeException ? (RuntimeException) e : new RuntimeException("live guard: identityOf failed: " + e, e));
                return false;
            }
        }
        final AtomicBoolean released = new AtomicBoolean(false);
        final Runnable release = () -> { if (released.compareAndSet(false, true)) identitySlots.release(); };
        final ArrayBlockingQueue<Object[]> q = new ArrayBlockingQueue<>(1); // buffered: the worker never blocks on hand-back
        Thread worker;
        try {
            worker = new Thread(() -> {
                Object[] res;
                try {
                    List<String> tokens = identityOf.apply(ci);
                    res = new Object[] {identityHit(tokens, denySet), null};
                } catch (Throwable e) {
                    res = new Object[] {null, e};
                } finally {
                    release.run(); // the started worker ALWAYS releases its own slot, even after the main thread timed out
                }
                q.offer(res); // buffered (capacity 1), so this never blocks even after the main thread abandoned the result
            }, "xdefend-identity");
            worker.setDaemon(true);
            worker.start();
        } catch (Throwable startFail) {
            release.run(); // a start failure (e.g. OutOfMemoryError creating the thread) must release the slot we took
            onError(startFail instanceof RuntimeException ? (RuntimeException) startFail
                    : new RuntimeException("live guard: could not start the identity worker: " + startFail, startFail));
            return false;
        }
        try {
            Object[] res = q.poll((long) identityTimeoutMs, TimeUnit.MILLISECONDS);
            if (res == null) {
                // interrupt the worker so a cooperative hung identityOf (sleep / wait / interruptible I/O) ends now and
                // frees its slot; the single-release CAS in its finally still guards the permit
                worker.interrupt();
                onError(new IllegalStateException("live guard: identityOf timed out after " + (long) identityTimeoutMs + "ms"));
                return false; // fail open; the still-running worker releases its own slot when (if) it ends
            }
            if (res[1] != null) {
                Throwable e = (Throwable) res[1];
                onError(e instanceof RuntimeException ? (RuntimeException) e : new RuntimeException("live guard: identityOf failed: " + e, e));
                return false;
            }
            return (Boolean) res[0];
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false; // the worker releases its own slot
        }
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

    /**
     * CONTAIN for one high-confidence signal (block mode, contain on): rotate (a mapped canary), isolate (a mapped
     * decoy), evict (a verified identity); each on its own thread. A canary always rotates; it isolates / evicts only
     * for a same-origin script request, or a request with no browser marks and no ambient browser credentials (no
     * Cookie; the canary not in Basic credentials). A route hit or a honey read acts only on a same-origin script
     * request. Never throws, never changes the answer.
     */
    void containFor(String reason, Info info, String decoyId, String kind, boolean basic) {
        final Contain.Hooks c = contain;
        if (c == null || mode() != Mode.BLOCK || decoyId == null || decoyId.isEmpty()) return;
        final java.util.List<Contain.Call> calls = Contain.newCalls();
        try {
            final Trap.Context ctx = new Trap.Context(reason, Contain.cap(decoyId, 256), Contain.cap(info.ip, 64),
                    Contain.cap(info.method, 16), Contain.pathOf(info.url), stamp());
            final boolean canary = kind.equals("canary");
            if (canary) {
                final String ref = c.keys.get(decoyId);
                // the rotate is marked in flight HERE, before identify runs app code; the finally below always starts it
                if (ref != null && c.take("rotate", ref)) calls.add(new Contain.Call("rotate", ref, () -> c.trap.onRotate.call(ref, ctx)));
            }
            Map<String, String> hs = info.headers;
            if (Contain.sameOriginScript(hs) || (canary && !basic && !Contain.present(hs, "cookie") && !Contain.browserMarked(hs))) {
                final String comp = c.comps.get(decoyId);
                boolean wantIsolate = comp != null && (!kind.equals("route") || c.routeIsolate.contains(decoyId));
                if (wantIsolate || c.has("evict")) {
                    if (c.trap.identify == null) {
                        if (canary && wantIsolate && c.take("isolate", comp)) calls.add(new Contain.Call("isolate", comp, () -> c.trap.onIsolate.call(comp, ctx)));
                    } else {
                        final Trap.Id id = c.identity(info);
                        boolean known = id != null;
                        if (wantIsolate && (canary || known) && c.take("isolate", comp)) calls.add(new Contain.Call("isolate", comp, () -> c.trap.onIsolate.call(comp, ctx)));
                        if (known) {
                            String k = Contain.identityKey(id.sessionId(), id.userId());
                            if (c.take("evict", k)) calls.add(new Contain.Call("evict", k, () -> c.trap.onEvict.call(id, ctx)));
                        }
                    }
                }
            }
        } catch (Throwable e) {
            onError(e instanceof RuntimeException ? e : new IllegalStateException("xdefend: contain: " + e, e)); // never changes the answer
        } finally {
            c.run(calls); // every call taken (a rotate's in-flight mark included) is started or released
        }
    }

    /**
     * Your code read a row: when ref is one of the decoy guard's honey records, the reader's source is blocked (as a
     * decoy hit) and the contain hooks run (when on). info: the reading request (its ip, headers; attach the framework
     * request with {@link Info#request(Object)} for identify). Returns the decoy id, or null (not a honey record). Never
     * throws.
     */
    public String honeyRead(String ref, Info info) {
        try {
            if (decoys == null || ref == null) return null;
            String id = decoys.records.get(ref);
            if (id == null || id.isEmpty()) return null;
            Info i = info != null ? info : Info.of("GET", "/");
            synchronized (this) {
                blockIp(i.ip, blockMs);
            }
            final Info fi = i;
            emit(() -> buildEvent("decoy_hit", "blocked", "", id, fi));
            if (mode() == Mode.BLOCK) containFor("honey_record", i, id, "record", false);
            return id;
        } catch (RuntimeException | StackOverflowError e) {
            onError(e);
            return null;
        }
    }

    /**
     * TARPIT, sync: holds the calling thread for one bounded wait before a {@link Decision#tarpit()} answer. At most 1
     * sync wait at once unless you set the tarpit's maxConcurrent (a servlet container thread is held), at most one per
     * source; an interrupt ends it. false = no wait (tarpit off, no free slot, or that source already waiting).
     */
    public boolean tarpit(String source) {
        Contain.Tarpit t = tarpit;
        if (t == null) return false;
        try {
            return t.hold(source);
        } catch (RuntimeException e) {
            onError(e);
            return false;
        }
    }

    /**
     * TARPIT, async (Ktor / coroutines, async servlets, reactive stacks): completes true after the wait, false at once
     * when there is no free slot. Cancel the future when the client hangs up (kotlinx-coroutines' await() does this when
     * the coroutine is cancelled): the slot is freed at once.
     */
    public java.util.concurrent.CompletableFuture<Boolean> tarpitAsync(String source) {
        Contain.Tarpit t = tarpit;
        if (t == null) return java.util.concurrent.CompletableFuture.completedFuture(false);
        try {
            return t.holdAsync(source);
        } catch (RuntimeException e) {
            onError(e);
            return java.util.concurrent.CompletableFuture.completedFuture(false);
        }
    }

    /** whether contain is on, and the hooks' and the tarpit's counters ("hooks" / "tarpit" are null when off) */
    public Map<String, Object> contain() {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("on", contain != null);
        m.put("hooks", contain == null ? null : contain.stats());
        m.put("tarpit", tarpit == null ? null : tarpit.stats());
        return m;
    }

    /** tests: waits up to ms for every contain hook started so far to return */
    boolean drainContain(long ms) throws InterruptedException { return contain == null || contain.drain(ms); }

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
            // TARPIT (contain on): an already-blocked source's 403 goes out after one bounded wait; no hook fires here
            if (blocking && isBlockedLocked(info.ip)) return new Decision(BLOCKED, null, tarpit != null);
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
                final String decoyId = hit.decoyId;
                emit(() -> buildEvent("decoy_hit", "blocked", "", decoyId, info));
                if (blocking) containFor(hit.kind.equals("route") ? "decoy_route" : "canary_key", info, decoyId, hit.kind, hit.basic);
                // TARPIT: decoy routes only, never a canary's 401
                if (hit.kind.equals("route")) return new Decision(DECOY_ROUTE, null, blocking && tarpit != null);
                return new Decision(DECOY_CANARY, null);
            }
        }
        // IDENTITY DENY-LIST (opt-in): an inbound request whose identity token is on the operator's local deny-list is
        // blocked (block mode) or recorded (observe mode), after the decoy block, before the body is parsed. It never
        // sees or records the raw token (only action/method/path + the usual PII-light fields), is never rate-limit-
        // counted, never blocks the source IP, and fails OPEN: any error / timeout in identityOf lets the request fall
        // through to the ordinary rules. An identity deny stays LOCAL — it reaches only the onEvent sink (privacy gate
        // G2), never a network path (the JVM port has none anyway).
        if (identityDeny && identityDeniedToken(info)) {
            final String action = blocking ? "blocked" : "observed";
            emit(() -> buildEvent("identity_denied", action, "", "", info));
            if (blocking) return new Decision(BLOCKED, "identity.denied");
            // observe mode: do NOT block; fall through to the ordinary rule checks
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
        // onEvent sink: a rule match (ref null, ruleId = the rule id). The synthetic body.uninspectable rule does NOT
        // emit (matching the JS oracle + Go/Python, where among the body.* rules only body.unscanned reaches onEvent;
        // body.unscanned is emitted at the adapter level in answer()). Every real rule emits, in BOTH modes.
        if (r != UNINSPECTABLE_RULE) {
            final String action = blocking ? "blocked" : "observed";
            final String rid = r.id;
            emit(() -> buildEvent("rule_match", action, rid, "", info));
        }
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
        boolean tarpit;

        /** true = the answer from {@link XDefend#answer} should go out after one tarpit wait (see Decision#tarpit) */
        public boolean tarpit() { return tarpit; }

        /** the source address the guard read for this request ("" when none) */
        public String source() { return info.ip == null ? "" : info.ip; }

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
        info.request = r.native_;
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
            ins.tarpit = d.tarpit();
            // body.unscanned (strict uploads): a multipart part the guard could not fully inspect is a rule_match the
            // JVM port decides HERE, not in decide (which takes already-parsed body views). It fires in BOTH modes when
            // nothing else answered and no rule matched. The resp==null && rule==null guard is the phantom-double-emit
            // fix (an early decoy / blocked-IP / held response, or a real rule, already answered — one request, one
            // event). unread=="unscanned" already implies strictUploads + body.unscanned enabled (inspect drops it
            // otherwise). Only body.unscanned reaches onEvent — never body.too-large / body.encoding / body.uninspectable.
            if (resp == null && d.rule() == null && ins.unread.equals("unscanned")) {
                final String action = mode() == Mode.BLOCK ? "blocked" : "observed";
                emit(() -> buildEvent("rule_match", action, UNSCANNED, null, ins.info));
            }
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
