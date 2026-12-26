package com.xtarwall.xdefend;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * CONTAIN (opt-in, OFF by default): the app's own hooks, called on a high-confidence signal, ported from guard.js /
 * contain.py / contain.go. Nothing here runs unless the app sets {@link Options#contain(boolean) contain(true)} AND its
 * OWN mode BLOCK (allowBlock not false) AND supplies the hook here. The guard only CALLS the app's hooks; it never ends a
 * session, rotates a key or switches anything off itself. No network code, no dependency.
 *
 * <p>Signals: the request that ITSELF hit a decoy route, presented a canary key, or read a honey record
 * ({@link XDefend#honeyRead}). Never a later request from the now-blocked source. Each hook call runs on its own daemon
 * thread, never on the request path, so a stalled hook never holds back a later one; a throw goes to onError and never
 * changes the answer. At most 256 calls of EACH hook run at once (stalled evicts never block a rotate; past it the call
 * is not started: failed, onError told, retried on a later hit). A hook running past {@link #hookTimeoutMs} is reported
 * (failed, onError told) and interrupted; Java cannot stop a thread that ignores interrupts, so give a hook that talks
 * to a network its own deadline. A canary always rotates (once per key reference per process; a failed rotate is
 * retried on a later hit; a slow rotate keeps its once-only mark until it really ends); it isolates or evicts only for a
 * same-origin script request, or a request with no browser marks (no Sec-Fetch-*, Origin, Upgrade-Insecure-Requests or
 * cross-origin Referer) that also carries no ambient browser credentials (no Cookie, and the canary not in HTTP Basic
 * credentials). A decoy route hit or a honey read evicts / isolates only on a same-origin script request.
 */
public final class Trap {
    /** A contain hook: a throw (or a returned failure) goes to onError and marks the call failed. */
    @FunctionalInterface
    public interface Hook<T> {
        void call(T target, Context ctx) throws Exception;
    }

    /**
     * What {@link Trap#identify} returns: a SERVER-VERIFIED identity only (a session your app already checked, a JWT
     * whose signature you verified), never a raw header. null / "" = unknown. onEvict gets both values WHOLE (never cut
     * short); an identity with a value over {@link #MAX_BYTES} UTF-8 bytes is refused (nothing evicted or isolated for
     * it) and reported to onError.
     */
    public static final class Id {
        public static final int MAX_BYTES = 4096;
        private final String userId, sessionId;

        public Id(String userId, String sessionId) {
            this.userId = userId == null || userId.isEmpty() ? null : userId;
            this.sessionId = sessionId == null || sessionId.isEmpty() ? null : sessionId;
        }

        public static Id user(String userId) { return new Id(userId, null); }
        public static Id session(String sessionId) { return new Id(null, sessionId); }
        public String userId() { return userId; }
        public String sessionId() { return sessionId; }
        @Override public String toString() { return "Id{user=" + (userId != null) + ", session=" + (sessionId != null) + "}"; }
    }

    /**
     * Passed to every hook. reason is "decoy_route", "canary_key" or "honey_record"; path has no query string; at is the
     * guard's clock in ms. path is at most 512 characters, source 64, method 16, decoyId 256; nothing from headers or
     * bodies is passed, never the canary value.
     */
    public static final class Context {
        public final String reason, decoyId, source, method, path;
        public final double at;

        Context(String reason, String decoyId, String source, String method, String path, double at) {
            this.reason = reason;
            this.decoyId = decoyId;
            this.source = source;
            this.method = method;
            this.path = path;
            this.at = at;
        }

        @Override public String toString() { return reason + " " + decoyId + " " + method + " " + path; }
    }

    Function<Info, Id> identify;
    Hook<Id> onEvict;
    Hook<String> onRotate, onIsolate;
    final Map<String, String> keys = new LinkedHashMap<>(), components = new LinkedHashMap<>();
    final List<String> isolateOnRoute = new ArrayList<>();
    Double dedupeSeconds, maxPerMinute, hookTimeoutMs;
    boolean tarpit;
    Double tarpitDelayMs, tarpitMaxConcurrent, tarpitSyncMax;

    /**
     * Reads the hit request's identity (read your session cookie from {@link Info#headers()}, or the framework request
     * from {@link Info#request()}: the servlet filter sets the HttpServletRequest). Must be fast and synchronous; a throw
     * = no identity (onError told).
     */
    public Trap identify(Function<Info, Id> f) { identify = f; return this; }

    /** Ends that identity's session (decoy route and honey read: only on a same-origin script request). */
    public Trap onEvict(Hook<Id> h) { onEvict = h; return this; }

    /** Rotates the key you mapped in {@link #keys} for the canary presented (once per key reference per process). */
    public Trap onRotate(Hook<String> h) { onRotate = h; return this; }

    /** Fences off the component you mapped in {@link #components} (a route decoy also needs isolateOnRoute). */
    public Trap onIsolate(Hook<String> h) { onIsolate = h; return this; }

    /** canary decoy id -> your own key reference (at most 1,000; values 1..256 characters). */
    public Trap keys(Map<String, String> m) { keys.putAll(m); return this; }

    /** decoy id -> your component (at most 1,000; values 1..256 characters). */
    public Trap components(Map<String, String> m) { components.putAll(m); return this; }

    /** route decoy ids that may isolate (needs identify; a same-origin script request with an identity). */
    public Trap isolateOnRoute(Collection<String> ids) { isolateOnRoute.addAll(ids); return this; }

    /** each (hook, key) at most once per this many seconds (default 300, 10..86400). */
    public Trap dedupeSeconds(double s) { dedupeSeconds = s; return this; }

    /** each hook at most this many calls a minute (default 30, 1..1000). */
    public Trap maxPerMinute(double n) { maxPerMinute = n; return this; }

    /** a hook still running after this many ms is reported failed and interrupted (default 30000, 100..600000). */
    public Trap hookTimeoutMs(double ms) { hookTimeoutMs = ms; return this; }

    /**
     * The TARPIT with its defaults: a decoy route's 404 and an already-blocked source's 403 wait delayMs (default 5000,
     * 0..30000) first, at most maxConcurrent at once (default 32, 1..1024; that sizes the ASYNC waits) and at most ONE
     * per source (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4). A SYNC servlet wait holds a container thread,
     * so the filter waits at most {@link #tarpitSyncMax} at once (default 1, at most 8; maxConcurrent never raises it).
     * No free slot = no wait (fail open).
     */
    public Trap tarpit() { tarpit = true; return this; }

    /** The TARPIT with your delay (ms) and your max concurrent ASYNC waits (the sync servlet cap stays tarpitSyncMax). */
    public Trap tarpit(double delayMs, double maxConcurrent) {
        tarpit = true;
        tarpitDelayMs = delayMs;
        tarpitMaxConcurrent = maxConcurrent;
        return this;
    }

    /** The TARPIT with your delay (ms); max concurrent stays the default (and the sync servlet cap stays 1). */
    public Trap tarpitDelay(double delayMs) {
        tarpit = true;
        tarpitDelayMs = delayMs;
        return this;
    }

    /**
     * The sync (thread-holding) tarpit cap: how many Servlet-filter waits may hold a container thread at once (default 1,
     * 1..8, never above maxConcurrent). Turns the tarpit on. Each one holds a request thread for delayMs, so keep it
     * small; async waits (tarpitAsync, CompletableFuture) are sized by maxConcurrent instead.
     */
    public Trap tarpitSyncMax(double n) {
        tarpit = true;
        tarpitSyncMax = n;
        return this;
    }

    boolean slam, caseSensitivePaths;

    /**
     * SLAM (default off; only with a {@link Options#reporter reporter}, never with allowBlock false): a path or rule
     * Xtarwall proved for your org, sent in a verified console answer, is denied: the EXACT path with its one method (HEAD
     * hits a GET slam) is answered 403 in any mode; a slammed rule blocks in observe mode too. Independent of contain.
     */
    public Trap slam(boolean on) { slam = on; return this; }

    /** Slam paths compare case-sensitively (default false: JS toLowerCase on both sides). */
    public Trap caseSensitivePaths(boolean on) { caseSensitivePaths = on; return this; }

    boolean wants() { return identify != null || onEvict != null || onRotate != null || onIsolate != null || tarpit; }
}
