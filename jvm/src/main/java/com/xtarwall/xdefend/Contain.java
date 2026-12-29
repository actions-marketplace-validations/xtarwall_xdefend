package com.xtarwall.xdefend;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;

/** The contain hooks and the tarpit behind {@link Trap} (package-private; see Trap for the contract). */
final class Contain {
    private Contain() {}

    static final int SEEN_MAX = 10000; // per hook: the dedupe table never grows past this (oldest key leaves first)
    /** a call still in flight after this long no longer holds its key (every kind): a new hit may run it again */
    static final double ROTATING_TTL_MS = 600_000;
    /** the sync (thread-holding) tarpit cap: default 1, never above this */
    static final int SYNC_MAX_HARD = 8;
    /** per hook: the calls holding a running slot; past it a call is not started (non-final so tests can lower it) */
    static volatile int liveMax = 256;
    /** per hook: threads really alive (stalled ones whose slot the 600 s reclaim freed included) stay under
     *  ALIVE_FACTOR x liveMax; at it a hook is not started (onError told; the block / tarpit / mark still applies) */
    static final int ALIVE_FACTOR = 4;
    /** makes each hook thread (non-final so a test can make a start fail) */
    static volatile ThreadFactory threads = r -> {
        Thread t = new Thread(r, "xdefend-contain");
        t.setDaemon(true);
        return t;
    };

    private static volatile ScheduledThreadPoolExecutor timer;

    /** one shared daemon timer for hook timeouts and async tarpit waits (created on first use) */
    static ScheduledThreadPoolExecutor timer() {
        ScheduledThreadPoolExecutor t = timer;
        if (t == null) {
            synchronized (Contain.class) {
                if (timer == null) {
                    ScheduledThreadPoolExecutor x = new ScheduledThreadPoolExecutor(1, r -> {
                        Thread th = new Thread(r, "xdefend-contain-timer");
                        th.setDaemon(true);
                        return th;
                    });
                    x.setRemoveOnCancelPolicy(true);
                    timer = x;
                }
                t = timer;
            }
        }
        return t;
    }

    static double clamp(Double v, double def, double lo, double hi) {
        if (v == null || v.isNaN() || v.isInfinite()) return def;
        return Math.max(lo, Math.min(hi, v));
    }

    /** caps s at n code points (never splitting a surrogate pair); null = "" */
    static String cap(String s, int n) {
        if (s == null) return "";
        if (s.codePointCount(0, s.length()) <= n) return s;
        return s.substring(0, s.offsetByCodePoints(0, n));
    }

    static int utf8Len(String s) { return s == null ? 0 : s.getBytes(StandardCharsets.UTF_8).length; }

    /** the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (null is "-"), the same key as Python's */
    static String identityKey(String sid, String uid) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String[] vs = {sid, uid};
            for (int i = 0; i < vs.length; i++) {
                if (i > 0) md.update((byte) '|');
                if (vs[i] == null) md.update((byte) '-');
                else {
                    byte[] b = vs[i].getBytes(StandardCharsets.UTF_8);
                    md.update((b.length + ":").getBytes(StandardCharsets.US_ASCII));
                    md.update(b);
                }
            }
            StringBuilder out = new StringBuilder();
            for (byte x : md.digest()) out.append(String.format("%02x", x & 0xFF));
            return out.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- request marks ----------------------------------------------------------------------------------------

    static String h(Map<String, String> hs, String n) {
        String v = hs == null ? null : hs.get(n);
        return v == null ? "" : v.trim().toLowerCase(Locale.ROOT);
    }

    static boolean present(Map<String, String> hs, String n) { return hs != null && hs.containsKey(n); }

    /** host[:port] of an absolute http(s) URL, the scheme's default port dropped; "" when it is not one (parsed by
     *  hand: the library has no network code at all) */
    static String originHost(String s) {
        if (s == null) return "";
        String l = s.trim().toLowerCase(Locale.ROOT);
        String sc;
        if (l.startsWith("https://")) sc = "https";
        else if (l.startsWith("http://")) sc = "http";
        else return "";
        String rest = l.substring(sc.length() + 3);
        int end = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#' || c == '\\') { end = i; break; }
        }
        String host = rest.substring(0, end);
        int at = host.lastIndexOf('@');
        if (at >= 0) host = host.substring(at + 1);
        if (host.isEmpty()) return "";
        if ((sc.equals("https") && host.endsWith(":443")) || (sc.equals("http") && host.endsWith(":80"))) host = host.substring(0, host.lastIndexOf(':'));
        return host;
    }

    /** your own page's script calling your own origin (Sec-Fetch-Site same-origin, mode cors / same-origin, dest empty;
     *  without Sec-Fetch-* an Origin whose host is the Host header) */
    static boolean sameOriginScript(Map<String, String> hs) {
        String site = h(hs, "sec-fetch-site");
        if (!site.isEmpty()) {
            String m = h(hs, "sec-fetch-mode");
            return site.equals("same-origin") && (m.equals("cors") || m.equals("same-origin")) && h(hs, "sec-fetch-dest").equals("empty");
        }
        String origin = h(hs, "origin"), host = h(hs, "host");
        if (origin.isEmpty() || host.isEmpty() || origin.equals("null")) return false;
        String oh = originHost(origin);
        return !oh.isEmpty() && oh.equals(host);
    }

    /** the request looks like a browser's: any Sec-Fetch-*, an Origin (also "null"), Upgrade-Insecure-Requests, or a
     *  Referer that is not this origin (unreadable, or no host to compare with, counts as a mark) */
    static boolean browserMarked(Map<String, String> hs) {
        for (String n : new String[] {"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "origin", "upgrade-insecure-requests"}) {
            if (present(hs, n)) return true;
        }
        if (present(hs, "referer")) {
            String host = h(hs, "host");
            return host.isEmpty() || !originHost(h(hs, "referer")).equals(host);
        }
        return false;
    }

    /** the path of a request target: no query or fragment, printable ASCII only, at most 512 characters */
    static String pathOf(String s) {
        if (s == null || s.isEmpty()) s = "/";
        String l = s.toLowerCase(Locale.ROOT);
        if (l.startsWith("http://") || l.startsWith("https://")) {
            String rest = s.substring(l.startsWith("https://") ? 8 : 7);
            int i = 0;
            while (i < rest.length() && "/?#".indexOf(rest.charAt(i)) < 0) i++;
            s = i < rest.length() && rest.charAt(i) == '/' ? rest.substring(i) : "/";
        }
        int q = -1;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == '?' || s.charAt(i) == '#') { q = i; break; }
        if (q >= 0) s = s.substring(0, q);
        if (!s.startsWith("/")) s = "/";
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length() && b.length() < 512; i++) {
            char c = s.charAt(i);
            if (c >= '!' && c <= '~') b.append(c);
        }
        return b.length() == 0 ? "/" : b.toString();
    }

    static Map<String, String> table(Map<String, String> m) {
        Map<String, String> out = new HashMap<>();
        for (Map.Entry<String, String> e : m.entrySet()) {
            if (out.size() >= 1000) break;
            String v = e.getValue();
            if (e.getKey() != null && v != null && !v.isEmpty() && v.codePointCount(0, v.length()) <= 256) out.put(e.getKey(), v);
        }
        return out;
    }

    // ---- hooks ------------------------------------------------------------------------------------------------

    static final class Call {
        final String kind, key;
        final Runnable0 run;
        /** run once, after the hook returned in time (never after a throw or a timeout): the response event */
        final Runnable then;

        Call(String kind, String key, Runnable0 run) { this(kind, key, run, null); }

        Call(String kind, String key, Runnable0 run, Runnable then) { this.kind = kind; this.key = key; this.run = run; this.then = then; }
    }

    @FunctionalInterface
    interface Runnable0 { void run() throws Exception; }

    /** a rotate's in-flight mark */
    static final class Fly {
        final double at;

        Fly(double at) { this.at = at; }
    }

    static final class Hooks {
        final Trap trap;
        final Map<String, String> keys, comps;
        final Set<String> routeIsolate = new HashSet<>();
        final double perMinute, dedupeMs, timeoutMs;
        final Consumer<Throwable> onErr;
        final DoubleSupplier now;

        private final Map<String, LinkedHashMap<String, Double>> seen = new HashMap<>();
        private final Map<String, double[]> win = new HashMap<>(); // kind -> {windowStart, count}
        private final Set<String> rotated = new HashSet<>();
        /** kind + NUL + key -> its in-flight mark, every kind (the object is the mark's identity; at = when it was taken):
         *  an evict / isolate still running past dedupeSeconds is not started again either */
        private final Map<String, Fly> inflight = new HashMap<>();
        private final Map<String, Integer> live = new HashMap<>();
        private final Set<Thread> running = new HashSet<>();
        /** each running call's slot in live (thread -> kind + start ms): whoever removes it frees the slot (the call's
         *  end, or the 600 s reclaim in start), so a late return never frees a slot twice and stalled hooks never hold
         *  all liveMax for good */
        private final Map<Thread, Fly> slots = new HashMap<>();
        private final Map<Thread, String> slotKind = new HashMap<>();
        /** per hook: threads really alive (+1 at start, -1 only when the thread ends or never starts; never by the reclaim) */
        final Map<String, Integer> alive = new HashMap<>();
        /** slot age clock: monotonic (System.nanoTime) unless the app injected its own now */
        final DoubleSupplier slotNow;
        int called, deduped, dropped, failed, rearmed;

        Hooks(Trap t, Consumer<Throwable> onErr, DoubleSupplier now) {
            this(t, onErr, now, now);
        }

        Hooks(Trap t, Consumer<Throwable> onErr, DoubleSupplier now, DoubleSupplier slotNow) {
            this.slotNow = slotNow;
            trap = t;
            keys = table(t.keys);
            comps = table(t.components);
            perMinute = clamp(t.maxPerMinute, 30, 1, 1000);
            dedupeMs = clamp(t.dedupeSeconds, 300, 10, 86400) * 1000;
            timeoutMs = clamp(t.hookTimeoutMs, 30000, 100, 600000);
            this.onErr = onErr;
            this.now = now;
            for (String d : t.isolateOnRoute) {
                if (routeIsolate.size() >= 1000) break;
                if (d != null) routeIsolate.add(d);
            }
            if (!routeIsolate.isEmpty() && t.identify == null) {
                onErr.accept(new IllegalStateException("live guard: trap.isolateOnRoute needs trap.identify (a route isolates only for a verified identity); no route will isolate"));
            }
            for (String k : new String[] {"evict", "rotate", "isolate"}) {
                seen.put(k, new LinkedHashMap<>());
                win.put(k, new double[] {Double.NEGATIVE_INFINITY, 0});
                live.put(k, 0);
            }
        }

        boolean has(String kind) {
            switch (kind) {
                case "evict": return trap.onEvict != null;
                case "rotate": return trap.onRotate != null;
                case "isolate": return trap.onIsolate != null;
                default: return false;
            }
        }

        /** dedupe and the per-minute cap for one hook call; true = it goes ahead (counted as called). A rotate is marked
         *  in flight here, BEFORE identify runs any app code; run() always starts or releases it. */
        boolean take(String kind, String key) {
            if (!has(kind)) return false;
            double t = now.getAsDouble();
            boolean capped, stale = false;
            synchronized (this) {
                Fly f = inflight.get(fk(kind, key));
                if ((kind.equals("rotate") && rotated.contains(key)) || (f != null && t - f.at < ROTATING_TTL_MS)) {
                    deduped++;
                    return false;
                }
                stale = f != null; // a hung call: its mark expired; replaced below only if this call goes ahead
                LinkedHashMap<String, Double> s = seen.get(kind);
                Double last = s.get(key);
                if (last != null && t - last < dedupeMs) {
                    deduped++;
                    return false;
                }
                double[] w = win.get(kind);
                if (t - w[0] >= 60000) {
                    w[0] = t;
                    w[1] = 0;
                }
                capped = w[1] >= perMinute;
                if (capped) dropped++;
                else {
                    w[1]++;
                    s.remove(key);
                    if (s.size() >= SEEN_MAX) {
                        Iterator<String> it = s.keySet().iterator();
                        it.next();
                        it.remove();
                    }
                    s.put(key, t);
                    inflight.put(fk(kind, key), new Fly(t));
                    if (stale) rearmed++;
                    called++;
                }
            }
            if (stale && !capped) {
                onErr.accept(new IllegalStateException(kind.equals("rotate")
                        ? "live guard: contain rotate for " + key + " still in flight after " + (long) (ROTATING_TTL_MS / 1000) + "s; its mark expired, so a new canary may rotate it again"
                        : "live guard: contain " + kind + " for " + key + " still in flight after " + (long) (ROTATING_TTL_MS / 1000) + "s; its mark expired, so it is started again"));
            }
            if (capped) {
                onErr.accept(new IllegalStateException("live guard: contain " + kind + " cap (" + (long) perMinute + " a minute) reached; hook not called"));
                return false;
            }
            return true;
        }

        private void started(String kind, String key) {
            double t = now.getAsDouble();
            synchronized (this) {
                LinkedHashMap<String, Double> s = seen.get(kind);
                if (s.containsKey(key)) s.put(key, t);
            }
        }

        private static String fk(String kind, String key) { return kind + '\0' + key; }

        /** a call ended: its own in-flight mark goes (fly null = whatever mark the key has; a newer mark taken after this
         *  one expired stays); ok = a rotate rotated for good; failed counted unless already counted */
        private synchronized void done(String kind, String key, Fly fly, boolean ok, boolean countFail) {
            String k = fk(kind, key);
            if (fly == null || inflight.get(k) == fly) inflight.remove(k);
            if (ok && kind.equals("rotate")) rotated.add(key);
            if (!ok && countFail) failed++;
        }

        /** a call that never started: failed, its dedupe entry freed (a later hit retries), onError told */
        private void notStarted(Call c, Throwable e) {
            synchronized (this) {
                seen.get(c.kind).remove(c.key);
            }
            done(c.kind, c.key, null, false, true);
            onErr.accept(e instanceof RuntimeException ? e : new IllegalStateException("live guard: contain " + c.kind + " hook not started: " + e, e));
        }

        /** identify on the hit request only; a throw = no identity (onError told); a value over 4096 bytes = refused */
        Trap.Id identity(Info info) {
            Trap.Id r;
            try {
                r = trap.identify.apply(info);
            } catch (Throwable e) {
                onErr.accept(e instanceof RuntimeException ? e : new IllegalStateException("live guard: trap.identify failed: " + e, e));
                return null;
            }
            if (r == null || (r.userId() == null && r.sessionId() == null)) return null;
            if (utf8Len(r.userId()) > Trap.Id.MAX_BYTES || utf8Len(r.sessionId()) > Trap.Id.MAX_BYTES) {
                onErr.accept(new IllegalStateException("live guard: trap.identify returned a userId / sessionId over " + Trap.Id.MAX_BYTES + " bytes; refused (no identity used, nothing evicted or isolated)"));
                return null;
            }
            return r;
        }

        /** starts each call on its own thread: a stalled hook never holds back a later one. Never throws. */
        void run(List<Call> calls) {
            for (Call c : calls) {
                try {
                    start(c);
                } catch (Throwable e) {
                    notStarted(c, e);
                }
            }
        }

        private void start(Call c) {
            // one state decides once (REVIEW-XD-PR85: settle vs timeout counted one failure twice): 0 running, 1 ended,
            // 2 timed out (counted failed by the timer; the body's late end counts nothing)
            final AtomicInteger state = new AtomicInteger(0);
            final AtomicReference<ScheduledFuture<?>> timeout = new AtomicReference<>();
            final Thread[] self = new Thread[1];
            final Fly[] fly = new Fly[1];
            Runnable body = () -> {
                boolean ok = false;
                try {
                    started(c.kind, c.key);
                    c.run.run();
                    ok = true;
                } catch (Throwable e) {
                    onErr.accept(e instanceof RuntimeException ? e : new IllegalStateException("live guard: contain " + c.kind + " hook failed: " + e, e));
                } finally {
                    boolean first = state.compareAndSet(0, 1);
                    ScheduledFuture<?> sf = timeout.get();
                    if (sf != null) sf.cancel(false); // never left in the shared timer queue for up to timeoutMs
                    done(c.kind, c.key, fly[0], ok, first); // a timed-out call was already counted failed
                    synchronized (this) {
                        if (slots.remove(self[0]) != null) live.put(c.kind, live.get(c.kind) - 1);
                        slotKind.remove(self[0]);
                        if (running.remove(self[0])) alive.merge(c.kind, -1, Integer::sum); // this thread really ends: once
                        notifyAll();
                    }
                    // the hook SUCCEEDED in time: tell the owner (a failed, refused or timed-out hook took no action)
                    if (ok && first && c.then != null) {
                        try {
                            c.then.run();
                        } catch (Throwable e) {
                            onErr.accept(e);
                        }
                    }
                }
            };
            double at;
            try {
                at = slotNow.getAsDouble(); // read outside the lock (the clock may be app code)
            } catch (Throwable e) {
                at = Double.POSITIVE_INFINITY; // a broken clock: the slot is held until the call ends, as before
            }
            Thread th = null;
            int freed = 0;
            boolean full;
            String refuse = null;
            final int aliveMax = ALIVE_FACTOR * liveMax;
            synchronized (this) {
                if (live.get(c.kind) >= liveMax) { // at the cap: calls started ROTATING_TTL_MS ago or more free their slots
                    for (Iterator<Map.Entry<Thread, Fly>> it = slots.entrySet().iterator(); it.hasNext(); ) {
                        Map.Entry<Thread, Fly> en = it.next();
                        if (c.kind.equals(slotKind.get(en.getKey())) && at - en.getValue().at >= ROTATING_TTL_MS) {
                            it.remove();
                            live.put(c.kind, live.get(c.kind) - 1);
                            freed++;
                        }
                    }
                }
                full = live.get(c.kind) >= liveMax;
                if (full) {
                    refuse = "live guard: " + liveMax + " contain " + c.kind + " hooks still running; " + c.kind + " hook not started";
                } else if (alive.getOrDefault(c.kind, 0) >= aliveMax) {
                    full = true;
                    refuse = "live guard: " + aliveMax + " contain " + c.kind + " hook calls still alive (stalled ones included); " + c.kind + " hook not started (the containment itself still applies)";
                }
                if (!full) {
                    th = threads.newThread(body);
                    if (th != null) {
                        self[0] = th;
                        fly[0] = inflight.get(fk(c.kind, c.key));
                        live.put(c.kind, live.get(c.kind) + 1);
                        running.add(th);
                        alive.merge(c.kind, 1, Integer::sum);
                        slots.put(th, new Fly(at));
                        slotKind.put(th, c.kind);
                    }
                }
            }
            final int nFreed = freed;
            Runnable tellFreed = () -> {
                if (nFreed > 0) onErr.accept(new IllegalStateException("live guard: " + nFreed + " contain " + c.kind + " hook call(s) have not returned after " + (long) (ROTATING_TTL_MS / 1000) + " s; their running slots are freed (the calls may still be running)"));
            };
            if (full) {
                tellFreed.run();
                throw new IllegalStateException(refuse);
            }
            if (th == null) {
                tellFreed.run();
                throw new IllegalStateException("live guard: contain " + c.kind + " hook not started: no thread");
            }
            final Thread thr = th;
            try {
                th.start();
            } catch (Throwable e) {
                synchronized (this) {
                    if (slots.remove(th) != null) live.put(c.kind, live.get(c.kind) - 1);
                    slotKind.remove(th);
                    if (running.remove(th)) alive.merge(c.kind, -1, Integer::sum);
                }
                tellFreed.run();
                throw e;
            }
            tellFreed.run(); // after the start (AUTO-SEC-W11A item 8 ordering)
            try {
                ScheduledFuture<?> sf = timer().schedule(() -> {
                    if (!state.compareAndSet(0, 2)) return;
                    synchronized (this) {
                        failed++;
                    }
                    thr.interrupt();
                    // the app's onError never runs on the one shared timer thread (a slow one would stall every hook
                    // timeout and async tarpit wait)
                    Throwable e = new IllegalStateException("live guard: contain " + c.kind + " hook still running after " + (long) timeoutMs + "ms; counted failed and interrupted");
                    try {
                        CompletableFuture.runAsync(() -> onErr.accept(e));
                    } catch (Throwable x) {
                        onErr.accept(e);
                    }
                }, (long) timeoutMs, TimeUnit.MILLISECONDS);
                timeout.set(sf);
                if (state.get() != 0) sf.cancel(false); // the hook ended before the timer was stored
            } catch (Throwable e) {
                onErr.accept(new IllegalStateException("live guard: contain hook timer not started: " + e, e)); // the hook still runs
            }
        }

        /** waits up to ms for every hook started so far to return (tests; never the request path) */
        synchronized boolean drain(long ms) throws InterruptedException {
            long end = System.currentTimeMillis() + ms;
            while (!running.isEmpty()) {
                long left = end - System.currentTimeMillis();
                if (left <= 0) return false;
                wait(left);
            }
            return true;
        }

        synchronized Map<String, Object> stats() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("called", called);
            m.put("deduped", deduped);
            m.put("dropped", dropped);
            m.put("failed", failed);
            m.put("rearmed", rearmed);
            // alive: per kind, calls really unfinished (stalled ones included); saturated: some kind is at its alive
            // ceiling, so its new calls are not started until calls return. Same shape in every port (decision 11+12 (a)).
            Map<String, Object> al = new LinkedHashMap<>();
            boolean sat = false;
            for (String k : new String[] {"evict", "rotate", "isolate"}) {
                int n = alive.getOrDefault(k, 0);
                al.put(k, n);
                if (n >= ALIVE_FACTOR * liveMax) sat = true;
            }
            m.put("alive", al);
            m.put("saturated", sat);
            return m;
        }
    }

    // ---- tarpit -----------------------------------------------------------------------------------------------

    /** one bounded wait per tarpitted answer: at most maxConcurrent at once, a sync (thread-holding) wait at most maxSync
     *  at once (its own knob, Trap.tarpitSyncMax: default 1, at most 8, never above maxConcurrent), at most ONE per source
     *  key. No free slot = no wait (fail open). */
    static final class Tarpit {
        final double delayMs;
        final int maxConcurrent, maxSync;
        private final Set<String> sources = new HashSet<>();
        int active, activeSync, applied, skipped, peak;

        Tarpit(Double delay, Double max, Double syncMax) {
            delayMs = clamp(delay, 5000, 0, 30000);
            maxConcurrent = (int) clamp(max, 32, 1, 1024);
            maxSync = Math.min(maxConcurrent, (int) clamp(syncMax, 1, 1, SYNC_MAX_HARD)); // never coupled to maxConcurrent
        }

        static String key(String source) {
            if (source == null || source.isEmpty()) return "";
            String k = XDefend.sourceKey(source);
            return k == null || k.isEmpty() ? source : k;
        }

        private synchronized boolean take(String k, boolean sync) {
            if (delayMs <= 0 || active >= maxConcurrent || (sync && activeSync >= maxSync) || (!k.isEmpty() && sources.contains(k))) {
                skipped++;
                return false;
            }
            if (!k.isEmpty()) sources.add(k);
            active++;
            if (sync) activeSync++;
            applied++;
            if (active > peak) peak = active;
            return true;
        }

        private synchronized void release(String k, boolean sync) {
            active--;
            if (sync) activeSync--;
            if (!k.isEmpty()) sources.remove(k);
        }

        /** a SYNC wait (holds the calling thread): ends early when the thread is interrupted. true = a slot was used. */
        boolean hold(String source) {
            String k = key(source);
            if (Thread.currentThread().isInterrupted() || !take(k, true)) return false;
            try {
                Thread.sleep((long) delayMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                release(k, true);
            }
            return true;
        }

        /** an ASYNC wait: completes with true after delayMs; cancelling the future (a coroutine cancelled, the client
         *  hung up) ends it and frees the slot at once. Completes false at once when no slot is free. */
        CompletableFuture<Boolean> holdAsync(String source) {
            String k = key(source);
            if (!take(k, false)) return CompletableFuture.completedFuture(false);
            CompletableFuture<Boolean> f = new CompletableFuture<>();
            AtomicBoolean freed = new AtomicBoolean(false);
            ScheduledFuture<?> sf;
            try {
                // completed off the shared timer thread: the app's non-async dependents (thenRun(write)) never run on it
                sf = timer().schedule(() -> { f.completeAsync(() -> true); }, (long) delayMs, TimeUnit.MILLISECONDS);
            } catch (Throwable e) {
                release(k, false);
                return CompletableFuture.completedFuture(false);
            }
            f.whenComplete((v, e) -> {
                if (freed.compareAndSet(false, true)) {
                    sf.cancel(false);
                    release(k, false);
                }
            });
            return f;
        }

        synchronized Map<String, Object> stats() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("active", active);
            m.put("applied", applied);
            m.put("skipped", skipped);
            m.put("peak", peak);
            m.put("delayMs", delayMs);
            m.put("maxConcurrent", maxConcurrent);
            m.put("maxSync", maxSync);
            return m;
        }
    }

    /** the hook calls for one signal (package helper for XDefend.containFor) */
    static List<Call> newCalls() { return new ArrayList<>(); }
}
