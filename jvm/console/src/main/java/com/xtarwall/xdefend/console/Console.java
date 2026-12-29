package com.xtarwall.xdefend.console;

import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.Reporter;
import com.xtarwall.xdefend.TrapInfo;
import com.xtarwall.xdefend.TrapReporter;
import com.xtarwall.xdefend.XDefend;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;
import java.util.regex.Matcher;

/**
 * The Xtarwall console plug-in for the XDefend JVM guard, ported from console/console.js and go/console: the ONLY code
 * of XDefend for the JVM that talks to the network, in its own artifact ({@code com.xtarwall:xdefend-console}) so the
 * guard ({@code com.xtarwall:xdefend}) has no network code at all. JDK only ({@code java.net.http}).
 *
 * <pre>{@code
 * Console console = new Console(new Console.Settings().consoleUrl(url).orgId(org).tripKey(key));
 * XDefend guard = XDefend.create(new Options().reporter(console));
 * }</pre>
 *
 * <ul>
 *   <li>each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path without
 *       query, IP / ASN / country, user agent, time) POSTed to {@code <console>/api/defend/event};</li>
 *   <li>every {@code pullSeconds} (default 30; 0 = never) a signed pull is POSTed to {@code <console>/api/defend/pull},
 *       started from the guard's per-request tick;</li>
 *   <li>the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its one signature header
 *       verifies (over the exact body, inside +-5 minutes, with the key derived from your trip key), it names your org
 *       and it is at most 1 MB; each field it carries (mode, toggles, block list, slam list) applies only when not older
 *       than the newest answer that carried that field (a pull answer with an older field asks for one early re-pull in
 *       1 s). The guard then bounds what it applies again;</li>
 *   <li>each slam action (rule_slammed / slam_blocked) becomes a signed trap event POSTed to
 *       {@code <console>/api/defend/trap}, retried at most 3 times with the same event id;</li>
 *   <li>it never sits in the request path: every call queues work for its own daemon threads, every send has a timeout,
 *       at most {@code maxInFlight} POSTs run at once (one slot kept for the pull; with 1 the pull goes to the head of the
 *       queue), repeats of one (rule, action, source key) within {@code coalesceMs} ride along as one event with a count
 *       (at most 5,000 sources waiting, at most 312 from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32),
 *       one batch of an entry in flight at a time, a 429 / 5xx / unreachable console is retried at most 3 times with the
 *       same event id, at most 256 trap events are outstanding, and drops at a cap reach onError once a second with a
 *       count.</li>
 * </ul>
 *
 * <p>It never contacts the source of a request or anyone else: the only traffic is to the console URL you configure, with
 * no system or environment proxy and no redirect followed. The trip key stays on your server. Decoy touches are reported
 * by {@link DecoyReporter}. Safe for concurrent use; one Console per guard.
 */
public final class Console implements Reporter, TrapReporter {
    /** the live-defense key is HMAC-SHA256(trip key, this); every event, pull, trap and answer is signed with it */
    public static final String DEFEND_KEY_CONTEXT = "dh-defend-v1";
    /** "t=<unix seconds>,v1=<hex HMAC-SHA256(key, '<t>.<body>')>" on events, pulls, traps and answers */
    public static final String SIGNATURE_HEADER = "x-xtarwall-defend-signature";
    /** an answer signed further than this from now is refused */
    public static final int TOLERANCE_SECONDS = 300;
    /** an answer body larger than this (declared or actual) is refused, never read past it */
    public static final int MAX_ANSWER = 1000000;

    static final int MAX_SOURCES = 5000, MAX_PER_NETWORK = 312, MAX_PER_WIDE = 500, MAX_TRAPS = 256;
    static final int EVENT_RETRIES = 3, TRAP_RETRIES = 3, TRAP_COUNT_LIMIT = 100000;
    static final int IP_MAX = 64, COUNTRY_MAX = 8, UA_MAX = 512, METHOD_MAX = 16, PATH_MAX = 512;
    static final String[] FIELDS = {"mode", "disable", "block", "slam", "rising"};

    /** Settings for {@link Console#Console(Settings)}: consoleUrl, orgId and tripKey are required. */
    public static final class Settings {
        String consoleUrl, orgId, tripKey;
        Double pullSeconds, timeoutMs, coalesceMs;
        int maxInFlight;
        DoubleSupplier now;
        Consumer<Throwable> onError;
        Transport transport;

        /** https://your console; plain http only to localhost, 127.0.0.1 or [::1] (development). No user-info. */
        public Settings consoleUrl(String v) { consoleUrl = v; return this; }
        /** your org's UUID (from the console) */
        public Settings orgId(String v) { orgId = v; return this; }
        /** base64url (unpadded accepted), at least 32 bytes (from the console); keep it on your server */
        public Settings tripKey(String v) { tripKey = v; return this; }
        /** how often a pull is started from the guard's per-request tick (default 30, 0 = never, max 3600) */
        public Settings pullSeconds(double v) { pullSeconds = v; return this; }
        /** per call (default 3000, 100..30000) */
        public Settings timeoutMs(double v) { timeoutMs = v; return this; }
        /** POSTs at once, events, trap events and pulls together (default 16, 1..256); one slot is kept for the pull */
        public Settings maxInFlight(int v) { maxInFlight = v; return this; }
        /** repeats of one (rule, action, source) within this ride along as a count (default 5000, 0..60000) */
        public Settings coalesceMs(double v) { coalesceMs = v; return this; }
        /** the clock in milliseconds (tests); default the wall clock */
        public Settings now(DoubleSupplier v) { now = v; return this; }
        /** told about every report refused or dropped, every answer that failed to apply and drops at a cap (once a second,
         *  off the request path); default the guard's onError */
        public Settings onError(Consumer<Throwable> v) { onError = v; return this; }
        /** your own HTTP stack, or a fake (tests); default {@link Transport#http}: no proxy, no redirect */
        public Settings transport(Transport v) { transport = v; return this; }
    }

    private final String org;
    private final byte[] key;
    private final String eventUrl, pullUrl, trapUrl;
    private final double pullMs, coalesceMs;
    private final Duration timeout;
    private final int maxInFlight, evCap;
    private final Transport transport;
    private final DoubleSupplier clock;
    private final Consumer<Throwable> userOnErr;
    private final ScheduledThreadPoolExecutor exec;
    /** multiplies the retry waits (tests shrink it; the waits themselves are the JS ones) */
    volatile double delayScale = 1;

    private final Object mu = new Object();
    private double lastNow;
    private Reporter.Sink sink;
    private final Map<String, Entry> entries = new HashMap<>();
    private final Map<String, Integer> perNet = new HashMap<>(), perWide = new HashMap<>();
    private int inFlight;                                       // events and trap events in flight (at most evCap)
    private final ArrayDeque<Runnable> waitQ = new ArrayDeque<>(); // FIFO waiting for a slot; a finishing POST hands its slot over
    private final int[] drops = new int[4];
    private boolean dropTimer;
    private double lastPull = Double.NEGATIVE_INFINITY;
    private boolean pulling;
    private int traps;
    private int running; // tasks and timers that have not finished (drain)
    private boolean repulled, earlyNext; // one early re-pull per pull cycle after a stale pull answer
    private final Object answerMu = new Object();
    private final Map<String, Long> newest = new HashMap<>(); // per field: the signed t of the newest answer that carried it

    static final class Entry {
        final String k, net, wide, ruleId, action;
        final Src info;
        int pending;
        Batch retry;     // a batch that failed with a retryable status: re-sent as it was (same id, count, time)
        int retries;     // failed attempts of the current batch (reset after a send the console answered)
        boolean timer;
        boolean waiting; // queued in waitQ for a slot (no timer is armed meanwhile)
        int sending;     // POSTs of it in flight: never closed meanwhile
        double notBefore, sentAt, firstAt;

        Entry(String k, String net, String wide, String ruleId, String action, Src info) {
            this.k = k;
            this.net = net;
            this.wide = wide;
            this.ruleId = ruleId;
            this.action = action;
            this.info = info;
        }
    }

    /** one event POST: its id stays the same on every retry, so a send that timed out but landed is counted once */
    static final class Batch {
        final String id;
        final int n;
        final double first;
        boolean sent;

        Batch(String id, int n, double first) {
            this.id = id;
            this.n = n;
            this.first = first;
        }
    }

    /** the minimal request a report carries, every string cut (ip 64, country 8, user agent 512, method 16, path 512) */
    static final class Src {
        final String ip, country, userAgent, method, path;
        final int asn;

        Src(String ip, int asn, String country, String userAgent, String method, String path) {
            this.ip = Wire.cut(ip, IP_MAX);
            this.asn = asn;
            this.country = Wire.cut(country, COUNTRY_MAX);
            this.userAgent = Wire.cut(userAgent, UA_MAX);
            this.method = Wire.cut(method, METHOD_MAX);
            this.path = Wire.cut(path, PATH_MAX);
        }

        /** an empty field (and ASN 0) is left out, as JS leaves undefined out; path is kept unless pathOptional */
        Map<String, Object> json(boolean pathOptional) {
            Map<String, Object> m = new LinkedHashMap<>();
            if (!ip.isEmpty()) m.put("ip", ip);
            if (asn != 0) m.put("asn", asn);
            if (!country.isEmpty()) m.put("country", country);
            if (!userAgent.isEmpty()) m.put("userAgent", userAgent);
            if (!method.isEmpty()) m.put("method", method);
            if (!pathOptional || !path.isEmpty()) m.put("path", path);
            return m;
        }
    }

    /** A console reporter; it contacts nothing until the guard hands it work. Throws IllegalArgumentException on bad settings. */
    public Console(Settings s) {
        if (s == null) throw new IllegalArgumentException("console reporter: settings are required");
        String base = Wire.checkUrl(s.consoleUrl, "console reporter", "consoleUrl");
        if (s.orgId == null || !Wire.UUID.matcher(s.orgId).matches()) throw new IllegalArgumentException("console reporter: orgId must be a UUID");
        byte[] trip = Wire.decodeKey(s.tripKey);
        if (trip == null || trip.length < 32)
            throw new IllegalArgumentException("console reporter: tripKey must be at least 32 bytes (base64url, from the console)");
        org = s.orgId;
        key = Wire.hmac(trip, DEFEND_KEY_CONTEXT.getBytes(StandardCharsets.US_ASCII));
        eventUrl = base + "/api/defend/event";
        pullUrl = base + "/api/defend/pull";
        trapUrl = base + "/api/defend/trap";
        pullMs = Wire.clamp(s.pullSeconds, 30, 0, 3600) * 1000;
        coalesceMs = Wire.clamp(s.coalesceMs, 5000, 0, 60000);
        timeout = Duration.ofMillis((long) Wire.clamp(s.timeoutMs, 3000, 100, 30000));
        maxInFlight = Math.max(1, Math.min(s.maxInFlight == 0 ? 16 : s.maxInFlight, 256));
        evCap = Math.max(1, maxInFlight - 1);
        clock = s.now != null ? s.now : () -> (double) System.currentTimeMillis();
        userOnErr = s.onError;
        exec = new ScheduledThreadPoolExecutor(maxInFlight + 2, daemons("xdefend-console"));
        exec.setKeepAliveTime(30, TimeUnit.SECONDS);
        exec.allowCoreThreadTimeOut(true);
        exec.setRemoveOnCancelPolicy(true);
        transport = s.transport != null ? s.transport : Transport.http(timeout, null);
    }

    static ThreadFactory daemons(String name) {
        AtomicInteger n = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, name + "-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------

    /** the clock (mu held): a value that is not finite keeps the last one */
    private double now() {
        double v = clock.getAsDouble();
        if (!Double.isNaN(v) && !Double.isInfinite(v)) lastNow = v;
        return lastNow;
    }

    private double stamp() {
        synchronized (mu) {
            return now();
        }
    }

    private void onError(Throwable e) {
        Consumer<Throwable> f = userOnErr;
        Reporter.Sink s;
        synchronized (mu) {
            s = sink;
        }
        try {
            if (f != null) f.accept(e);
            else if (s != null) s.onError(e);
        } catch (RuntimeException ignored) {
            // the operator's onError never reaches the reporter's threads
        }
    }

    private static IllegalStateException err(String m) { return new IllegalStateException("console reporter: " + m); }

    /** runs f on the reporter's threads, counted for drain; a throw reaches onError, never the process */
    private void goRun(Runnable f) {
        synchronized (mu) {
            running++;
        }
        exec.execute(() -> runCounted(f));
    }

    /** runs f after ms, counted for drain from now on */
    private void after(double ms, Runnable f) {
        synchronized (mu) {
            running++;
        }
        exec.schedule(() -> runCounted(f), (long) Math.max(0, Math.ceil(ms)), TimeUnit.MILLISECONDS);
    }

    private void runCounted(Runnable f) {
        try {
            f.run();
        } catch (RuntimeException | StackOverflowError e) {
            onError(err(String.valueOf(e)));
        } finally {
            synchronized (mu) {
                running--;
            }
        }
    }

    // ---- answers --------------------------------------------------------------------------------------------------------

    /** applyAnswer's result: verified and applied (or carrying nothing), and whether a carried field was dropped as older */
    static final int APPLIED = 1, STALE = 2;

    /**
     * Verifies a console answer (exactly one signature header, inside +-5 minutes, at most 1 MB declared and actual, the
     * HMAC over the exact body in constant time, JSON, our org) and hands the guard each field not older than the newest
     * answer that carried it, checked and applied under one lock (two answers in flight are applied in their signed order;
     * the same signed second re-applies).
     */
    int applyAnswer(Transport.Reply r) { return applyAnswer(r, false); }

    /** applyAnswer; pull = the answer to a pull (a verified pull answer without "rising" carries rising: [], no rules) */
    int applyAnswer(Transport.Reply r, boolean pull) {
        if (r == null || r.body == null) return 0;
        List<String> vals = r.all(SIGNATURE_HEADER);
        if (vals.size() != 1 || vals.get(0) == null) return 0;
        Matcher m = Wire.SIG.matcher(vals.get(0));
        if (!m.matches()) return 0;
        long t = Long.parseLong(m.group(1));
        if (Math.abs(stamp() / 1000 - t) > TOLERANCE_SECONDS) return 0;
        String cl = r.first("content-length");
        if (cl != null) {
            try {
                if (Long.parseLong(cl.trim()) > MAX_ANSWER) return 0;
            } catch (NumberFormatException ignored) {
                // an unreadable length: the actual length below still bounds it
            }
        }
        if (r.body.length > MAX_ANSWER) return 0;
        byte[] want = Wire.sign(key, t, r.body).getBytes(StandardCharsets.US_ASCII);
        if (!MessageDigest.isEqual(want, m.group(2).getBytes(StandardCharsets.US_ASCII))) return 0;
        Object parsed;
        try {
            parsed = Json.parse(new String(r.body, StandardCharsets.UTF_8));
        } catch (Json.NotJson e) {
            return 0;
        }
        if (!(parsed instanceof Map)) return 0;
        @SuppressWarnings("unchecked")
        Map<String, Object> j = (Map<String, Object>) parsed;
        if (!org.equals(j.get("orgId"))) return 0;
        if (pull && !j.containsKey("rising")) { // W13U-x5: a verified PULL answer without "rising" = no rising rules
            j = new LinkedHashMap<>(j);
            j.put("rising", new ArrayList<Object>());
        }
        Reporter.Sink s;
        synchronized (mu) {
            s = sink;
        }
        synchronized (answerMu) {
            Map<String, Object> ans = new LinkedHashMap<>();
            int carried = 0;
            boolean stale = false;
            for (String k : FIELDS) {
                if (!j.containsKey(k)) continue;
                carried++;
                Long n = newest.get(k);
                if (n != null && t < n) {
                    stale = true;
                    continue;
                }
                newest.put(k, t);
                ans.put(k, j.get(k));
                if (k.equals("block") && j.containsKey("blockSeconds")) ans.put("blockSeconds", j.get("blockSeconds"));
            }
            if (!ans.isEmpty() && s != null) s.apply(ans);
            return (!ans.isEmpty() || carried == 0 ? APPLIED : 0) | (stale ? STALE : 0);
        }
    }

    /** one signed POST; its status (0 = unreachable / timed out). Never throws. A pull's onAnswer gets STALE. */
    private int post(String url, Map<String, Object> v, java.util.function.IntConsumer onAnswer) {
        try {
            byte[] body = Json.write(v);
            long t = (long) Math.floor(stamp() / 1000);
            Map<String, String> h = new LinkedHashMap<>();
            h.put("content-type", "application/json");
            h.put(SIGNATURE_HEADER, "t=" + t + ",v1=" + Wire.sign(key, t, body));
            Transport.Reply r = transport.post(url, h, body, timeout, MAX_ANSWER);
            if (r == null) return 0;
            if (r.status == 200 && r.body != null) {
                int a = applyAnswer(r, onAnswer != null); // only the pull passes onAnswer
                if (a != 0 && onAnswer != null) onAnswer.accept(a);
            }
            return r.status;
        } catch (IOException e) {
            onError(err(e.toString()));
            return 0;
        } catch (RuntimeException | StackOverflowError e) {
            onError(err(e.toString()));
            return 0;
        }
    }

    static boolean retryable(int status) { return status == 0 || status == 429 || status >= 500; }

    // ---- events (coalesced per rule, action and source network key) ---------------------------------------------------

    /** One match: the first of a (rule, action, source) is sent at once, repeats within coalesceMs ride along as a count. */
    @Override
    public void event(String ruleId, String action, ReportInfo info) {
        if (ruleId == null || action == null) return;
        Src src = info == null ? new Src("", 0, "", "", "", "/")
                : new Src(info.ip(), info.asn(), info.country(), info.userAgent(), info.method(), info.path());
        String sk = "-", nw = "-", wd = "-"; // every non-IP source shares one bucket in both tiers
        List<String> keys = XDefend.sourceKeys(src.ip);
        if (keys != null && keys.size() == 3) {
            sk = keys.get(0);
            nw = keys.get(1);
            wd = keys.get(2);
        }
        String k = ruleId + "|" + action + "|" + sk;
        Entry e;
        synchronized (mu) {
            e = entries.get(k);
            if (e == null) {
                if (entries.size() >= MAX_SOURCES) { dropLocked(0); return; }
                if (perNet.getOrDefault(nw, 0) >= MAX_PER_NETWORK) { dropLocked(1); return; }
                if (perWide.getOrDefault(wd, 0) >= MAX_PER_WIDE) { dropLocked(3); return; }
                double t = now();
                // created claimed (sending 1: its first batch), its timer flag set until that send is done
                Entry ne = new Entry(k, nw, wd, ruleId, action, src);
                ne.timer = true;
                ne.sending = 1;
                ne.sentAt = t;
                ne.firstAt = t;
                entries.put(k, ne);
                perNet.merge(nw, 1, Integer::sum);
                perWide.merge(wd, 1, Integer::sum);
                goRun(() -> {
                    send(ne, new Batch(Wire.uuid4(), 1, t));
                    synchronized (mu) {
                        ne.timer = false;
                    }
                    schedule(ne, 0); // closes the entry (or flushes what came in meanwhile) after coalesceMs
                });
                return;
            }
            e.pending++;
        }
        schedule(e, 0);
    }

    /** arms e's timer; nothing while e is sending or waiting for a slot (one batch of an entry in flight at a time) */
    private void schedule(Entry e, double minMs) {
        double wait;
        synchronized (mu) {
            if (e.timer || e.waiting || e.sending > 0) return;
            double t = now();
            wait = Math.max(Math.max(minMs * delayScale, e.sentAt + coalesceMs - t), Math.max(e.notBefore - t, 0));
            e.timer = true;
        }
        after(wait, () -> {
            synchronized (mu) {
                e.timer = false;
            }
            flush(e);
        });
    }

    private void flush(Entry e) {
        Batch b;
        synchronized (mu) {
            if (e.sending > 0 || e.waiting) return;
            if (e.pending <= 0 && e.retry == null) {
                if (entries.get(e.k) == e) {
                    entries.remove(e.k);
                    if (perNet.merge(e.net, -1, Integer::sum) <= 0) perNet.remove(e.net);
                    if (perWide.merge(e.wide, -1, Integer::sum) <= 0) perWide.remove(e.wide);
                }
                return;
            }
            double t = now();
            if (t < e.notBefore) {
                b = null; // a timer armed before a failed send fired early: keep the retry backoff
            } else {
                b = takeLocked(e, t);
                e.sending++; // claimed in the step that took b
            }
        }
        if (b != null) send(e, b);
        schedule(e, 0);
    }

    /** (mu held) the next batch of e: the failed one as it was, else what is pending as a new batch (a new id) */
    private Batch takeLocked(Entry e, double t) {
        if (e.retry != null) {
            Batch b = e.retry;
            e.retry = null;
            e.sentAt = t;
            return b;
        }
        Batch b = new Batch(Wire.uuid4(), e.pending, t);
        e.pending = 0;
        e.sentAt = t;
        e.firstAt = t;
        return b;
    }

    /**
     * posts batch b of e when a slot is free; with every slot taken its matches wait in e (and e once in the FIFO) until a
     * finishing POST hands its slot over (no timer re-arms meanwhile: no busy loop on the lock event() takes). The caller
     * claimed e; a batch that cannot get a slot unclaims it.
     */
    private void send(Entry e, Batch b) {
        synchronized (mu) {
            if (inFlight >= evCap) {
                e.sending--;
                if (b.sent) e.retry = b;    // a retry waits as it was (same id, count, time)
                else e.pending += b.n;      // never posted: its matches wait and form the next batch
                if (!e.waiting) {
                    e.waiting = true;
                    waitQ.addLast(() -> sendHeld(e));
                }
                return;
            }
            inFlight++;
        }
        postEvent(e, b);
    }

    /** runs with a slot handed over by release: sends what e collected while it waited, or passes the slot on */
    private void sendHeld(Entry e) {
        Batch b;
        synchronized (mu) {
            e.waiting = false;
            double t = now();
            if ((e.pending <= 0 && e.retry == null) || t < e.notBefore) {
                b = null;
            } else {
                b = takeLocked(e, t);
                e.sending++;
            }
        }
        if (b == null) {
            release();
            schedule(e, 0);
            return;
        }
        postEvent(e, b);
        schedule(e, 0);
    }

    /** takes a slot for one POST, or queues f (run holding the slot when one is released); front = the head of the FIFO */
    private boolean acquire(Runnable f, boolean front) {
        synchronized (mu) {
            if (inFlight < evCap) {
                inFlight++;
                return true;
            }
            if (front) waitQ.addFirst(f);
            else waitQ.addLast(f);
            return false;
        }
    }

    /** ends one POST: its slot goes straight to the oldest waiting work, or back to the pool */
    private void release() {
        Runnable f;
        synchronized (mu) {
            f = waitQ.pollFirst();
            if (f == null) {
                inFlight--;
                return;
            }
            running++; // counted for drain before the lock is let go
        }
        exec.execute(() -> runCounted(f));
    }

    /** posts batch b of e holding a slot, then releases it; a retryable failure re-sends b as it was after 2 / 4 / 8 s */
    private void postEvent(Entry e, Batch b) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("v", 1);
        body.put("orgId", org);
        body.put("eventId", b.id);
        body.put("ruleId", e.ruleId);
        body.put("action", e.action);
        body.put("count", b.n);
        body.put("observedAt", Wire.iso(b.first));
        body.put("source", e.info.json(false));
        int status = post(eventUrl, body, null);
        release();
        // the end of the send and its retry bookkeeping are one locked step: no other batch of e can start between them
        if (retryable(status)) {
            boolean retry;
            synchronized (mu) {
                e.sending--;
                e.retries++;
                retry = e.retries <= EVENT_RETRIES;
                if (retry) {
                    b.sent = true;
                    e.retry = b;
                    e.notBefore = now() + 1000 * Math.pow(2, e.retries) * delayScale;
                } else {
                    e.retries = 0; // the next batch starts with its own 3 retries
                }
            }
            if (retry) schedule(e, 0);
            else onError(err("event not accepted (status " + status + "); " + b.n + " dropped"));
        } else {
            synchronized (mu) {
                e.sending--;
                e.retries = 0; // answered: the next batch gets its own 3 retries
            }
            if (status != 200) onError(err("event refused (status " + status + ")"));
        }
    }

    // ---- pulls ----------------------------------------------------------------------------------------------------------

    private void maybePull() {
        if (pullMs == 0) return;
        synchronized (mu) {
            if (pulling || now() - lastPull < pullMs) return;
            lastPull = now();
            pulling = true;
            if (earlyNext) earlyNext = false; // this is the early re-pull: its own stale answer asks for none
            else repulled = false;            // a regular cycle may ask for one early re-pull again
        }
        // the pull carries policy updates: it never waits behind events or trap events an attacker can fill the queue
        // with. With maxInFlight > 1 it has its own slot; with 1 it takes the shared slot or the head of the FIFO.
        boolean reserved = maxInFlight > 1;
        Runnable pull = () -> {
            try {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("v", 1);
                body.put("orgId", org);
                body.put("kind", "pull");
                post(pullUrl, body, this::onPullAnswer);
            } finally {
                if (!reserved) release();
                synchronized (mu) {
                    pulling = false;
                }
            }
        };
        goRun(() -> {
            if (reserved || acquire(pull, true)) pull.run();
        });
    }

    /** a pull answer with a field older than the newest applied makes the next pull due in 1 s, once per pull cycle */
    private void onPullAnswer(int a) {
        if ((a & STALE) == 0) return;
        synchronized (mu) {
            if (repulled) return;
            repulled = true;
            earlyNext = true;
            lastPull = Math.min(lastPull, now() - pullMs + Math.min(1000, pullMs));
        }
    }

    /** called by the guard on each request: starts a pull when one is due */
    @Override public void tick() { maybePull(); }

    /** pulls now, whatever pullSeconds says (a pull already running counts; pullSeconds 0 = never, as JS) */
    @Override
    public void pull() {
        if (pullMs == 0) return;
        synchronized (mu) {
            lastPull = Double.NEGATIVE_INFINITY;
        }
        maybePull();
    }

    // ---- trap events (slam) ---------------------------------------------------------------------------------------------

    /** one signed slam event (rule_slammed / slam_blocked), the same event id on every retry; queues only */
    @Override
    public void trap(String kind, TrapInfo info) {
        if (!"rule_slammed".equals(kind) && !"slam_blocked".equals(kind)) return;
        double t;
        synchronized (mu) {
            if (traps >= MAX_TRAPS) {
                dropLocked(2);
                return;
            }
            traps++;
            t = now();
        }
        try {
            TrapInfo i = info == null ? new TrapInfo("", 0, "", "", "", "", "", 1) : info;
            Src src = new Src(i.ip(), i.asn(), i.country(), i.userAgent(), i.method(), i.path());
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("v", 1);
            body.put("orgId", org);
            body.put("eventId", Wire.uuid4());
            body.put("kind", kind);
            body.put("ref", Wire.UUID.matcher(i.ref()).matches() ? i.ref() : null);
            body.put("count", Math.max(1, Math.min(i.count(), TRAP_COUNT_LIMIT)));
            body.put("observedAt", Wire.iso(t));
            body.put("source", src.json(true));
            goRun(() -> trapAttempt(body, 0));
        } catch (RuntimeException e) {
            synchronized (mu) {
                traps--;
            }
            onError(err(e.toString()));
        }
    }

    private void trapAttempt(Map<String, Object> body, int i) {
        if (!acquire(() -> trapPost(body, i), false)) return; // a slot like every event
        trapPost(body, i);
    }

    /** posts one trap event holding a slot; a retryable failure tries again later (a new slot each time) */
    private void trapPost(Map<String, Object> body, int i) {
        int status = post(trapUrl, body, null);
        release();
        if (retryable(status) && i < TRAP_RETRIES) {
            after(1000 * Math.pow(2, i) * delayScale, () -> trapAttempt(body, i + 1));
            return;
        }
        if (retryable(status)) onError(err("trap event not accepted; dropped"));
        else if (status != 200) onError(err("trap event refused (status " + status + ")"));
        synchronized (mu) {
            traps--;
        }
    }

    private static final String[] DROP_WHY = {"too many distinct sources waiting", "too many sources waiting from one network",
            "too many trap events waiting", "too many sources waiting from one wide network"};

    /** (mu held) counts one drop; the first of a quiet spell arms one report a second later (never on the request thread) */
    private void dropLocked(int why) {
        drops[why]++;
        if (dropTimer) return;
        dropTimer = true;
        running++;
        exec.schedule(() -> runCounted(this::reportDrops), 1000, TimeUnit.MILLISECONDS);
    }

    private void reportDrops() {
        int[] d;
        synchronized (mu) {
            d = drops.clone();
            java.util.Arrays.fill(drops, 0);
            dropTimer = false;
        }
        for (int w = 0; w < d.length; w++) if (d[w] > 0) onError(err(DROP_WHY[w] + "; " + d[w] + " events dropped"));
    }

    // ---- wiring ---------------------------------------------------------------------------------------------------------

    /** called once by the guard it is passed to; a second guard is refused (one Console per guard) */
    @Override
    public void attach(Reporter.Sink s) {
        if (s == null) throw new IllegalArgumentException("console reporter: attach needs a sink");
        synchronized (mu) {
            if (sink != null) throw new IllegalStateException("console reporter: already attached to a guard (create one Console per guard)");
            sink = s;
        }
    }

    /** waits at most timeoutMs for every report still queued, waiting to retry or in flight; true when nothing is left */
    @Override
    public boolean drain(long timeoutMs) {
        long end = System.nanoTime() + Math.max(0, timeoutMs) * 1_000_000L;
        while (true) {
            boolean busy;
            synchronized (mu) {
                busy = !entries.isEmpty() || inFlight > 0 || !waitQ.isEmpty() || pulling || traps > 0 || running > 0;
            }
            if (!busy) return true;
            if (System.nanoTime() - end > 0) return false;
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }
}
