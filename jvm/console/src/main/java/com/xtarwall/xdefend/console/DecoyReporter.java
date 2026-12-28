package com.xtarwall.xdefend.console;

import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.XDefend;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;

/**
 * Reports decoy touches to the console (console.js createDecoyReporter, python xdefend_console.DecoyReporter): each touch
 * becomes a signed report (decoy id, a trip id, time, IP / ASN / country / user agent / method / path without query;
 * never a body) POSTed to the {@code reportUrl} the console gave you, signed with the raw trip key
 * ({@code x-xtarwall-signature: t=..,v1=..}). A 429 / 5xx / unreachable answer is retried at most 4 times within 20 s
 * (backoff 1..8 s, Retry-After honoured, 0-250 ms jitter), re-signed each attempt with the same trip id, at most 100
 * waiting to retry and at most 256 outstanding (queued, in flight or retrying); one IPv4 /24 or IPv6 /48 holds at most
 * 1/16 of each of those two caps (16 outstanding, 6 waiting) and one IPv4 /16 or IPv6 /32 at most 1/10 (25, 10), counted
 * when a report opens and when it ends, whatever {@code coalesceMs} is, so one network on a slow or failing console
 * cannot crowd out every other network's touches. Repeats of one (decoy, source key) within
 * {@code coalesceMs} (default 5 s) are not sent again: the console already has that source's touch of that decoy. At most
 * 5,000 (decoy, source) pairs are held in that window, at most 312 from one IPv4 /24 or IPv6 /48 and 500 from one IPv4
 * /16 or IPv6 /32 (as {@link Console#event}), so one network cannot fill it. A source that is not an IP address is keyed
 * on its own ip, ASN, country and user agent (so different such sources are never coalesced together) and counts in one
 * shared network for every share. A touch dropped at any cap is counted under
 * the lock and the counts reach onError once a second from the reporter's own thread (never on the request thread).
 * Never in the request path; no proxy, no redirect (the default transport).
 *
 * <p>The JVM decoy guard answers a touch locally and emits a {@code decoy_hit} event; hand that event over:
 * <pre>{@code
 * DecoyReporter decoys = new DecoyReporter(new DecoyReporter.Settings().reportUrl(url).orgId(org).tripKey(key));
 * new Options().decoys(...).onEvent(e -> { if (e.type().equals("decoy_hit")) decoys.trip(e); });
 * }</pre>
 */
public final class DecoyReporter {
    /** "t=<unix seconds>,v1=<hex HMAC-SHA256(trip key, '<t>.<body>')>" on decoy reports */
    public static final String SIGNATURE_HEADER = "x-xtarwall-signature";
    static final int RETRY_BUDGET_MS = 20000, RETRY_MAX_WAIT_MS = 8000, MAX_WAITING = 100, MAX_OUTSTANDING = 256;
    static final int MAX_SOURCES = Console.MAX_SOURCES, MAX_PER_NETWORK = Console.MAX_PER_NETWORK, MAX_PER_WIDE = Console.MAX_PER_WIDE;
    /** each network's share of the outstanding and retry caps: 1/16 per IPv4 /24 or IPv6 /48, 1/10 per IPv4 /16 or IPv6 /32 */
    static final int MAX_OPEN_PER_NETWORK = MAX_OUTSTANDING / 16, MAX_OPEN_PER_WIDE = MAX_OUTSTANDING / 10,
            MAX_WAITING_PER_NETWORK = MAX_WAITING / 16, MAX_WAITING_PER_WIDE = MAX_WAITING / 10;
    /** sender threads: more than one wide network's outstanding share, so one /32 hanging on a slow console never holds them all */
    static final int THREADS = 32;

    /** Settings for {@link DecoyReporter#DecoyReporter(Settings)}: reportUrl, orgId and tripKey are required. */
    public static final class Settings {
        String reportUrl, orgId, tripKey;
        Double timeoutMs, coalesceMs;
        int maxRetries = 4;
        DoubleSupplier now;
        Consumer<Throwable> onError;
        Transport transport;

        /** the report URL from the console (https; plain http only to localhost, 127.0.0.1 or [::1]) */
        public Settings reportUrl(String v) { reportUrl = v; return this; }
        /** your org's UUID */
        public Settings orgId(String v) { orgId = v; return this; }
        /** base64url, at least 32 bytes (from the mint response); keep it on your server */
        public Settings tripKey(String v) { tripKey = v; return this; }
        /** per attempt (default 5000, 100..30000) */
        public Settings timeoutMs(double v) { timeoutMs = v; return this; }
        /** repeats of one (decoy, source key) within this window are not sent again (default 5000, 0..60000; 0 = every touch) */
        public Settings coalesceMs(double v) { coalesceMs = v; return this; }
        /** retries of a 429 / 5xx / unreachable answer (default 4, 0..4) */
        public Settings maxRetries(int v) { maxRetries = v; return this; }
        /** the clock in milliseconds (tests) */
        public Settings now(DoubleSupplier v) { now = v; return this; }
        /** told about every report dropped or not accepted */
        public Settings onError(Consumer<Throwable> v) { onError = v; return this; }
        /** your own HTTP stack, or a fake (tests); default no proxy, no redirect */
        public Settings transport(Transport v) { transport = v; return this; }
    }

    private final String url, org;
    private final byte[] key;
    private final Duration timeout;
    private final double coalesceMs;
    private final int maxRetries;
    private final DoubleSupplier clock;
    private final Consumer<Throwable> userOnErr;
    private final Transport transport;
    private final ScheduledThreadPoolExecutor exec;
    /** multiplies the retry waits (tests) */
    volatile double delayScale = 1;

    private final Object mu = new Object();
    private int waiting, open, running;
    /** (decoy, source key) -> its window; with the per-network counts (all under mu) */
    private final Map<String, Win> wins = new HashMap<>();
    private final Map<String, Integer> perNet = new HashMap<>(), perWide = new HashMap<>();
    /** outstanding and waiting-to-retry reports per network and per wide network (under mu) */
    private final Map<String, Integer> openNet = new HashMap<>(), openWide = new HashMap<>(), waitNet = new HashMap<>(), waitWide = new HashMap<>();
    private double nextSweep = Double.NEGATIVE_INFINITY;
    private final int[] drops = new int[9];
    private boolean dropTimer;

    private static final String[] DROP_WHY = {"too many reports outstanding", "too many reports waiting to retry",
            "too many decoy sources waiting", "too many decoy sources from one network", "too many decoy sources from one wide network",
            "too many reports outstanding from one network", "too many reports outstanding from one wide network",
            "too many reports waiting to retry from one network", "too many reports waiting to retry from one wide network"};

    /** one report: its network and wide network (for the shares) and its window (null at coalesceMs 0) */
    static final class Rep {
        final String net, wide;
        final Win w;

        Rep(String net, String wide, Win w) {
            this.net = net;
            this.wide = wide;
            this.w = w;
        }
    }

    /** one (decoy, source key) window: repeats until {@code until} are not sent */
    static final class Win {
        final String k, net, wide;
        final double until;

        Win(String k, String net, String wide, double until) {
            this.k = k;
            this.net = net;
            this.wide = wide;
            this.until = until;
        }
    }

    public DecoyReporter(Settings s) {
        if (s == null) throw new IllegalArgumentException("decoy reporter: settings are required");
        url = Wire.checkUrl(s.reportUrl, "decoy reporter", "reportUrl");
        if (s.orgId == null || !Wire.UUID.matcher(s.orgId).matches()) throw new IllegalArgumentException("decoy reporter: orgId must be a UUID");
        byte[] k = Wire.decodeKey(s.tripKey);
        if (k == null || k.length < 32) throw new IllegalArgumentException("decoy reporter: tripKey is required (base64url, at least 32 bytes, from the mint response)");
        org = s.orgId;
        key = k;
        timeout = Duration.ofMillis((long) Wire.clamp(s.timeoutMs, 5000, 100, 30000));
        coalesceMs = Wire.clamp(s.coalesceMs, 5000, 0, 60000);
        maxRetries = Math.max(0, Math.min(s.maxRetries, 4));
        clock = s.now != null ? s.now : () -> (double) System.currentTimeMillis();
        userOnErr = s.onError;
        exec = new ScheduledThreadPoolExecutor(THREADS, Console.daemons("xdefend-decoy"));
        exec.setKeepAliveTime(30, TimeUnit.SECONDS);
        exec.allowCoreThreadTimeOut(true);
        transport = s.transport != null ? s.transport : Transport.http(timeout, null);
    }

    private void onError(Throwable e) {
        if (userOnErr == null) return;
        try {
            userOnErr.accept(e);
        } catch (RuntimeException ignored) {
            // never reaches the sender
        }
    }

    /** reports one touch of a {@code decoy_hit} event (its ref is the decoy id); anything else is ignored */
    public void trip(Event e) {
        if (e == null || !"decoy_hit".equals(e.type())) return;
        trip(e.ref(), new ReportInfo(e.ip(), e.asn(), e.country(), e.userAgent(), e.method(), e.path())
                .withRequest(e.fetchSite(), e.fetchMode(), e.presentedHeader(), e.presentedScheme()));
    }

    private static final List<String> FETCH_SITES = java.util.Arrays.asList("cross-site", "same-site", "same-origin", "none");
    private static final List<String> FETCH_MODES = java.util.Arrays.asList("cors", "navigate", "no-cors", "same-origin", "websocket");
    private static final List<String> PRESENTED_SCHEMES = java.util.Arrays.asList("basic", "bearer", "token", "plain");

    private static boolean jsSpace(char r) {
        return (r >= 0x09 && r <= 0x0D) || r == ' ' || r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A)
                || r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000 || r == 0xFEFF;
    }

    /** trimmed as JS String.prototype.trim and ASCII-lower-cased; "" for null (console.js asciiLowerTrim) */
    static String asciiLowerTrim(String v) {
        if (v == null) return "";
        int i = 0, j = v.length();
        while (i < j && jsSpace(v.charAt(i))) i++;
        while (j > i && jsSpace(v.charAt(j - 1))) j--;
        StringBuilder b = new StringBuilder(j - i);
        for (int k = i; k < j; k++) {
            char c = v.charAt(k);
            b.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
        }
        return b.toString();
    }

    /**
     * A decoy trip's optional request verdict, exactly as console.js requestMeta: fetchSite (Sec-Fetch-Site: cross-site,
     * same-site, same-origin, none), fetchMode (Sec-Fetch-Mode: cors, navigate, no-cors, same-origin, websocket),
     * presentedHeader when it is [a-z0-9-]{1,64}, presentedScheme (basic, bearer, token, plain) only with that header;
     * values trimmed and lower-cased, anything else left out (the console refuses an unknown key or value); null when
     * nothing is left, so the body then has no request key. Key order: fetchSite, fetchMode, presentedHeader, presentedScheme.
     */
    static Map<String, Object> requestMeta(ReportInfo r) {
        Map<String, Object> out = new LinkedHashMap<>();
        String site = asciiLowerTrim(r.fetchSite()), mode = asciiLowerTrim(r.fetchMode());
        String ph = asciiLowerTrim(r.presentedHeader()), sc = asciiLowerTrim(r.presentedScheme());
        if (FETCH_SITES.contains(site)) out.put("fetchSite", site);
        if (FETCH_MODES.contains(mode)) out.put("fetchMode", mode);
        boolean headerOk = !ph.isEmpty() && ph.length() <= 64;
        for (int i = 0; headerOk && i < ph.length(); i++) {
            char c = ph.charAt(i);
            headerOk = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        }
        if (headerOk) {
            out.put("presentedHeader", ph);
            if (PRESENTED_SCHEMES.contains(sc)) out.put("presentedScheme", sc);
        }
        return out.isEmpty() ? null : out;
    }

    /** reports one touch (signed) in the background; returns at once (never calls onError on this thread) */
    public void trip(String decoyId, ReportInfo req) {
        ReportInfo r = req == null ? new ReportInfo("", 0, "", "", "", "/") : req;
        String id = decoyId == null ? "" : decoyId;
        Console.Src src;
        try {
            src = new Console.Src(r.ip(), r.asn(), r.country(), r.userAgent(), r.method(), pathOnly(r.path()));
        } catch (RuntimeException e) {
            submit(() -> onError(e), 0);
            return;
        }
        // a non-IP source: keyed on its own fields (REVIEW-AUTO-XD034 10), one shared network "-" in every share
        String sk = "~" + lp(r.ip()) + r.asn() + ":" + lp(r.country()) + lp(r.userAgent()), nw = "-", wd = "-";
        List<String> keys = XDefend.sourceKeys(src.ip);
        if (keys != null && keys.size() == 3) {
            sk = keys.get(0);
            nw = keys.get(1);
            wd = keys.get(2);
        }
        String k = id.length() + ":" + id + "|" + sk;
        Win w;
        synchronized (mu) {
            double t = now();
            if (t >= nextSweep) sweepLocked(t);
            Win old = wins.get(k);
            if (old != null && t < old.until) return; // a repeat inside the window: the console already has it
            if (old != null) forgetLocked(old);
            if (open >= MAX_OUTSTANDING) { dropLocked(0); return; }
            if (openNet.getOrDefault(nw, 0) >= MAX_OPEN_PER_NETWORK) { dropLocked(5); return; }
            if (openWide.getOrDefault(wd, 0) >= MAX_OPEN_PER_WIDE) { dropLocked(6); return; }
            if (coalesceMs > 0) {
                if (wins.size() >= MAX_SOURCES || perNet.getOrDefault(nw, 0) >= MAX_PER_NETWORK || perWide.getOrDefault(wd, 0) >= MAX_PER_WIDE)
                    sweepLocked(t);
                if (wins.size() >= MAX_SOURCES) { dropLocked(2); return; }
                if (perNet.getOrDefault(nw, 0) >= MAX_PER_NETWORK) { dropLocked(3); return; }
                if (perWide.getOrDefault(wd, 0) >= MAX_PER_WIDE) { dropLocked(4); return; }
                w = new Win(k, nw, wd, t + coalesceMs);
                wins.put(k, w);
                perNet.merge(nw, 1, Integer::sum);
                perWide.merge(wd, 1, Integer::sum);
            } else {
                w = null;
            }
            open++;
            openNet.merge(nw, 1, Integer::sum);
            openWide.merge(wd, 1, Integer::sum);
        }
        Rep rp = new Rep(nw, wd, w);
        byte[] body;
        try {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("v", 1);
            m.put("orgId", org);
            m.put("decoyId", id);
            m.put("tripId", Wire.uuid4());
            m.put("observedAt", Wire.iso(now()));
            m.put("source", src.json(false));
            // the request's Fetch-Metadata and, for a canary, the header + scheme that presented it (left out when empty)
            Map<String, Object> request = requestMeta(r);
            if (request != null) m.put("request", request);
            body = Json.write(m);
        } catch (RuntimeException e) {
            synchronized (mu) {
                closeLocked(rp, false);
            }
            submit(() -> onError(e), 0);
            return;
        }
        submit(() -> step(body, rp, 0, 0), 0);
    }

    /** a length-prefixed field of a non-IP source key */
    private static String lp(String v) {
        String s = v == null ? "" : v;
        return s.length() + ":" + s;
    }

    /** (mu held) m[k] -= 1, removed at 0 */
    private static void dec(Map<String, Integer> m, String k) {
        if (m.merge(k, -1, Integer::sum) <= 0) m.remove(k);
    }

    /** (mu held) one report has ended: its outstanding counts go; an unsent one frees its window */
    private void closeLocked(Rep rp, boolean sent) {
        open--;
        dec(openNet, rp.net);
        dec(openWide, rp.wide);
        if (!sent && rp.w != null) forgetLocked(rp.w);
    }

    /** (mu held) drops w from the window (a failed report frees its pair, so the next touch is sent) */
    private void forgetLocked(Win w) {
        if (wins.get(w.k) != w) return;
        wins.remove(w.k);
        dec(perNet, w.net);
        dec(perWide, w.wide);
    }

    /** (mu held) every window that has ended is forgotten; at most once per half window (or at a cap) */
    private void sweepLocked(double t) {
        if (!wins.isEmpty()) {
            List<Win> done = new ArrayList<>();
            for (Win w : wins.values()) if (t >= w.until) done.add(w);
            for (Win w : done) forgetLocked(w);
        }
        nextSweep = t + Math.max(coalesceMs / 2, 100);
    }

    /** (mu held) counts one drop; the first of a quiet spell arms one report a second later from the reporter's thread */
    private void dropLocked(int why) {
        drops[why]++;
        if (dropTimer) return;
        dropTimer = true;
        running++;
        exec.schedule(() -> {
            try {
                reportDrops();
            } finally {
                synchronized (mu) {
                    running--;
                }
            }
        }, 1000, TimeUnit.MILLISECONDS);
    }

    private void reportDrops() {
        int[] d;
        synchronized (mu) {
            d = drops.clone();
            java.util.Arrays.fill(drops, 0);
            dropTimer = false;
        }
        for (int i = 0; i < d.length; i++) if (d[i] > 0) onError(new IllegalStateException("decoy reporter: " + DROP_WHY[i] + "; " + d[i] + " dropped"));
    }

    private double now() {
        double v = clock.getAsDouble();
        return Double.isNaN(v) || Double.isInfinite(v) ? System.currentTimeMillis() : v;
    }

    /**
     * The path without query, fragment or anything from the first ';' on. A decoy_hit event carries the DECODED path, so
     * an encoded '/' inside a param ({@code /a;token=x%2FS3CR3T/b} reads {@code /a;token=x/S3CR3T/b}) cannot be told
     * from a segment boundary: everything after the first ';' is cut, so a param's value never leaves the server
     * (REVIEW-AUTO-XD034 4; the core's own report paths are built from the raw target instead).
     */
    static String pathOnly(String p) {
        String s = p == null || p.isEmpty() ? "/" : p;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '?' || c == '#' || c == ';') { s = s.substring(0, i); break; }
        }
        return s.isEmpty() ? "/" : s;
    }

    private void submit(Runnable f, double delayMs) {
        synchronized (mu) {
            running++;
        }
        exec.schedule(() -> {
            try {
                f.run();
            } catch (RuntimeException e) {
                onError(e);
            } finally {
                synchronized (mu) {
                    running--;
                }
            }
        }, (long) Math.max(0, Math.ceil(delayMs)), TimeUnit.MILLISECONDS);
    }

    /** one attempt, signed afresh (a new t), same body and trip id; [status, retry-after ms or -1] */
    private double[] attempt(byte[] body) {
        long t = (long) Math.floor(now() / 1000);
        Map<String, String> h = new LinkedHashMap<>();
        h.put("content-type", "application/json");
        h.put(SIGNATURE_HEADER, "t=" + t + ",v1=" + Wire.hex(Wire.hmac(key, (t + ".").getBytes(StandardCharsets.US_ASCII), body)));
        try {
            Transport.Reply r = transport.post(url, h, body, timeout, 0);
            if (r == null) return new double[] {0, -1};
            double ra = -1;
            String v = r.first("retry-after");
            if (v != null) {
                try {
                    double d = Double.parseDouble(v.trim());
                    if (d >= 0 && !Double.isInfinite(d)) ra = d * 1000;
                } catch (NumberFormatException ignored) {
                    // an HTTP date: not honoured (the backoff applies)
                }
            }
            return new double[] {r.status, ra};
        } catch (IOException | RuntimeException e) {
            onError(e);
            return new double[] {0, -1};
        }
    }

    private void step(byte[] body, Rep rp, int i, double spent) {
        boolean done = true, sent = false;
        try {
            double[] a = attempt(body);
            int status = (int) a[0];
            boolean retryable = status == 0 || status == 429 || status >= 500;
            sent = !retryable; // an answer (accepted or refused) keeps the window; an unreachable / dropped report frees it
            if (retryable && i < maxRetries) {
                double backoff = Math.min(1000 * Math.pow(2, i), RETRY_MAX_WAIT_MS);
                double wait = Math.min(Math.max(a[1] < 0 ? 0 : a[1], backoff) + Wire.random(250), RETRY_MAX_WAIT_MS + 250);
                if (spent + wait <= RETRY_BUDGET_MS) {
                    boolean full;
                    synchronized (mu) {
                        int why = waiting >= MAX_WAITING ? 1 : waitNet.getOrDefault(rp.net, 0) >= MAX_WAITING_PER_NETWORK ? 7
                                : waitWide.getOrDefault(rp.wide, 0) >= MAX_WAITING_PER_WIDE ? 8 : -1;
                        full = why >= 0;
                        if (full) {
                            dropLocked(why);
                        } else {
                            waiting++;
                            waitNet.merge(rp.net, 1, Integer::sum);
                            waitWide.merge(rp.wide, 1, Integer::sum);
                        }
                    }
                    if (!full) {
                        done = false;
                        submit(() -> {
                            synchronized (mu) {
                                waiting--;
                                dec(waitNet, rp.net);
                                dec(waitWide, rp.wide);
                            }
                            step(body, rp, i + 1, spent + wait);
                        }, wait * delayScale);
                        return;
                    }
                }
            }
            if (retryable) onError(new IllegalStateException("decoy reporter: report not accepted (status " + status + ")"));
        } finally {
            if (done) {
                synchronized (mu) {
                    closeLocked(rp, sent);
                }
            }
        }
    }

    /** waits at most timeoutMs for every report still queued, in flight or waiting to retry; true when nothing is left */
    public boolean drain(long timeoutMs) {
        long end = System.nanoTime() + Math.max(0, timeoutMs) * 1_000_000L;
        while (true) {
            synchronized (mu) {
                if (open == 0 && running == 0) return true;
            }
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
