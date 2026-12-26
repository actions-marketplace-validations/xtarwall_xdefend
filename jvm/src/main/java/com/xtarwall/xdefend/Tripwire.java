package com.xtarwall.xdefend;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * The RESPONSE TRIPWIRE (opt-in, default OFF; {@link Options#responseTripwire}), ported from guard.js: the servlet
 * filter inspects the OUTGOING response for operator-planted honey-markers (a canary API key, a secret-file sentinel).
 * Block mode refuses a response that carries one (403 Forbidden text/plain, the original body and every staged header
 * discarded) so a data dump never leaves the app; observe mode delivers the body unchanged and records a
 * {@code response_tripwire} event. Same limits as the JS guard (conformance/tripwire-cases.json): each marker 8-512
 * characters (UTF-16 code units, Java's String.length), at most 256 distinct, the first maxScan bytes (default 65536,
 * clamped to [256, 262144]) decoded as UTF-8 and in the response's own charset (and as UTF-16 after a byte-order mark),
 * never buffered past that. FAIL OPEN: an error in the tripwire delivers the original response (onError told).
 *
 * <p>Never silent: a response that cannot be scanned (a Content-Encoding other than identity) gets a
 * {@code not_scannable} event EVERY time (only the onError warning is once per guard); a response that had to go live
 * in block mode (text/event-stream, after a clean flush, an async servlet) keeps being counted up to maxScan and a
 * delivered marker is recorded as an {@code observed} event. The event carries the method, the path without its query,
 * the source and the user-agent, and the count of markers found as its ref; never a marker or a body byte.
 *
 * <p>This class is the scanning core; the servlet adapter (com.xtarwall.xdefend.servlet.XDefendFilter) drives it.
 */
public final class Tripwire {
    static final double[] MAX_SCAN = {65536, 256, 262144};
    static final int MARKER_MIN = 8, MARKER_MAX = 512, MARKER_COUNT = 256;
    private static final Pattern SSE = Pattern.compile("(?i)^\\s*text/event-stream\\b.*", Pattern.DOTALL);

    private final XDefend guard;
    private final List<String> markers;
    private final int maxScan;
    private final Map<String, AtomicBoolean> warned = new ConcurrentHashMap<>();
    /** response headers that hand the body to the front server (nginx, Apache, LiteSpeed, lighttpd): an offloaded file */
    static final String[] OFFLOAD = {"X-Accel-Redirect", "X-Sendfile", "X-LiteSpeed-Location", "X-Lighttpd-Send-File"};

    private Tripwire(XDefend guard, List<String> markers, int maxScan) {
        this.guard = guard;
        this.markers = markers;
        this.maxScan = maxScan;
    }

    /** guard.js order: onTimeout checked first, then the markers; throws where guard.js throws; null = off */
    static Tripwire parse(XDefend guard, Options o) {
        if (!o.tripSet) return null;
        String t = o.tripOnTimeout;
        if (t != null && !t.isEmpty() && !t.equals("open") && !t.equals("closed")) {
            throw new IllegalArgumentException("live guard: responseTripwire.onTimeout must be \"open\" or \"closed\" (got \""
                    + (t.length() > 30 ? t.substring(0, 30) : t) + "\")");
        }
        if (o.tripMarkers == null || o.tripMarkers.isEmpty()) return null;
        Set<String> seen = new HashSet<>();
        List<String> keep = new ArrayList<>();
        for (String m : o.tripMarkers) {
            if (keep.size() >= MARKER_COUNT) break;
            if (m != null && m.length() >= MARKER_MIN && m.length() <= MARKER_MAX && seen.add(m)) keep.add(m);
        }
        if (keep.isEmpty()) {
            throw new IllegalArgumentException("live guard: responseTripwire.markers had no usable marker (each must be a string of 8-512 characters)");
        }
        Double v = o.tripMaxScan;
        double cap = v == null || v.isNaN() || v.isInfinite() ? MAX_SCAN[0] : Math.max(MAX_SCAN[1], Math.min(v, MAX_SCAN[2]));
        return new Tripwire(guard, Collections.unmodifiableList(keep), (int) Math.floor(cap));
    }

    /** response bytes scanned; a marker beyond them is not seen */
    public int maxScan() { return maxScan; }

    /** how many usable markers are in force (never the markers themselves) */
    public int markerCount() { return markers.size(); }

    /** how many distinct markers appear in the first min(len, maxScan) bytes, decoded as UTF-8 (bad bytes are U+FFFD) */
    public int count(byte[] b, int len) { return count(b, len, null); }

    /**
     * How many distinct markers appear in the first min(len, maxScan) bytes, decoded as UTF-8 AND in {@code cs} (the
     * response's own charset; null = UTF-8 only) AND, when the bytes start with a UTF-16 byte-order mark, as UTF-16 (a
     * browser honours the mark over any charset). A marker found in more than one decoding counts once.
     */
    public int count(byte[] b, int len, Charset cs) {
        int n = Math.max(0, Math.min(Math.min(len, b.length), maxScan));
        List<String> texts = new ArrayList<>(3);
        texts.add(new String(b, 0, n, StandardCharsets.UTF_8));
        if (cs != null && !cs.equals(StandardCharsets.UTF_8)) texts.add(new String(b, 0, n, cs));
        // a leading byte-order mark wins over the declared charset in a browser: also read the window in the encoding it
        // names (UTF-32 checked first; FF FE 00 00 is read as UTF-32LE and as UTF-16LE starting with U+0000)
        if (n >= 4 && b[0] == (byte) 0xFF && b[1] == (byte) 0xFE && b[2] == 0 && b[3] == 0) {
            addIn(texts, b, 4, n - 4, "UTF-32LE");
            texts.add(new String(b, 2, n - 2, StandardCharsets.UTF_16LE));
        } else if (n >= 4 && b[0] == 0 && b[1] == 0 && b[2] == (byte) 0xFE && b[3] == (byte) 0xFF) {
            addIn(texts, b, 4, n - 4, "UTF-32BE");
        } else if (n >= 2 && ((b[0] == (byte) 0xFE && b[1] == (byte) 0xFF) || (b[0] == (byte) 0xFF && b[1] == (byte) 0xFE))) {
            texts.add(new String(b, 0, n, StandardCharsets.UTF_16));
        }
        int c = 0;
        for (String m : markers) {
            for (String t : texts) {
                if (t.contains(m)) {
                    c++;
                    break;
                }
            }
        }
        return c;
    }

    private static void addIn(List<String> texts, byte[] b, int off, int len, String cs) {
        try {
            texts.add(new String(b, off, len, Charset.forName(cs)));
        } catch (RuntimeException e) {
            // a JVM without that charset: the other readings still run
        }
    }

    /** the first offload header (X-Accel-Redirect, X-Sendfile, ...) with a non-blank value in {@code get}, else null */
    public static String offload(java.util.function.Function<String, String> get) {
        for (String h : OFFLOAD) {
            String v = get.apply(h);
            if (v != null && !v.trim().isEmpty()) return h;
        }
        return null;
    }

    /** how many distinct markers appear in a piece of text the app hands the container (a sendError message) */
    public int countText(String s) {
        if (s == null || s.isEmpty()) return 0;
        String t = s.length() > maxScan ? s.substring(0, maxScan) : s;
        int c = 0;
        for (String m : markers) if (t.contains(m)) c++;
        return c;
    }

    /**
     * The charset a response body is decoded in besides UTF-8: null for none, UTF-8, or a charset this JVM does not
     * know (see {@link #decodable}).
     */
    public static Charset charset(String name) {
        if (name == null || name.trim().isEmpty()) return null;
        try {
            Charset cs = Charset.forName(name.trim());
            return cs.equals(StandardCharsets.UTF_8) ? null : cs;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** false for a named charset this JVM cannot decode: such a body is scanned as UTF-8 only and gets not_scannable */
    public static boolean decodable(String name) {
        if (name == null || name.trim().isEmpty()) return true;
        try {
            return Charset.isSupported(name.trim());
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** a {@code response_tripwire} event: action "blocked" or "observed", ref = the count as a string */
    public void event(Info info, String action, int count) {
        guard.emit(() -> guard.buildEvent("response_tripwire", action, "", Integer.toString(count), info));
        // as guard.js emitTripTasks: the reporter gets it too, with the minimal rule-match fields (never a marker or
        // body); not_scannable and late_write_refused stay local
        guard.reportTrip(action, info);
    }

    /**
     * block mode: a write or flush after the guard's final decision was refused (nothing of it was sent): one
     * {@code late_write_refused} event per response (no ref), onError warned once per guard (as Go)
     */
    public void lateWriteRefused(Info info) {
        if (warned.computeIfAbsent("late_write_refused", k -> new AtomicBoolean()).compareAndSet(false, true)) {
            guard.onError(new IllegalStateException("response tripwire: a write or flush after an async timeout / I/O error decided the response was refused in block mode; write the timeout page before the guard's listener runs, or call complete() (each such response gets a late_write_refused event)"));
        }
        guard.emit(() -> guard.buildEvent("response_tripwire", "late_write_refused", "", "", info));
    }

    /** a body that cannot be (fully) scanned: one not_scannable event EVERY time (no ref); onError warned once per guard
     *  per reason (an undecodable "charset ...", a "partial ..." 206 body, anything else = encoded / not held) */
    public void notScannable(Info info, String why) {
        String reason = why.startsWith("charset ") ? "charset" : why.startsWith("partial") ? "partial"
                : why.startsWith("async") ? "async" : why.startsWith("offload") ? "offload" : why.startsWith("upgrade") ? "upgrade" : "encoding";
        notScannable(info, reason, why);
    }

    /**
     * A not_scannable event with its {@code reason} ("encoding", "charset", "partial", "offload", "upgrade", "async"),
     * EVERY time; onError warned once per guard per reason. {@code why} names what was seen (never a body or a marker).
     */
    public void notScannable(Info info, String reason, String why) {
        String w = why == null ? "" : why.length() > 60 ? why.substring(0, 60) : why;
        if (warned.computeIfAbsent(reason, k -> new AtomicBoolean()).compareAndSet(false, true)) {
            String msg;
            switch (reason) {
                case "charset":
                    msg = "response tripwire: a response declares the " + w + ", which cannot be decoded here; only its UTF-8 reading was scanned (each such response gets a not_scannable event)";
                    break;
                case "partial":
                    msg = "response tripwire: a 206 / Content-Range partial response was delivered with only the part seen scanned"
                            + " (a marker may be split across ranges; each such response gets a not_scannable event)";
                    break;
                case "offload":
                    msg = "response tripwire: a response carries " + w + ", so the front server sends a file the guard never sees; only the body the app wrote was scanned (each such response gets a not_scannable event)";
                    break;
                case "upgrade":
                    msg = "response tripwire: an upgraded connection (" + w + ") writes to the socket directly and is not scanned (each such response gets a not_scannable event)";
                    break;
                case "async":
                    msg = "response tripwire: a response was not scanned (" + w + "); it went live when the async cycle started (each such response gets a not_scannable event)";
                    break;
                default:
                    msg = "response tripwire: a response was not scanned (" + w
                            + "); mount compression OUTSIDE the guard so it scans the plaintext body (more such responses each get a not_scannable event)";
            }
            guard.onError(new IllegalStateException(msg));
        }
        guard.emit(() -> guard.buildEvent("response_tripwire", "not_scannable", "", "", info).withReason(reason));
    }

    /** a Content-Encoding value that makes the body unscannable, null for none / identity */
    public static String encoding(String v) {
        if (v == null) return null;
        String e = v.trim().toLowerCase(Locale.ROOT);
        return e.isEmpty() || e.equals("identity") ? null : e;
    }

    /** a text/event-stream Content-Type (streams live in block mode, still counted) */
    public static boolean eventStream(String contentType) { return contentType != null && SSE.matcher(contentType).matches(); }

    /** the refusal a block-mode hit answers with */
    public static int refusalStatus() { return XDefend.BLOCKED.status(); }

    public static String refusalText() { return XDefend.BLOCKED.text(); }
}
