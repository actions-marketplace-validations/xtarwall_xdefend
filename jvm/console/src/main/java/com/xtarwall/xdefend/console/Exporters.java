package com.xtarwall.xdefend.console;

import com.xtarwall.xdefend.AvadIdentity;
import com.xtarwall.xdefend.Event;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Opt-in network exporters for the guard's events, the JVM port of {@code @xtarwall/xdefend-console/exporters} (row 67).
 * OFF by default: nothing is sent unless you build an exporter and call {@link Exporter#push} from your guard's onEvent.
 * JDK only (java.net.http, javax.net.ssl), no new dependency.
 *
 * <ul>
 * <li>{@link #otlp}: OpenTelemetry logs, OTLP/HTTP JSON, POST to the exact endpoint you give
 * (https://collector:4318/v1/logs). Its own HttpClient: no proxy of any kind, redirects never followed, the certificate
 * and host name always verified (a private CA through {@link OtlpOptions#ca}, which trusts that CA for this exporter only,
 * never the JVM default trust), the response body never read, one total deadline per request. It refuses to build when
 * {@code jdk.internal.httpclient.disableHostnameVerification} is set.</li>
 * <li>{@link #syslog}: syslog RFC 5424 over TLS (RFC 5425 octet-counting framing, port 6514), certificate and host name
 * always verified; the same bytes as the JavaScript, Python, Go and Ruby exporters for the same record. One total deadline
 * covers connect, handshake and write (the socket is closed when it passes), and the close.</li>
 * </ul>
 *
 * Every exporter: a bounded queue (maxQueue, default 1000): push never blocks and never throws; a full queue DROPS the new
 * event (counted, onError told at most once a second). One sender thread, one send in flight; a failed send drops that
 * batch (counted; nothing is retried, so a dead collector never grows memory). Egress goes only to the configured
 * endpoint. Plain http / plain TCP is refused except to localhost, 127.0.0.1 or ::1. Errors name the host only: never a
 * header value, a token, a query string or an event.
 *
 * <p>Formatting: by default a record carries an allow-list of event fields (type, action, ruleId, method, path, ip,
 * timestamp, expires, identity.hash). Your describe / severity / fields functions get the event and the path to report
 * (the path cut from the raw target when the event has one, {@link Event#reportPath()}): use that argument, never
 * {@code ev.path()}.
 */
public final class Exporters {
    private Exporters() {}

    /** One queued event as the exporters send it: ts in ms since the epoch, sev, the message and the fields in order. */
    public static final class Record {
        final double ts;
        final String sev;
        final String msg;
        final Map<String, Object> fields;

        public Record(double ts, String sev, String msg, Map<String, Object> fields) {
            this.ts = ts;
            this.sev = SEV.containsKey(sev) ? sev : "low";
            this.msg = msg == null ? "" : msg;
            this.fields = fields == null ? Collections.emptyMap() : Collections.unmodifiableMap(new LinkedHashMap<>(fields));
        }

        public double ts() { return ts; }
        public String sev() { return sev; }
        public String msg() { return msg; }
        public Map<String, Object> fields() { return fields; }
    }

    /** What an exporter did so far. */
    public record Stats(int queued, int sent, int dropped, int failed) {}

    /** The queue and formatting options every exporter shares; 0 = the default. */
    public abstract static class Common<S extends Common<S>> {
        int maxQueue, batchSize, flushMs, timeoutMs;
        Consumer<Exception> onError;
        BiFunction<Event, String, String> describe, severity;
        BiFunction<Event, String, Map<String, Object>> fields;

        @SuppressWarnings("unchecked")
        S self() { return (S) this; }

        /** 1..100000, default 1000 */
        public S maxQueue(int v) { maxQueue = v; return self(); }
        /** 1..1000, default 100 */
        public S batchSize(int v) { batchSize = v; return self(); }
        /** 10..60000 ms, default 1000 */
        public S flushMs(int v) { flushMs = v; return self(); }
        /** the deadline of one request / connect + write, 100..60000 ms, default 5000 */
        public S timeoutMs(int v) { timeoutMs = v; return self(); }
        /** told about drops and failed sends (host only); anything it throws is swallowed */
        public S onError(Consumer<Exception> v) { onError = v; return self(); }
        /** the message: (event, path to report) */
        public S describe(BiFunction<Event, String, String> v) { describe = v; return self(); }
        /** critical, high, medium, low or info: (event, path to report) */
        public S severity(BiFunction<Event, String, String> v) { severity = v; return self(); }
        /** the record fields in order (String, Number or Boolean values): (event, path to report) */
        public S fields(BiFunction<Event, String, Map<String, Object>> v) { fields = v; return self(); }
    }

    /** Options of {@link #otlp}. */
    public static final class OtlpOptions extends Common<OtlpOptions> {
        String endpoint, serviceName, ca;
        final Map<String, String> headers = new LinkedHashMap<>();

        /** https://collector:4318/v1/logs (plain http only for localhost, 127.0.0.1, [::1]) */
        public OtlpOptions endpoint(String v) { endpoint = v; return this; }
        /** one request header (e.g. Authorization); names and values are checked, no CR, LF or NUL */
        public OtlpOptions header(String name, String value) { headers.put(name, value); return this; }
        /** resource service.name, default "xdefend" */
        public OtlpOptions serviceName(String v) { serviceName = v; return this; }
        /** PEM certificate(s) of a private CA: trusted by this exporter only (never added to the JVM default trust) */
        public OtlpOptions ca(String pem) { ca = pem; return this; }
    }

    /** Options of {@link #syslog}. */
    public static final class SyslogOptions extends Common<SyslogOptions> {
        String host, ca, serverName, appName, hostname;
        int port;
        boolean plainTcp;
        Integer facility;

        /** host name or address (an IPv6 address may be in brackets) */
        public SyslogOptions host(String v) { host = v; return this; }
        /** default 6514 (TLS) or 601 (plain TCP) */
        public SyslogOptions port(int v) { port = v; return this; }
        /** plain TCP: only for localhost, 127.0.0.1 or ::1 */
        public SyslogOptions plainTcp(boolean v) { plainTcp = v; return this; }
        /** PEM certificate(s) of a private CA: trusted by this exporter only. Certificate checks cannot be turned off. */
        public SyslogOptions ca(String pem) { ca = pem; return this; }
        /** the name the certificate must carry when it differs from host */
        public SyslogOptions serverName(String v) { serverName = v; return this; }
        /** 0..23, default 13 (log audit) */
        public SyslogOptions facility(int v) { facility = v; return this; }
        /** default "xdefend" */
        public SyslogOptions appName(String v) { appName = v; return this; }
        /** default this machine's host name */
        public SyslogOptions hostname(String v) { hostname = v; return this; }
    }

    /** The RFC 5424 header of {@link #formatSyslog}; null = facility 13, app "xdefend", host and process "-", SD-ID xdefend@32473. */
    public static final class SyslogFormat {
        Integer facility;
        String appName, hostname, procId, sdId;

        public SyslogFormat facility(int v) { facility = v; return this; }
        public SyslogFormat appName(String v) { appName = v; return this; }
        public SyslogFormat hostname(String v) { hostname = v; return this; }
        public SyslogFormat procId(String v) { procId = v; return this; }
        public SyslogFormat sdId(String v) { sdId = v; return this; }
    }

    /** A built exporter: push from onEvent, close at shutdown. */
    public static final class Exporter implements AutoCloseable {
        private final String kind;
        private final Queue q;

        Exporter(String kind, Queue q) { this.kind = kind; this.q = q; }

        public String kind() { return kind; }
        /** Queue one guard event; false = dropped (queue full, closed, or a formatter threw). Never blocks, never throws. */
        public boolean push(Event ev) { return q.push(ev); }
        /** Send everything queued now; returns when it is sent or dropped. */
        public void flush() { q.flush(); }
        /** Stop taking events, send what is queued (bounded by the timeout per batch), then release the connection. */
        @Override public void close() { q.close(); }
        public Stats stats() { return q.stats(); }
    }

    // ---- shared ----------------------------------------------------------------------------------------------------

    static final Map<String, int[]> SEV = Map.of("critical", new int[] {21, 2}, "high", new int[] {17, 3},
            "medium", new int[] {13, 4}, "low", new int[] {9, 5}, "info", new int[] {9, 6});
    static final Map<String, String> SEV_TEXT = Map.of("critical", "FATAL", "high", "ERROR", "medium", "WARN", "low", "INFO", "info", "INFO");
    static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
    private static final Pattern HEX64 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern HEADER_NAME = Pattern.compile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$");
    private static final Pattern PRINTABLE_NAME = Pattern.compile("^[\\x21-\\x7e]{1,128}$");
    private static final Pattern SYSLOG_HOST = Pattern.compile("^[A-Za-z0-9.:\\-\\[\\]]{1,253}$");
    private static final long MAX_ISO_MS = 253402300799999L; // year 9999: anything else is the push time
    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).withZone(ZoneOffset.UTC);

    static int clamp(int v, int lo, int hi, int d) { return v == 0 ? d : Math.max(lo, Math.min(hi, v)); }

    static boolean invisible(char c) {
        return c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c == 0x200e || c == 0x200f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);
    }

    /**
     * Drops control, C1 and bidi characters and cuts to max UTF-16 units, as JavaScript's replace + slice; then an unpaired
     * surrogate (a cut through a pair, or one in the input) becomes U+FFFD, which is what JavaScript's UTF-8 encoding writes.
     */
    static String inert(Object v, int max) {
        String s = v == null ? "" : String.valueOf(v);
        StringBuilder b = new StringBuilder(Math.min(s.length(), max));
        for (int i = 0; i < s.length() && b.length() < max; i++) {
            char c = s.charAt(i);
            if (!invisible(c)) b.append(c);
        }
        for (int i = 0; i < b.length(); i++) {
            char c = b.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < b.length() && Character.isLowSurrogate(b.charAt(i + 1))) i++;
                else b.setCharAt(i, (char) 0xFFFD);
            } else if (Character.isLowSurrogate(c)) {
                b.setCharAt(i, (char) 0xFFFD);
            }
        }
        return b.toString();
    }

    /** UTF-8 bytes, an unpaired surrogate written as U+FFFD (EF BF BD) as JavaScript does (never '?'). */
    static byte[] utf8(String s) {
        StringBuilder b = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean lone = Character.isHighSurrogate(c) ? !(i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) : Character.isLowSurrogate(c) && !(i > 0 && Character.isHighSurrogate(s.charAt(i - 1)));
            if (lone) {
                if (b == null) b = new StringBuilder(s);
                b.setCharAt(i, (char) 0xFFFD);
            }
        }
        return (b == null ? s : b.toString()).getBytes(StandardCharsets.UTF_8);
    }

    /** a number as JavaScript's String(n) writes the values events carry (no exponent) */
    static String jsNumber(double n) {
        if (Double.isNaN(n)) return "NaN";
        if (Double.isInfinite(n)) return n > 0 ? "Infinity" : "-Infinity";
        if (n == 0) return "0";
        if (n == Math.rint(n) && Math.abs(n) < 9.0e18) return Long.toString((long) n);
        return new BigDecimal(Double.toString(n)).stripTrailingZeros().toPlainString();
    }

    static String reportedPath(Event ev) {
        String rp = ev.reportPath();
        return rp != null && !rp.isEmpty() ? rp : ev.path() == null ? "" : ev.path();
    }

    /** The allow-list a record carries when no fields function is given. */
    public static Map<String, Object> defaultFields(Event ev, String path) {
        Map<String, Object> f = new LinkedHashMap<>();
        str(f, "type", ev.type());
        str(f, "action", ev.action());
        str(f, "ruleId", ev.ruleId());
        str(f, "method", ev.method());
        str(f, "path", path);
        str(f, "ip", ev.ip());
        if (Double.isFinite(ev.timestamp())) f.put("timestamp", ev.timestamp());
        if (Double.isFinite(ev.expires())) f.put("expires", ev.expires());
        AvadIdentity id = ev.identity();
        if (id != null && id.hash() != null && HEX64.matcher(id.hash()).matches()) f.put("identity.hash", id.hash());
        return f;
    }

    private static void str(Map<String, Object> f, String k, String v) { if (v != null && !v.isEmpty()) f.put(k, inert(v, 512)); }

    static String defaultSeverity(Event ev, String path) {
        String t = ev.type() == null ? "" : ev.type();
        if (t.equals("response") || t.equals("decoy_hit") || t.equals("slam_blocked")) return "high";
        return "blocked".equals(ev.action()) ? "medium" : "low";
    }

    static String defaultDescribe(Event ev, String path) {
        StringBuilder s = new StringBuilder(ev.type() == null || ev.type().isEmpty() ? "event" : ev.type());
        for (String p : new String[] {ev.action(), ev.method(), path}) if (p != null && !p.isEmpty()) s.append(' ').append(p);
        return s.toString();
    }

    interface Sender { void send(List<Record> batch) throws IOException; }

    /** the bounded queue and its one sender thread */
    static final class Queue {
        final String name;
        final int maxQueue, batch;
        final long flushMs;
        final Consumer<Exception> userErr;
        final BiFunction<Event, String, String> describe, severity;
        final BiFunction<Event, String, Map<String, Object>> fields;
        final Sender sender;
        final Runnable after;
        final ArrayDeque<Record> q = new ArrayDeque<>();
        final Thread worker;
        int sent, dropped, failed;
        boolean closed;
        long dropTold = Long.MIN_VALUE / 2, flushReq, flushDone;

        Queue(Common<?> o, String name, Sender sender, Runnable after) {
            this.name = name;
            this.maxQueue = clamp(o.maxQueue, 1, 100_000, 1000);
            this.batch = clamp(o.batchSize, 1, 1000, 100);
            this.flushMs = clamp(o.flushMs, 10, 60_000, 1000);
            this.userErr = o.onError;
            this.describe = o.describe != null ? o.describe : Exporters::defaultDescribe;
            this.severity = o.severity != null ? o.severity : Exporters::defaultSeverity;
            this.fields = o.fields != null ? o.fields : Exporters::defaultFields;
            this.sender = sender;
            this.after = after;
            this.worker = new Thread(this::run, "xdefend-" + name.replace(' ', '-'));
            worker.setDaemon(true);
            worker.start();
        }

        void onError(Exception e) {
            if (userErr == null) return;
            try { userErr.accept(e); } catch (RuntimeException ignored) { /* never break the caller */ }
        }

        boolean push(Event ev) {
            try {
                if (ev == null) return false;
                boolean tell = false;
                int n;
                synchronized (this) {
                    if (closed) return false;
                    if (q.size() >= maxQueue) {
                        dropped++;
                        long t = System.nanoTime() / 1_000_000;
                        if (t - dropTold >= 1000) { dropTold = t; tell = true; }
                        n = dropped;
                    } else {
                        n = -1;
                    }
                }
                if (n >= 0) {
                    if (tell) onError(new IOException(name + ": queue full (" + maxQueue + "); events dropped (" + n + " so far)"));
                    return false;
                }
                Record r;
                try {
                    String path = reportedPath(ev);
                    String sev = String.valueOf(severity.apply(ev, path)).toLowerCase(Locale.ROOT);
                    Map<String, Object> f = fields.apply(ev, path);
                    String msg = inert(describe.apply(ev, path), 2048);
                    double ts = ev.timestamp();
                    if (!Double.isFinite(ts) || ts < 0 || ts > MAX_ISO_MS) ts = System.currentTimeMillis();
                    r = new Record(ts, sev, msg, f);
                } catch (RuntimeException e) {
                    synchronized (this) { dropped++; }
                    onError(new IOException(name + ": formatter threw; event dropped"));
                    return false;
                }
                synchronized (this) {
                    if (closed) return false;
                    if (q.size() >= maxQueue) { dropped++; return false; } // filled while this one was formatted: still bounded
                    q.add(r);
                    if (q.size() >= batch) notifyAll();
                }
                return true;
            } catch (RuntimeException e) {
                return false;
            }
        }

        private synchronized List<Record> take() {
            if (q.isEmpty()) return null;
            List<Record> b = new ArrayList<>(Math.min(batch, q.size()));
            while (b.size() < batch && !q.isEmpty()) b.add(q.poll());
            return b;
        }

        private void drain() {
            for (List<Record> b = take(); b != null; b = take()) {
                Exception err = null;
                try { sender.send(b); } catch (IOException | RuntimeException e) { err = e; }
                synchronized (this) { if (err == null) sent += b.size(); else failed += b.size(); }
                if (err != null) onError(new IOException(name + ": send failed, " + b.size() + " event(s) dropped (" + inert(err.getMessage() == null ? "error" : err.getMessage(), 200) + ")"));
            }
        }

        private void run() {
            try {
                long next = System.nanoTime() + flushMs * 1_000_000L;
                while (true) {
                    long req;
                    synchronized (this) {
                        while (!closed && q.size() < batch && flushReq == flushDone) {
                            long wait = (next - System.nanoTime()) / 1_000_000L;
                            if (wait <= 0) break;
                            try { wait(wait); } catch (InterruptedException e) { closed = true; }
                        }
                        req = flushReq;
                    }
                    drain();
                    next = System.nanoTime() + flushMs * 1_000_000L;
                    synchronized (this) {
                        flushDone = req;
                        notifyAll();
                        if (closed && q.isEmpty()) break;
                    }
                }
            } finally {
                try { if (after != null) after.run(); } catch (RuntimeException ignored) { /* closing */ }
                synchronized (this) { flushDone = Long.MAX_VALUE; notifyAll(); }
            }
        }

        void flush() {
            if (Thread.currentThread() == worker) return;
            synchronized (this) {
                long my = ++flushReq;
                notifyAll();
                while (flushDone < my && worker.isAlive()) {
                    try { wait(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
                }
            }
        }

        void close() {
            synchronized (this) { closed = true; notifyAll(); }
            if (Thread.currentThread() == worker) return;
            try { worker.join(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }

        synchronized Stats stats() { return new Stats(q.size(), sent, dropped, failed); }
    }

    /** an SSLContext that trusts exactly these PEM certificates (a private CA), for one exporter: never the JVM default */
    static SSLContext privateCa(String pem, String name) {
        try {
            Collection<? extends Certificate> certs = CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
            if (certs.isEmpty()) throw new IllegalArgumentException(name + ": ca holds no certificate");
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int i = 0;
            for (Certificate c : certs) ks.setCertificateEntry("ca" + i++, c);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException(name + ": ca is not a PEM certificate");
        }
    }

    static String[] tlsProtocols(SSLContext ctx) {
        List<String> ok = new ArrayList<>(Arrays.asList(ctx.getSupportedSSLParameters().getProtocols()));
        ok.retainAll(List.of("TLSv1.3", "TLSv1.2"));
        return ok.toArray(new String[0]);
    }

    // ---- OTLP ------------------------------------------------------------------------------------------------------

    /** Build an OpenTelemetry logs exporter (OTLP/HTTP, JSON). Off until built; a bad option throws IllegalArgumentException. */
    public static Exporter otlp(OtlpOptions o) {
        final String name = "otlp exporter";
        String hv = System.getProperty("jdk.internal.httpclient.disableHostnameVerification");
        if (hv != null && !hv.equalsIgnoreCase("false")) throw new IllegalArgumentException(name + ": jdk.internal.httpclient.disableHostnameVerification is set; certificate checks cannot be turned off");
        URI u;
        try { u = new URI(o.endpoint == null ? "" : o.endpoint); } catch (Exception e) { throw new IllegalArgumentException(name + ": endpoint must be an absolute URL"); }
        if (!u.isAbsolute() || u.getHost() == null || u.getRawAuthority() == null) throw new IllegalArgumentException(name + ": endpoint must be an absolute URL");
        if (u.getRawUserInfo() != null) throw new IllegalArgumentException(name + ": endpoint must not carry a user name or password (use headers)");
        String scheme = u.getScheme().toLowerCase(Locale.ROOT), host = u.getHost().toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !(scheme.equals("http") && LOOPBACK.contains(host))) throw new IllegalArgumentException(name + ": endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])");
        Map<String, String> headers = new LinkedHashMap<>();
        HttpRequest.Builder probe = HttpRequest.newBuilder(u);
        for (Map.Entry<String, String> e : o.headers.entrySet()) {
            String k = e.getKey(), v = e.getValue();
            boolean ok = k != null && HEADER_NAME.matcher(k).matches() && v != null && v.indexOf('\r') < 0 && v.indexOf('\n') < 0 && v.indexOf('\0') < 0;
            if (ok) try { probe.header(k, v); } catch (IllegalArgumentException x) { ok = false; } // a header the JDK client refuses (Host, Content-Length ...)
            if (!ok) throw new IllegalArgumentException(name + ": header " + (k != null && PRINTABLE_NAME.matcher(k).matches() ? k : "(bad name)") + " is not a valid header");
            if (!k.equalsIgnoreCase("content-type")) headers.put(k, v);
        }
        int timeoutMs = clamp(o.timeoutMs, 100, 60_000, 5000);
        Duration timeout = Duration.ofMillis(timeoutMs);
        HttpClient.Builder b = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout);
        if (scheme.equals("https")) {
            SSLContext ctx;
            try { ctx = o.ca != null ? privateCa(o.ca, name) : SSLContext.getDefault(); } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalArgumentException(name + ": no TLS"); }
            b.sslContext(ctx).sslParameters(new SSLParameters(null, tlsProtocols(ctx)));
        }
        HttpClient client = b.build();
        String service = inert(o.serviceName == null ? "xdefend" : o.serviceName, 128);
        final String svc = service.isEmpty() ? "xdefend" : service;
        final String where = u.getRawAuthority();
        Sender send = batch -> {
            StringBuilder recs = new StringBuilder();
            long now = System.currentTimeMillis();
            for (Record r : batch) {
                if (recs.length() > 0) recs.append(',');
                recs.append("{\"timeUnixNano\":\"").append((long) Math.floor(r.ts)).append("000000\",\"observedTimeUnixNano\":\"").append(now)
                        .append("000000\",\"severityNumber\":").append(SEV.get(r.sev)[0]).append(",\"severityText\":\"").append(SEV_TEXT.get(r.sev))
                        .append("\",\"body\":{\"stringValue\":");
                jsonString(recs, r.msg);
                recs.append("},\"attributes\":[");
                boolean first = true;
                for (Map.Entry<String, Object> f : r.fields.entrySet()) {
                    String a = otlpAttr("xdefend." + inert(f.getKey(), 64), f.getValue());
                    if (a == null) continue;
                    if (!first) recs.append(',');
                    recs.append(a);
                    first = false;
                }
                recs.append("]}");
            }
            String body = "{\"resourceLogs\":[{\"resource\":{\"attributes\":[" + otlpAttr("service.name", svc) + "]},\"scopeLogs\":[{\"scope\":{\"name\":\"xdefend\"},\"logRecords\":[" + recs + "]}]}]}";
            HttpRequest.Builder rb = HttpRequest.newBuilder(u).timeout(timeout).header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(utf8(body)));
            for (Map.Entry<String, String> h : headers.entrySet()) rb.header(h.getKey(), h.getValue());
            List<Bounded> subs = new java.util.concurrent.CopyOnWriteArrayList<>();
            CompletableFuture<HttpResponse<byte[]>> f = client.sendAsync(rb.build(), info -> { Bounded s = new Bounded(0); subs.add(s); return s; }); // the body is never read
            int status;
            try {
                status = f.get(timeoutMs, TimeUnit.MILLISECONDS).statusCode(); // one total deadline: connect, TLS, request, headers
            } catch (TimeoutException e) {
                for (Bounded s : subs) s.cancel();
                f.cancel(true);
                throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
            } catch (InterruptedException e) {
                f.cancel(true);
                Thread.currentThread().interrupt();
                throw new IOException("request to " + where + " failed");
            } catch (ExecutionException e) {
                if (e.getCause() instanceof java.net.http.HttpTimeoutException) throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
                throw new IOException("request to " + where + " failed");
            }
            if (status < 200 || status > 299) throw new IOException("HTTP " + status + " from " + where);
        };
        return new Exporter("otlp", new Queue(o, name, send, null));
    }

    static String otlpAttr(String k, Object v) {
        StringBuilder s = new StringBuilder("{\"key\":");
        jsonString(s, k);
        s.append(",\"value\":{");
        if (v instanceof Boolean) {
            s.append("\"boolValue\":").append(v);
        } else if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte) {
            s.append("\"intValue\":\"").append(((Number) v).longValue()).append('"');
        } else if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            if (!Double.isFinite(d)) s.append("\"doubleValue\":null");
            else if (d == Math.rint(d)) s.append("\"intValue\":\"").append(jsNumber(d)).append('"');
            else s.append("\"doubleValue\":").append(jsNumber(d));
        } else if (v instanceof String) {
            s.append("\"stringValue\":");
            jsonString(s, inert(v, 1024));
        } else {
            return null;
        }
        return s.append("}}").toString();
    }

    /** a JSON string as JSON.stringify writes it */
    static void jsonString(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    boolean lone = Character.isSurrogate(c) && !(Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1)))
                            && !(Character.isLowSurrogate(c) && i > 0 && Character.isHighSurrogate(s.charAt(i - 1)));
                    if (c < 0x20 || lone) b.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    // ---- syslog ----------------------------------------------------------------------------------------------------

    static String printUs(Object s, int max, String d) {
        String in = inert(s, max);
        StringBuilder b = new StringBuilder(in.length());
        for (int i = 0; i < in.length(); i++) { char c = in.charAt(i); if (c >= 0x21 && c <= 0x7e) b.append(c); }
        return b.length() == 0 ? d : b.toString();
    }

    /** an SD-NAME: per UTF-16 unit as JavaScript's replace sees it (an emoji is two units, so "__") */
    static String sdName(String k) {
        String in = inert(k, 32);
        StringBuilder b = new StringBuilder(in.length());
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            b.append(c < 0x21 || c > 0x7e || c == '=' || c == ' ' || c == ']' || c == '"' ? '_' : c);
        }
        return b.length() == 0 ? "_" : b.toString();
    }

    static String sdValue(String v) {
        String in = inert(v, 512);
        StringBuilder b = new StringBuilder(in.length() + 8);
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            if (c == '\\' || c == '"' || c == ']') b.append('\\');
            b.append(c);
        }
        return b.toString();
    }

    static String fieldString(Object v) {
        if (v instanceof String) return (String) v;
        if (v instanceof Boolean) return v.toString();
        if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte) return Long.toString(((Number) v).longValue());
        if (v instanceof Number) return jsNumber(((Number) v).doubleValue());
        return null;
    }

    /** One record as an RFC 5424 message (no framing): byte for byte (after UTF-8) the JavaScript formatSyslog. */
    public static String formatSyslog(Record r, SyslogFormat f) {
        SyslogFormat x = f == null ? new SyslogFormat() : f;
        int facility = x.facility == null ? 13 : x.facility;
        int[] s = SEV.getOrDefault(r.sev, SEV.get("low"));
        String msgId = "event";
        Object type = r.fields.get("type");
        String typeStr = fieldString(type);
        if (typeStr != null && !typeStr.isEmpty() && !"0".equals(typeStr) && !"false".equals(typeStr) && !"NaN".equals(typeStr)) msgId = printUs(typeStr, 32, "event");
        StringBuilder params = new StringBuilder();
        for (Map.Entry<String, Object> e : r.fields.entrySet()) {
            String v = fieldString(e.getValue());
            if (v == null) continue;
            if (params.length() > 0) params.append(' ');
            params.append(sdName(e.getKey())).append("=\"").append(sdValue(v)).append('"');
        }
        String sdId = x.sdId == null ? "xdefend@32473" : x.sdId;
        String sd = params.length() > 0 ? "[" + sdId + " " + params + "]" : "-";
        String time = ISO.format(Instant.ofEpochMilli((long) r.ts)); // truncated toward zero, as new Date(ts)
        return "<" + (facility * 8 + s[1]) + ">1 " + time + " " + printUs(x.hostname == null ? "-" : x.hostname, 255, "-") + " "
                + printUs(x.appName == null ? "xdefend" : x.appName, 48, "-") + " " + printUs(x.procId == null ? "-" : x.procId, 128, "-") + " "
                + msgId + " " + sd + " " + (char) 0xFEFF + inert(r.msg, 2048);
    }

    /** Build a syslog RFC 5424 exporter over TLS (RFC 5425 framing). Off until built; a bad option throws IllegalArgumentException. */
    public static Exporter syslog(SyslogOptions o) {
        final String name = "syslog exporter";
        if (o.host == null || !SYSLOG_HOST.matcher(o.host).matches()) throw new IllegalArgumentException(name + ": host must be a host name or address");
        final String host = o.host.replaceAll("^\\[|\\]$", "");
        if (o.plainTcp && !LOOPBACK.contains(o.host) && !LOOPBACK.contains(host)) throw new IllegalArgumentException(name + ": plain TCP only for localhost, 127.0.0.1 or ::1; use TLS");
        final int port = o.port == 0 ? (o.plainTcp ? 601 : 6514) : Math.max(1, Math.min(65535, o.port));
        int facility = o.facility == null ? 13 : Math.max(0, Math.min(23, o.facility));
        String hn = o.hostname;
        if (hn == null || hn.isEmpty()) {
            try { hn = InetAddress.getLocalHost().getHostName(); } catch (IOException | RuntimeException e) { hn = "-"; }
        }
        final SyslogFormat fmt = new SyslogFormat().facility(facility).appName(o.appName == null ? "xdefend" : o.appName).hostname(hn)
                .procId(Long.toString(ProcessHandle.current().pid()));
        final int timeoutMs = clamp(o.timeoutMs, 100, 60_000, 5000);
        final SSLSocketFactory tls;
        final String[] protocols;
        if (o.plainTcp) {
            tls = null;
            protocols = null;
        } else {
            SSLContext ctx;
            try { ctx = o.ca != null ? privateCa(o.ca, name) : SSLContext.getDefault(); } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalArgumentException(name + ": no TLS"); }
            tls = ctx.getSocketFactory();
            protocols = tlsProtocols(ctx);
        }
        final String sni = o.serverName != null && !o.serverName.isEmpty() ? o.serverName : host;
        final String where = o.host + ":" + port;
        final ScheduledExecutorService deadlines = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "xdefend-syslog-deadline");
            t.setDaemon(true);
            return t;
        });
        final Socket[] conn = {null, null}; // [0] the stream, [1] the TCP socket under it; only the sender thread touches them
        Sender send = batch -> {
            AtomicBoolean fired = new AtomicBoolean();
            boolean connected = conn[0] != null;
            Socket[] tcp = {conn[1]};
            // ONE deadline for connect + handshake + write: closing the TCP socket under the stream unblocks any of them
            ScheduledFuture<?> kill = deadlines.schedule(() -> { fired.set(true); closeQuietly(tcp[0]); }, timeoutMs, TimeUnit.MILLISECONDS);
            try {
                if (conn[0] == null) {
                    Socket plain = new Socket(Proxy.NO_PROXY); // never a SOCKS proxy from socksProxyHost
                    tcp[0] = plain;
                    conn[1] = plain;
                    if (fired.get()) throw new IOException("deadline");
                    plain.connect(new InetSocketAddress(host, port), timeoutMs);
                    connected = true;
                    Socket s = plain;
                    if (tls != null) {
                        SSLSocket ssl = (SSLSocket) tls.createSocket(plain, sni, port, true);
                        SSLParameters p = ssl.getSSLParameters();
                        p.setEndpointIdentificationAlgorithm("HTTPS"); // SSLSocket checks no host name unless asked
                        p.setProtocols(protocols);
                        if (!sni.matches("^[0-9.]+$") && sni.indexOf(':') < 0) p.setServerNames(List.of(new SNIHostName(sni)));
                        ssl.setSSLParameters(p);
                        ssl.setSoTimeout(timeoutMs);
                        ssl.startHandshake();
                        s = ssl;
                    }
                    conn[0] = s;
                }
                ByteArrayOutputStreamX data = new ByteArrayOutputStreamX();
                for (Record r : batch) {
                    byte[] m = utf8(formatSyslog(r, fmt));
                    data.write(utf8(m.length + " "));
                    data.write(m);
                }
                OutputStream out = conn[0].getOutputStream();
                out.write(data.buf(), 0, data.size());
                out.flush();
            } catch (IOException | RuntimeException e) {
                closeQuietly(conn[1]);
                closeQuietly(conn[0]);
                conn[0] = conn[1] = null;
                if (fired.get()) throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
                throw new IOException((connected ? "write to " : "connect to ") + where + " failed");
            } finally {
                kill.cancel(false);
            }
            if (fired.get()) { // the deadline closed it as the write finished
                closeQuietly(conn[0]);
                conn[0] = conn[1] = null;
                throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
            }
        };
        Runnable after = () -> {
            Socket s = conn[0], t = conn[1];
            conn[0] = conn[1] = null;
            if (s != null) {
                ScheduledFuture<?> kill = deadlines.schedule(() -> closeQuietly(t), timeoutMs, TimeUnit.MILLISECONDS); // a close_notify cannot hang
                closeQuietly(s);
                kill.cancel(false);
                closeQuietly(t);
            }
            deadlines.shutdownNow();
        };
        return new Exporter("syslog", new Queue(o, name, send, after));
    }

    private static void closeQuietly(Socket s) {
        if (s == null) return;
        try { s.close(); } catch (IOException ignored) { /* closing */ }
    }

    /** a ByteArrayOutputStream that hands out its buffer (no copy) */
    static final class ByteArrayOutputStreamX extends java.io.ByteArrayOutputStream {
        byte[] buf() { return buf; }
    }
}
