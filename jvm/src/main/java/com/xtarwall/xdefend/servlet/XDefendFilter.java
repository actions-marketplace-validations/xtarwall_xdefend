package com.xtarwall.xdefend.servlet;

import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.Response;
import com.xtarwall.xdefend.Tripwire;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.MultipartConfigElement;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PushbackInputStream;
import java.io.UnsupportedEncodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * XDefend as a Jakarta Servlet 6 {@link Filter}, for an app built on the Servlet API (tested through the Servlet API;
 * the Spring Boot registration below is a sketch). Register it first in the chain. It reads the raw request target, the
 * headers, the peer address and the body, answers 403 / 429 / 404 / 401 / 413 / 415 itself when the guard stops the
 * request, and otherwise hands your app the request with the body put back.
 *
 * <p>The app reads exactly what the guard inspected: getInputStream and getReader give the original bytes; the form
 * parameters of a urlencoded POST are parsed from the bytes the guard read whole; the parts of a multipart body (and its
 * fields as parameters) are the parts the guard's own scanner read, never a second parse. A body the guard could not
 * read whole and inspect (over maxRead / maxUpload, uninspectable, a Content-Encoding, two Content-Type values) gives
 * the query parameters only, and getParts throws IllegalStateException, as a container does past its limits.
 *
 * <p>The body charset is fixed when the request arrives: the container's getCharacterEncoding() (the Content-Type
 * charset, or what an earlier filter set), else {@link #defaultCharset}, else ISO-8859-1 as the Servlet spec says. The
 * guard reads the body in it as well; setCharacterEncoding later accepts only that charset or UTF-8.
 *
 * <p>With the response tripwire on ({@link com.xtarwall.xdefend.Options#responseTripwire}), the message of
 * {@code sendError(sc, msg)} is scanned like a body, but the error page the container renders is not part of the
 * response this filter wraps: register the filter for {@code DispatcherType.ERROR} as well as REQUEST (and ASYNC) so a
 * custom error page is scanned too. When it is not (the @WebFilter and FilterRegistrationBean default is REQUEST only),
 * onError is warned once, the first time a request that ended in sendError or an exception is followed on its thread by
 * the next request with no ERROR dispatch in between. Also never silent: a response carrying X-Accel-Redirect /
 * X-Sendfile / X-LiteSpeed-Location / X-Lighttpd-Send-File (not_scannable reason "offload"; a body the app wrote is
 * still scanned) and an upgraded connection (HttpServletRequest.upgrade or a 101 status; reason "upgrade").
 *
 * <pre>{@code
 * @Bean FilterRegistrationBean<XDefendFilter> xdefend() {
 *   var f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK)))
 *       .defaultCharset("UTF-8")   // what Spring Boot's CharacterEncodingFilter sets
 *       .multipartConfig(new MultipartConfigElement("", 1L << 20, 10L << 20, 0)); // spring.servlet.multipart.*
 *   var r = new FilterRegistrationBean<>(f);
 *   r.setOrder(Ordered.HIGHEST_PRECEDENCE);
 *   return r;
 * }
 * }</pre>
 */
public class XDefendFilter implements Filter {
    private static final System.Logger LOG = System.getLogger("com.xtarwall.xdefend");

    private final XDefend guard;
    private MultipartConfigElement multipart = new MultipartConfigElement("");
    private String defaultCharset;

    public XDefendFilter(XDefend guard) { this.guard = guard; }

    /** an observe-mode guard with every default */
    public XDefendFilter() { this(XDefend.create(new Options())); }

    public XDefend guard() { return guard; }

    /**
     * The app servlet's multipart config (a filter cannot read it through the Servlet API): getParts honours its
     * location, maxFileSize and maxRequestSize as the container would. null = the app has no multipart config, so
     * getParts throws IllegalStateException. Default: no size limits beyond the guard's maxUpload, the container's
     * temporary directory.
     */
    public XDefendFilter multipartConfig(MultipartConfigElement c) {
        multipart = c;
        return this;
    }

    /** the charset for a body whose Content-Type names none (default: ISO-8859-1, the Servlet spec's) */
    public XDefendFilter defaultCharset(String charset) {
        defaultCharset = charset;
        return this;
    }

    /** the raw target as the container read it: getRequestURI is never decoded; the query string as sent */
    static String target(HttpServletRequest r) {
        String uri = r.getRequestURI();
        if (uri == null || uri.isEmpty()) uri = "/";
        String q = r.getQueryString();
        return q == null ? uri : uri + "?" + q;
    }

    /** the charset the app's parameters and reader decode this body with */
    static String effectiveCharset(HttpServletRequest r, String dflt) {
        String e = r.getCharacterEncoding();
        if (e != null && !e.trim().isEmpty()) return e.trim();
        return dflt != null && !dflt.trim().isEmpty() ? dflt.trim() : "ISO-8859-1";
    }

    /** the request as the guard reads it: method, raw target, every header value, peer, body stream */
    public static XDefend.Request toRequest(HttpServletRequest r) throws IOException {
        return toRequest(r, effectiveCharset(r, null));
    }

    /** the request as the guard reads it, with the body charset the app will decode with */
    public static XDefend.Request toRequest(HttpServletRequest r, String charset) throws IOException {
        return toRequest(r, charset, null);
    }

    /** the same; consumed is told when getInputStream() throws (an earlier filter took the body with getReader()) */
    static XDefend.Request toRequest(HttpServletRequest r, String charset, java.util.function.Consumer<IllegalStateException> consumed) throws IOException {
        XDefend.Request q = new XDefend.Request(r.getMethod(), target(r)).peer(r.getRemoteAddr()).nativeRequest(r);
        for (Enumeration<String> names = r.getHeaderNames(); names != null && names.hasMoreElements(); ) {
            String n = names.nextElement();
            q.header(n, Collections.list(r.getHeaders(n)));
        }
        q.bodyCharset(charset);
        for (String v : pathViews(r.getRequestURI())) q.pathView(v);
        if (hasBody(r)) {
            InputStream in;
            try {
                in = r.getInputStream();
            } catch (IllegalStateException e) {
                // an earlier filter called getReader(): the body is gone for the guard; never let it through as if read
                // (a declared length is unread for a slammed body rule; no length, under failClosedUnknownLength, with no
                // Content-Type / Transfer-Encoding test: W11D-6)
                if (consumed != null) consumed.accept(e);
                return q.body(null, r.getContentLengthLong()).bodyConsumed();
            }
            q.body(in, r.getContentLengthLong());
        } else q.body(null, 0);
        return q;
    }

    static boolean hasBody(HttpServletRequest r) {
        long n = r.getContentLengthLong();
        if (n > 0) return true;
        if (n == 0) return false;
        return r.getHeader("Transfer-Encoding") != null || !String.valueOf(r.getProtocol()).startsWith("HTTP/1");
    }

    /**
     * The paths a servlet container routes this URI on (getServletPath()+getPathInfo()): each segment's ;params
     * stripped, then percent-decoded (UTF-8), then (second view) repeated '/' merged and dot segments resolved, in that
     * order as Tomcat's CoyoteAdapter.normalize does (XD045: "/wp-backup//.." is "/", never "/wp-backup/"). Empty when
     * equal to the raw path.
     * %2F and %5C stay encoded (XD042B, conformance/README.md "Decoy path canonical form": they never become structure;
     * Tomcat refuses them by default), so "/admin%2Fbackup.zip" is never the view "/admin/backup.zip", as in every port.
     */
    static List<String> pathViews(String uri) {
        List<String> out = new ArrayList<>();
        if (uri == null || uri.isEmpty() || uri.indexOf(';') < 0 && uri.indexOf('%') < 0 && uri.indexOf("/.") < 0) return out;
        String[] segs = uri.split("/", -1);
        for (int i = 0; i < segs.length; i++) {
            int s = segs[i].indexOf(';');
            if (s >= 0) segs[i] = segs[i].substring(0, s);
        }
        String decoded = pctDecode(String.join("/", segs));
        String resolved = removeDots(decoded.replaceAll("/{2,}", "/"));
        if (!decoded.equals(uri)) out.add(decoded);
        if (!resolved.equals(uri) && !resolved.equals(decoded)) out.add(resolved);
        return out;
    }

    static String pctDecode(String s) {
        if (s.indexOf('%') < 0) return s;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] in = s.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < in.length; i++) {
            if (in[i] == '%' && i + 2 < in.length && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0 && (hex(in[i + 1]) << 4 | hex(in[i + 2])) != '/'
                    && (hex(in[i + 1]) << 4 | hex(in[i + 2])) != '\\') {
                o.write(hex(in[i + 1]) << 4 | hex(in[i + 2]));
                i += 2;
            } else o.write(in[i]);
        }
        return new String(o.toByteArray(), StandardCharsets.UTF_8);
    }

    /** RFC 3986 remove_dot_segments for an absolute path */
    static String removeDots(String p) {
        String[] segs = p.split("/", -1);
        List<String> o = new ArrayList<>();
        o.add("");
        for (int i = 1; i < segs.length; i++) {
            String s = segs[i];
            boolean last = i == segs.length - 1;
            if (s.equals(".") || s.equals("..")) {
                if (s.equals("..") && o.size() > 1) o.remove(o.size() - 1);
                if (last) o.add("");
            } else o.add(s);
        }
        String r = String.join("/", o);
        return r.isEmpty() ? "/" : r;
    }

    static int hex(int c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
        if (!(req instanceof HttpServletRequest) || !(res instanceof HttpServletResponse)) {
            chain.doFilter(req, res);
            return;
        }
        HttpServletRequest r = (HttpServletRequest) req;
        HttpServletResponse w = (HttpServletResponse) res;
        errorDispatchCheck(r);
        String charset = effectiveCharset(r, defaultCharset);
        XDefend.Inspection ins;
        try {
            ins = guard.inspect(toRequest(r, charset, this::bodyConsumedUpstream));
        } catch (RuntimeException e) {
            // fail open: inspect catches its own errors, so only an adapter bug lands here; never silently
            guard.onError(e);
            LOG.log(System.Logger.Level.WARNING, "xdefend: the request was let through uninspected after an adapter error", e);
            chain.doFilter(req, res);
            return;
        }
        Response resp = guard.answer(ins);
        if (resp != null) {
            ins.close();
            // TARPIT (contain on): a decoy route's 404 / an already-blocked source's 403 goes out after one bounded wait.
            // A sync servlet wait holds a container thread: at most 1 at once unless the tarpit's maxConcurrent is set,
            // at most one per source; an interrupt ends it.
            if (ins.tarpit()) guard.tarpit(ins.source());
            w.setStatus(resp.status());
            w.setContentType(Response.contentType());
            for (Map.Entry<String, String> h : resp.headers().entrySet()) w.setHeader(h.getKey(), h.getValue());
            w.getOutputStream().write(resp.text().getBytes(StandardCharsets.UTF_8));
            return;
        }
        boolean deferred = false;
        try {
            HttpServletRequest inner = ins.body() == null ? r : new Replay(r, ins, charset, multipart);
            Tripwire tw = guard.tripwire();
            if (tw == null) chain.doFilter(inner, res);
            else tripwire(tw, r, inner, w, ins, chain);
            deferred = closeWhenAsyncDone(r, ins);
        } finally {
            if (!deferred) ins.close(); // a spooled multipart copy never outlives the request
        }
    }

    /**
     * The response tripwire (opt-in, Options.responseTripwire; see {@link Tripwire}): the app writes into a
     * {@link TripResponse}; in block mode it also sees the request without Range / If-Range / Accept-Charset (and no
     * charset parameter in Accept) and with Accept-Encoding: identity, so the body it answers with is whole and
     * scannable. In both modes startAsync() hands the async context the wrapped response. Register any compressing filter
     * BEFORE (outside) this one, so it compresses after the scan.
     */
    void tripwire(Tripwire tw, HttpServletRequest r, HttpServletRequest inner, HttpServletResponse w,
            XDefend.Inspection ins, FilterChain chain) throws IOException, ServletException {
        boolean block = guard.mode() == Mode.BLOCK;
        TripResponse t;
        HttpServletRequest seen;
        try {
            t = new TripResponse(w, guard, tw, ins.info(), block);
            seen = new TripResponse.TripRequest(inner, t, block); // both modes: startAsync() keeps the wrapper
        } catch (RuntimeException e) {
            guard.onError(e); // fail open: the app answers without the tripwire
            chain.doFilter(inner, w);
            return;
        }
        boolean ok = false;
        try {
            chain.doFilter(seen, t);
            ok = true;
        } finally {
            if (!ok) t.abort();
            if ((!ok || t.errorSent()) && !sawErrorDispatch && !errorWarned.get()) errorPending.set(Boolean.TRUE);
        }
        if (asyncStarted(r)) t.async(r);
        else t.finish();
    }

    // W11D-6: an earlier filter called getReader(), so getInputStream() threw and the guard never saw the body. Told to
    // onError and logged ONCE per filter (a misordered filter chain does it on every request; one warning is enough).
    private final java.util.concurrent.atomic.AtomicBoolean consumedWarned = new java.util.concurrent.atomic.AtomicBoolean();

    void bodyConsumedUpstream(IllegalStateException e) {
        if (!consumedWarned.compareAndSet(false, true)) return;
        String msg = "xdefend: getInputStream() threw (an earlier filter read the body with getReader()), so the guard did not "
                + "inspect it; register XDefendFilter before any filter that reads the body. Such a body is unread for a "
                + "slammed body rule (a declared length always; no length, under failClosedUnknownLength)";
        guard.onError(new IllegalStateException(msg, e));
        LOG.log(System.Logger.Level.WARNING, msg, e);
    }

    // ERROR-dispatch check (tripwire only): a container error page (sendError, or an exception the app threw) runs on an
    // ERROR dispatch, which this filter sees only when it is registered for DispatcherType.ERROR (the @WebFilter and
    // Spring FilterRegistrationBean default is REQUEST only). The error dispatch follows on the SAME thread right after
    // the request's filter chain unwinds; so when the next REQUEST dispatch on that thread comes first and no ERROR
    // dispatch was ever seen, the error page went out unscanned: onError is warned once.
    private volatile boolean sawErrorDispatch;
    private final java.util.concurrent.atomic.AtomicBoolean errorWarned = new java.util.concurrent.atomic.AtomicBoolean();
    private final ThreadLocal<Boolean> errorPending = new ThreadLocal<>();

    void errorDispatchCheck(HttpServletRequest r) {
        if (sawErrorDispatch || errorWarned.get() || guard.tripwire() == null) return;
        DispatcherType type;
        try {
            type = r.getDispatcherType();
        } catch (RuntimeException e) {
            type = DispatcherType.REQUEST;
        }
        if (type == DispatcherType.ERROR) {
            sawErrorDispatch = true;
            errorPending.remove();
        } else if (type == DispatcherType.REQUEST && errorPending.get() != null) {
            errorPending.remove();
            if (!sawErrorDispatch && errorWarned.compareAndSet(false, true)) {
                guard.onError(new IllegalStateException("response tripwire: a container error page (sendError, or an exception the app threw) was sent "
                        + "without passing this filter, so it was not scanned: register XDefendFilter for DispatcherType.ERROR as well as REQUEST "
                        + "(and ASYNC), e.g. @WebFilter(dispatcherTypes = {REQUEST, ERROR, ASYNC}) or FilterRegistrationBean.setDispatcherTypes(...)"));
            }
        }
    }

    static boolean asyncStarted(HttpServletRequest r) {
        try {
            return r.isAsyncStarted();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** under startAsync the app reads the body later: close the spooled copy when the async cycle ends */
    static boolean closeWhenAsyncDone(HttpServletRequest r, XDefend.Inspection ins) {
        try {
            if (!r.isAsyncStarted()) return false;
            r.getAsyncContext().addListener(new Closer(ins));
            return true;
        } catch (RuntimeException e) {
            return false; // already completed, or no async support: close now
        }
    }

    static final class Closer implements AsyncListener {
        final XDefend.Inspection ins;

        Closer(XDefend.Inspection ins) { this.ins = ins; }

        @Override public void onComplete(AsyncEvent e) { ins.close(); }

        @Override public void onError(AsyncEvent e) { ins.close(); }

        @Override public void onTimeout(AsyncEvent e) {} // onComplete follows

        @Override public void onStartAsync(AsyncEvent e) {
            if (e.getAsyncContext() != null) e.getAsyncContext().addListener(this);
        }
    }

    /** the request with its body put back: stream and reader as sent; parameters and parts as the guard read them */
    static final class Replay extends HttpServletRequestWrapper {
        private final XDefend.Inspection ins;
        private final MultipartConfigElement mpc;
        private final boolean oneType;
        private final Charset frozen;
        private String label;
        private Charset cs;
        private boolean used; // parameters, parts or the reader were read: the charset no longer changes
        private Stream stream;
        private Map<String, String[]> params;
        private List<Part> parts;

        Replay(HttpServletRequest r, XDefend.Inspection ins, String charset, MultipartConfigElement mpc) {
            super(r);
            this.ins = ins;
            this.mpc = mpc;
            int n = 0;
            for (Enumeration<String> e = r.getHeaders("Content-Type"); e != null && e.hasMoreElements(); e.nextElement()) n++;
            oneType = n <= 1;
            label = charset;
            cs = lookup(charset);
            frozen = cs;
        }

        static Charset lookup(String l) {
            try {
                return l == null ? null : Charset.forName(l.trim());
            } catch (RuntimeException e) {
                return null;
            }
        }

        @Override public String getCharacterEncoding() { return label; }

        /** only the charset the guard also read the body in (the frozen one, or UTF-8); too late = ignored */
        @Override
        public void setCharacterEncoding(String env) throws UnsupportedEncodingException {
            if (used) return;
            Charset c = lookup(env);
            if (c == null) throw new UnsupportedEncodingException(env);
            if (!c.equals(StandardCharsets.UTF_8) && !c.equals(frozen)) {
                throw new UnsupportedEncodingException("xdefend inspected this body as " + label + " and UTF-8, not " + env);
            }
            label = env;
            cs = c;
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            if (stream == null) stream = new Stream(ins.body());
            return stream;
        }

        @Override
        public BufferedReader getReader() throws IOException {
            if (cs == null) throw new UnsupportedEncodingException(String.valueOf(label));
            used = true;
            return new BufferedReader(new InputStreamReader(getInputStream(), cs));
        }

        /** the replayed stream; a read listener is called on a container thread, as async I/O is */
        final class Stream extends ServletInputStream {
            final PushbackInputStream in;
            boolean done;
            ReadListener listener;

            Stream(InputStream src) { in = new PushbackInputStream(src, 1); }

            @Override public int read() throws IOException {
                int c = in.read();
                if (c < 0) done = true;
                return c;
            }

            @Override public int read(byte[] b, int off, int len) throws IOException {
                if (len == 0) return 0;
                int k = in.read(b, off, len);
                if (k < 0) done = true;
                return k;
            }

            @Override public boolean isFinished() {
                if (done) return true;
                try {
                    int c = in.read();
                    if (c < 0) {
                        done = true;
                        return true;
                    }
                    in.unread(c);
                } catch (IOException e) {
                    return false;
                }
                return false;
            }

            @Override public boolean isReady() { return true; }

            @Override public void setReadListener(ReadListener l) {
                if (l == null) throw new NullPointerException("listener");
                if (listener != null) throw new IllegalStateException("a read listener is already set");
                if (!Replay.this.isAsyncStarted()) throw new IllegalStateException("setReadListener needs async mode");
                listener = l;
                Replay.this.getAsyncContext().start(() -> {
                    try {
                        l.onDataAvailable();
                        if (isFinished()) l.onAllDataRead();
                    } catch (Throwable t) {
                        l.onError(t);
                    }
                });
            }
        }

        private static void addQuery(Map<String, List<String>> out, String q, Charset cs) {
            if (q == null || q.isEmpty()) return;
            for (String piece : q.split("&")) {
                if (piece.isEmpty()) continue;
                int i = piece.indexOf('=');
                String k = i >= 0 ? piece.substring(0, i) : piece, v = i >= 0 ? piece.substring(i + 1) : "";
                out.computeIfAbsent(formDecode(k, cs), x -> new ArrayList<>()).add(formDecode(v, cs));
            }
        }

        /** application/x-www-form-urlencoded decoding: '+' a space, %XX a byte (a bad escape stays literal) */
        static String formDecode(String s, Charset cs) {
            if (s.indexOf('%') < 0 && s.indexOf('+') < 0) return s;
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            boolean wide = false;
            for (int i = 0; i < s.length() && !wide; i++) wide = s.charAt(i) > 0xFF;
            byte[] in = s.getBytes(wide ? cs : StandardCharsets.ISO_8859_1);
            for (int i = 0; i < in.length; i++) {
                if (in[i] == '+') o.write(' ');
                else if (in[i] == '%' && i + 2 < in.length && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0) {
                    o.write(hex(in[i + 1]) << 4 | hex(in[i + 2]));
                    i += 2;
                } else o.write(in[i]);
            }
            return new String(o.toByteArray(), cs);
        }

        private Map<String, String[]> params() {
            if (params != null) return params;
            used = true;
            Map<String, List<String>> m = new LinkedHashMap<>();
            addQuery(m, getQueryString(), StandardCharsets.UTF_8);
            if (oneType && cs != null) {
                try {
                    byte[] form = "POST".equalsIgnoreCase(getMethod()) ? ins.formBody() : null;
                    if (form != null) {
                        // the guard's form view decodes %XX in UTF-8: a charset that reads ASCII bytes differently
                        // (UTF-16, UTF-32, EBCDIC) would hand the app text the guard never saw
                        if (asciiCompatible(cs)) addQuery(m, new String(form, StandardCharsets.ISO_8859_1), cs);
                    } else if ("multipart".equals(ins.bodyKind()) && mpc != null && ins.parts() != null) {
                        for (Part p : getParts()) {
                            if (p.getSubmittedFileName() == null) m.computeIfAbsent(p.getName(), x -> new ArrayList<>()).add(((SlicePart) p).text(cs));
                        }
                    }
                } catch (IOException | ServletException | RuntimeException e) {
                    // the query parameters only, as a container gives them past its limits
                }
            }
            Map<String, String[]> out = new LinkedHashMap<>();
            for (Map.Entry<String, List<String>> e : m.entrySet()) out.put(e.getKey(), e.getValue().toArray(new String[0]));
            params = Collections.unmodifiableMap(out);
            return params;
        }

        /** bytes 0x00-0x7F decode to U+0000-U+007F, one for one */
        static boolean asciiCompatible(Charset c) {
            byte[] b = new byte[128];
            for (int i = 0; i < 128; i++) b[i] = (byte) i;
            String t = new String(b, c);
            if (t.length() != 128) return false;
            for (int i = 0; i < 128; i++) if (t.charAt(i) != i) return false;
            return true;
        }

        @Override public String getParameter(String name) {
            String[] v = params().get(name);
            return v == null || v.length == 0 ? null : v[0];
        }

        @Override public Map<String, String[]> getParameterMap() { return params(); }

        @Override public Enumeration<String> getParameterNames() { return Collections.enumeration(params().keySet()); }

        @Override public String[] getParameterValues(String name) {
            String[] v = params().get(name);
            return v == null ? null : v.clone();
        }

        @Override
        public Collection<Part> getParts() throws IOException, ServletException {
            if (parts != null) return parts;
            if (!"multipart".equals(ins.bodyKind())) throw new ServletException("not a multipart request");
            if (mpc == null) throw new IllegalStateException("no multipart config for this request");
            if (!oneType) throw new IllegalStateException("xdefend: more than one Content-Type: the parts are not handed on");
            List<XDefend.BodyPart> scanned = ins.parts();
            if (scanned == null) {
                throw new IllegalStateException("xdefend: this multipart body was not read whole and inspected (too large or uninspectable), so its parts are not handed on");
            }
            if (mpc.getMaxRequestSize() > 0 && ins.spooledSize() > mpc.getMaxRequestSize()) {
                throw new IllegalStateException("the request is larger than the multipart config's maxRequestSize");
            }
            List<Part> out = new ArrayList<>();
            for (XDefend.BodyPart p : scanned) {
                if (mpc.getMaxFileSize() > 0 && p.size() > mpc.getMaxFileSize()) {
                    throw new IllegalStateException("a part is larger than the multipart config's maxFileSize");
                }
                out.add(new SlicePart(p));
            }
            used = true;
            parts = Collections.unmodifiableList(out);
            return parts;
        }

        @Override
        public Part getPart(String name) throws IOException, ServletException {
            for (Part p : getParts()) if (Objects.equals(p.getName(), name)) return p;
            return null;
        }

        /** the container's temporary directory, else java.io.tmpdir */
        Path tempDir() {
            try {
                ServletContext c = getServletContext();
                Object t = c == null ? null : c.getAttribute(ServletContext.TEMPDIR);
                if (t instanceof File) return ((File) t).toPath();
            } catch (RuntimeException e) {
                // no context: the JVM's temporary directory
            }
            return Paths.get(System.getProperty("java.io.tmpdir"));
        }

        Path location() {
            String l = mpc == null ? "" : mpc.getLocation();
            if (l == null || l.isEmpty()) return tempDir();
            Path p = Paths.get(l);
            return p.isAbsolute() ? p : tempDir().resolve(p);
        }

        /** one part the guard's scanner read, served from the spooled copy */
        final class SlicePart implements Part {
            final XDefend.BodyPart p;

            SlicePart(XDefend.BodyPart p) { this.p = p; }

            String text(Charset c) throws IOException {
                try (InputStream in = getInputStream()) {
                    return new String(in.readAllBytes(), c);
                }
            }

            @Override public InputStream getInputStream() throws IOException { return ins.open(p); }

            @Override public String getContentType() { return p.contentType().isEmpty() ? null : p.contentType(); }

            @Override public String getName() { return p.name(); }

            @Override public String getSubmittedFileName() { return p.fileName(); }

            @Override public long getSize() { return p.size(); }

            /** writes the part under the multipart config's location; an absolute name or a ".." segment is refused */
            @Override public void write(String fileName) throws IOException {
                if (fileName == null || fileName.isEmpty()) throw new IOException("xdefend: Part.write needs a file name");
                Path rel = Paths.get(fileName);
                if (rel.isAbsolute() || rel.getRoot() != null) throw new IOException("xdefend: Part.write takes a name inside the multipart location, not " + fileName);
                for (Path seg : rel) if (seg.toString().equals("..")) throw new IOException("xdefend: Part.write refuses '..' in " + fileName);
                Path base = location().toAbsolutePath().normalize();
                Path target = base.resolve(rel).normalize();
                if (!target.startsWith(base) || target.equals(base)) throw new IOException("xdefend: Part.write target is outside the multipart location");
                try (InputStream in = getInputStream()) {
                    Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
                }
            }

            @Override public void delete() {} // the spooled copy is deleted when the request ends

            @Override public String getHeader(String n) { return n == null ? null : p.headers().get(n.toLowerCase(Locale.ROOT)); }

            @Override public Collection<String> getHeaders(String n) {
                String v = getHeader(n);
                return v == null ? Collections.emptyList() : Collections.singletonList(v);
            }

            @Override public Collection<String> getHeaderNames() { return new ArrayList<>(p.headers().keySet()); }
        }
    }

    /** a convenience for tests and simple setups: the mode in force */
    public Mode mode() { return guard.mode(); }
}
