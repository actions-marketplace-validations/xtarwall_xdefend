package com.xtarwall.xdefend.servlet;

import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.Response;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * XDefend as a Jakarta Servlet 6 {@link Filter}, for an app built on the Servlet API (tested through the Servlet API;
 * the Spring Boot registration below is a sketch). Register it first in the chain. It reads the raw request target, the headers, the peer address and the
 * body (every view an app may read), answers 403 / 429 / 404 / 401 / 413 / 415 itself when the guard stops the
 * request, and otherwise hands your app the request with the body put back: getInputStream, getReader, the form
 * parameters of a urlencoded POST and the parts of a multipart body all read the original bytes.
 *
 * <pre>{@code
 * @Bean FilterRegistrationBean<XDefendFilter> xdefend() {
 *   var r = new FilterRegistrationBean<>(new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK))));
 *   r.setOrder(Ordered.HIGHEST_PRECEDENCE);
 *   return r;
 * }
 * }</pre>
 */
public class XDefendFilter implements Filter {
    private final XDefend guard;

    public XDefendFilter(XDefend guard) { this.guard = guard; }

    /** an observe-mode guard with every default */
    public XDefendFilter() { this(XDefend.create(new Options())); }

    public XDefend guard() { return guard; }

    /** the raw target as the container read it: getRequestURI is never decoded; the query string as sent */
    static String target(HttpServletRequest r) {
        String uri = r.getRequestURI();
        if (uri == null || uri.isEmpty()) uri = "/";
        String q = r.getQueryString();
        return q == null ? uri : uri + "?" + q;
    }

    /** the request as the guard reads it: method, raw target, every header value, peer, body stream */
    public static XDefend.Request toRequest(HttpServletRequest r) throws IOException {
        XDefend.Request q = new XDefend.Request(r.getMethod(), target(r)).peer(r.getRemoteAddr()).nativeRequest(r);
        for (Enumeration<String> names = r.getHeaderNames(); names != null && names.hasMoreElements(); ) {
            String n = names.nextElement();
            q.header(n, Collections.list(r.getHeaders(n)));
        }
        if (hasBody(r)) q.body(r.getInputStream(), r.getContentLengthLong());
        else q.body(null, 0);
        return q;
    }

    static boolean hasBody(HttpServletRequest r) {
        long n = r.getContentLengthLong();
        if (n > 0) return true;
        if (n == 0) return false;
        return r.getHeader("Transfer-Encoding") != null || !String.valueOf(r.getProtocol()).startsWith("HTTP/1");
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
        if (!(req instanceof HttpServletRequest) || !(res instanceof HttpServletResponse)) {
            chain.doFilter(req, res);
            return;
        }
        HttpServletRequest r = (HttpServletRequest) req;
        HttpServletResponse w = (HttpServletResponse) res;
        XDefend.Inspection ins;
        try {
            ins = guard.inspect(toRequest(r));
        } catch (RuntimeException e) {
            chain.doFilter(req, res); // fail open (nothing was read)
            return;
        }
        Response resp = guard.answer(ins);
        if (resp != null) {
            ins.close();
            w.setStatus(resp.status());
            w.setContentType(Response.contentType());
            for (Map.Entry<String, String> h : resp.headers().entrySet()) w.setHeader(h.getKey(), h.getValue());
            w.getOutputStream().write(resp.text().getBytes(StandardCharsets.UTF_8));
            return;
        }
        try {
            chain.doFilter(ins.body() == null ? r : new Replay(r, ins), res);
        } finally {
            ins.close(); // a spooled multipart copy never outlives the request
        }
    }

    /** the request with its body put back: stream, reader, form parameters and multipart parts */
    static final class Replay extends HttpServletRequestWrapper {
        private final XDefend.Inspection ins;
        private byte[] cached; // the whole body, once parameters or parts needed it
        private boolean streamOut;
        private Map<String, String[]> params;
        private List<Part> parts;

        Replay(HttpServletRequest r, XDefend.Inspection ins) {
            super(r);
            this.ins = ins;
        }

        private InputStream source() throws IOException {
            if (cached != null) return new ByteArrayInputStream(cached);
            streamOut = true;
            return ins.body();
        }

        private byte[] whole() throws IOException {
            if (cached == null && !streamOut) cached = ins.body().readAllBytes();
            return cached;
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            final InputStream in = source();
            return new ServletInputStream() {
                boolean done;

                @Override public int read() throws IOException {
                    int c = in.read();
                    if (c < 0) done = true;
                    return c;
                }

                @Override public int read(byte[] b, int off, int len) throws IOException {
                    int k = in.read(b, off, len);
                    if (k < 0) done = true;
                    return k;
                }

                @Override public boolean isFinished() { return done; }

                @Override public boolean isReady() { return true; }

                @Override public void setReadListener(ReadListener l) {
                    try {
                        l.onDataAvailable();
                        l.onAllDataRead();
                    } catch (IOException e) {
                        l.onError(e);
                    }
                }
            };
        }

        private Charset charset() {
            String e = getCharacterEncoding();
            try {
                return e == null ? StandardCharsets.ISO_8859_1 : Charset.forName(e);
            } catch (RuntimeException x) {
                return StandardCharsets.ISO_8859_1;
            }
        }

        @Override
        public BufferedReader getReader() throws IOException {
            return new BufferedReader(new InputStreamReader(getInputStream(), charset()));
        }

        private String type() { return String.valueOf(getContentType()).toLowerCase(Locale.ROOT); }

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

        static int hex(int c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        private Map<String, String[]> params() {
            if (params != null) return params;
            Map<String, List<String>> m = new LinkedHashMap<>();
            addQuery(m, getQueryString(), StandardCharsets.UTF_8);
            try {
                if ("POST".equalsIgnoreCase(getMethod()) && type().startsWith("application/x-www-form-urlencoded")) {
                    byte[] b = whole();
                    if (b != null && b.length > 0) addQuery(m, new String(b, StandardCharsets.ISO_8859_1), charset());
                } else if (type().startsWith("multipart/form-data")) {
                    for (Part p : getParts()) {
                        if (p.getSubmittedFileName() == null) {
                            m.computeIfAbsent(p.getName(), x -> new ArrayList<>()).add(new String(((Parts.SimplePart) p).data, charset()));
                        }
                    }
                }
            } catch (IOException | ServletException | RuntimeException e) {
                // the query parameters only, as a container gives them when the body was already read
            }
            Map<String, String[]> out = new LinkedHashMap<>();
            for (Map.Entry<String, List<String>> e : m.entrySet()) out.put(e.getKey(), e.getValue().toArray(new String[0]));
            params = Collections.unmodifiableMap(out);
            return params;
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
            if (!type().startsWith("multipart/")) throw new ServletException("not a multipart request");
            byte[] b = whole();
            if (b == null) throw new IllegalStateException("the body was already read as a stream");
            parts = Parts.parse(b, getContentType());
            return parts;
        }

        @Override
        public Part getPart(String name) throws IOException, ServletException {
            for (Part p : getParts()) if (p.getName().equals(name)) return p;
            return null;
        }
    }

    /** the parts of a multipart body the guard already scanned strictly (so a plain CRLF--boundary split reads it). */
    static final class Parts {
        static List<Part> parse(byte[] body, String contentType) throws ServletException {
            String b = null;
            for (String p : contentType.split(";")) {
                String t = p.trim();
                if (t.toLowerCase(Locale.ROOT).startsWith("boundary=")) {
                    b = t.substring(9).trim();
                    if (b.length() >= 2 && b.startsWith("\"") && b.endsWith("\"")) b = b.substring(1, b.length() - 1);
                }
            }
            if (b == null) throw new ServletException("no multipart boundary");
            byte[] d = ("\r\n--" + b).getBytes(StandardCharsets.ISO_8859_1);
            List<Part> out = new ArrayList<>();
            byte[] buf = new byte[body.length + 2];
            buf[0] = '\r';
            buf[1] = '\n';
            System.arraycopy(body, 0, buf, 2, body.length);
            int pos = indexOf(buf, d, 0);
            while (pos >= 0) {
                int after = pos + d.length;
                if (after + 2 > buf.length || (buf[after] == '-' && buf[after + 1] == '-')) break;
                int hs = after + 2, he = indexOf(buf, new byte[] {'\r', '\n', '\r', '\n'}, hs);
                if (he < 0) break;
                int next = indexOf(buf, d, he + 4);
                if (next < 0) break;
                SimplePart part = new SimplePart();
                for (String line : new String(buf, hs, he - hs, StandardCharsets.UTF_8).split("\r\n")) {
                    int c = line.indexOf(':');
                    if (c > 0) part.headers.computeIfAbsent(line.substring(0, c).trim().toLowerCase(Locale.ROOT), x -> new ArrayList<>()).add(line.substring(c + 1).trim());
                }
                String cd = part.getHeader("content-disposition");
                part.name = param(cd, "name");
                part.fileName = param(cd, "filename");
                part.data = java.util.Arrays.copyOfRange(buf, he + 4, next);
                out.add(part);
                pos = next;
            }
            return out;
        }

        static String param(String cd, String key) {
            if (cd == null) return null;
            for (String p : cd.split(";")) {
                String t = p.trim();
                int e = t.indexOf('=');
                if (e > 0 && t.substring(0, e).trim().equalsIgnoreCase(key)) {
                    String v = t.substring(e + 1).trim();
                    if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) v = v.substring(1, v.length() - 1);
                    return v;
                }
            }
            return null;
        }

        static int indexOf(byte[] h, byte[] n, int from) {
            outer:
            for (int i = from; i + n.length <= h.length; i++) {
                for (int j = 0; j < n.length; j++) if (h[i + j] != n[j]) continue outer;
                return i;
            }
            return -1;
        }

        static final class SimplePart implements Part {
            String name, fileName;
            byte[] data;
            final Map<String, List<String>> headers = new LinkedHashMap<>();

            @Override public InputStream getInputStream() { return new ByteArrayInputStream(data); }

            @Override public String getContentType() { return getHeader("content-type"); }

            @Override public String getName() { return name; }

            @Override public String getSubmittedFileName() { return fileName; }

            @Override public long getSize() { return data.length; }

            @Override public void write(String fileName) throws IOException {
                Path p = Paths.get(fileName);
                Files.write(p, data);
            }

            @Override public void delete() { data = new byte[0]; }

            @Override public String getHeader(String n) {
                List<String> v = headers.get(n.toLowerCase(Locale.ROOT));
                return v == null || v.isEmpty() ? null : v.get(0);
            }

            @Override public Collection<String> getHeaders(String n) {
                List<String> v = headers.get(n.toLowerCase(Locale.ROOT));
                return v == null ? Collections.emptyList() : new ArrayList<>(v);
            }

            @Override public Collection<String> getHeaderNames() { return new ArrayList<>(headers.keySet()); }
        }
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        in.transferTo(o);
        return o.toByteArray();
    }

    /** a convenience for tests and simple setups: the mode in force */
    public Mode mode() { return guard.mode(); }
}
