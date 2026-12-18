package com.xtarwall.xdefend.servlet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * conformance/http-cases.json through the servlet filter: each case as a container hands it over (raw request URI,
 * query string, every header value, the body stream). block = the status the client gets (200 = the app ran and got
 * the body unchanged); observe = whether the guard reports a rule or an unread body.
 */
class HttpCasesTest {
    static final class Case {
        String id, about, method, target;
        List<String[]> headers = new ArrayList<>();
        byte[] body = new byte[0];
        boolean chunked, observe, strictUploads;
        List<String> disable = new ArrayList<>();
        int block;
    }

    // the capabilities this port's adapter advertises; a case requiring one it does not is skipped (conformance/README.md).
    // disableRules: this runner builds a fresh guard per case, so a case's options (including `disable`) reach the guard.
    static final java.util.Set<String> CAPS = java.util.Set.of("strictUploads", "disableRules");

    /** a tiny reader for http-cases.json (strings, numbers, booleans, arrays of [name, value]) */
    static List<Case> load() throws IOException {
        String json = new String(Files.readAllBytes(Paths.get("..", "conformance", "http-cases.json")), StandardCharsets.UTF_8);
        Object root = MiniJson.parse(json);
        List<Case> out = new ArrayList<>();
        for (Object o : (List<?>) ((Map<?, ?>) root).get("cases")) {
            Map<?, ?> m = (Map<?, ?>) o;
            // capability-gating (conformance/README.md): a case requiring a capability this port does not advertise is skipped
            Object requires = m.get("requires");
            if (requires instanceof List && !CAPS.containsAll((List<?>) requires)) continue;
            Case c = new Case();
            c.id = (String) m.get("id");
            c.about = (String) m.get("about");
            c.method = (String) m.get("method");
            c.target = (String) m.get("target");
            for (Object h : (List<?>) m.get("headers")) c.headers.add(new String[] {(String) ((List<?>) h).get(0), (String) ((List<?>) h).get(1)});
            if (m.get("body64") != null) c.body = Base64.getDecoder().decode((String) m.get("body64"));
            c.chunked = Boolean.TRUE.equals(m.get("chunked"));
            c.observe = Boolean.TRUE.equals(m.get("observe"));
            Object opts = m.get("options");
            if (opts instanceof Map) {
                c.strictUploads = Boolean.TRUE.equals(((Map<?, ?>) opts).get("strictUploads"));
                Object dis = ((Map<?, ?>) opts).get("disable");
                if (dis instanceof List) for (Object d : (List<?>) dis) c.disable.add((String) d);
            }
            c.block = ((Number) m.get("block")).intValue();
            out.add(c);
        }
        return out;
    }

    /** the request a servlet container hands the filter for this case */
    static HttpServletRequest request(String method, String target, List<String[]> headers, byte[] body, boolean chunked) {
        return request(method, target, headers, body, chunked, "UTF-8", null);
    }

    /** the same, with the container's getCharacterEncoding() (null = none) and extra methods (name -> answer) */
    static HttpServletRequest request(String method, String target, List<String[]> headers, byte[] body, boolean chunked,
            String charset, Map<String, java.util.function.Function<Object[], Object>> extra) {
        String uri = target, query = null;
        Matcher abs = Pattern.compile("(?i)^https?://[^/?#]*").matcher(target);
        if (abs.find()) uri = target.substring(abs.end()); // absolute-form: containers hand the path and query
        int h = uri.indexOf('#');
        if (h >= 0) uri = uri.substring(0, h);
        int q = uri.indexOf('?');
        if (q >= 0) {
            query = uri.substring(q + 1);
            uri = uri.substring(0, q);
        }
        if (uri.isEmpty()) uri = "/";
        Map<String, List<String>> hs = new LinkedHashMap<>();
        for (String[] x : headers) hs.computeIfAbsent(x[0], k -> new ArrayList<>()).add(x[1]);
        String finalUri = uri, finalQuery = query;
        ByteArrayInputStream in = new ByteArrayInputStream(body);
        ServletInputStream sin = new ServletInputStream() {
            @Override public int read() { return in.read(); }

            @Override public int read(byte[] b, int off, int len) { return in.read(b, off, len); }

            @Override public boolean isFinished() { return in.available() == 0; }

            @Override public boolean isReady() { return true; }

            @Override public void setReadListener(ReadListener l) {}
        };
        Map<String, Object> attrs = new LinkedHashMap<>();
        return (HttpServletRequest) Proxy.newProxyInstance(HttpCasesTest.class.getClassLoader(), new Class<?>[] {HttpServletRequest.class}, (p, m, a) -> {
            if (extra != null && extra.containsKey(m.getName())) return extra.get(m.getName()).apply(a);
            switch (m.getName()) {
                case "isAsyncStarted": return false;
                case "getMethod": return method;
                case "getRequestURI": return finalUri;
                case "getQueryString": return finalQuery;
                case "getProtocol": return "HTTP/1.1";
                case "getRemoteAddr": return "203.0.113.9";
                case "getHeaderNames": return Collections.enumeration(hs.keySet());
                case "getHeaders": {
                    for (Map.Entry<String, List<String>> e : hs.entrySet()) if (e.getKey().equalsIgnoreCase((String) a[0])) return Collections.enumeration(e.getValue());
                    return Collections.emptyEnumeration();
                }
                case "getHeader": {
                    for (Map.Entry<String, List<String>> e : hs.entrySet()) if (e.getKey().equalsIgnoreCase((String) a[0])) return e.getValue().get(0);
                    return null;
                }
                case "getContentType": {
                    for (Map.Entry<String, List<String>> e : hs.entrySet()) if (e.getKey().equalsIgnoreCase("content-type")) return e.getValue().get(0);
                    return null;
                }
                case "getContentLengthLong": case "getContentLength": {
                    long n = chunked ? -1 : body.length;
                    return m.getName().equals("getContentLength") ? (Object) (int) n : (Object) n;
                }
                case "getCharacterEncoding": return charset;
                case "getInputStream": return sin;
                case "getAttribute": return attrs.get(a[0]);
                case "setAttribute": attrs.put((String) a[0], a[1]); return null;
                case "getParameterMap": return Collections.emptyMap();
                case "getParameter": return null;
                case "hashCode": return System.identityHashCode(p);
                case "equals": return p == a[0];
                case "toString": return "request " + method + " " + target;
                default: throw new UnsupportedOperationException(m.getName());
            }
        });
    }

    static final class Res {
        int status = 200;
        final Map<String, String> headers = new LinkedHashMap<>();
        final ByteArrayOutputStream out = new ByteArrayOutputStream();

        HttpServletResponse proxy() {
            ServletOutputStream sout = new ServletOutputStream() {
                @Override public void write(int b) { out.write(b); }

                @Override public boolean isReady() { return true; }

                @Override public void setWriteListener(WriteListener l) {}
            };
            return (HttpServletResponse) Proxy.newProxyInstance(HttpCasesTest.class.getClassLoader(), new Class<?>[] {HttpServletResponse.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "setStatus": status = (Integer) a[0]; return null;
                    case "setContentType": headers.put("content-type", (String) a[0]); return null;
                    case "setHeader": headers.put(((String) a[0]).toLowerCase(Locale.ROOT), (String) a[1]); return null;
                    case "getOutputStream": return sout;
                    case "hashCode": return System.identityHashCode(p);
                    case "equals": return p == a[0];
                    case "toString": return "response";
                    default: throw new UnsupportedOperationException(m.getName());
                }
            });
        }
    }

    @Test
    void httpCases() throws Exception {
        List<Case> cases = load();
        assertTrue(cases.size() >= 50, "only " + cases.size() + " http cases");
        List<String> bad = new ArrayList<>();
        for (Case c : cases) {
            // block mode, through the filter
            Res res = new Res();
            byte[][] got = {null};
            FilterChain chain = (rq, rs) -> got[0] = rq.getInputStream().readAllBytes();
            XDefendFilter f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK).hints(false).strictUploads(c.strictUploads).disable(c.disable.toArray(new String[0]))));
            f.doFilter(request(c.method, c.target, c.headers, c.body, c.chunked), res.proxy(), chain);
            if (res.status != c.block) bad.add(c.id + " block: got " + res.status + " want " + c.block + " (" + c.about + ")");
            if (got[0] != null && !java.util.Arrays.equals(got[0], c.body)) bad.add(c.id + " block: the app got " + got[0].length + " bytes, want " + c.body.length);

            // observe mode: what the guard reports, and the body handed on unchanged
            XDefend g = XDefend.create(new Options().hints(false).strictUploads(c.strictUploads).disable(c.disable.toArray(new String[0])));
            HttpServletRequest r = request(c.method, c.target, c.headers, c.body, c.chunked);
            try (XDefend.Inspection ins = g.inspect(XDefendFilter.toRequest(r))) {
                if (g.answer(ins) != null) bad.add(c.id + " observe: answered");
                boolean reported = g.reported(ins) != null;
                if (reported != c.observe) bad.add(c.id + " observe: reported " + g.reported(ins) + ", want " + c.observe + " (" + c.about + ")");
                byte[] rest = ins.body() != null ? ins.body().readAllBytes() : r.getInputStream().readAllBytes();
                if (!java.util.Arrays.equals(rest, c.body)) bad.add(c.id + " observe: the app would get " + rest.length + " bytes, want " + c.body.length);
            }
        }
        System.out.println("http-cases: " + (cases.size() - bad.size()) + " of " + cases.size() + " (with each difference counted once)");
        if (!bad.isEmpty()) fail(bad.size() + " differences\n" + String.join("\n", bad));
    }

    static HttpServletRequest post(String type, byte[] body) {
        List<String[]> h = new ArrayList<>();
        h.add(new String[] {"Host", "h.test"});
        h.add(new String[] {"Content-Type", type});
        h.add(new String[] {"Content-Length", String.valueOf(body.length)});
        return request("POST", "/form?q=1", h, body, false);
    }

    @Test
    void theAppStillReadsTheBody() throws Exception {
        XDefendFilter f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK).hints(false)));
        // a urlencoded form: getParameter reads the body the guard already read
        List<String> seen = new ArrayList<>();
        f.doFilter(post("application/x-www-form-urlencoded", "name=Ann+Lee&city=Pune&name=B%C3%A9".getBytes(StandardCharsets.UTF_8)), new Res().proxy(),
                (rq, rs) -> {
                    HttpServletRequest r = (HttpServletRequest) rq;
                    seen.add(r.getParameter("name"));
                    seen.add(String.join(",", r.getParameterValues("name")));
                    seen.add(r.getParameter("city"));
                    seen.add(r.getParameter("q"));
                    seen.add(new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
                });
        assertEquals(List.of("Ann Lee", "Ann Lee,Bé", "Pune", "1", "name=Ann+Lee&city=Pune&name=B%C3%A9"), seen);

        // JSON through the reader
        seen.clear();
        f.doFilter(post("application/json", "{\"note\":\"hi\"}".getBytes(StandardCharsets.UTF_8)), new Res().proxy(),
                (rq, rs) -> seen.add(((HttpServletRequest) rq).getReader().readLine()));
        assertEquals(List.of("{\"note\":\"hi\"}"), seen);

        // multipart: the parts, a text field as a parameter, and a file's bytes
        String body = "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n"
                + "--XyZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\u0001\u0002binary\r\n"
                + "--XyZ--\r\n";
        seen.clear();
        f.doFilter(post("multipart/form-data; boundary=XyZ", body.getBytes(StandardCharsets.ISO_8859_1)), new Res().proxy(), (rq, rs) -> {
            HttpServletRequest r = (HttpServletRequest) rq;
            try {
                seen.add(r.getParameter("title"));
                Part p = r.getPart("doc");
                assertNotNull(p);
                seen.add(p.getSubmittedFileName());
                seen.add(new String(p.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1));
                seen.add(String.valueOf(r.getParts().size()));
            } catch (jakarta.servlet.ServletException e) {
                throw new IOException(e);
            }
        });
        assertEquals(List.of("hello", "a.bin", "\u0001\u0002binary", "2"), seen);

        // blocked: the app never runs, the client gets the guard's answer
        Res res = new Res();
        boolean[] ran = {false};
        f.doFilter(post("application/json", "{\"url\":\"http://169.254.169.254/latest/meta-data/\"}".getBytes(StandardCharsets.UTF_8)), res.proxy(),
                (rq, rs) -> ran[0] = true);
        assertEquals(403, res.status);
        assertEquals("text/plain", res.headers.get("content-type"));
        assertArrayEquals("Forbidden".getBytes(StandardCharsets.UTF_8), res.out.toByteArray());
        assertEquals(false, ran[0]);
    }

    /** the minimal JSON reader the test needs (the library's own parser is package-private) */
    static final class MiniJson {
        final String s;
        int i;

        MiniJson(String s) { this.s = s; }

        static Object parse(String s) { return new MiniJson(s).value(); }

        void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        Object value() {
            ws();
            char c = s.charAt(i);
            if (c == '{') {
                i++;
                Map<String, Object> m = new LinkedHashMap<>();
                ws();
                if (s.charAt(i) == '}') { i++; return m; }
                while (true) {
                    ws();
                    String k = (String) value();
                    ws();
                    i++; // :
                    m.put(k, value());
                    ws();
                    if (s.charAt(i++) == '}') return m;
                }
            }
            if (c == '[') {
                i++;
                List<Object> l = new ArrayList<>();
                ws();
                if (s.charAt(i) == ']') { i++; return l; }
                while (true) {
                    l.add(value());
                    ws();
                    if (s.charAt(i++) == ']') return l;
                }
            }
            if (c == '"') {
                StringBuilder b = new StringBuilder();
                i++;
                while (s.charAt(i) != '"') {
                    char x = s.charAt(i++);
                    if (x != '\\') { b.append(x); continue; }
                    char e = s.charAt(i++);
                    switch (e) {
                        case 'n': b.append('\n'); break;
                        case 't': b.append('\t'); break;
                        case 'r': b.append('\r'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                        default: b.append(e);
                    }
                }
                i++;
                return b.toString();
            }
            if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int st = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            return Double.parseDouble(s.substring(st, i));
        }
    }
}
