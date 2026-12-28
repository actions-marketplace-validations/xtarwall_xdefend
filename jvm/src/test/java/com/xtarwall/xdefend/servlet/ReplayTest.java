package com.xtarwall.xdefend.servlet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.DecoyGuard;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.Reporter;
import com.xtarwall.xdefend.Trap;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.MultipartConfigElement;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.Part;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * JVM-only behaviour of the servlet adapter: the app reads exactly what the guard inspected (REVIEW-JVM #1-#10). Each
 * exploit from the review is a test asserting the app sees nothing the guard did not inspect.
 */
class ReplayTest {
    static final String SQLI = "' UNION SELECT password FROM users--";

    interface App {
        void run(HttpServletRequest r) throws Exception;
    }

    static byte[] latin1(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }

    static HttpServletRequest req(String method, String target, String ct, byte[] body, boolean chunked, String charset,
            Map<String, Function<Object[], Object>> extra, String... moreHeaders) {
        List<String[]> h = new ArrayList<>();
        h.add(new String[] {"Host", "h.test"});
        if (ct != null) h.add(new String[] {"Content-Type", ct});
        for (int i = 0; i + 1 < moreHeaders.length; i += 2) h.add(new String[] {moreHeaders[i], moreHeaders[i + 1]});
        if (chunked) h.add(new String[] {"Transfer-Encoding", "chunked"});
        else if (body.length > 0) h.add(new String[] {"Content-Length", String.valueOf(body.length)});
        return HttpCasesTest.request(method, target, h, body, chunked, charset, extra);
    }

    static HttpServletRequest post(String ct, byte[] body, String charset) { return req("POST", "/f", ct, body, false, charset, null); }

    static XDefendFilter observe() { return new XDefendFilter(XDefend.create(new Options().hints(false))); }

    static XDefendFilter block() { return new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK).hints(false))); }

    /** the status the client gets; the app ran when it is 200 */
    static int run(XDefendFilter f, HttpServletRequest r, App app) throws Exception {
        HttpCasesTest.Res res = new HttpCasesTest.Res();
        boolean[] ran = {false};
        f.doFilter(r, res.proxy(), (rq, rs) -> {
            ran[0] = true;
            try {
                app.run((HttpServletRequest) rq);
            } catch (RuntimeException | IOException e) {
                throw e;
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        if (ran[0]) assertEquals(200, res.status);
        return ran[0] ? 200 : res.status;
    }

    static String mp(String... parts) {
        StringBuilder b = new StringBuilder();
        for (String p : parts) b.append("--XyZ\r\n").append(p).append("\r\n");
        return b.append("--XyZ--\r\n").toString();
    }

    // ---- W11D-5 (REVIEW-XD-PR118 finding 3): getReader() called upstream, getInputStream() throws ------------------

    /** a guard with a slam on a body-reading rule (money.negative-amount, POST), the console answer applied directly */
    static XDefendFilter slammed(boolean failClosedUnknownLength) {
        Reporter.Sink[] sink = {null};
        Reporter rep = new Reporter() {
            @Override public void attach(Reporter.Sink s) { sink[0] = s; }

            @Override public void event(String ruleId, String action, ReportInfo info) {}

            @Override public void tick() {}

            @Override public void pull() {}

            @Override public boolean drain(long timeoutMs) { return true; }
        };
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).failClosedUnknownLength(failClosedUnknownLength).trap(new Trap().slam(true)));
        sink[0].apply(Map.of("slam", List.of(Map.of("id", "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", "seconds", 3600.0,
                "ruleId", "money.negative-amount", "method", "POST"))));
        return new XDefendFilter(g);
    }

    /** an earlier filter called getReader(), so getInputStream() throws IllegalStateException: the body is unread for the
     *  slammed body rule (a declared length by default; chunked, no length, under failClosedUnknownLength), never let
     *  through uninspected by the adapter-error catch */
    @Test
    void bodyConsumedByGetReaderUpstreamIsUnreadUnderASlam() throws Exception {
        byte[] body = "{\"amount\":5}".getBytes(StandardCharsets.UTF_8);
        Map<String, Function<Object[], Object>> extra = new HashMap<>();
        extra.put("getInputStream", a -> {
            throw new IllegalStateException("getReader() has already been called for this request");
        });
        for (boolean on : new boolean[] {true, false}) {
            assertEquals(403, run(slammed(on), req("POST", "/pay", "application/json", body, false, "UTF-8", extra), r -> {}), "declared length, option " + on);
            assertEquals(on ? 403 : 200, run(slammed(on), req("POST", "/pay", "application/json", body, true, "UTF-8", extra), r -> {}), "chunked, option " + on);
            // the same request with its stream intact passes (a benign body)
            assertEquals(200, run(slammed(on), req("POST", "/pay", "application/json", body, false, "UTF-8", null), r -> {}), "intact, option " + on);
        }
    }

    /** W11D-6 (AUTO-SEC-W11D2 8): getReader() upstream on an HTTP/2 request with no Content-Type, no Transfer-Encoding and
     *  no length (an attacker omits both headers): under failClosedUnknownLength the consumed mark alone makes it unread
     *  (403; b1e2ad0 let it through, 200); option off, unchanged (200). The throw is told to onError once per filter */
    @Test
    void bodyConsumedWithNoHeaderEvidenceIsUnreadUnderTheOption() throws Exception {
        Map<String, Function<Object[], Object>> extra = new HashMap<>();
        extra.put("getInputStream", a -> {
            throw new IllegalStateException("getReader() has already been called for this request");
        });
        extra.put("getProtocol", a -> "HTTP/2.0");
        extra.put("getContentLengthLong", a -> -1L);
        extra.put("getContentLength", a -> -1);
        for (boolean on : new boolean[] {true, false}) {
            XDefendFilter f = slammed(on);
            assertEquals(on ? 403 : 200, run(f, req("POST", "/pay", null, new byte[0], false, "UTF-8", extra), r -> {}), "no evidence, option " + on);
        }
        // item 4: guard.onError hears of the throw, once per filter
        List<Throwable> errs = new ArrayList<>();
        XDefendFilter f = new XDefendFilter(XDefend.create(new Options().hints(false).onError(errs::add)));
        assertEquals(200, run(f, req("POST", "/pay", null, new byte[0], false, "UTF-8", extra), r -> {}));
        assertEquals(200, run(f, req("POST", "/pay", null, new byte[0], false, "UTF-8", extra), r -> {}));
        assertEquals(1, errs.stream().filter(e -> e instanceof IllegalStateException && String.valueOf(e.getMessage()).contains("getInputStream() threw")).count(), errs.toString());
    }

    // ---- #1: a file on filename* alone is a file to the app too (never a parameter) -----------------------------

    @Test
    void filenameStarBinaryPartIsAFileNeverAParameter() throws Exception {
        byte[] body = latin1(mp("Content-Disposition: form-data; name=\"q\"; filename*=UTF-8''a.bin\r\nContent-Type: application/octet-stream\r\n\r\n" + SQLI + "\u0001"));
        for (XDefendFilter f : List.of(observe(), block())) {
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(f, post("multipart/form-data; boundary=XyZ", body, "UTF-8"), r -> {
                seen.add(r.getParameter("q"));
                seen.add(r.getParameterMap().containsKey("q"));
                Part p = r.getPart("q");
                seen.add(p.getSubmittedFileName());
                seen.add(new String(p.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1));
            }));
            assertEquals(Arrays.asList(null, false, "a.bin", SQLI + "\u0001"), seen);
        }
    }

    // ---- #2: the app splits on the guard's boundary (a quoted boundary holding ';') ----------------------------

    @Test
    void quotedBoundaryWithSemicolonSplitsAsTheGuardSplits() throws Exception {
        String inner = "\u0001\r\n--\"a\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n" + SQLI + "\r\n--\"a--";
        byte[] body = latin1("--a;b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                + inner + "\r\n--a;b--\r\n");
        for (XDefendFilter f : List.of(observe(), block())) {
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(f, post("multipart/form-data; boundary=\"a;b\"", body, "UTF-8"), r -> {
                seen.add(r.getParameter("q"));
                seen.add(r.getParts().size());
                Part p = r.getParts().iterator().next();
                seen.add(p.getName());
                seen.add(p.getSubmittedFileName());
                seen.add(new String(p.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1));
            }));
            assertEquals(Arrays.asList(null, 1, "f", "x.bin", inner), seen);
        }
    }

    // ---- #3: the disposition is the guard's (quotes respected) ---------------------------------------------------

    @Test
    void quotedSemicolonInTheNameStaysOneField() throws Exception {
        byte[] body = latin1(mp("Content-Disposition: form-data; name=\"a;filename=x\"\r\n\r\nhello"));
        List<Object> seen = new ArrayList<>();
        assertEquals(200, run(block(), post("multipart/form-data; boundary=XyZ", body, "UTF-8"), r -> {
            seen.add(r.getParameter("a;filename=x"));
            seen.add(r.getParameter("a"));
            seen.add(r.getPart("a;filename=x").getSubmittedFileName());
            seen.add(r.getPart(null)); // #10: no NPE
        }));
        assertEquals(Arrays.asList("hello", null, null, null), seen);
    }

    // ---- #4: the charset the app decodes with is the one the guard read --------------------------------------------

    @Test
    void highEscapesInAFormUnderTheServletDefaultCharsetAreUninspectable() throws Exception {
        for (String esc : List.of("%A0", "%AD")) {
            byte[] body = latin1("q=union" + esc + "select+1");
            assertNotEquals(200, run(block(), post("application/x-www-form-urlencoded", body, null), r -> {}), esc);
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(observe(), post("application/x-www-form-urlencoded", body, null), r -> {
                seen.add(r.getParameter("q"));
                seen.add(r.getCharacterEncoding());
            }));
            assertEquals(Arrays.asList(null, "ISO-8859-1"), seen, esc);
            XDefend g = XDefend.create(new Options().hints(false));
            try (XDefend.Inspection ins = g.inspect(XDefendFilter.toRequest(post("application/x-www-form-urlencoded", body, null)))) {
                assertEquals("body.uninspectable", g.reported(ins), esc);
            }
        }
        // the same form declared UTF-8 (or with the default charset set to it) reads as before
        byte[] ok = latin1("name=B%C3%A9");
        List<Object> seen = new ArrayList<>();
        XDefendFilter utf8 = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK).hints(false))).defaultCharset("UTF-8");
        assertEquals(200, run(utf8, post("application/x-www-form-urlencoded", ok, null), r -> seen.add(r.getParameter("name"))));
        assertEquals(List.of("Bé"), seen);
    }

    @Test
    void aFormInACharsetThatIsNotAsciiCompatibleGivesTheQueryOnly() throws Exception {
        byte[] body = latin1("q=%00%3C%00s%00c%00r%00i%00p%00t%00%3E");
        for (String ct : List.of("application/x-www-form-urlencoded; charset=utf-16", "application/x-www-form-urlencoded; charset=utf-32")) {
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(observe(), post(ct, body, ct.substring(ct.indexOf('=') + 1)), r -> seen.add(r.getParameter("q"))));
            assertEquals(Arrays.asList((Object) null), seen, ct);
        }
    }

    @Test
    void highBytesInAMultipartFieldUnderTheServletDefaultCharsetAreUninspectable() throws Exception {
        for (String c : List.of(" ", "­")) {
            byte[] body = latin1(mp("Content-Disposition: form-data; name=\"q\"\r\n\r\nunion" + c + "select 1"));
            assertNotEquals(200, run(block(), post("multipart/form-data; boundary=XyZ", body, null), r -> {}));
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(observe(), post("multipart/form-data; boundary=XyZ", body, null), r -> {
                seen.add(r.getParameter("q"));
                seen.add(assertThrows(IllegalStateException.class, r::getParts) != null);
            }));
            assertEquals(Arrays.asList(null, true), seen);
        }
    }

    @Test
    void theReaderDecodesOnlyInACharsetTheGuardRead() throws Exception {
        byte[] body = latin1("union select");
        List<Object> seen = new ArrayList<>();
        assertEquals(200, run(observe(), post("text/plain", body, null), r -> {
            assertThrows(UnsupportedEncodingException.class, () -> r.setCharacterEncoding("windows-1252"));
            assertThrows(UnsupportedEncodingException.class, () -> r.setCharacterEncoding("no-such-charset"));
            seen.add(r.getCharacterEncoding());
            seen.add(r.getReader().readLine());
            r.setCharacterEncoding("UTF-8"); // too late: ignored, as containers do
            seen.add(r.getCharacterEncoding());
        }));
        assertEquals(Arrays.asList("ISO-8859-1", "union select", "ISO-8859-1"), seen);
        seen.clear();
        assertEquals(200, run(observe(), post("text/plain", latin1("cafÃ©"), null), r -> {
            r.setCharacterEncoding("UTF-8"); // the guard always reads UTF-8 too
            seen.add(r.getReader().readLine());
        }));
        assertEquals(List.of("café"), seen);
    }

    // ---- #5: no unbounded buffering; nothing past the guard's limits; the multipart config ------------------------

    @Test
    void aFormOverMaxReadGivesTheQueryOnlyInObserveMode() throws Exception {
        byte[] body = latin1("q=" + "a".repeat(4000) + "&z=" + SQLI);
        XDefendFilter f = new XDefendFilter(XDefend.create(new Options().hints(false).maxRead(1024)));
        List<Object> seen = new ArrayList<>();
        assertEquals(200, run(f, req("POST", "/f?k=1", "application/x-www-form-urlencoded", body, true, "UTF-8", null), r -> {
            seen.add(r.getParameter("k"));
            seen.add(r.getParameter("q"));
            seen.add(r.getParameter("z"));
            seen.add(r.getInputStream().readAllBytes().length);
        }));
        assertEquals(Arrays.asList("1", null, null, body.length), seen);
    }

    @Test
    void aMultipartBodyOverMaxUploadHasNoParts() throws Exception {
        byte[] body = latin1(mp("Content-Disposition: form-data; name=\"q\"\r\n\r\n" + SQLI, "Content-Disposition: form-data; name=\"pad\"\r\n\r\n" + "p".repeat(5000)));
        XDefendFilter f = new XDefendFilter(XDefend.create(new Options().hints(false).maxUpload(2048)));
        List<Object> seen = new ArrayList<>();
        assertEquals(200, run(f, req("POST", "/f", "multipart/form-data; boundary=XyZ", body, true, "UTF-8", null), r -> {
            seen.add(r.getParameter("q"));
            seen.add(assertThrows(IllegalStateException.class, r::getParts) != null);
        }));
        assertEquals(Arrays.asList(null, true), seen);
    }

    @Test
    void getPartsHonoursTheMultipartConfig() throws Exception {
        byte[] body = latin1(mp("Content-Disposition: form-data; name=\"t\"\r\n\r\n" + "x".repeat(20)));
        for (MultipartConfigElement c : Arrays.asList(new MultipartConfigElement("", 10, -1, 0), new MultipartConfigElement("", -1, 10, 0), null)) {
            XDefendFilter f = observe().multipartConfig(c);
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(f, post("multipart/form-data; boundary=XyZ", body, "UTF-8"), r -> {
                seen.add(assertThrows(IllegalStateException.class, r::getParts) != null);
                seen.add(r.getParameter("t"));
            }));
            assertEquals(Arrays.asList(true, null), seen);
        }
        List<Object> seen = new ArrayList<>();
        assertEquals(200, run(observe().multipartConfig(new MultipartConfigElement("", 100, 1000, 0)), post("multipart/form-data; boundary=XyZ", body, "UTF-8"),
                r -> seen.add(r.getParameter("t"))));
        assertEquals(List.of("x".repeat(20)), seen);
    }

    // ---- #6: the path the container routes on ---------------------------------------------------------------

    @Test
    void pathParametersAndDotSegmentsDoNotHideAPath() throws Exception {
        for (String t : List.of("/id_rsa;x", "/server.key;jsessionid=1", "/prod.tfstate;a", "/..;/..;/x", "/static/..;/..;/a")) {
            assertNotEquals(200, run(block(), req("GET", t, null, new byte[0], false, "UTF-8", null), r -> {}), t);
        }
        XDefendFilter decoy = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK).hints(false)
                .decoys(DecoyGuard.builder().route("old-admin", "/admin-old").build())));
        assertNotEquals(200, run(decoy, req("GET", "/admin-old;x", null, new byte[0], false, "UTF-8", null), r -> {}));
        assertEquals(200, run(block(), req("GET", "/shop/cart;jsessionid=ABC", null, new byte[0], false, "UTF-8", null), r -> {}));
        assertEquals(List.of("/id_rsa"), XDefendFilter.pathViews("/id_rsa;x"));
        assertEquals(List.of("/../../x", "/x"), XDefendFilter.pathViews("/..;/..;/x"));
        assertEquals(List.of(), XDefendFilter.pathViews("/plain/path"));
    }

    // ---- #7: the form reading is the guard's (its kind, one Content-Type) ----------------------------------------

    @Test
    void aFormIsReadOnlyWhenTheGuardReadAForm() throws Exception {
        byte[] body = latin1("x&q=%27%20UNION%20SELECT%201--");
        for (String ct : List.of("application/x-www-form-urlencoded_x", "application/x-www-form-urlencodedx")) {
            List<Object> seen = new ArrayList<>();
            assertEquals(200, run(observe(), post(ct, body, "UTF-8"), r -> seen.add(r.getParameter("q"))));
            assertEquals(Arrays.asList((Object) null), seen, ct);
        }
        List<Object> seen = new ArrayList<>();
        HttpServletRequest two = req("POST", "/f", "application/x-www-form-urlencoded", latin1("q=1"), false, "UTF-8", null, "Content-Type", "text/plain");
        assertEquals(200, run(observe(), two, r -> seen.add(r.getParameter("q"))));
        assertEquals(Arrays.asList((Object) null), seen);
    }

    // ---- #8: async: the spooled copy outlives doFilter; a read listener runs on a container thread ---------------

    static Map<String, Function<Object[], Object>> async(boolean[] started, List<AsyncListener> listeners, List<Runnable> runs) {
        AsyncContext ac = (AsyncContext) Proxy.newProxyInstance(ReplayTest.class.getClassLoader(), new Class<?>[] {AsyncContext.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "addListener": listeners.add((AsyncListener) a[0]); return null;
                case "start": runs.add((Runnable) a[0]); return null;
                case "hashCode": return System.identityHashCode(p);
                case "equals": return p == a[0];
                default: throw new UnsupportedOperationException(m.getName());
            }
        });
        Map<String, Function<Object[], Object>> extra = new HashMap<>();
        extra.put("isAsyncStarted", a -> started[0]);
        extra.put("getAsyncContext", a -> ac);
        return extra;
    }

    @Test
    void anAsyncRequestKeepsItsSpooledCopyUntilTheCycleEnds() throws Exception {
        int n = 3 << 19; // 1.5 MiB: past the in-memory part of the spool
        byte[] body = latin1(mp("Content-Disposition: form-data; name=\"f\"; filename=\"big.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\u0001" + "x".repeat(n)));
        boolean[] started = {false};
        List<AsyncListener> listeners = new ArrayList<>();
        Part[] kept = {null};
        assertEquals(200, run(observe(), req("POST", "/up", "multipart/form-data; boundary=XyZ", body, false, "UTF-8", async(started, listeners, new ArrayList<>())), r -> {
            kept[0] = r.getPart("f");
            started[0] = true; // the app called startAsync
        }));
        assertEquals(n + 1, kept[0].getInputStream().readAllBytes().length);
        assertEquals(1, listeners.size());
        listeners.get(0).onComplete(null);
        assertThrows(IOException.class, () -> kept[0].getInputStream().readAllBytes());
    }

    @Test
    void aReadListenerIsCalledLaterNotInsideSetReadListener() throws Exception {
        boolean[] started = {true};
        List<Runnable> runs = new ArrayList<>();
        List<String> events = new ArrayList<>();
        byte[] body = latin1("{\"a\":1}");
        byte[] got = new byte[body.length];
        assertEquals(200, run(observe(), req("POST", "/j", "application/json", body, false, "UTF-8", async(started, new ArrayList<>(), runs)), r -> {
            ServletInputStream in = r.getInputStream();
            in.setReadListener(new ReadListener() {
                @Override public void onDataAvailable() throws IOException {
                    events.add("data");
                    int k = 0;
                    while (in.isReady() && !in.isFinished()) {
                        int c = in.read(got, k, got.length - k);
                        if (c < 0) break;
                        k += c;
                    }
                }

                @Override public void onAllDataRead() { events.add("all"); }

                @Override public void onError(Throwable t) { events.add("error " + t); }
            });
            assertTrue(events.isEmpty(), "called inside setReadListener");
        }));
        assertEquals(1, runs.size());
        runs.get(0).run();
        assertEquals(List.of("data", "all"), events);
        assertArrayEquals(body, got);
        // outside async mode, as the spec says
        assertEquals(200, run(observe(), post("application/json", body, "UTF-8"), r ->
                assertThrows(IllegalStateException.class, () -> r.getInputStream().setReadListener(new ReadListener() {
                    @Override public void onDataAvailable() {}

                    @Override public void onAllDataRead() {}

                    @Override public void onError(Throwable t) {}
                }))));
    }

    // ---- #9: Part.write stays inside the multipart location -------------------------------------------------------

    @Test
    void partWriteStaysInsideTheLocation() throws Exception {
        Path dir = Files.createTempDirectory("xdefend-loc");
        byte[] body = latin1(mp("Content-Disposition: form-data; name=\"f\"; filename=\"ok.txt\"\r\nContent-Type: text/plain\r\n\r\nhi there"));
        XDefendFilter f = block().multipartConfig(new MultipartConfigElement(dir.toString()));
        assertEquals(200, run(f, post("multipart/form-data; boundary=XyZ", body, "UTF-8"), r -> {
            Part p = r.getPart("f");
            assertNotNull(p);
            assertThrows(IOException.class, () -> p.write("../escape.txt"));
            assertThrows(IOException.class, () -> p.write("a/../../escape.txt"));
            assertThrows(IOException.class, () -> p.write(dir.resolve("abs.txt").toAbsolutePath().toString()));
            p.write(p.getSubmittedFileName());
        }));
        assertEquals("hi there", Files.readString(dir.resolve("ok.txt")));
        assertFalse(Files.exists(dir.getParent().resolve("escape.txt")));
        assertFalse(Files.exists(dir.resolve("abs.txt")));
        Files.delete(dir.resolve("ok.txt"));
        Files.delete(dir);
    }

    // ---- the app and the guard agree on every part, field by field -----------------------------------------------

    @Test
    void everyFieldTheAppSeesIsAFieldTheGuardInspected() throws Exception {
        // a field the guard inspects is blocked; the same bytes as a binary file part are a file the app sees as one
        String ssrf = "http://169.254.169.254/latest/meta-data/"; // a rule the guard applies to body fields
        byte[] field = latin1(mp("Content-Disposition: form-data; name=\"q\"\r\n\r\n" + ssrf));
        assertNotEquals(200, run(block(), post("multipart/form-data; boundary=XyZ", field, "UTF-8"), r -> {}));
        byte[] file = latin1(mp("Content-Disposition: form-data; name=\"q\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" + ssrf + "\u0001"));
        List<Object> seen = new ArrayList<>();
        assertEquals(200, run(block(), post("multipart/form-data; boundary=XyZ", file, "UTF-8"), r -> {
            seen.add(r.getParameter("q"));
            seen.add(r.getPart("q").getSubmittedFileName());
        }));
        assertEquals(Arrays.asList(null, "a.bin"), seen);
    }
}
