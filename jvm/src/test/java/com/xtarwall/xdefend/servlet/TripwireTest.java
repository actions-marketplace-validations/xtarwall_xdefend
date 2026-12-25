package com.xtarwall.xdefend.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.Feeds;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * The opt-in RESPONSE TRIPWIRE on the shared vectors of conformance/tripwire-cases.json (recorded from the JS guard;
 * expectStrict where present), through XDefendFilter, plus the JVM edges: Range / If-Range / Accept-Encoding in block
 * mode, a client that disconnects early, not_scannable every time, the writer, an app that throws, async, feeds.
 */
class TripwireTest {
    /** scans in the declared charset, flags a clean 206 / Content-Range body; the typed Options cannot express the
     *  untypedOptions cases. An unknown requirement or chunk type is skipped, never a load failure. */
    static final Set<String> CAPS = Set.of("flush", "charset", "partial", "bom", "offload"); // bom, offload: TripwireRf2Test

    /** a servlet response: status, headers, body, committed, reset, flushBuffer; optionally failing after N writes */
    static final class Res {
        int status = 200;
        final Map<String, String> headers = new LinkedHashMap<>();
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        boolean committed;
        String ceAtCommit; // an outer compression filter: sets this Content-Encoding when the response commits
        int failAfterWrites = -1, writes;
        final List<Integer> writeSizes = new ArrayList<>();
        String errorMsg;

        /** the Content-Type's charset, else UTF-8 (what the other tests assume) */
        String charset() {
            String ct = headers.get("content-type");
            int i = ct == null ? -1 : ct.toLowerCase(Locale.ROOT).indexOf("charset=");
            if (i < 0) return "UTF-8";
            String cs = ct.substring(i + 8);
            int semi = cs.indexOf(';');
            cs = (semi < 0 ? cs : cs.substring(0, semi)).trim();
            return cs.length() >= 2 && cs.startsWith("\"") && cs.endsWith("\"") ? cs.substring(1, cs.length() - 1) : cs; // as a container parses it
        }

        HttpServletResponse proxy() {
            ServletOutputStream sout = new ServletOutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[] {(byte) b}, 0, 1); }

                @Override public void write(byte[] b, int off, int len) throws IOException {
                    if (failAfterWrites >= 0 && writes++ >= failAfterWrites) throw new IOException("broken pipe");
                    writeSizes.add(len);
                    body.write(b, off, len);
                }

                @Override public boolean isReady() { return true; }

                @Override public void setWriteListener(WriteListener l) {}
            };
            return (HttpServletResponse) Proxy.newProxyInstance(TripwireTest.class.getClassLoader(), new Class<?>[] {HttpServletResponse.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "setStatus": if (!committed) status = (Integer) a[0]; return null;
                    case "getStatus": return status;
                    case "setContentType": if (!committed) headers.put("content-type", (String) a[0]); return null;
                    case "getContentType": return headers.get("content-type");
                    case "setHeader": case "addHeader": if (!committed) headers.put(((String) a[0]).toLowerCase(Locale.ROOT), (String) a[1]); return null;
                    case "getHeader": return headers.get(((String) a[0]).toLowerCase(Locale.ROOT));
                    case "setContentLength": case "setContentLengthLong": if (!committed) headers.put("content-length", String.valueOf(a[0])); return null;
                    case "getCharacterEncoding": return charset();
                    case "getOutputStream": return sout;
                    case "isCommitted": return committed;
                    case "flushBuffer":
                        if (!committed && ceAtCommit != null) headers.put("content-encoding", ceAtCommit);
                        committed = true;
                        return null;
                    case "reset":
                        if (committed) throw new IllegalStateException("committed");
                        status = 200;
                        headers.clear();
                        body.reset();
                        return null;
                    case "resetBuffer":
                        if (committed) throw new IllegalStateException("committed");
                        body.reset();
                        return null;
                    case "sendError":
                        if (committed) throw new IllegalStateException("committed");
                        status = (Integer) a[0];
                        errorMsg = a.length > 1 ? (String) a[1] : null;
                        body.reset();
                        committed = true;
                        return null;
                    case "sendRedirect":
                        if (committed) throw new IllegalStateException("committed");
                        status = 302;
                        headers.put("location", (String) a[0]);
                        body.reset();
                        committed = true;
                        return null;
                    case "hashCode": return System.identityHashCode(p);
                    case "equals": return p == a[0];
                    case "toString": return "response";
                    default: throw new UnsupportedOperationException(m.getName());
                }
            });
        }
    }

    static final String UA = "tripwire-conformance/1";

    static HttpServletRequest get(List<String[]> extraHeaders, Map<String, Function<Object[], Object>> extra) {
        List<String[]> h = new ArrayList<>();
        h.add(new String[] {"Host", "h.test"});
        h.add(new String[] {"User-Agent", UA});
        h.addAll(extraHeaders);
        return HttpCasesTest.request("GET", "/export?token=SECRET", h, new byte[0], false, "UTF-8", extra);
    }

    static Map<?, ?> load() throws IOException {
        return (Map<?, ?>) HttpCasesTest.MiniJson.parse(new String(Files.readAllBytes(Paths.get("..", "conformance", "tripwire-cases.json")), StandardCharsets.UTF_8));
    }

    /** the case's option value applied to Options; false = it is absent or not expressible */
    @SuppressWarnings("unchecked")
    static Options withTripwire(Options o, Object tw) {
        if (!(tw instanceof Map)) return o;
        Map<String, Object> m = (Map<String, Object>) tw;
        List<String> markers = m.get("markers") == null ? null : new ArrayList<>((List<String>) m.get("markers"));
        Double maxScan = m.get("maxScan") instanceof Number ? ((Number) m.get("maxScan")).doubleValue() : null;
        return o.responseTripwire(markers, maxScan, (String) m.get("onTimeout"));
    }

    /** a chunk's bytes: a UTF-8 string, { pad: N } or { hex }; null for a chunk type this runner does not know */
    static byte[] chunk(Object c) {
        if (c instanceof String) return ((String) c).getBytes(StandardCharsets.UTF_8);
        if (!(c instanceof Map)) return null;
        Map<?, ?> m = (Map<?, ?>) c;
        if (m.get("pad") instanceof Number) {
            byte[] b = new byte[((Number) m.get("pad")).intValue()];
            java.util.Arrays.fill(b, (byte) 'x');
            return b;
        }
        if (m.get("hex") instanceof String) {
            String h = (String) m.get("hex");
            byte[] b = new byte[h.length() / 2];
            for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
            return b;
        }
        return null;
    }

    static boolean runnable(Map<?, ?> c) {
        Object req = c.get("requires");
        if (req instanceof List && !CAPS.containsAll((List<?>) req)) return false;
        Object resp = c.get("response");
        if (resp instanceof Map && ((Map<?, ?>) resp).get("chunks") instanceof List) {
            for (Object ch : (List<?>) ((Map<?, ?>) resp).get("chunks")) if (chunk(ch) == null) return false;
        }
        return true;
    }

    @Test
    @SuppressWarnings("unchecked")
    void sharedOptionCases() throws Exception {
        List<String> bad = new ArrayList<>();
        int ran = 0;
        for (Object o : (List<?>) load().get("options")) {
            Map<?, ?> c = (Map<?, ?>) o;
            if (!runnable(c)) continue;
            ran++;
            String id = (String) c.get("id");
            Map<?, ?> want = (Map<?, ?>) c.get("expect");
            Options opts;
            try {
                opts = withTripwire(new Options().hints(false), c.get("tripwire"));
                XDefend g0 = XDefend.create(opts);
                if (want.get("throws") != null) {
                    bad.add(id + ": no throw, want " + want.get("throws"));
                    continue;
                }
                boolean on = g0.tripwire() != null;
                if (on != (Boolean) want.get("on")) {
                    bad.add(id + ": on=" + on);
                    continue;
                }
                if (!on) continue;
            } catch (IllegalArgumentException e) {
                String t = (String) want.get("throws");
                if (t == null || !e.getMessage().contains(t)) bad.add(id + ": threw " + e.getMessage());
                continue;
            }
            // count: a body holding every string marker joined by ' ' (observe mode, the event's ref)
            List<String> markers = new ArrayList<>();
            for (Object m : (List<?>) ((Map<?, ?>) c.get("tripwire")).get("markers")) if (m instanceof String) markers.add((String) m);
            List<Event> evs = new ArrayList<>();
            XDefend g = XDefend.create(withTripwire(new Options().hints(false).onEvent(evs::add), c.get("tripwire")));
            byte[] text = String.join(" ", markers).getBytes(StandardCharsets.UTF_8);
            new XDefendFilter(g).doFilter(get(List.of(), null), new Res().proxy(), (rq, rs) -> rs.getOutputStream().write(text));
            String ref = evs.isEmpty() ? "0" : evs.get(0).ref();
            if (!ref.equals(String.valueOf(((Number) want.get("count")).intValue()))) bad.add(id + ": count " + ref);
        }
        assertTrue(ran >= 18, "ran " + ran);
        if (!bad.isEmpty()) fail(String.join("\n", bad));
    }

    @Test
    void sharedResponseCases() throws Exception {
        List<String> bad = new ArrayList<>();
        int ran = 0, strict = 0;
        for (Object o : (List<?>) load().get("responses")) {
            Map<?, ?> c = (Map<?, ?>) o;
            if (!runnable(c)) continue;
            ran++;
            String id = (String) c.get("id");
            Map<?, ?> want = (Map<?, ?>) (c.get("expectStrict") != null ? c.get("expectStrict") : c.get("expect"));
            if (c.get("expectStrict") != null) strict++;
            Map<?, ?> resp = (Map<?, ?>) c.get("response");
            List<Event> evs = new ArrayList<>();
            Options opts = new Options().hints(false).onEvent(evs::add).mode("block".equals(c.get("mode")) ? Mode.BLOCK : Mode.OBSERVE);
            XDefend g = XDefend.create(withTripwire(opts, c.get("tripwire")));
            Res res = new Res();
            ByteArrayOutputStream sent = new ByteArrayOutputStream();
            int flushAfter = c.get("flushAfter") == null ? -2 : ((Number) c.get("flushAfter")).intValue();
            FilterChain app = (rq, rs) -> {
                HttpServletResponse hr = (HttpServletResponse) rs;
                hr.setStatus(((Number) resp.get("status")).intValue());
                for (Map.Entry<?, ?> h : ((Map<?, ?>) resp.get("headers")).entrySet()) hr.setHeader((String) h.getKey(), (String) h.getValue());
                int i = 0;
                for (Object ch : (List<?>) resp.get("chunks")) {
                    byte[] b = chunk(ch);
                    sent.write(b);
                    hr.getOutputStream().write(b);
                    if (flushAfter == i++) hr.flushBuffer();
                }
            };
            new XDefendFilter(g).doFilter(get(List.of(), null), res.proxy(), app);
            int status = ((Number) want.get("status")).intValue();
            if (res.status != status) bad.add(id + ": status " + res.status + " want " + status);
            byte[] body = "original".equals(want.get("body")) ? sent.toByteArray() : ((String) want.get("body")).getBytes(StandardCharsets.UTF_8);
            if (!java.util.Arrays.equals(res.body.toByteArray(), body)) bad.add(id + ": body " + res.body.size() + " bytes, want " + body.length);
            List<String> got = new ArrayList<>(), exp = new ArrayList<>();
            for (Event e : evs) {
                got.add(e.action() + ":" + (e.ref().isEmpty() ? null : e.ref()));
                if (!e.type().equals("response_tripwire") || !e.ruleId().isEmpty() || !e.method().equals("GET") || !e.path().equals("/export") || !e.userAgent().equals(UA)) bad.add(id + ": event fields " + e);
            }
            for (Object e : (List<?>) want.get("events")) exp.add(((Map<?, ?>) e).get("action") + ":" + ((Map<?, ?>) e).get("ref"));
            if (!got.equals(exp)) bad.add(id + ": events " + got + " want " + exp);
            if (want.get("contentType") != null && !String.valueOf(res.headers.get("content-type")).startsWith((String) want.get("contentType"))) bad.add(id + ": content-type " + res.headers.get("content-type"));
            if (want.get("absentHeaders") instanceof List) for (Object h : (List<?>) want.get("absentHeaders")) if (res.headers.containsKey(h)) bad.add(id + ": header " + h + " kept");
            if (want.get("keptHeaders") instanceof List) for (Object h : (List<?>) want.get("keptHeaders")) if (!res.headers.containsKey(h)) bad.add(id + ": header " + h + " lost");
        }
        assertTrue(ran >= 50, "ran " + ran);
        assertEquals(4, strict, "expectStrict cases run");
        System.out.println("tripwire-cases: " + (ran - bad.size()) + " of " + ran + " response cases (" + strict + " strict)");
        if (!bad.isEmpty()) fail(String.join("\n", bad));
    }

    static final String MARK = "CANARY_7f3a9b2c4d";

    /** FIN-C item 2: in observe mode a flush before any byte reads the app's Content-Encoding before it commits, so an
     *  outer filter that sets one at commit cannot make the plaintext body look encoded */
    @Test
    void observeFlushReadsTheAppsEncodingBeforeTheCommit() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        res.ceAtCommit = "gzip";
        new XDefendFilter(guard(Mode.OBSERVE, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.flushBuffer();
            rs.getOutputStream().write(("{\"k\":\"" + MARK + "\"}").getBytes(StandardCharsets.UTF_8));
        });
        assertEquals(1, evs.size(), "events " + evs);
        assertEquals("observed", evs.get(0).action());
        assertEquals("1", evs.get(0).ref());
        // the app's OWN Content-Encoding is still never scanned
        List<Event> evs2 = new ArrayList<>();
        new XDefendFilter(guard(Mode.OBSERVE, evs2, new ArrayList<>(), null)).doFilter(get(List.of(), null), new Res().proxy(), (rq, rs) -> {
            ((HttpServletResponse) rs).setHeader("Content-Encoding", "br");
            rs.flushBuffer();
            rs.getOutputStream().write(new byte[] {1, 2, 3});
        });
        assertEquals(1, evs2.size(), "events " + evs2);
        assertEquals("not_scannable", evs2.get(0).action());
    }

    /** FIN-C item 3: an error after bytes were delivered (LIVE and committed) records a marker among them first */
    @Test
    void errorAfterDeliveredBytesStillRecordsTheMarker() throws Exception {
        for (Mode mode : new Mode[] {Mode.OBSERVE, Mode.BLOCK}) {
            List<Event> evs = new ArrayList<>();
            new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new Res().proxy(), (rq, rs) -> {
                HttpServletResponse hr = (HttpServletResponse) rs;
                hr.getOutputStream().write("clean head ".getBytes(StandardCharsets.UTF_8));
                hr.flushBuffer(); // block mode: a clean head goes live; both modes: committed
                hr.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
                try {
                    hr.sendError(500);
                } catch (IllegalStateException committed) {
                    // as a container does after the commit
                }
            });
            assertEquals(1, evs.size(), mode + " events " + evs);
            assertEquals("observed", evs.get(0).action(), mode + "");
            assertEquals("1", evs.get(0).ref());
        }
        // nothing sent before the error: nothing recorded (the error page replaces the held body)
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
            ((HttpServletResponse) rs).sendError(500);
        });
        assertEquals(500, res.status);
        assertTrue(evs.isEmpty(), "events " + evs);
    }

    /** FIN-D (FIX-LIST-XDB 18): sendError with a marker after a committed marked body keeps ONE decision event */
    @Test
    void sendErrorAfterACommittedMarkedBodyIsOneEvent() throws Exception {
        for (Mode mode : new Mode[] {Mode.OBSERVE, Mode.BLOCK}) {
            for (boolean markedBody : new boolean[] {true, false}) {
                List<Event> evs = new ArrayList<>();
                new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new Res().proxy(), (rq, rs) -> {
                    HttpServletResponse hr = (HttpServletResponse) rs;
                    hr.getOutputStream().write("clean head ".getBytes(StandardCharsets.UTF_8));
                    hr.flushBuffer(); // committed (block mode: the clean head went live)
                    if (markedBody) hr.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
                    try {
                        hr.sendError(500, "lookup failed for " + MARK);
                    } catch (IllegalStateException committed) {
                        // as a container does after the commit: the message is never sent
                    }
                });
                if (markedBody) {
                    assertEquals(List.of("observed"), actions(evs), mode + " " + evs);
                    assertEquals("1", evs.get(0).ref());
                } else {
                    assertEquals(List.of(), actions(evs), mode + ": the refused message was never delivered " + evs);
                }
            }
        }
    }

    static XDefend guard(Mode mode, List<Event> evs, List<Throwable> errs, Double maxScan) {
        return XDefend.create(new Options().hints(false).mode(mode).onEvent(evs::add).onError(errs::add).responseTripwire(List.of(MARK), maxScan, null));
    }

    @Test
    void blockModeHidesRangeAndAsksForIdentity() throws Exception {
        List<String[]> h = List.of(new String[] {"Range", "bytes=0-5"}, new String[] {"If-Range", "\"e1\""}, new String[] {"Accept-Encoding", "gzip, br"},
                new String[] {"Accept-Charset", "utf-16"}, new String[] {"Accept", "text/html;charset=UTF-16;q=0.9, */*"});
        Map<String, String> seen = new LinkedHashMap<>();
        FilterChain app = (rq, rs) -> {
            HttpServletRequest r = (HttpServletRequest) rq;
            seen.put("range", r.getHeader("Range"));
            seen.put("if-range", r.getHeader("if-range"));
            seen.put("ae", r.getHeader("Accept-Encoding"));
            seen.put("accept-charset", r.getHeader("Accept-Charset"));
            seen.put("accept", r.getHeader("Accept"));
            seen.put("names", String.join(",", Collections.list(r.getHeaderNames())).toLowerCase(Locale.ROOT));
            rs.getOutputStream().write("ok".getBytes(StandardCharsets.UTF_8));
        };
        new XDefendFilter(guard(Mode.BLOCK, new ArrayList<>(), new ArrayList<>(), null)).doFilter(get(h, null), new Res().proxy(), app);
        assertNull(seen.get("range"));
        assertNull(seen.get("if-range"));
        assertEquals("identity", seen.get("ae"));
        assertFalse(seen.get("names").contains("range"));
        assertNull(seen.get("accept-charset"));
        assertEquals("text/html;q=0.9, */*", seen.get("accept"));
        assertFalse(seen.get("names").contains("accept-charset"));
        // observe mode changes nothing the app sees
        new XDefendFilter(guard(Mode.OBSERVE, new ArrayList<>(), new ArrayList<>(), null)).doFilter(get(h, null), new Res().proxy(), app);
        assertEquals("bytes=0-5", seen.get("range"));
        assertEquals("gzip, br", seen.get("ae"));
        assertEquals("utf-16", seen.get("accept-charset"));
    }

    @Test
    void observeRecordsWhenTheClientDisconnects() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        res.failAfterWrites = 1; // the second write hits a closed connection
        FilterChain app = (rq, rs) -> {
            rs.getOutputStream().write(("{\"k\":\"" + MARK + "\"").getBytes(StandardCharsets.UTF_8));
            rs.getOutputStream().write(",\"more\":1}".getBytes(StandardCharsets.UTF_8));
        };
        assertThrows(IOException.class, () -> new XDefendFilter(guard(Mode.OBSERVE, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), app));
        assertEquals(1, evs.size());
        assertEquals("observed", evs.get(0).action());
        assertEquals("1", evs.get(0).ref());
    }

    @Test
    void observeRecordsAsSoonAsTheWindowIsFull() throws Exception {
        List<Event> evs = new ArrayList<>();
        int[] atWrite = {-1};
        FilterChain app = (rq, rs) -> {
            byte[] head = (MARK + "x".repeat(300)).getBytes(StandardCharsets.UTF_8);
            rs.getOutputStream().write(head);
            atWrite[0] = evs.size(); // recorded before the app goes on (or a client goes away)
            rs.getOutputStream().write("tail".getBytes(StandardCharsets.UTF_8));
        };
        new XDefendFilter(guard(Mode.OBSERVE, evs, new ArrayList<>(), 256.0)).doFilter(get(List.of(), null), new Res().proxy(), app);
        assertEquals(1, atWrite[0]);
        assertEquals(1, evs.size(), "recorded once");
    }

    @Test
    void notScannableEveryTimeWarningOnce() throws Exception {
        List<Event> evs = new ArrayList<>();
        List<Throwable> errs = new ArrayList<>();
        XDefendFilter f = new XDefendFilter(guard(Mode.BLOCK, evs, errs, null));
        for (int i = 0; i < 3; i++) {
            Res res = new Res();
            f.doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
                ((HttpServletResponse) rs).setHeader("Content-Encoding", "gzip");
                rs.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
            });
            assertEquals(200, res.status);
        }
        assertEquals(3, evs.size());
        for (Event e : evs) assertEquals("not_scannable", e.action());
        assertEquals(1, errs.size());
        assertEquals("info", Feeds.feedSeverity(evs.get(0)));
        assertTrue(Feeds.describeFeedEvent(evs.get(0)).startsWith("Delivered a compressed (Content-Encoding) outgoing response unscanned"));
    }

    @Test
    void writerAndFeeds() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            ((HttpServletResponse) rs).setHeader("X-Secret", "1");
            rs.getWriter().print("row," + MARK);
        });
        assertEquals(403, res.status);
        assertEquals("Forbidden", res.body.toString(StandardCharsets.UTF_8));
        assertFalse(res.headers.containsKey("x-secret"));
        assertEquals("high", Feeds.feedSeverity(evs.get(0)));
        assertEquals("Refused an outgoing response carrying 1 planted marker(s) (GET /export).", Feeds.describeFeedEvent(evs.get(0)));
        evs.clear();
        new XDefendFilter(guard(Mode.OBSERVE, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new Res().proxy(), (rq, rs) -> rs.getWriter().print(MARK));
        assertEquals("medium", Feeds.feedSeverity(evs.get(0)));
        assertEquals("Recorded an outgoing response carrying 1 planted marker(s) (GET /export).", Feeds.describeFeedEvent(evs.get(0)));
    }

    @Test
    void anAppThatThrowsSendsNothingHeld() {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        assertThrows(IllegalStateException.class, () -> new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
            throw new IllegalStateException("app bug");
        }));
        assertEquals(0, res.body.size());
        assertTrue(evs.isEmpty());
    }

    @Test
    void asyncGoesLiveWithAnEventAndRecordsAtCompletion() throws Exception {
        List<Event> evs = new ArrayList<>();
        List<AsyncListener> listeners = new ArrayList<>();
        AsyncContext ac = (AsyncContext) Proxy.newProxyInstance(TripwireTest.class.getClassLoader(), new Class<?>[] {AsyncContext.class}, (p, m, a) -> {
            if (m.getName().equals("addListener")) listeners.add((AsyncListener) a[0]);
            return null;
        });
        Map<String, Function<Object[], Object>> extra = new LinkedHashMap<>();
        extra.put("isAsyncStarted", a -> true);
        extra.put("getAsyncContext", a -> ac);
        Res res = new Res();
        HttpServletResponse[] later = {null};
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), extra), res.proxy(), (rq, rs) -> {
            rs.getOutputStream().write("head ".getBytes(StandardCharsets.UTF_8));
            later[0] = (HttpServletResponse) rs;
        });
        assertEquals("head ", res.body.toString(StandardCharsets.UTF_8), "held bytes go out when the app goes async");
        assertEquals(List.of("not_scannable"), evs.stream().map(Event::action).toList());
        later[0].getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
        for (AsyncListener l : new ArrayList<>(listeners)) l.onComplete(new AsyncEvent(ac));
        assertEquals(List.of("not_scannable", "observed"), evs.stream().map(Event::action).toList());
    }

    // ---- FIX-LIST-XDB items 10-14 and the large-write residual ------------------------------------------------------

    static List<String> actions(List<Event> evs) { return evs.stream().map(Event::action).toList(); }

    @Test
    void printResetPrintSendsOnlyWhatFollowsTheReset() throws Exception {
        for (Mode mode : new Mode[] {Mode.BLOCK, Mode.OBSERVE}) {
            for (boolean full : new boolean[] {true, false}) {
                List<Event> evs = new ArrayList<>();
                Res res = new Res();
                new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
                    HttpServletResponse hr = (HttpServletResponse) rs;
                    hr.getWriter().print("secret " + MARK);
                    if (full) hr.reset();
                    else hr.resetBuffer();
                    hr.getWriter().print("ok");
                });
                assertEquals(200, res.status, mode + " full=" + full);
                assertEquals("ok", res.body.toString(StandardCharsets.UTF_8), mode + " full=" + full);
                assertEquals(List.of(), actions(evs), mode + " full=" + full);
            }
        }
    }

    @Test
    void writerThenFlushBufferIsScannedFirst() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.getWriter().print("row," + MARK);
            rs.flushBuffer();
            rs.getWriter().print("after");
        });
        assertEquals(403, res.status);
        assertEquals("Forbidden", res.body.toString(StandardCharsets.UTF_8));
        assertEquals(List.of("blocked"), actions(evs));
        // the writer's own flush too
        evs.clear();
        Res res2 = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res2.proxy(), (rq, rs) -> {
            rs.getWriter().print(MARK);
            rs.getWriter().flush();
        });
        assertEquals(403, res2.status);
    }

    @Test
    void aResponseInAnotherCharsetIsScannedInIt() throws Exception {
        for (String cs : new String[] {"UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32"}) {
            for (boolean viaWriter : new boolean[] {true, false}) {
                List<Event> evs = new ArrayList<>();
                Res res = new Res();
                new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
                    rs.setContentType("text/plain; charset=" + cs);
                    if (viaWriter) rs.getWriter().print("{\"k\":\"" + MARK + "\"}");
                    else rs.getOutputStream().write(("{\"k\":\"" + MARK + "\"}").getBytes(cs));
                });
                assertEquals(403, res.status, cs + " writer=" + viaWriter);
                assertEquals(List.of("blocked"), actions(evs), cs + " writer=" + viaWriter);
            }
        }
        // a UTF-16 byte-order mark is honoured whatever the charset says
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        new XDefendFilter(guard(Mode.OBSERVE, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(),
                (rq, rs) -> rs.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_16)));
        assertEquals(List.of("observed"), actions(evs));
    }

    @Test
    void aCharsetTheJvmCannotDecodeIsNotSilent() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.setContentType("text/plain; charset=x-no-such-charset");
            rs.getOutputStream().write("hello".getBytes(StandardCharsets.UTF_8));
        });
        assertEquals(200, res.status);
        assertEquals("hello", res.body.toString(StandardCharsets.UTF_8));
        assertEquals(List.of("not_scannable"), actions(evs));
        // its UTF-8 scan still refuses an ASCII marker
        evs.clear();
        Res res2 = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res2.proxy(), (rq, rs) -> {
            rs.setContentType("text/plain; charset=x-no-such-charset");
            rs.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
        });
        assertEquals(403, res2.status);
        assertEquals(List.of("blocked"), actions(evs));
    }

    @Test
    void sendErrorMessageIsScanned() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.getOutputStream().write("partial".getBytes(StandardCharsets.UTF_8));
            ((HttpServletResponse) rs).sendError(500, "lookup failed for " + MARK);
        });
        assertEquals(403, res.status);
        assertNull(res.errorMsg);
        assertEquals("Forbidden", res.body.toString(StandardCharsets.UTF_8));
        assertEquals(List.of("blocked"), actions(evs));
        // observe: delivered, recorded
        evs.clear();
        Res res2 = new Res();
        new XDefendFilter(guard(Mode.OBSERVE, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res2.proxy(),
                (rq, rs) -> ((HttpServletResponse) rs).sendError(500, "lookup failed for " + MARK));
        assertEquals(500, res2.status);
        assertEquals("lookup failed for " + MARK, res2.errorMsg);
        assertEquals(List.of("observed"), actions(evs));
        // a clean message passes as before
        evs.clear();
        Res res3 = new Res();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res3.proxy(),
                (rq, rs) -> ((HttpServletResponse) rs).sendError(404, "not here"));
        assertEquals(404, res3.status);
        assertEquals("not here", res3.errorMsg);
        assertEquals(List.of(), actions(evs));
    }

    @Test
    void startAsyncHandsTheWrappedResponseInBothModes() throws Exception {
        for (Mode mode : new Mode[] {Mode.OBSERVE, Mode.BLOCK}) {
            List<Event> evs = new ArrayList<>();
            List<AsyncListener> listeners = new ArrayList<>();
            boolean[] started = {false};
            Object[] pair = new Object[2];
            AsyncContext ac = (AsyncContext) Proxy.newProxyInstance(TripwireTest.class.getClassLoader(), new Class<?>[] {AsyncContext.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "addListener": listeners.add((AsyncListener) a[0]); return null;
                    case "getResponse": return pair[1];
                    case "getRequest": return pair[0];
                    default: return null;
                }
            });
            Map<String, Function<Object[], Object>> extra = new LinkedHashMap<>();
            extra.put("startAsync", a -> {
                started[0] = true;
                if (a != null && a.length == 2) {
                    pair[0] = a[0];
                    pair[1] = a[1];
                }
                return ac;
            });
            extra.put("isAsyncStarted", a -> started[0]);
            extra.put("getAsyncContext", a -> ac);
            Res res = new Res();
            AsyncContext[] got = {null};
            new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), extra), res.proxy(), (rq, rs) -> got[0] = rq.startAsync());
            assertTrue(pair[1] instanceof TripResponse, mode + ": the async context holds the wrapped response");
            got[0].getResponse().getOutputStream().write(("late " + MARK).getBytes(StandardCharsets.UTF_8));
            for (AsyncListener l : new ArrayList<>(listeners)) l.onComplete(new AsyncEvent(ac));
            // XD022 supersedes the old block-mode "not_scannable, observed": the response is held through the async cycle,
            // so the marker written after startAsync is refused when the cycle ends (TripwireAsyncXd022Test has the rest)
            assertEquals(mode == Mode.BLOCK ? "Forbidden" : "late " + MARK, res.body.toString(StandardCharsets.UTF_8));
            List<String> want = mode == Mode.BLOCK ? List.of("blocked") : List.of("observed");
            assertEquals(want, actions(evs), mode.toString());
        }
    }

    @Test
    void oneLargeWriteIsNeverHeldPastMaxScan() throws Exception {
        List<Event> evs = new ArrayList<>();
        Res res = new Res();
        byte[] big = new byte[10_000];
        java.util.Arrays.fill(big, (byte) 'x');
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), 256.0)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
            rs.getOutputStream().write(new byte[200]);
            rs.getOutputStream().write(big);
        });
        assertEquals(200, res.status);
        assertEquals(10_200, res.body.size());
        assertEquals(List.of(256, 10_200 - 256), res.writeSizes, "the held window is replayed, the rest of the write streams");
        assertEquals(List.of(), actions(evs));
        // a marker inside the window of that one write is still refused
        Res res2 = new Res();
        byte[] marked = big.clone();
        System.arraycopy(MARK.getBytes(StandardCharsets.UTF_8), 0, marked, 100, MARK.length());
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), 256.0)).doFilter(get(List.of(), null), res2.proxy(),
                (rq, rs) -> rs.getOutputStream().write(marked));
        assertEquals(403, res2.status);
        assertEquals("Forbidden", res2.body.toString(StandardCharsets.UTF_8));
    }
}
