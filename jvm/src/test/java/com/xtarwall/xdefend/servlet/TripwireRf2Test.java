package com.xtarwall.xdefend.servlet;

import static com.xtarwall.xdefend.servlet.TripwireTest.MARK;
import static com.xtarwall.xdefend.servlet.TripwireTest.get;
import static com.xtarwall.xdefend.servlet.TripwireTest.guard;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.Feeds;
import com.xtarwall.xdefend.Mode;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpUpgradeHandler;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** RF-2 (REVIEW-XD-PR47): BOM sniff, offload headers, reasons, upgrade, ERROR-dispatch warning. */
class TripwireRf2Test {
    static List<String> shape(List<Event> evs) {
        List<String> out = new ArrayList<>();
        for (Event e : evs) out.add(e.action() + (e.reason().isEmpty() ? "" : ":" + e.reason()) + (e.action().equals("not_scannable") ? "" : "/" + e.ref()));
        return out;
    }

    static byte[] withBom(byte[] bom, String text, String cs) {
        byte[] t = text.getBytes(Charset.forName(cs));
        byte[] out = new byte[bom.length + t.length];
        System.arraycopy(bom, 0, out, 0, bom.length);
        System.arraycopy(t, 0, out, bom.length, t.length);
        return out;
    }

    @Test
    void aBomOverridesTheDeclaredCharset() throws Exception {
        String text = "<p>" + MARK + "</p>";
        Map<String, byte[]> bodies = new LinkedHashMap<>();
        bodies.put("utf-16le", withBom(new byte[] {(byte) 0xFF, (byte) 0xFE}, text, "UTF-16LE"));
        bodies.put("utf-16be", withBom(new byte[] {(byte) 0xFE, (byte) 0xFF}, text, "UTF-16BE"));
        bodies.put("utf-32le", withBom(new byte[] {(byte) 0xFF, (byte) 0xFE, 0, 0}, text, "UTF-32LE"));
        bodies.put("utf-32be", withBom(new byte[] {0, 0, (byte) 0xFE, (byte) 0xFF}, text, "UTF-32BE"));
        for (Map.Entry<String, byte[]> b : bodies.entrySet()) {
            for (String ct : List.of("text/html; charset=utf-8", "text/html", "text/html; charset=iso-8859-1")) {
                for (Mode mode : List.of(Mode.BLOCK, Mode.OBSERVE)) {
                    List<Event> evs = new ArrayList<>();
                    TripwireTest.Res res = new TripwireTest.Res();
                    FilterChain app = (rq, rs) -> {
                        rs.setContentType(ct);
                        rs.getOutputStream().write(b.getValue());
                    };
                    new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), app);
                    String what = b.getKey() + " as " + ct + " " + mode;
                    if (mode == Mode.BLOCK) {
                        assertEquals(403, res.status, what);
                        assertEquals(List.of("blocked/1"), shape(evs), what);
                    } else {
                        assertEquals(200, res.status, what);
                        assertEquals(List.of("observed/1"), shape(evs), what);
                    }
                }
            }
        }
        // a clean BOM body is delivered with no event; a BOM not at the start is not sniffed
        List<Event> evs = new ArrayList<>();
        TripwireTest.Res res = new TripwireTest.Res();
        byte[] clean = withBom(new byte[] {(byte) 0xFF, (byte) 0xFE}, "clean page", "UTF-16LE");
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> rs.getOutputStream().write(clean));
        assertEquals(200, res.status);
        assertEquals(List.of(), shape(evs));
        com.xtarwall.xdefend.Tripwire tw = guard(Mode.BLOCK, new ArrayList<>(), new ArrayList<>(), null).tripwire();
        byte[] late = withBom(new byte[] {'x', (byte) 0xFF, (byte) 0xFE}, MARK, "UTF-16LE");
        assertEquals(0, tw.count(late, late.length));
    }

    @Test
    void anOffloadHeaderIsNotScannableOffloadEveryTime() throws Exception {
        for (String h : List.of("X-Accel-Redirect", "X-Sendfile", "X-LiteSpeed-Location", "X-Lighttpd-Send-File")) {
            for (Mode mode : List.of(Mode.BLOCK, Mode.OBSERVE)) {
                List<Event> evs = new ArrayList<>();
                List<Throwable> errs = new ArrayList<>();
                XDefendFilter f = new XDefendFilter(guard(mode, evs, errs, null));
                for (int i = 0; i < 2; i++) {
                    TripwireTest.Res res = new TripwireTest.Res();
                    f.doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> ((HttpServletResponse) rs).setHeader(h, "/protected/report.pdf"));
                    assertEquals(200, res.status, h);
                    assertEquals("/protected/report.pdf", res.headers.get(h.toLowerCase(java.util.Locale.ROOT)), "the offload response is delivered");
                }
                assertEquals(List.of("not_scannable:offload", "not_scannable:offload"), shape(evs), h + " " + mode);
                assertEquals(1, errs.size(), h + ": warned once");
                assertTrue(errs.get(0).getMessage().contains("front server") && !errs.get(0).getMessage().contains("/protected"));
            }
        }
        // a body the app wrote is still scanned: block refuses, observe records; a blank value is no offload
        for (Mode mode : List.of(Mode.BLOCK, Mode.OBSERVE)) {
            List<Event> evs = new ArrayList<>();
            TripwireTest.Res res = new TripwireTest.Res();
            new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), (rq, rs) -> {
                ((HttpServletResponse) rs).setHeader("X-Sendfile", "/f");
                rs.getOutputStream().write(("x " + MARK).getBytes(StandardCharsets.UTF_8));
            });
            assertEquals(mode == Mode.BLOCK ? 403 : 200, res.status);
            // refused: never reaches the front server, only the blocked event (as guard.js)
            assertEquals(mode == Mode.BLOCK ? List.of("blocked/1") : List.of("not_scannable:offload", "observed/1"), shape(evs));
            evs.clear();
            new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> {
                ((HttpServletResponse) rs).setHeader("X-Accel-Redirect", "  ");
                rs.getOutputStream().write("ok".getBytes(StandardCharsets.UTF_8));
            });
            assertEquals(List.of(), shape(evs));
        }
    }

    @Test
    void notScannableEventsCarryAReasonAndFeedsDescribeIt() throws Exception {
        List<Event> evs = new ArrayList<>();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> {
            ((HttpServletResponse) rs).setHeader("Content-Encoding", "br");
            rs.getOutputStream().write("x".getBytes(StandardCharsets.UTF_8));
        });
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> {
            rs.setContentType("text/plain; charset=x-no-such-charset");
            rs.getOutputStream().write("plain".getBytes(StandardCharsets.UTF_8));
        });
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> {
            ((HttpServletResponse) rs).setStatus(206);
            rs.getOutputStream().write("part".getBytes(StandardCharsets.UTF_8));
        });
        assertEquals(List.of("not_scannable:encoding", "not_scannable:charset", "not_scannable:partial"), shape(evs));
        assertTrue(Feeds.describeFeedEvent(evs.get(1)).startsWith("Delivered an outgoing response in a charset"));
        assertTrue(Feeds.describeFeedEvent(evs.get(2)).startsWith("Delivered a partial (206)"));
        assertTrue(evs.get(0).toString().contains("reason=encoding"));
    }

    @Test
    void anUpgradedConnectionIsNotScannableUpgrade() throws Exception {
        for (Mode mode : List.of(Mode.BLOCK, Mode.OBSERVE)) {
            List<Event> evs = new ArrayList<>();
            List<Throwable> errs = new ArrayList<>();
            XDefendFilter f = new XDefendFilter(guard(mode, evs, errs, null));
            Map<String, Function<Object[], Object>> extra = Map.of("upgrade", a -> null);
            f.doFilter(get(List.<String[]>of(new String[] {"Upgrade", "websocket"}), extra), new TripwireTest.Res().proxy(),
                    (rq, rs) -> ((HttpServletRequest) rq).upgrade(HttpUpgradeHandler.class));
            f.doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> ((HttpServletResponse) rs).setStatus(101));
            assertEquals(List.of("not_scannable:upgrade", "not_scannable:upgrade"), shape(evs), mode.toString());
            assertEquals(1, errs.size());
        }
    }

    static HttpServletRequest dispatch(DispatcherType type) {
        return get(List.of(), Map.of("getDispatcherType", a -> type));
    }

    @Test
    void warnsOnceWhenAnErrorPageNeverPassesTheFilter() throws Exception {
        // not registered for ERROR: sendError, then the next request on this thread -> one warning
        List<Throwable> errs = new ArrayList<>();
        XDefendFilter f = new XDefendFilter(guard(Mode.BLOCK, new ArrayList<>(), errs, null));
        f.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> ((HttpServletResponse) rs).sendError(500, "boom"));
        assertEquals(0, errs.size(), "no warning before the next request");
        f.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> rs.getOutputStream().write("ok".getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, errs.size());
        assertTrue(errs.get(0).getMessage().contains("DispatcherType.ERROR"));
        f.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> ((HttpServletResponse) rs).sendError(500));
        f.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> {});
        assertEquals(1, errs.size(), "warned once per filter");

        // an app that throws: the container's error page is pending the same way (a fake request without getDispatcherType = REQUEST)
        List<Throwable> errs2 = new ArrayList<>();
        XDefendFilter f2 = new XDefendFilter(guard(Mode.BLOCK, new ArrayList<>(), errs2, null));
        assertThrows(IllegalStateException.class, () -> f2.doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> {
            throw new IllegalStateException("app failed");
        }));
        f2.doFilter(get(List.of(), null), new TripwireTest.Res().proxy(), (rq, rs) -> {});
        assertEquals(1, errs2.stream().filter(e -> String.valueOf(e.getMessage()).contains("DispatcherType.ERROR")).count());

        // registered for ERROR: the error dispatch follows on this thread first -> never a warning
        List<Throwable> errs3 = new ArrayList<>();
        XDefendFilter f3 = new XDefendFilter(guard(Mode.BLOCK, new ArrayList<>(), errs3, null));
        f3.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> ((HttpServletResponse) rs).sendError(500, "boom"));
        f3.doFilter(dispatch(DispatcherType.ERROR), new TripwireTest.Res().proxy(), (rq, rs) -> rs.getOutputStream().write("error page".getBytes(StandardCharsets.UTF_8)));
        f3.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> ((HttpServletResponse) rs).sendError(500));
        f3.doFilter(dispatch(DispatcherType.REQUEST), new TripwireTest.Res().proxy(), (rq, rs) -> {});
        assertFalse(errs3.stream().anyMatch(e -> String.valueOf(e.getMessage()).contains("DispatcherType.ERROR")), errs3.toString());
    }

    // ---- FIX-LIST-XDB #25: block mode reports an offload header on sendError / sendRedirect / async ----------------

    @Test
    void blockModeReportsAnOffloadOnSendErrorAndSendRedirect() throws Exception {
        List<FilterChain> apps = List.of(
            (rq, rs) -> { ((HttpServletResponse) rs).setHeader("X-Sendfile", "/f"); ((HttpServletResponse) rs).sendError(404); },
            (rq, rs) -> { ((HttpServletResponse) rs).setHeader("X-Sendfile", "/f"); ((HttpServletResponse) rs).sendError(404, "gone"); },
            (rq, rs) -> { ((HttpServletResponse) rs).setHeader("X-Accel-Redirect", "/f"); ((HttpServletResponse) rs).sendRedirect("/next"); },
            (rq, rs) -> {
                ((HttpServletResponse) rs).setHeader("X-Sendfile", "/f");
                rs.getOutputStream().write("held".getBytes(StandardCharsets.UTF_8));
                ((HttpServletResponse) rs).sendError(500);
            });
        int i = 0;
        for (FilterChain app : apps) {
            for (Mode mode : List.of(Mode.BLOCK, Mode.OBSERVE)) {
                List<Event> evs = new ArrayList<>();
                TripwireTest.Res res = new TripwireTest.Res();
                new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), null), res.proxy(), app);
                assertEquals(List.of("not_scannable:offload"), shape(evs), "app " + i + " " + mode);
            }
            i++;
        }
    }

    static Map<String, Function<Object[], Object>> asyncRequest(List<AsyncListener> listeners, AsyncContext[] ctx) {
        AsyncContext ac = (AsyncContext) java.lang.reflect.Proxy.newProxyInstance(TripwireRf2Test.class.getClassLoader(), new Class<?>[] {AsyncContext.class}, (p, m, a) -> {
            if (m.getName().equals("addListener")) listeners.add((AsyncListener) a[0]);
            return null;
        });
        ctx[0] = ac;
        Map<String, Function<Object[], Object>> extra = new LinkedHashMap<>();
        extra.put("isAsyncStarted", a -> true);
        extra.put("getAsyncContext", a -> ac);
        return extra;
    }

    @Test
    void blockModeReportsAnOffloadOnAsyncBeforeAndAfterDoFilter() throws Exception {
        for (boolean before : List.of(true, false)) {
            for (Mode mode : List.of(Mode.BLOCK, Mode.OBSERVE)) {
                List<Event> evs = new ArrayList<>();
                List<AsyncListener> listeners = new ArrayList<>();
                AsyncContext[] ac = {null};
                HttpServletResponse[] later = {null};
                new XDefendFilter(guard(mode, evs, new ArrayList<>(), null)).doFilter(get(List.of(), asyncRequest(listeners, ac)), new TripwireTest.Res().proxy(), (rq, rs) -> {
                    if (before) ((HttpServletResponse) rs).setHeader("X-Sendfile", "/f");
                    later[0] = (HttpServletResponse) rs;
                });
                if (!before) later[0].setHeader("X-Sendfile", "/f");
                for (AsyncListener l : new ArrayList<>(listeners)) l.onComplete(new AsyncEvent(ac[0]));
                List<String> got = shape(evs);
                assertEquals(1, got.stream().filter("not_scannable:offload"::equals).count(), (before ? "before " : "after ") + mode + " " + got);
                assertFalse(got.stream().anyMatch(x -> x.startsWith("blocked") || x.startsWith("observed")), got.toString());
            }
        }
    }
}
