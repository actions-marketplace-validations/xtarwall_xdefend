package com.xtarwall.xdefend.servlet;

import static com.xtarwall.xdefend.servlet.TripwireTest.MARK;
import static com.xtarwall.xdefend.servlet.TripwireTest.get;
import static com.xtarwall.xdefend.servlet.TripwireTest.guard;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.Mode;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * XD022: an async servlet's response is held like a synchronous one when startAsync goes through the guard's request:
 * AsyncContext.complete() decides what is held first (block: a hit is refused with the 403, a clean body goes out;
 * observe: recorded), a full window still decides at once (over-budget), a timeout decides it, and only the paths the
 * guard cannot hold (an async dispatch, non-blocking output) go live with a not_scannable "async" event.
 */
class TripwireAsyncXd022Test {
    /** a container's async support: what the app's startAsync / complete / dispatch reached */
    static final class Container {
        boolean started;
        Object response;
        final List<String> calls = new ArrayList<>();
        final List<AsyncListener> listeners = new ArrayList<>();
        final AsyncContext real = (AsyncContext) Proxy.newProxyInstance(TripwireAsyncXd022Test.class.getClassLoader(), new Class<?>[] {AsyncContext.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "addListener": listeners.add((AsyncListener) a[0]); return null;
                case "complete": case "dispatch": calls.add(m.getName()); return null;
                case "getResponse": return response;
                case "hashCode": return System.identityHashCode(p);
                case "equals": return p == a[0];
                default: return null;
            }
        });

        Map<String, Function<Object[], Object>> extra() {
            Map<String, Function<Object[], Object>> x = new LinkedHashMap<>();
            x.put("startAsync", a -> {
                started = true;
                if (a != null && a.length == 2) response = a[1];
                return real;
            });
            x.put("isAsyncStarted", a -> started);
            x.put("getAsyncContext", a -> real);
            return x;
        }

        void fire(String what) {
            for (AsyncListener l : new ArrayList<>(listeners)) {
                try {
                    if (what.equals("timeout")) l.onTimeout(new AsyncEvent(real));
                    else l.onComplete(new AsyncEvent(real));
                } catch (java.io.IOException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
    }

    interface Later {
        void run(AsyncContext ac, HttpServletResponse res) throws Exception;
    }

    /** the app starts async in doFilter, then (after doFilter returned, as on another thread) runs `later` */
    static Object[] run(Mode mode, Double maxScan, Later later) throws Exception {
        List<Event> evs = new ArrayList<>();
        Container c = new Container();
        TripwireTest.Res res = new TripwireTest.Res();
        AsyncContext[] ac = {null};
        new XDefendFilter(guard(mode, evs, new ArrayList<>(), maxScan)).doFilter(get(List.of(), c.extra()), res.proxy(), (rq, rs) -> {
            ac[0] = ((HttpServletRequest) rq).startAsync();
            assertSame(ac[0], ((HttpServletRequest) rq).getAsyncContext(), "getAsyncContext hands back the guard's context");
        });
        List<String> afterFilter = evs.stream().map(Event::action).toList();
        later.run(ac[0], (HttpServletResponse) ac[0].getResponse());
        return new Object[] {res, evs, c, afterFilter};
    }

    static List<String> actions(Object[] r) {
        @SuppressWarnings("unchecked") List<Event> evs = (List<Event>) r[1];
        return evs.stream().map(e -> e.action() + (e.reason() == null || e.reason().isEmpty() ? "" : ":" + e.reason())).toList();
    }

    static String body(Object[] r) { return ((TripwireTest.Res) r[0]).body.toString(StandardCharsets.UTF_8); }

    static int status(Object[] r) { return ((TripwireTest.Res) r[0]).status; }

    @Test
    void blockModeRefusesAMarkerWrittenAfterStartAsyncBeforeTheContainerCompletes() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write("rows ".getBytes(StandardCharsets.UTF_8));
            res.getWriter().print("secret " + MARK);
            ac.complete();
        });
        assertEquals(List.of(), r[3], "no not_scannable 'async' when doFilter returns: the response is still held");
        assertEquals(403, status(r));
        assertEquals("Forbidden", body(r));
        assertEquals(List.of("blocked"), actions(r));
        assertEquals(List.of("complete"), ((Container) r[2]).calls, "the container completes after the decision");
    }

    @Test
    void cleanTwinIsDeliveredWholeAtComplete() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write("rows ".getBytes(StandardCharsets.UTF_8));
            res.getWriter().print("nothing here");
            ac.complete();
        });
        assertEquals(200, status(r));
        assertEquals("rows nothing here", body(r));
        assertEquals(List.of(), actions(r));
        assertEquals(List.of("complete"), ((Container) r[2]).calls);
    }

    @Test
    void heldBytesWaitForCompleteNotForDoFilter() throws Exception {
        TripwireTest.Res[] seen = {null};
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> res.getOutputStream().write("head ".getBytes(StandardCharsets.UTF_8)));
        seen[0] = (TripwireTest.Res) r[0];
        assertEquals("", seen[0].body.toString(StandardCharsets.UTF_8), "still held: nothing on the wire before complete");
    }

    @Test
    void observeModeRecordsAtComplete() throws Exception {
        Object[] r = run(Mode.OBSERVE, null, (ac, res) -> {
            res.getOutputStream().write(("a " + MARK + " b").getBytes(StandardCharsets.UTF_8));
            ac.complete();
        });
        assertEquals(200, status(r));
        assertEquals("a " + MARK + " b", body(r));
        // PR #79 review item 1: observe mode counts up to the cycle's end (a write after complete() is still seen), so
        // the window is recorded at onComplete, which the container always fires
        assertEquals(List.of(), actions(r), "recorded at onComplete, not at complete()");
        ((Container) r[2]).fire("complete");
        assertEquals(List.of("observed"), actions(r));
    }

    @Test
    void overBudgetAFullWindowDecidesAtOnceAndTheRestStreams() throws Exception {
        String big = "x".repeat(300);
        Object[] r = run(Mode.BLOCK, 256.0, (ac, res) -> {
            res.getOutputStream().write(big.getBytes(StandardCharsets.UTF_8));
            res.getOutputStream().write((" " + MARK).getBytes(StandardCharsets.UTF_8));
            ac.complete();
        });
        assertEquals(200, status(r));
        assertEquals(big + " " + MARK, body(r), "past maxScan the scan is bounded, as documented");
        assertEquals(List.of(), actions(r));
        // a marker inside the window of an over-budget body is refused before anything leaves
        Object[] r2 = run(Mode.BLOCK, 256.0, (ac, res) -> {
            res.getOutputStream().write((MARK + big).getBytes(StandardCharsets.UTF_8));
            ac.complete();
        });
        assertEquals(403, status(r2));
        assertEquals("Forbidden", body(r2));
        assertEquals(List.of("blocked"), actions(r2));
    }

    @Test
    void aTimeoutDecidesWhatIsHeld() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write(("late " + MARK).getBytes(StandardCharsets.UTF_8));
        });
        ((Container) r[2]).fire("timeout");
        assertEquals(403, status(r));
        assertEquals("Forbidden", body(r));
        assertEquals(List.of("blocked"), actions(r));
    }

    /**
     * XD022B (automatic review item 2): a timeout page the app writes AFTER the guard's timeout decision. Block mode: the
     * decision was final, so the response is terminal (as Go after done): the late bytes are refused (never delivered)
     * with one late_write_refused event; observe mode records the marker as before.
     */
    @Test
    void aTimeoutPageWrittenAfterTheGuardsListenerIsRefusedInBlockModeRecordedInObserveMode() throws Exception {
        for (Mode mode : new Mode[] {Mode.BLOCK, Mode.OBSERVE}) {
            HttpServletResponse[] out = {null};
            Object[] r = run(mode, null, (ac, res) -> {
                res.getOutputStream().write("rows ".getBytes(StandardCharsets.UTF_8));
                out[0] = res;
            });
            // the app's own timeout listener, added after the guard's (as when it registers on the real context later)
            ((Container) r[2]).listeners.add(new AsyncListener() {
                @Override public void onTimeout(AsyncEvent e) throws java.io.IOException {
                    out[0].getWriter().print("error " + MARK);
                }

                @Override public void onComplete(AsyncEvent e) {}

                @Override public void onError(AsyncEvent e) {}

                @Override public void onStartAsync(AsyncEvent e) {}
            });
            ((Container) r[2]).fire("timeout");
            ((Container) r[2]).fire("complete");
            if (mode == Mode.BLOCK) {
                assertEquals("rows ", body(r), "block: the late timeout page never leaves");
                assertEquals(List.of("late_write_refused"), actions(r), "block: never silent");
            } else {
                assertEquals("rows error " + MARK, body(r), mode.toString());
                assertEquals(List.of("observed"), actions(r), mode + ": never silent");
            }
        }
    }

    @Test
    void afterATimeoutDecisionBlockModeIsTerminalForStreamWriterAndFlush() throws Exception {
        HttpServletResponse[] out = {null};
        AsyncContext[] ctx = {null};
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write("rows ".getBytes(StandardCharsets.UTF_8));
            out[0] = res;
            ctx[0] = ac;
        });
        ((Container) r[2]).fire("timeout"); // the guard's listener decides: the clean head goes out
        out[0].getOutputStream().write(("a " + MARK).getBytes(StandardCharsets.UTF_8));
        out[0].getWriter().print("b " + MARK);
        out[0].getWriter().flush();
        out[0].flushBuffer();
        ctx[0].complete();
        assertEquals(200, status(r));
        assertEquals("rows ", body(r));
        assertEquals(List.of("late_write_refused"), actions(r), "one event per response");
        assertEquals(List.of("complete"), ((Container) r[2]).calls);
    }

    @Test
    void aTimeoutWithNothingHeldKeepsHoldingSoALaterMarkerIsStillRefused() throws Exception {
        HttpServletResponse[] out = {null};
        AsyncContext[] ctx = {null};
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            out[0] = res;
            ctx[0] = ac;
        });
        ((Container) r[2]).fire("timeout"); // nothing held: nothing decided, nothing left
        out[0].getWriter().print("error " + MARK);
        ctx[0].complete();
        assertEquals(403, status(r));
        assertEquals("Forbidden", body(r));
        assertEquals(List.of("blocked"), actions(r));
    }

    @Test
    void aCycleCompletedOutsideTheGuardsContextStillDecides() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> res.getOutputStream().write("rows".getBytes(StandardCharsets.UTF_8)));
        ((Container) r[2]).fire("complete");
        assertEquals("rows", body(r));
        assertEquals(List.of(), actions(r));
    }

    @Test
    void anAsyncDispatchGoesLiveWithANotScannableEvent() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write("head ".getBytes(StandardCharsets.UTF_8));
            ac.dispatch("/next");
        });
        assertEquals("head ", body(r));
        assertEquals(List.of("not_scannable:async"), actions(r));
        assertEquals(List.of("dispatch"), ((Container) r[2]).calls);
        // a marker held before the dispatch is still refused
        Object[] r2 = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
            ac.dispatch();
        });
        assertEquals(403, status(r2));
        assertEquals(List.of("blocked"), actions(r2));
    }

    @Test
    void nonBlockingOutputGoesLiveWithANotScannableEvent() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            res.getOutputStream().write("head ".getBytes(StandardCharsets.UTF_8));
            res.getOutputStream().setWriteListener(new WriteListener() {
                @Override public void onWritePossible() {}

                @Override public void onError(Throwable t) {}
            });
            res.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
            ac.complete();
        });
        assertEquals("head " + MARK, body(r));
        ((Container) r[2]).fire("complete"); // recorded at the cycle's end (PR #79 review item 1)
        assertEquals(List.of("not_scannable:async", "observed"), actions(r));
    }

    @Test
    void anAsyncContextTheGuardDidNotHandOutKeepsTheOldEvent() throws Exception {
        // the app calls startAsync(req, rawResponse) on a response that does not pass through the guard's
        List<Event> evs = new ArrayList<>();
        Container c = new Container();
        TripwireTest.Res res = new TripwireTest.Res();
        HttpServletResponse raw = new TripwireTest.Res().proxy();
        new XDefendFilter(guard(Mode.BLOCK, evs, new ArrayList<>(), null)).doFilter(get(List.of(), c.extra()), res.proxy(), (rq, rs) -> {
            rs.getOutputStream().write("head ".getBytes(StandardCharsets.UTF_8));
            AsyncContext ac = ((HttpServletRequest) rq).startAsync(rq, raw);
            assertSame(c.real, ac);
        });
        assertEquals("head ", res.body.toString(StandardCharsets.UTF_8));
        assertTrue(evs.stream().anyMatch(e -> "async".equals(e.reason())));
    }

    // ---- PR #79 review (final round): reviewer repros (ReviewXd79Test) as assertions ----------------------------------

    /**
     * Review item 1: complete() decided a clean held body, then a write lands before the container finishes the
     * completion (another app thread, or code after complete()). Block mode: terminal (refused, one late_write_refused
     * event; was delivered with no event at all). Observe mode: counted until onComplete, the marker is "observed".
     */
    @Test
    void aWriteAfterCompleteDecidedIsRefusedInBlockModeCountedInObserveMode() throws Exception {
        for (Mode mode : new Mode[] {Mode.BLOCK, Mode.OBSERVE}) {
            Object[] r = run(mode, null, (ac, res) -> {
                res.getOutputStream().write("clean head ".getBytes(StandardCharsets.UTF_8));
                ac.complete(); // decision made; the container's completion is still pending
                res.getOutputStream().write(("late " + MARK).getBytes(StandardCharsets.UTF_8));
                res.getWriter().print("more " + MARK);
                res.flushBuffer();
            });
            ((Container) r[2]).fire("complete");
            assertEquals(200, status(r), mode.toString());
            if (mode == Mode.BLOCK) {
                assertEquals("clean head ", body(r), "block: the late write never leaves");
                assertEquals(List.of("late_write_refused"), actions(r), "block: never silent, one event");
            } else {
                assertEquals("clean head late " + MARK + "more " + MARK, body(r));
                assertEquals(List.of("observed"), actions(r), "observe: counted until onComplete");
            }
        }
        // nothing held at complete(): an empty body went live, a later write is refused the same way
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
            ac.complete();
            res.getOutputStream().write(MARK.getBytes(StandardCharsets.UTF_8));
        });
        ((Container) r[2]).fire("complete");
        assertEquals("", body(r));
        assertEquals(List.of("late_write_refused"), actions(r));
    }

    /**
     * Review item 2 (main case): the app's timeout listener (added while the servlet ran, so it fires before the
     * guard's) answers by dispatching; the dispatched request writes the timeout page. The guard already let the
     * response go live at the dispatch (released), so its timeout never makes it terminal: the page is delivered (was an
     * empty 200) and still counted (a marker in it is "observed").
     */
    @Test
    void aTimeoutAnsweredByADispatchDeliversTheTimeoutPage() throws Exception {
        for (String page : new String[] {"timeout page", "timeout " + MARK}) {
            AsyncContext[] acs = {null};
            Object[] r = run(Mode.BLOCK, null, (ac, res) -> acs[0] = ac);
            Container c = (Container) r[2];
            c.listeners.add(0, new AsyncListener() {
                @Override public void onTimeout(AsyncEvent e) { acs[0].dispatch(); }

                @Override public void onComplete(AsyncEvent e) {}

                @Override public void onError(AsyncEvent e) {}

                @Override public void onStartAsync(AsyncEvent e) {}
            });
            c.fire("timeout");
            HttpServletResponse res = (HttpServletResponse) c.real.getResponse();
            res.getOutputStream().write(page.getBytes(StandardCharsets.UTF_8));
            c.fire("complete");
            assertEquals(200, status(r));
            assertEquals(page, body(r), "the timeout page is delivered");
            assertEquals(page.contains(MARK) ? List.of("not_scannable:async", "observed") : List.of("not_scannable:async"), actions(r));
        }
    }

    /**
     * Review item 2 (second case): hold, dispatch, the dispatched servlet starts async again (the container re-fires
     * onStartAsync and the guard's listener re-adds itself FIRST), then the app's own listener writes a timeout page.
     * The guard's timeout on that cycle does not make the response terminal: the page is delivered and counted.
     */
    @Test
    void aSecondAsyncCycleTimeoutPageIsDelivered() throws Exception {
        for (String page : new String[] {"please retry", "please retry " + MARK}) {
            Object[] r = run(Mode.BLOCK, null, (ac, res) -> {
                res.getOutputStream().write("head ".getBytes(StandardCharsets.UTF_8));
                ac.dispatch();
            });
            Container c = (Container) r[2];
            List<AsyncListener> old = new ArrayList<>(c.listeners);
            c.listeners.clear();
            for (AsyncListener l : old) l.onStartAsync(new AsyncEvent(c.real));
            HttpServletResponse res = (HttpServletResponse) c.real.getResponse();
            c.listeners.add(new AsyncListener() {
                @Override public void onTimeout(AsyncEvent e) throws java.io.IOException {
                    res.getOutputStream().write(page.getBytes(StandardCharsets.UTF_8));
                }

                @Override public void onComplete(AsyncEvent e) {}

                @Override public void onError(AsyncEvent e) {}

                @Override public void onStartAsync(AsyncEvent e) {}
            });
            c.fire("timeout");
            c.fire("complete");
            assertEquals("head " + page, body(r));
            assertEquals(page.contains(MARK) ? List.of("not_scannable:async", "observed") : List.of("not_scannable:async"), actions(r));
        }
    }

    /**
     * Automatic review on XD022C, item 2: the app dispatches through the container's own context (as
     * AsyncEvent.getAsyncContext() hands it out), so the guard never saw a dispatch and still holds the response. A
     * second async cycle must not mark it released: the guard's timeout decides the held head, the decision is final in
     * block mode, and a marker written afterwards is refused with one late_write_refused event (was delivered).
     */
    @Test
    void aSecondCycleAfterADispatchTheGuardDidNotSeeKeepsHolding() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> res.getOutputStream().write("rows ".getBytes(StandardCharsets.UTF_8)));
        Container c = (Container) r[2];
        new AsyncEvent(c.real).getAsyncContext().dispatch(); // not through the guard's context
        List<AsyncListener> old = new ArrayList<>(c.listeners);
        c.listeners.clear();
        for (AsyncListener l : old) l.onStartAsync(new AsyncEvent(c.real)); // the dispatched servlet starts async again
        HttpServletResponse res = (HttpServletResponse) c.real.getResponse();
        c.fire("timeout"); // the guard decides what it still holds: the clean head goes out
        res.getOutputStream().write(("late " + MARK).getBytes(StandardCharsets.UTF_8));
        res.getWriter().print("more " + MARK);
        c.fire("complete");
        assertEquals(200, status(r));
        assertEquals("rows ", body(r), "block: the late marker never leaves");
        assertEquals(List.of("late_write_refused"), actions(r), "block: never silent, one event");
    }

    /** Review item 6: the blocked event is emitted before the reset, so a reset the container refuses still reports it */
    @Test
    void aRefusalWhoseResetFailsIsStillReported() throws Exception {
        Object[] r = run(Mode.BLOCK, null, (ac, res) -> res.getOutputStream().write(("x " + MARK).getBytes(StandardCharsets.UTF_8)));
        ((TripwireTest.Res) r[0]).committed = true; // the container committed its own error page (no listener completed)
        ((Container) r[2]).fire("complete");
        assertEquals(List.of("blocked"), actions(r), "the attempt is reported");
        assertTrue(!body(r).contains(MARK), "nothing held leaks");
    }
}
