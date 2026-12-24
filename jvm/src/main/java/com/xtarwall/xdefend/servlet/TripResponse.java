package com.xtarwall.xdefend.servlet;

import com.xtarwall.xdefend.Info;
import com.xtarwall.xdefend.Tripwire;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * The response tripwire's servlet side (see {@link Tripwire}). Block mode holds the body (never more than what the app
 * wrote until maxScan bytes) and keeps the response uncommitted, so a refusal can still reset it to a clean 403; observe
 * mode passes every byte through and counts the first maxScan. Never silent:
 * <ul>
 *   <li>a flush (flushBuffer, the stream's or the writer's flush) scans what is held first: a hit is refused, only a
 *       clean head goes live;</li>
 *   <li>a response that went live in block mode (text/event-stream, after a clean flush, an async servlet) keeps being
 *       counted up to maxScan, and a delivered marker is recorded as "observed";</li>
 *   <li>observe mode records as soon as maxScan bytes are seen, else when the app returns or throws (a client that
 *       disconnects early cannot skip the event);</li>
 *   <li>a Content-Encoding other than identity gets a not_scannable event every time.</li>
 * </ul>
 * Any error in the tripwire itself fails OPEN: what is held is delivered and onError is told.
 */
final class TripResponse extends HttpServletResponseWrapper {
    private static final int BUFFERING = 0, LIVE = 1, BLOCKED = 2;

    private final HttpServletResponse w;
    private final XDefend guard;
    private final Tripwire tw;
    private final Info info;
    private final boolean block;
    private final ByteArrayOutputStream held = new ByteArrayOutputStream();
    private final byte[] buf;
    private int n;
    private int state;
    private boolean checked, reported, unscannable, finishing, done;
    private Out out;
    private PrintWriter writer;

    TripResponse(HttpServletResponse w, XDefend guard, Tripwire tw, Info info, boolean block) {
        super(w);
        this.w = w;
        this.guard = guard;
        this.tw = tw;
        this.info = info;
        this.block = block;
        this.buf = new byte[tw.maxScan()];
        this.state = block ? BUFFERING : LIVE;
    }

    // ---- the state machine -------------------------------------------------------------------------------------------

    private void collect(byte[] b, int off, int len) {
        int room = buf.length - n;
        if (unscannable || room <= 0 || len <= 0) return;
        int k = Math.min(room, len);
        System.arraycopy(b, off, buf, n, k);
        n += k;
    }

    /** at the first byte: an encoded body is never scanned (an event each time); a block-mode SSE stream goes live */
    private void check() throws IOException {
        if (checked) return;
        checked = true;
        String enc = Tripwire.encoding(w.getHeader("Content-Encoding"));
        if (enc != null) {
            unscannable = true;
            reported = true;
            tw.notScannable(info, enc + "-encoded");
            live();
            return;
        }
        if (block && Tripwire.eventStream(w.getContentType())) live();
    }

    /** replays what is held and streams the rest (still counted up to maxScan) */
    private void live() throws IOException {
        if (state != BUFFERING) return;
        state = LIVE;
        byte[] h = held.toByteArray();
        held.reset();
        if (h.length > 0) w.getOutputStream().write(h);
    }

    private void refuse(int c) throws IOException {
        state = BLOCKED;
        held.reset();
        w.reset(); // never committed: the app's status, headers and Content-Length are discarded
        w.setStatus(Tripwire.refusalStatus());
        w.setContentType(com.xtarwall.xdefend.Response.contentType());
        w.getOutputStream().write(Tripwire.refusalText().getBytes(StandardCharsets.UTF_8));
        tw.event(info, "blocked", c);
        w.flushBuffer(); // committed: a later setStatus or setHeader from the app changes nothing
    }

    /** a held head is decided: a hit is refused, a clean one goes live */
    private void decide() throws IOException {
        int c = tw.count(buf, n);
        if (c > 0) {
            reported = true;
            refuse(c);
        } else {
            if (n >= buf.length) reported = true; // the whole window was scanned clean
            live();
        }
    }

    /** a live response's first maxScan bytes are counted once; a delivered marker is "observed" */
    private void report() {
        if (reported || unscannable) return;
        reported = true;
        int c = tw.count(buf, n);
        if (c > 0) tw.event(info, "observed", c);
    }

    private void failOpen(RuntimeException e) throws IOException {
        guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e));
        live();
    }

    void write(byte[] b, int off, int len) throws IOException {
        if (len <= 0 || state == BLOCKED) return;
        boolean appended = false;
        try {
            check();
            if (state == BUFFERING) {
                held.write(b, off, len);
                appended = true;
                collect(b, off, len);
                if (n >= buf.length) decide();
                return;
            }
            collect(b, off, len);
            if (n >= buf.length) report();
        } catch (RuntimeException e) {
            failOpen(e);
            if (appended) return; // this write was held and has just been replayed
        }
        if (state == LIVE) w.getOutputStream().write(b, off, len);
    }

    /** a flush scans what is held first: refuse on a hit, go live only when clean */
    void flushed() throws IOException {
        if (finishing || state == BLOCKED) return;
        if (state == BUFFERING) {
            try {
                check();
                if (state == BUFFERING) decide();
            } catch (RuntimeException e) {
                failOpen(e);
            }
            if (state == BLOCKED) return;
        }
        w.flushBuffer();
    }

    /** the app returned (or closed the stream): what is held is decided; a live response is counted */
    void finish() throws IOException {
        if (done) return;
        done = true;
        if (writer != null) {
            finishing = true;
            try {
                writer.flush(); // characters still in the writer's encoder reach write()
            } finally {
                finishing = false;
            }
        }
        try {
            if (state == BUFFERING) {
                if (held.size() == 0) {
                    state = LIVE; // an empty body: nothing to scan
                    return;
                }
                decide();
                if (state == LIVE) report();
                return;
            }
            if (state == LIVE && n > 0) report();
        } catch (RuntimeException e) {
            failOpen(e);
        }
    }

    /** the app threw: nothing held is sent (the container answers the error); what already went out is counted */
    void abort() {
        if (done) return;
        done = true;
        try {
            if (state == LIVE && n > 0) report();
        } catch (RuntimeException e) {
            guard.onError(e);
        }
    }

    /**
     * The app went async (startAsync): it writes after doFilter returns, so the response cannot be held to the end. In
     * block mode a refusal can no longer be guaranteed: what is held is scanned now (a hit is still refused), the rest
     * goes live with a not_scannable event; either mode counts what is delivered and records a marker when the async
     * cycle completes.
     */
    void async(HttpServletRequest r) throws IOException {
        try {
            if (writer != null) {
                finishing = true;
                try {
                    writer.flush();
                } finally {
                    finishing = false;
                }
            }
            if (state == BUFFERING) {
                if (held.size() > 0) decide();
                if (state == BLOCKED) return;
                state = LIVE;
                if (!reported && !unscannable) tw.notScannable(info, "async response, cannot be held");
            }
            r.getAsyncContext().addListener(new AsyncListener() {
                @Override public void onComplete(AsyncEvent e) { finishQuietly(); }

                @Override public void onError(AsyncEvent e) { finishQuietly(); }

                @Override public void onTimeout(AsyncEvent e) {}

                @Override public void onStartAsync(AsyncEvent e) {
                    if (e.getAsyncContext() != null) e.getAsyncContext().addListener(this);
                }
            });
        } catch (RuntimeException e) {
            failOpen(e);
        }
    }

    private void finishQuietly() {
        try {
            if (state == LIVE && n > 0) report();
            done = true;
        } catch (RuntimeException e) {
            guard.onError(e);
        }
    }

    // ---- the HttpServletResponse surface -----------------------------------------------------------------------------

    @Override public ServletOutputStream getOutputStream() {
        if (out == null) out = new Out();
        return out;
    }

    @Override public PrintWriter getWriter() throws UnsupportedEncodingException {
        if (writer == null) {
            String cs = w.getCharacterEncoding();
            writer = new PrintWriter(new OutputStreamWriter(getOutputStream(), cs == null ? "ISO-8859-1" : cs));
        }
        return writer;
    }

    @Override public boolean isCommitted() { return state == BUFFERING ? false : w.isCommitted(); }

    @Override public void flushBuffer() throws IOException { flushed(); }

    @Override public void resetBuffer() {
        if (state == BLOCKED) return;
        if (state == BUFFERING) {
            held.reset();
            n = 0;
            return;
        }
        w.resetBuffer();
    }

    @Override public void reset() {
        if (state == BLOCKED) return;
        if (state == BUFFERING) {
            held.reset();
            n = 0;
            checked = false;
        }
        w.reset();
    }

    /** the container's error page replaces the body: nothing the app wrote is sent */
    @Override public void sendError(int sc, String msg) throws IOException {
        if (state == BLOCKED) return;
        dropHeld();
        w.sendError(sc, msg);
    }

    @Override public void sendError(int sc) throws IOException {
        if (state == BLOCKED) return;
        dropHeld();
        w.sendError(sc);
    }

    @Override public void sendRedirect(String location) throws IOException {
        if (state == BLOCKED) return;
        dropHeld();
        w.sendRedirect(location);
    }

    private void dropHeld() {
        held.reset();
        if (state == BUFFERING) state = LIVE;
        reported = true;
    }

    @Override public void setStatus(int sc) { if (state != BLOCKED) w.setStatus(sc); }

    @Override public void setHeader(String name, String value) { if (state != BLOCKED) w.setHeader(name, value); }

    @Override public void addHeader(String name, String value) { if (state != BLOCKED) w.addHeader(name, value); }

    @Override public void setContentType(String type) { if (state != BLOCKED) w.setContentType(type); }

    @Override public void setContentLength(int len) { if (state != BLOCKED) w.setContentLength(len); }

    @Override public void setContentLengthLong(long len) { if (state != BLOCKED) w.setContentLengthLong(len); }

    final class Out extends ServletOutputStream {
        @Override public void write(int b) throws IOException { TripResponse.this.write(new byte[] {(byte) b}, 0, 1); }

        @Override public void write(byte[] b, int off, int len) throws IOException { TripResponse.this.write(b, off, len); }

        @Override public void flush() throws IOException { flushed(); }

        @Override public void close() throws IOException { finish(); }

        @Override public boolean isReady() { return state == BUFFERING || readyBelow(); }

        private boolean readyBelow() {
            try {
                return w.getOutputStream().isReady();
            } catch (IOException | RuntimeException e) {
                return true;
            }
        }

        @Override public void setWriteListener(WriteListener l) {
            try {
                w.getOutputStream().setWriteListener(l);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /**
     * The request the app sees in block mode: no Range / If-Range (a partial response could split a marker across two
     * requests) and Accept-Encoding: identity (an app that compresses would hand the guard bytes it cannot scan). The
     * filter's caller, and any compression the container does below the filter, still see the original request.
     */
    static final class TripRequest extends HttpServletRequestWrapper {
        TripRequest(HttpServletRequest r) { super(r); }

        static boolean hidden(String n) { return n != null && (n.equalsIgnoreCase("range") || n.equalsIgnoreCase("if-range")); }

        static boolean acceptEncoding(String n) { return n != null && n.equalsIgnoreCase("accept-encoding"); }

        @Override public String getHeader(String n) {
            if (hidden(n)) return null;
            if (acceptEncoding(n)) return "identity";
            return super.getHeader(n);
        }

        @Override public Enumeration<String> getHeaders(String n) {
            if (hidden(n)) return Collections.emptyEnumeration();
            if (acceptEncoding(n)) return Collections.enumeration(Collections.singletonList("identity"));
            return super.getHeaders(n);
        }

        @Override public Enumeration<String> getHeaderNames() {
            List<String> names = new ArrayList<>();
            boolean ae = false;
            Enumeration<String> e = super.getHeaderNames();
            while (e != null && e.hasMoreElements()) {
                String n = e.nextElement();
                if (hidden(n)) continue;
                ae |= acceptEncoding(n);
                names.add(n);
            }
            if (!ae) names.add("Accept-Encoding");
            return Collections.enumeration(names);
        }

        @Override public long getDateHeader(String n) { return hidden(n) ? -1 : super.getDateHeader(n); }

        @Override public int getIntHeader(String n) { return hidden(n) ? -1 : super.getIntHeader(n); }
    }
}
