package com.xtarwall.xdefend.servlet;

import com.xtarwall.xdefend.Info;
import com.xtarwall.xdefend.Tripwire;
import com.xtarwall.xdefend.XDefend;
import jakarta.servlet.AsyncContext;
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
import java.io.PrintWriter;
import java.io.UnsupportedEncodingException;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * The response tripwire's servlet side (see {@link Tripwire}). Block mode holds the body (never more than maxScan
 * bytes: a write that fills the window is decided at once and the rest of it streams live, still counted) and keeps
 * the response uncommitted, so a refusal can still reset it to a clean 403; observe mode passes every byte through and
 * counts the first maxScan. Never silent:
 * <ul>
 *   <li>the writer encodes every print straight into the byte path (nothing waits in an encoder), so a flush, a reset or
 *       the end of the response always sees exactly what was printed;</li>
 *   <li>a flush (flushBuffer, the stream's or the writer's flush) scans what is held first: a hit is refused, only a
 *       clean head goes live;</li>
 *   <li>the body is scanned as UTF-8 and in the response's charset (a charset this JVM cannot decode gets a
 *       not_scannable event when the UTF-8 scan is clean);</li>
 *   <li>a response that went live in block mode (text/event-stream, after a clean flush, an async dispatch) keeps being
 *       counted up to maxScan, and a delivered marker is recorded as "observed";</li>
 *   <li>observe mode records as soon as maxScan bytes are seen, else when the app returns or throws (a client that
 *       disconnects early cannot skip the event);</li>
 *   <li>sendError(sc, msg) scans msg: refused in block mode, recorded in observe mode (after the commit the container
 *       never sends msg, so it is not counted); one observed / blocked decision event per response;</li>
 *   <li>a Content-Encoding other than identity gets a not_scannable event every time (read from the app's headers
 *       before the first byte or flush leaves the guard, so an outer filter that sets one at commit cannot hide the
 *       body);</li>
 *   <li>a clean 206 / Content-Range partial body gets a not_scannable event (a marker may be split across ranges);</li>
 *   <li>an error page or redirect after bytes were delivered records a marker among them first.</li>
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
    private boolean checked, reported, unscannable, charsetNoted, done;
    /** one observed / blocked decision event per response (guard.js): set by the first one, later ones are dropped */
    private boolean decided;
    private boolean offloadNoted, upgradeNoted, errorSent;
    /** startAsync went through {@link TripRequest} with this response: complete() decides what is held (XD022) */
    private boolean asyncHeld;
    /** the app set a WriteListener (non-blocking output): held bytes cannot be written later, so it went live */
    private boolean nonBlocking;
    /**
     * block mode after a timeout / I/O error decided the async response (XD022B, as Go after done): later bytes (stream,
     * writer) and flushes are never delivered; one late_write_refused event per response (lateSeen)
     */
    private boolean terminal, lateSeen;
    /**
     * the guard let this async response go live unheld (an async dispatch, non-blocking output, a second async cycle):
     * a timeout or complete() then never makes it terminal, so a timeout page the dispatched request writes is delivered
     * (counted, a marker "observed"), as on base (PR #79 review item 2)
     */
    private boolean released;
    /** a listener records the window when the async cycle completes (finishQuietly at onComplete) */
    private boolean listening;
    private Out out;
    private Chars chars;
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
    /**
     * an offload header (X-Accel-Redirect, X-Sendfile, ...) with a value: one not_scannable "offload" event per response
     * (the front server sends a file the guard never sees). Scanning goes on: a held body is still refused on a hit.
     */
    private void offloadCheck() {
        if (offloadNoted || state == BLOCKED) return;
        String h = Tripwire.offload(w::getHeader);
        if (h != null) {
            offloadNoted = true;
            tw.notScannable(info, "offload", h);
        }
    }

    /** an upgraded connection (HttpServletRequest.upgrade, or a 101 status): one not_scannable "upgrade" event */
    void upgraded(String what) {
        if (upgradeNoted) return;
        upgradeNoted = true;
        try {
            tw.notScannable(info, "upgrade", what);
        } catch (RuntimeException e) {
            guard.onError(e); // fail open
        }
    }

    /** the app called sendError (the container then runs its error page, which this filter sees only on an ERROR dispatch) */
    boolean errorSent() { return errorSent; }

    private void check() throws IOException {
        if (checked) return;
        checked = true;
        // observe: the head leaves as written; block mode reports it in live(), or here when the response is already live
        if (!block || state == LIVE) offloadCheck();
        String enc = Tripwire.encoding(w.getHeader("Content-Encoding"));
        if (enc != null) {
            unscannable = true;
            reported = true;
            tw.notScannable(info, "encoding", enc + "-encoded");
            live();
            return;
        }
        if (block && Tripwire.eventStream(w.getContentType())) live();
    }

    /** the window counted in UTF-8 and in the response's own charset */
    private int scan() {
        return tw.count(buf, n, Tripwire.charset(w.getCharacterEncoding()));
    }

    /**
     * A clean scan of a non-empty window that was not a full reading says so, once per response (as guard.js): a charset
     * this JVM cannot decode (scanned as UTF-8 only), else a 206 / Content-Range partial body (only this range was seen;
     * a marker may be split across ranges).
     */
    private void cleanButPartly() {
        if (charsetNoted || unscannable || n == 0) return;
        String cs = w.getCharacterEncoding();
        if (!Tripwire.decodable(cs)) {
            charsetNoted = true;
            tw.notScannable(info, "charset", "charset " + cs);
            return;
        }
        String cr = w.getHeader("Content-Range");
        if (w.getStatus() == 206 || (cr != null && !cr.isEmpty())) {
            charsetNoted = true;
            tw.notScannable(info, "partial", "partial 206 / Content-Range");
        }
    }

    /** replays what is held and streams the rest (still counted up to maxScan) */
    private void live() throws IOException {
        if (state != BUFFERING) return;
        offloadCheck(); // the head leaves now: an offload header is reported (a refused response never offloads)
        state = LIVE;
        byte[] h = held.toByteArray();
        held.reset();
        if (h.length > 0) w.getOutputStream().write(h);
    }

    private void refuse(int c) throws IOException {
        state = BLOCKED;
        held.reset();
        if (chars != null) chars.discard(false);
        // the event first: when the container already committed its own error page, w.reset() throws and the attempt
        // is still reported (nothing held leaks: the state is BLOCKED) (PR #79 review item 6)
        decision("blocked", c);
        w.reset(); // never committed: the app's status, headers and Content-Length are discarded
        w.setStatus(Tripwire.refusalStatus());
        w.setContentType(com.xtarwall.xdefend.Response.contentType());
        w.getOutputStream().write(Tripwire.refusalText().getBytes(StandardCharsets.UTF_8));
        w.flushBuffer(); // committed: a later setStatus or setHeader from the app changes nothing
    }

    /** a held head is decided: a hit is refused, a clean one goes live */
    private void decide() throws IOException {
        int c = scan();
        if (c > 0) {
            reported = true;
            refuse(c);
            return;
        }
        if (n >= buf.length) reported = true; // the whole window was scanned clean
        cleanButPartly();
        live();
    }

    /** a live response's first maxScan bytes are counted once; a delivered marker is "observed" */
    private void report() {
        if (reported || unscannable) return;
        reported = true;
        int c = scan();
        if (c > 0) decision("observed", c);
        else cleanButPartly();
    }

    /** the response's one observed / blocked event (guard.js keeps one decision event per response) */
    private void decision(String action, int c) {
        if (decided) return;
        decided = true;
        tw.event(info, action, c);
    }

    private void failOpen(RuntimeException e) throws IOException {
        guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e));
        live();
    }

    /** block mode after the final async decision: refuse (one late_write_refused event per response) */
    private boolean late() {
        if (!terminal) return false;
        if (!lateSeen) {
            lateSeen = true;
            try {
                tw.lateWriteRefused(info);
            } catch (RuntimeException e) {
                guard.onError(e);
            }
        }
        return true;
    }

    synchronized void write(byte[] b, int off, int len) throws IOException {
        if (len <= 0 || state == BLOCKED || late()) return;
        int heldNow = 0;
        try {
            check();
            if (state == BUFFERING) {
                // hold only what fits the window: a write that fills it is decided now, and the rest of it goes live
                int k = Math.min(len, buf.length - n);
                if (k > 0) {
                    held.write(b, off, k);
                    heldNow = k;
                    collect(b, off, k);
                }
                if (n >= buf.length) decide();
                if (k == len || state != LIVE) return; // all held (or replayed just now), or refused
                off += k;
                len -= k;
                heldNow = 0; // the held part is out; the tail below is live (the window is full: already counted)
            } else {
                collect(b, off, len);
                if (n >= buf.length) report();
            }
        } catch (RuntimeException e) {
            failOpen(e);
            off += heldNow; // the held part was just replayed
            len -= heldNow;
            if (len <= 0) return;
        }
        if (state == LIVE) w.getOutputStream().write(b, off, len);
    }

    /** a flush scans what is held first (the writer's characters included): refuse on a hit, go live only when clean */
    synchronized void flushed() throws IOException {
        if (state == BLOCKED) return;
        if (chars != null) chars.drain(false);
        if (state == BLOCKED || terminal) return; // terminal: what the drain wrote was refused, nothing more leaves
        if (state == BUFFERING) {
            try {
                check();
                if (state == BUFFERING) decide();
            } catch (RuntimeException e) {
                failOpen(e);
            }
            if (state == BLOCKED) return;
        } else {
            // LIVE (observe mode, or a block-mode response already live): read the APP's Content-Encoding before the
            // commit below, so an outer filter that sets one at commit time cannot make the plaintext look encoded
            try {
                check();
            } catch (RuntimeException e) {
                failOpen(e);
            }
        }
        w.flushBuffer();
    }

    /**
     * The app returned (or closed the stream, or called complete()): what is held is decided; a live response is
     * counted. For a held async response (complete()) the decision is final in block mode (PR #79 review item 1, as Go
     * after done): a write that lands before the container finishes the completion (another app thread, or code after
     * complete()) is refused with one late_write_refused event. When a listener records the cycle's end, the window is
     * recorded there (onComplete), so such a write is still counted in observe mode or after a release.
     */
    synchronized void finish() throws IOException {
        if (done) return;
        done = true;
        if (chars != null) chars.drain(true); // a dangling half of a surrogate pair is encoded (as the charset's '?')
        boolean defer = asyncHeld && listening;
        try {
            // a response that only set the header (an empty body) is seen here; block mode too once it went live
            if (!block || state == LIVE) offloadCheck();
            if (state == BUFFERING) {
                if (held.size() == 0) {
                    offloadCheck();
                    state = LIVE; // an empty body: nothing to scan
                } else {
                    decide();
                    if (state == LIVE && !defer) report();
                }
            } else if (state == LIVE && n > 0 && !defer) {
                report();
            }
            if (block && asyncHeld && !released && state == LIVE) terminal = true;
        } catch (RuntimeException e) {
            failOpen(e);
        }
    }

    /** the app threw: nothing held is sent (the container answers the error); what already went out is counted */
    synchronized void abort() {
        if (done) return;
        done = true;
        try {
            if (state == LIVE && n > 0) report();
        } catch (RuntimeException e) {
            guard.onError(e);
        }
    }

    /**
     * The app went async (startAsync) and doFilter returned. When startAsync went through {@link TripRequest} with this
     * response (XD022), the response is still held as on a synchronous request: a full window or a flush decides, and
     * {@link TripAsync#complete()} decides what is held before the container completes (a hit is refused, a clean body
     * goes out); a timeout or an I/O error decides it too (after the app's own listeners), and so does the cycle's end if
     * it was completed some other way. Otherwise (an async context this filter did not hand out) the response cannot be
     * held to the end: what is held is scanned now (a hit is still refused), the rest goes live with a not_scannable
     * event (reason "async"); either mode counts what is delivered and records a marker when the async cycle completes.
     */
    synchronized void async(HttpServletRequest r) throws IOException {
        if (asyncHeld && !nonBlocking) {
            if (done) return; // completed inside doFilter
            try {
                r.getAsyncContext().addListener(new AsyncListener() {
                    @Override public void onComplete(AsyncEvent e) { decideQuietly(); }

                    @Override public void onError(AsyncEvent e) { decideHeld(); }

                    @Override public void onTimeout(AsyncEvent e) { decideHeld(); }

                    @Override public void onStartAsync(AsyncEvent e) {
                        secondCycle(); // the response is no longer held through this cycle
                        if (e.getAsyncContext() != null) e.getAsyncContext().addListener(this);
                    }
                });
                listening = true;
            } catch (RuntimeException e) {
                failOpen(e);
            }
            return;
        }
        asyncLive("async response, cannot be held");
        try {
            if (state == BLOCKED) return;
            r.getAsyncContext().addListener(new AsyncListener() {
                @Override public void onComplete(AsyncEvent e) { finishQuietly(); }

                @Override public void onError(AsyncEvent e) { finishQuietly(); }

                @Override public void onTimeout(AsyncEvent e) {}

                @Override public void onStartAsync(AsyncEvent e) {
                    if (e.getAsyncContext() != null) e.getAsyncContext().addListener(this);
                }
            });
            listening = true;
        } catch (RuntimeException e) {
            failOpen(e);
        }
    }

    /**
     * a second async cycle (startAsync again after a dispatch): never made terminal by its timeout, but only when the
     * response really went live unheld. A dispatch the guard did not see (through the container's own context, as
     * AsyncEvent.getAsyncContext() hands it out) leaves it held, so its timeout decision stays final in block mode
     * (automatic review on XD022C, item 2)
     */
    private synchronized void secondCycle() {
        if (state != BUFFERING) released = true;
    }

    /**
     * What is held is decided now and the rest goes live (a not_scannable "async" event when the window was not scanned
     * in full): an async context this filter did not hand out, an async dispatch, or non-blocking output.
     */
    synchronized void asyncLive(String why) throws IOException {
        released = true;
        try {
            if (chars != null) chars.drain(false);
            if (state == BUFFERING) {
                if (held.size() > 0) decide();
                if (state == BLOCKED) return;
                live(); // the head can leave from now on: an offload header is reported
                if (!reported && !unscannable) tw.notScannable(info, "async", why);
            }
        } catch (RuntimeException e) {
            failOpen(e);
        }
    }

    /** the guard's async context completes: what is held is decided (refused on a hit) before the container completes */
    synchronized void asyncComplete() {
        try {
            finish();
        } catch (IOException | RuntimeException e) {
            guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e)); // fail open
        }
    }

    /** the cycle's end: anything still held is decided (finish runs once), then the window is recorded */
    private synchronized void decideQuietly() {
        if (!done) asyncComplete();
        finishQuietly();
    }

    /**
     * A timeout or an I/O error: what is held is decided now (a hit refused, a clean head live). In block mode that
     * decision is final once anything went live (XD022B, as Go after done): the response is terminal, so a timeout page
     * the app's own listener writes afterwards is refused with one late_write_refused event (never delivered, never
     * silent); with nothing held it stays held and complete() decides it. Only a response the guard was still holding
     * goes terminal: one it already let go live unheld (released: an async dispatch, non-blocking output, a second
     * cycle) keeps being counted, so a timeout page answered by a dispatch is delivered (PR #79 review item 2). Observe
     * mode counts and records it when the cycle completes. The window is not marked reported unless it was full.
     */
    private synchronized void decideHeld() {
        if (done) return;
        try {
            if (chars != null) chars.drain(false);
            if (state == BUFFERING && held.size() > 0) {
                check();
                if (state == BUFFERING) decide();
            }
            if (block && state == LIVE && !released) terminal = true;
        } catch (IOException e) {
            guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e)); // fail open
        } catch (RuntimeException e) {
            try {
                failOpen(e);
            } catch (IOException e2) {
                guard.onError(e2);
            }
        }
    }

    /** startAsync went through the guard's request with this response */
    synchronized void asyncWrapped() { asyncHeld = true; }

    /** non-blocking output: held bytes are decided while blocking writes are still allowed, then it goes live */
    synchronized void writeListener() throws IOException {
        if (state == BUFFERING && asyncHeld) {
            nonBlocking = true;
            asyncLive("non-blocking output (WriteListener), cannot be held");
        }
    }

    private synchronized void finishQuietly() {
        try {
            if (state == LIVE) offloadCheck(); // an offload header set after doFilter returned (async)
            if (state == LIVE && n > 0) report();
            done = true;
        } catch (RuntimeException e) {
            guard.onError(e);
        }
    }

    // ---- the HttpServletResponse surface -----------------------------------------------------------------------------
    // Every entry that reads or changes the state runs on this response's monitor (an async app on its own thread and a
    // container thread running a timeout can both reach it; PR #79 review item 3). None of them takes the PrintWriter's
    // lock, so the order stays PrintWriter -> TripResponse.

    @Override public ServletOutputStream getOutputStream() {
        if (out == null) out = new Out();
        return out;
    }

    @Override public PrintWriter getWriter() throws UnsupportedEncodingException {
        if (writer == null) {
            String cs = w.getCharacterEncoding();
            cs = cs == null ? "ISO-8859-1" : cs;
            if (!Tripwire.decodable(cs)) throw new UnsupportedEncodingException(cs); // as OutputStreamWriter would
            chars = new Chars(cs);
            writer = new PrintWriter(chars);
        }
        return writer;
    }

    @Override public synchronized boolean isCommitted() { return state == BUFFERING ? false : w.isCommitted(); }

    @Override public void flushBuffer() throws IOException { flushed(); }

    @Override public synchronized void resetBuffer() {
        if (state == BLOCKED) return;
        if (chars != null) chars.discard(false); // nothing printed before the reset survives it
        if (state == BUFFERING) {
            held.reset();
            n = 0;
            return;
        }
        w.resetBuffer();
        if (!reported) n = 0; // the uncommitted bytes were discarded, not delivered: they are not counted
    }

    @Override public synchronized void reset() {
        if (state == BLOCKED) return;
        if (chars != null) chars.discard(true); // the charset may change with the reset Content-Type
        if (state == BUFFERING) {
            held.reset();
            n = 0;
            checked = false;
            w.reset();
            return;
        }
        w.reset();
        if (!reported) n = 0; // the uncommitted bytes were discarded, not delivered: they are not counted
    }

    /**
     * The container's error page replaces the body: nothing the app wrote is sent. The message itself is scanned: a
     * marker in it is refused in block mode (while the response is uncommitted) and recorded in observe mode. Once the
     * response is committed the container refuses sendError (IllegalStateException), so the message is never sent and
     * is not counted: only bytes already delivered are recorded (dropHeld), keeping one decision event per response.
     */
    @Override public synchronized void sendError(int sc, String msg) throws IOException {
        if (state == BLOCKED) return;
        int c = 0;
        if (!w.isCommitted()) {
            try {
                c = tw.countText(msg);
            } catch (RuntimeException e) {
                guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e)); // fail open
            }
        }
        if (c > 0 && block && !w.isCommitted()) {
            reported = true;
            refuse(c);
            return;
        }
        if (c > 0 && !block) decision("observed", c);
        dropHeld();
        errorSent = true;
        w.sendError(sc, msg);
    }

    @Override public synchronized void sendError(int sc) throws IOException {
        if (state == BLOCKED) return;
        dropHeld();
        errorSent = true;
        w.sendError(sc);
    }

    @Override public synchronized void sendRedirect(String location) throws IOException {
        if (state == BLOCKED) return;
        dropHeld();
        w.sendRedirect(location);
    }

    /**
     * An error page or a redirect replaces the body. Bytes already delivered (LIVE and committed) are counted first, so a
     * marker that left before the error is still recorded; when nothing was sent there is nothing to record.
     */
    private void dropHeld() {
        boolean sent = state == LIVE && w.isCommitted();
        held.reset();
        if (chars != null) chars.discard(false);
        if (state == BUFFERING) {
            try {
                offloadCheck(); // the error page / redirect is delivered: an offload header on it is reported
            } catch (RuntimeException e) {
                guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e)); // fail open
            }
            state = LIVE;
        }
        if (sent && n > 0) {
            try {
                report();
            } catch (RuntimeException e) {
                guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e)); // fail open
            }
        }
        reported = true;
    }

    @Override public synchronized void setStatus(int sc) {
        if (state == BLOCKED) return;
        if (sc == 101) upgraded("101 Switching Protocols");
        w.setStatus(sc);
    }

    @Override public synchronized void setHeader(String name, String value) { if (state != BLOCKED) w.setHeader(name, value); }

    @Override public synchronized void addHeader(String name, String value) { if (state != BLOCKED) w.addHeader(name, value); }

    @Override public synchronized void setContentType(String type) { if (state != BLOCKED) w.setContentType(type); }

    @Override public synchronized void setContentLength(int len) { if (state != BLOCKED) w.setContentLength(len); }

    @Override public synchronized void setContentLengthLong(long len) { if (state != BLOCKED) w.setContentLengthLong(len); }

    final class Out extends ServletOutputStream {
        @Override public void write(int b) throws IOException { TripResponse.this.write(new byte[] {(byte) b}, 0, 1); }

        @Override public void write(byte[] b, int off, int len) throws IOException { TripResponse.this.write(b, off, len); }

        @Override public void flush() throws IOException { flushed(); }

        @Override public void close() throws IOException { finish(); }

        @Override public boolean isReady() {
            synchronized (TripResponse.this) {
                return state == BUFFERING || readyBelow();
            }
        }

        private boolean readyBelow() {
            try {
                return w.getOutputStream().isReady();
            } catch (IOException | RuntimeException e) {
                return true;
            }
        }

        @Override public void setWriteListener(WriteListener l) {
            try {
                writeListener();
                w.getOutputStream().setWriteListener(l);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /**
     * The writer's characters: every print is encoded at once (one encoder for the response, so a UTF-16 byte-order
     * mark is written once) straight into {@link #write}. Only the first half of a surrogate pair split across two
     * prints waits, so a flush, a reset or the end of the response never misses (or replays) printed text.
     */
    final class Chars extends Writer {
        private final StringBuilder pending = new StringBuilder();
        private final ByteBuffer bytes = ByteBuffer.allocate(8192);
        private String cs;
        private CharsetEncoder enc;
        private int gen; // bumped by every discard

        Chars(String cs) { this.cs = cs; }

        // every entry runs on the response's monitor (an async app prints on its thread while a container thread decides);
        // the PrintWriter's own lock (this object) is always taken first, so the order is Chars -> TripResponse
        @Override public void write(char[] c, int off, int len) throws IOException {
            if (len <= 0) return;
            synchronized (TripResponse.this) {
                pending.append(c, off, len);
                drain(false);
            }
        }

        @Override public void write(String s, int off, int len) throws IOException {
            if (len <= 0) return;
            synchronized (TripResponse.this) {
                pending.append(s, off, off + len);
                drain(false);
            }
        }

        @Override public void write(int c) throws IOException {
            synchronized (TripResponse.this) {
                pending.append((char) c);
                drain(false);
            }
        }

        void drain(boolean end) throws IOException {
            synchronized (TripResponse.this) {
                drainLocked(end);
            }
        }

        private void drainLocked(boolean end) throws IOException {
            if (pending.length() == 0 && (!end || enc == null)) return;
            if (enc == null) {
                enc = Charset.forName(cs).newEncoder().onMalformedInput(CodingErrorAction.REPLACE).onUnmappableCharacter(CodingErrorAction.REPLACE);
            }
            CharsetEncoder e = enc;
            int g = gen;
            CharBuffer cb = CharBuffer.wrap(pending.toString());
            pending.setLength(0);
            CoderResult r;
            while ((r = e.encode(cb, bytes, end)).isOverflow()) {
                emit();
                if (g != gen) return; // a refusal or a reset while encoding: the rest is dropped
            }
            emit();
            if (g != gen) return;
            if (end) {
                while (e.flush(bytes).isOverflow()) {
                    emit();
                    if (g != gen) return;
                }
                emit();
                enc = null;
            } else if (r.isUnderflow() && cb.hasRemaining()) {
                pending.append(cb); // the first half of a surrogate pair waits for its second half
            }
        }

        private void emit() throws IOException {
            bytes.flip();
            int len = bytes.remaining();
            byte[] b = new byte[len];
            bytes.get(b);
            bytes.clear();
            if (len > 0) TripResponse.this.write(b, 0, len);
        }

        /** a reset: what is pending is dropped; a full reset re-reads the charset at the next print */
        void discard(boolean charsetToo) {
            synchronized (TripResponse.this) {
                discardLocked(charsetToo);
            }
        }

        private void discardLocked(boolean charsetToo) {
            gen++;
            pending.setLength(0);
            bytes.clear();
            if (enc != null) enc.reset();
            if (charsetToo) {
                String now = w.getCharacterEncoding();
                now = now == null ? "ISO-8859-1" : now;
                if (Tripwire.decodable(now)) {
                    cs = now;
                    enc = null;
                }
            }
        }

        @Override public void flush() throws IOException { flushed(); }

        @Override public void close() throws IOException { finish(); }
    }

    /**
     * The async context the app gets from {@link TripRequest#startAsync()} (XD022): complete() first decides what the
     * response holds (a hit is refused with the 403, a clean body goes out), then completes; dispatch() first decides
     * what is held and lets the rest go live (a not_scannable "async" event when the window was not scanned in full;
     * register the filter for ASYNC so the dispatched response is held by it). Everything else is the container's.
     */
    static final class TripAsync implements AsyncContext {
        final AsyncContext d;
        private final TripResponse t;

        TripAsync(AsyncContext d, TripResponse t) {
            this.d = d;
            this.t = t;
        }

        private void beforeDispatch() {
            try {
                t.asyncLive("async dispatch, cannot be held");
            } catch (IOException | RuntimeException e) {
                t.guard.onError(new IllegalStateException("xdefend: response tripwire: " + e, e)); // fail open
            }
        }

        @Override public jakarta.servlet.ServletRequest getRequest() { return d.getRequest(); }

        @Override public jakarta.servlet.ServletResponse getResponse() { return d.getResponse(); }

        @Override public boolean hasOriginalRequestAndResponse() { return d.hasOriginalRequestAndResponse(); }

        @Override public void dispatch() { beforeDispatch(); d.dispatch(); }

        @Override public void dispatch(String path) { beforeDispatch(); d.dispatch(path); }

        @Override public void dispatch(jakarta.servlet.ServletContext context, String path) { beforeDispatch(); d.dispatch(context, path); }

        @Override public void complete() {
            t.asyncComplete();
            d.complete();
        }

        @Override public void start(Runnable run) { d.start(run); }

        @Override public void addListener(AsyncListener listener) { d.addListener(listener); }

        @Override public void addListener(AsyncListener listener, jakarta.servlet.ServletRequest rq, jakarta.servlet.ServletResponse rs) {
            d.addListener(listener, rq, rs);
        }

        @Override public <L extends AsyncListener> L createListener(Class<L> clazz) throws jakarta.servlet.ServletException {
            return d.createListener(clazz);
        }

        @Override public void setTimeout(long timeout) { d.setTimeout(timeout); }

        @Override public long getTimeout() { return d.getTimeout(); }
    }

    /**
     * The request the app sees. Both modes: startAsync() keeps the wrapped response (an async servlet writing through
     * AsyncContext.getResponse() is still scanned). Block mode also hides Range / If-Range (a partial response could
     * split a marker across two requests), Accept-Charset and the charset parameter of Accept (the body should come in
     * the server's default charset), and asks for Accept-Encoding: identity (an app that compresses would hand the guard
     * bytes it cannot scan). The filter's caller, and any compression the container does below the filter, still see
     * the original request.
     */
    static final class TripRequest extends HttpServletRequestWrapper {
        private final TripResponse t;
        private final boolean strip;

        TripRequest(HttpServletRequest r, TripResponse t, boolean strip) {
            super(r);
            this.t = t;
            this.strip = strip;
        }

        private TripAsync ctx;

        /** the default context hands the async servlet the container's raw response: hand it the wrapped one */
        @Override public AsyncContext startAsync() { return wrap(super.startAsync(this, t), t); }

        /** a framework's own wrappers: the guard's context when the response passes through this one */
        @Override public AsyncContext startAsync(jakarta.servlet.ServletRequest rq, jakarta.servlet.ServletResponse rs) {
            return wrap(super.startAsync(rq, rs), rs);
        }

        @Override public AsyncContext getAsyncContext() {
            AsyncContext real = super.getAsyncContext();
            return ctx != null && ctx.d == real ? ctx : real;
        }

        private AsyncContext wrap(AsyncContext real, jakarta.servlet.ServletResponse rs) {
            if (real == null) return null;
            if (!(rs == t || rs instanceof jakarta.servlet.ServletResponseWrapper && ((jakarta.servlet.ServletResponseWrapper) rs).isWrapperFor(t))) {
                return real; // the app writes past this response: the filter flags it (not_scannable "async")
            }
            if (ctx == null || ctx.d != real) ctx = new TripAsync(real, t);
            t.asyncWrapped();
            return ctx;
        }

        /** an upgraded connection writes to the socket directly: flagged not_scannable "upgrade", then upgraded as asked */
        @Override public <T extends jakarta.servlet.http.HttpUpgradeHandler> T upgrade(Class<T> handlerClass) throws IOException, jakarta.servlet.ServletException {
            t.upgraded("HttpServletRequest.upgrade");
            return super.upgrade(handlerClass);
        }

        static boolean hidden(String n) {
            return n != null && (n.equalsIgnoreCase("range") || n.equalsIgnoreCase("if-range") || n.equalsIgnoreCase("accept-charset"));
        }

        static boolean acceptEncoding(String n) { return n != null && n.equalsIgnoreCase("accept-encoding"); }

        static boolean accept(String n) { return n != null && n.equalsIgnoreCase("accept"); }

        /** an Accept value without any charset parameter (text/html;charset=utf-16 becomes text/html) */
        static String noCharset(String v) {
            if (v == null || v.indexOf(';') < 0) return v;
            List<String> ranges = new ArrayList<>();
            for (String range : v.split(",", -1)) {
                StringBuilder sb = new StringBuilder();
                String[] parts = range.split(";", -1);
                sb.append(parts[0]);
                for (int i = 1; i < parts.length; i++) {
                    int eq = parts[i].indexOf('=');
                    String name = (eq < 0 ? parts[i] : parts[i].substring(0, eq)).trim();
                    if (!name.equalsIgnoreCase("charset")) sb.append(';').append(parts[i]);
                }
                ranges.add(sb.toString());
            }
            return String.join(",", ranges);
        }

        @Override public String getHeader(String n) {
            if (!strip) return super.getHeader(n);
            if (hidden(n)) return null;
            if (acceptEncoding(n)) return "identity";
            if (accept(n)) return noCharset(super.getHeader(n));
            return super.getHeader(n);
        }

        @Override public Enumeration<String> getHeaders(String n) {
            if (!strip) return super.getHeaders(n);
            if (hidden(n)) return Collections.emptyEnumeration();
            if (acceptEncoding(n)) return Collections.enumeration(Collections.singletonList("identity"));
            if (accept(n)) {
                List<String> vs = new ArrayList<>();
                Enumeration<String> e = super.getHeaders(n);
                while (e != null && e.hasMoreElements()) vs.add(noCharset(e.nextElement()));
                return Collections.enumeration(vs);
            }
            return super.getHeaders(n);
        }

        @Override public Enumeration<String> getHeaderNames() {
            if (!strip) return super.getHeaderNames();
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

        @Override public long getDateHeader(String n) { return strip && hidden(n) ? -1 : super.getDateHeader(n); }

        @Override public int getIntHeader(String n) { return strip && hidden(n) ? -1 : super.getIntHeader(n); }
    }
}
