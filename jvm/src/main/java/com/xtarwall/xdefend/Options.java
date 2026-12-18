package com.xtarwall.xdefend;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.DoubleSupplier;
import java.util.function.Function;

/**
 * Options for {@link XDefend#create(Options)}. Every setting is optional; {@code new Options()} is observe mode with
 * every default (the JavaScript defaults, from rules.json).
 */
public final class Options {
    Mode mode = Mode.OBSERVE;
    boolean allowBlock = true;
    final List<String> disable = new ArrayList<>();
    DecoyGuard decoys;
    Double blockSeconds;
    boolean rateLimitOff;
    Double rlMatches, rlPerSeconds, rlHoldSeconds;
    boolean inspectBody = true;
    int maxBody;
    int maxRead;
    int maxUpload;
    int proxyHops;
    int maxSources;
    boolean strictUploads;
    boolean hints = true;
    DoubleSupplier now;
    Consumer<Throwable> onError;
    Function<Object, String> ipOf;

    /** OBSERVE (default) or BLOCK. */
    public Options mode(Mode m) { mode = m == null ? Mode.OBSERVE : m; return this; }

    /** false = never block, whatever mode says. */
    public Options allowBlock(boolean b) { allowBlock = b; return this; }

    /** Rule ids that are switched off (also "body.too-large", "body.encoding", "body.uninspectable"). */
    public Options disable(String... ids) { disable.addAll(Arrays.asList(ids)); return this; }

    /** Your decoy routes and canary keys: a touch answers 404 / 401 and, in block mode, blocks the source. */
    public Options decoys(DecoyGuard d) { decoys = d; return this; }

    /** How long a decoy toucher is blocked (default 600, 0..86400). */
    public Options blockSeconds(double s) { blockSeconds = s; return this; }

    /** A source that matches {@code matches} rules within {@code perSeconds} is held (429) for {@code holdSeconds} (10, 60, 60). */
    public Options rateLimit(double matches, double perSeconds, double holdSeconds) {
        rateLimitOff = false;
        rlMatches = matches;
        rlPerSeconds = perSeconds;
        rlHoldSeconds = holdSeconds;
        return this;
    }

    /** Sets only some rate-limit numbers (null = the default). */
    public Options rateLimit(Double matches, Double perSeconds, Double holdSeconds) {
        rateLimitOff = false;
        rlMatches = matches;
        rlPerSeconds = perSeconds;
        rlHoldSeconds = holdSeconds;
        return this;
    }

    /** Turns the rate limit off. */
    public Options rateLimitOff() { rateLimitOff = true; return this; }

    /** false = never read bodies. */
    public Options inspectBody(boolean b) { inspectBody = b; return this; }

    /** Body characters the text rules read (default 16384, at most 65536). */
    public Options maxBody(int n) { maxBody = n; return this; }

    /** Bytes the adapters read from a body that is not multipart (default 102400; at most 64 MiB); past it 413 in block mode. */
    public Options maxRead(int n) { maxRead = n; return this; }

    /** Bytes the adapters read (and spool for your app) from a multipart body (default 25 MiB); past it 413 in block mode. */
    public Options maxUpload(int n) { maxUpload = n; return this; }

    /** How many proxies YOU run in front of the app: X-Forwarded-For is then read that many entries from the RIGHT. */
    public Options proxyHops(int n) { proxyHops = n; return this; }

    /** Your own source-IP function for the adapters (gets the framework's request object; overrides proxyHops). */
    public Options ipOf(Function<Object, String> f) { ipOf = f; return this; }

    /** The size of the block and rate-limit tables (default 50000, 100..1000000). */
    public Options maxSources(int n) { maxSources = n; return this; }

    /**
     * Strict uploads (default false): when a multipart body holds a part the guard cannot fully inspect (opaque binary
     * bytes it does not decode), refuse it in block mode (403, rule body.unscanned) instead of letting the upload
     * through. Default off: such a part passes un-scanned and uploads keep working. Does nothing when inspectBody is off.
     */
    public Options strictUploads(boolean b) { strictUploads = b; return this; }

    /** false = never print the one-time hint line. */
    public Options hints(boolean b) { hints = b; return this; }

    /** The clock in milliseconds (tests). */
    public Options now(DoubleSupplier clock) { now = clock; return this; }

    /** Told about errors the guard swallowed (it always fails open). */
    public Options onError(Consumer<Throwable> f) { onError = f; return this; }
}
