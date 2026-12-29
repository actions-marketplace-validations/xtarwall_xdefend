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
    boolean failClosedUnknownLength;
    boolean hints = true;
    DoubleSupplier now;
    Consumer<Throwable> onError;
    Function<Object, String> ipOf;
    Consumer<Event> onEvent;
    Function<Info, List<String>> identityOf;
    Function<Info, AvadIdentity> eventIdentity;
    boolean contain;
    Trap trap;
    Reporter reporter;
    Iterable<String> denyList;
    IdentityList identityList;
    Double quarantine;
    Function<Info, AvadIdentity> quarantineIdentity;
    Double identityTimeoutMs;
    boolean tripSet;
    List<String> tripMarkers;
    Double tripMaxScan;
    String tripOnTimeout;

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

    /**
     * Fail closed on an unknown length (default false, 0.1.10 item 21): while a slammed body-reading rule is active, a
     * request body whose length nothing declares (a Transfer-Encoding header, even with a Content-Length; a
     * Content-Length that is not plain ASCII digits; or a non-empty body with neither header, as HTTP/2 can send) is
     * treated as not read whole (403, rule body.unscanned): code that ran before the guard may have consumed part of it.
     */
    public Options failClosedUnknownLength(boolean b) { failClosedUnknownLength = b; return this; }

    /** false = never print the one-time hint line. */
    public Options hints(boolean b) { hints = b; return this; }

    /** The clock in milliseconds (tests). */
    public Options now(DoubleSupplier clock) { now = clock; return this; }

    /** Told about errors the guard swallowed (it always fails open). */
    public Options onError(Consumer<Throwable> f) { onError = f; return this; }

    /**
     * A LOCAL sink called once for each security-relevant event the guard produces — a {@code rule_match}, a
     * {@code decoy_hit} or an {@code identity_denied} — with only the minimal, PII-light fields (no request body, no
     * query string). It never leaves the process: shipping an event to a SIEM / SOAR / identity provider is your app's
     * own job, done OUTSIDE the guard with the pure {@link Feeds} formatters and your own network client. It must be
     * LOCAL and fast (a throw is caught and sent to {@link #onError}; it can never change the guard's answer). Default
     * off (null) = nothing happens, zero overhead. It is called on request threads and may be called concurrently.
     */
    public Options onEvent(Consumer<Event> f) { onEvent = f; return this; }

    /**
     * The identity deny-list helper (opt-in, default OFF): given one request's {@link Info}, return the already-opaque
     * identity token(s) for it — a session token, a user token, an API-key token — as a list (hash the raw values with
     * {@link Identity#hashIdentity} in the SAME form {@link #denyList} holds). The feature is OFF unless BOTH this and a
     * non-empty {@code denyList} are set. It must be LOCAL and fast (an in-memory or cached lookup, never a slow network
     * call). A throw or a timeout fails OPEN (the request falls through to the ordinary rules; {@link #onError} is told).
     * The guard does no crypto and never sees a raw identity. The {@link Info} it receives carries a snapshot of the
     * headers.
     *
     * <p>How it is run: normally on a bounded worker thread, raced against {@link #identityTimeoutMs}. When every worker
     * is busy it runs INLINE on the request thread with NO timeout (as the JS guard runs a synchronous identityOf), so a
     * request flood can never skip the deny-list; a slow identityOf then slows those requests. On a timeout the worker is
     * interrupted: that frees its slot only if your code honours interrupts; code that ignores them keeps its slot until
     * it returns.
     *
     * <p>For a header that can be sent more than once (an {@code X-Api-Key}, a cookie), read
     * {@link Info#headerValues(String)} and return a token for EVERY value: {@link Info#headers()} holds the Node-joined
     * form ({@code "A, B"}), while a servlet app's {@code getHeader} authenticates with the first value only, so hashing
     * the joined form lets a duplicated header hide a deny-listed value.
     */
    public Options identityOf(Function<Info, List<String>> f) { identityOf = f; return this; }

    /**
     * eventIdentity (opt-in, default OFF; open agent-defence spec AVAD 0.2 section 4.2): returns the request's identity as
     * an already-KEYED hash (for example {@code Identity.avadIdentity("session", value, secret, "k2026-12")}), or null.
     * The guard does no crypto and never sees a raw identity: it checks the shape and attaches it to onEvent events
     * (decoy, rule, slam, identity; never response tripwires) as {@link Event#identity()}, for {@link Avad#toAvad}. It is
     * synchronous by type and called only when onEvent is set, while the event is built (after the decision). A throw
     * or a value that is not a well-formed keyed hash = no identity on that event (onError told once). Unrelated to the
     * identity deny-list ({@link #identityOf} + {@link #denyList}), which stays OFF.
     */
    public Options eventIdentity(Function<Info, AvadIdentity> f) { eventIdentity = f; return this; }

    /** CONTAIN (opt-in, default false): with mode BLOCK (allowBlock not false) and {@link #trap}, the guard calls your
     *  own contain hooks on a high-confidence signal (see {@link Trap}). */
    public Options contain(boolean b) { contain = b; return this; }

    /**
     * The console plug-in (optional, default null = local-only): {@code new com.xtarwall.xdefend.console.Console(...)}
     * from the separate artifact {@code com.xtarwall:xdefend-console}, the ONLY code of XDefend for the JVM that talks to
     * the network. Each rule match is handed to it as a minimal {@link ReportInfo}; it applies the console's VERIFIED
     * answers (mode, the console toggles, blocks, and the slam list when {@link Trap#slam(boolean)} is on). Its calls
     * never sit in the request path. One reporter per guard ({@link XDefend#create} throws when it is already attached).
     */
    public Options reporter(Reporter r) { reporter = r; return this; }

    /** Your contain hooks and the tarpit (used only with contain(true) and mode BLOCK). */
    public Options trap(Trap t) { trap = t; return this; }

    /**
     * The opaque identity tokens that are denied (a snapshot taken once at construction; updating it means building a
     * new guard). The feature is OFF unless an {@link #identityOf} is also set and this yields at least one non-empty
     * token. A non-empty deny-list that yields no usable token fails LOUD (throws); an absent or empty one is the
     * intended default-OFF state and does not throw.
     */
    public Options denyList(Iterable<String> tokens) { denyList = tokens; return this; }

    /**
     * SHARED IDENTITY LIST (opt-in, default OFF): the SAME {@link IdentityList} handed to every guard you run, so an
     * identity one guard caught (or your console ordered) is refused by the others. Read through {@link #identityOf},
     * exactly like {@link #denyList} (opaque tokens only); an error inside the list fails open (onError told).
     */
    public Options identityList(IdentityList list) { identityList = list; return this; }

    /**
     * QUARANTINE (opt-in, default OFF; AVAD 0.2 section 6 identity_quarantine): with quarantine(true) (3600 s) or
     * quarantine(seconds) (1..604800; the list caps it at its maxTtlSeconds), an {@link #identityList}, a
     * {@link #quarantineIdentity} and the app's OWN mode BLOCK (allowBlock not false), the keyed identity hash of the
     * request that ITSELF touched a decoy route, presented a canary or read a honey record goes on the shared list, with
     * the same browser checks evict uses. A console that switches the mode to block never switches quarantine on.
     * Without an identityList or a quarantineIdentity the guard refuses to build.
     */
    public Options quarantine(boolean on) { quarantine = on ? 3600.0 : null; return this; }

    /** {@link #quarantine(boolean)} for {@code seconds} (1..604800; NaN = 3600). */
    public Options quarantine(double seconds) { quarantine = seconds; return this; }

    /**
     * The keyed hash of a credential your server VERIFIED and the client has to hold (the session token or API key value,
     * hashed with {@link Identity#hashIdentity}), for quarantine only. Never an id the client can name (eventIdentity may
     * hash a client-sent, unverified id for telemetry and is never used to quarantine), else one anonymous decoy touch gets
     * a named user refused. Synchronous; a throw or a value that is not a well-formed keyed hash = nothing quarantined
     * (onError told). Header names in {@link Info#headers} are lower case.
     */
    public Options quarantineIdentity(Function<Info, AvadIdentity> f) { quarantineIdentity = f; return this; }

    /** How long {@link #identityOf} may run on the request path (default 50 ms, clamped to 1..5000); a timeout fails OPEN. */
    public Options identityTimeoutMs(double ms) { identityTimeoutMs = ms; return this; }

    /**
     * The RESPONSE TRIPWIRE (opt-in, default OFF; see {@link Tripwire}): the servlet filter scans the OUTGOING response
     * for these planted honey-markers (each 8-512 characters, at most 256 distinct). Block mode refuses a response
     * carrying one (403); observe mode delivers it and records a {@code response_tripwire} event. null or an empty list
     * = off; a non-empty list with no usable marker THROWS at create (a typo'd list would silently leave it off).
     * Markers are never logged and never put in an event.
     */
    public Options responseTripwire(List<String> markers) { return responseTripwire(markers, null, null); }

    /**
     * The response tripwire with its other settings: {@code maxScan} = response bytes scanned (null = 65536, clamped to
     * [256, 262144]); {@code onTimeout} = null / "open" / "closed" (any other value throws; accepted for parity with the
     * JS option: the servlet adapter's buffering never waits on a timer, so it has no effect here).
     */
    public Options responseTripwire(List<String> markers, Double maxScan, String onTimeout) {
        tripSet = true;
        tripMarkers = markers == null ? null : new ArrayList<>(markers);
        tripMaxScan = maxScan;
        tripOnTimeout = onTimeout;
        return this;
    }
}
