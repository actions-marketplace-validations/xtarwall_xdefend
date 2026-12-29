package com.xtarwall.xdefend;

/**
 * One security-relevant event the guard hands an {@link Options#onEvent} sink (and the input to every
 * {@link Feeds} formatter). It carries exactly the PII-light fields the JavaScript, Go and Python guards expose —
 * never a request body and never a query string. Ported from the JS event object and the Go {@code Event} struct,
 * with the empty string / 0 standing in for the JS {@code null}/{@code undefined}:
 *
 * <ul>
 *   <li>{@link #type()}: {@code "rule_match"}, {@code "decoy_hit"}, {@code "slam_blocked"} or {@code "identity_denied"}
 *       ({@code slam_blocked} only with a console reporter and {@link Trap#slam(boolean) Trap.slam(true)}: a request a
 *       verified slam denied; its ref is the slam id, or "" for a target a slam cannot read whole).</li>
 *   <li>{@link #action()}: {@code "observed"} (observe mode) or {@code "blocked"} (block mode).</li>
 *   <li>{@link #ruleId()}: the matched rule id (a {@code rule_match}); {@code ""} otherwise.</li>
 *   <li>{@link #ref()}: the decoy id (a {@code decoy_hit}) or the slam id (a {@code slam_blocked}); {@code ""} otherwise.</li>
 *   <li>{@link #method()}, {@link #path()}: the request method and path; the path carries no query string.</li>
 *   <li>{@link #ip()}, {@link #asn()}, {@link #country()}, {@link #userAgent()}: the PII-light source fields; {@code ""} / 0
 *       when unknown (ASN 0 is read as absent, as a real autonomous-system number is never 0; only the package-private replay path keeps an explicit 0). ASN and country are
 *       source enrichment you add to {@link Info} (for example from Cloudflare request headers); they are {@code ""} / 0
 *       unless you set them.</li>
 *   <li>{@link #timestamp()}: milliseconds since the epoch, from the guard's own clock.</li>
 *   <li>{@link #reason()}: only on a {@code response_tripwire} {@code not_scannable} event, why the response was not
 *       (fully) scanned: {@code "encoding"}, {@code "charset"}, {@code "partial"}, {@code "offload"}, {@code "upgrade"}
 *       or {@code "async"} (as guard.js and the other ports); {@code ""} on every other event.</li>
 * </ul>
 *
 * <p>The event is immutable. An {@code onEvent} sink is called on request threads and may be called concurrently.
 */
public final class Event {
    private final String type, action, ruleId, ref, method, path, ip, country, userAgent;
    private final int asn;
    private final double timestamp;
    /** a response event's expiry (ms since the epoch), NaN when it has none */
    private final double expires;
    private final String reason;
    // feeds.js keeps an explicit "" apart from null where it reads `??` (ruleId / ref / ip). The guard builds every event
    // with "" for absent, so the existing (package-private) constructor path reads "" as absent; {@link #of} (package-private) marks an
    // explicit "" as present. The accessors still return "" (never null) either way. Likewise asn: feeds.js reads
    // Number.isFinite(asn), so an explicit 0 is present; the constructor reads 0 as absent, {@link #of} keeps a non-null 0.
    private final boolean hasRuleId, hasRef, hasIp, hasAsn;
    // AVAD 0.2 level 1 (open agent-defence spec): the decoy kind on a decoy_hit ("route" | "canary" | "honey", "" otherwise),
    // the path cut from the RAW target when it carries a path parameter ("" otherwise), and the keyed identity
    // Options.eventIdentity returned (null when off or absent)
    private final String decoyKind, reportPath;
    private final AvadIdentity identity;
    // a canary decoy_hit configured with a location only: where it was planted (one of DecoyGuard.CANARY_LOCATIONS;
    // JSON name decoyLocation), "" otherwise. Avad.toAvad exports it as decoy.placement.
    private final String decoyLocation;
    // a decoy_hit only (W12A presentedScheme): the request's Sec-Fetch-Site / Sec-Fetch-Mode, trimmed and lower-cased and
    // only a known value (console.js requestMeta allowlists; "" otherwise), and, for a canary, the lowercase header that
    // presented it and its scheme (DecoyGuard.Hit header / scheme; "" otherwise). DecoyReporter.trip(Event) sends them
    // as the trip body's request object. Never serialised by Feeds or Avad.
    private final String fetchSite, fetchMode, presentedHeader, presentedScheme;

    Event(String type, String action, String ruleId, String ref, String method, String path,
          String ip, int asn, String country, String userAgent, double timestamp) {
        this.type = type == null ? "" : type;
        this.action = action == null ? "" : action;
        this.ruleId = ruleId == null ? "" : ruleId;
        this.ref = ref == null ? "" : ref;
        this.method = method == null ? "" : method;
        this.path = path == null ? "" : path;
        this.ip = ip == null ? "" : ip;
        this.asn = asn;
        this.country = country == null ? "" : country;
        this.userAgent = userAgent == null ? "" : userAgent;
        this.timestamp = timestamp;
        this.expires = Double.NaN;
        this.reason = "";
        this.hasRuleId = !this.ruleId.isEmpty();
        this.hasRef = !this.ref.isEmpty();
        this.hasIp = !this.ip.isEmpty();
        this.hasAsn = asn != 0;
        this.decoyKind = "";
        this.reportPath = "";
        this.identity = null;
        this.decoyLocation = "";
        this.fetchSite = ""; this.fetchMode = ""; this.presentedHeader = ""; this.presentedScheme = "";
    }

    private Event(Event e, boolean hasRuleId, boolean hasRef, boolean hasIp, boolean hasAsn) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = e.timestamp;
        this.expires = e.expires;
        this.reason = e.reason;
        this.hasRuleId = hasRuleId; this.hasRef = hasRef; this.hasIp = hasIp; this.hasAsn = hasAsn;
        this.decoyKind = e.decoyKind; this.reportPath = e.reportPath; this.identity = e.identity;
        this.decoyLocation = e.decoyLocation;
        this.fetchSite = e.fetchSite; this.fetchMode = e.fetchMode; this.presentedHeader = e.presentedHeader; this.presentedScheme = e.presentedScheme;
    }

    private Event(Event e, String reason) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = e.timestamp;
        this.expires = e.expires;
        this.reason = reason == null ? "" : reason;
        this.hasRuleId = e.hasRuleId; this.hasRef = e.hasRef; this.hasIp = e.hasIp; this.hasAsn = e.hasAsn;
        this.decoyKind = e.decoyKind; this.reportPath = e.reportPath; this.identity = e.identity;
        this.decoyLocation = e.decoyLocation;
        this.fetchSite = e.fetchSite; this.fetchMode = e.fetchMode; this.presentedHeader = e.presentedHeader; this.presentedScheme = e.presentedScheme;
    }

    private Event(Event e, String decoyKind, String reportPath, AvadIdentity identity) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = e.timestamp;
        this.expires = e.expires;
        this.reason = e.reason;
        this.hasRuleId = e.hasRuleId; this.hasRef = e.hasRef; this.hasIp = e.hasIp; this.hasAsn = e.hasAsn;
        this.decoyKind = decoyKind == null ? "" : decoyKind;
        this.reportPath = reportPath == null ? "" : reportPath;
        this.identity = identity;
        this.decoyLocation = e.decoyLocation;
        this.fetchSite = e.fetchSite; this.fetchMode = e.fetchMode; this.presentedHeader = e.presentedHeader; this.presentedScheme = e.presentedScheme;
    }

    private Event(Event e, String decoyLocation, int marker) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = e.timestamp;
        this.expires = e.expires;
        this.reason = e.reason;
        this.hasRuleId = e.hasRuleId; this.hasRef = e.hasRef; this.hasIp = e.hasIp; this.hasAsn = e.hasAsn;
        this.decoyKind = e.decoyKind; this.reportPath = e.reportPath; this.identity = e.identity;
        this.decoyLocation = decoyLocation == null ? "" : decoyLocation;
        this.fetchSite = e.fetchSite; this.fetchMode = e.fetchMode; this.presentedHeader = e.presentedHeader; this.presentedScheme = e.presentedScheme;
    }

    private Event(Event e, String fetchSite, String fetchMode, String presentedHeader, String presentedScheme) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = e.timestamp;
        this.expires = e.expires;
        this.reason = e.reason;
        this.hasRuleId = e.hasRuleId; this.hasRef = e.hasRef; this.hasIp = e.hasIp; this.hasAsn = e.hasAsn;
        this.decoyKind = e.decoyKind; this.reportPath = e.reportPath; this.identity = e.identity;
        this.decoyLocation = e.decoyLocation;
        this.fetchSite = fetchSite == null ? "" : fetchSite;
        this.fetchMode = fetchMode == null ? "" : fetchMode;
        this.presentedHeader = presentedHeader == null ? "" : presentedHeader;
        this.presentedScheme = presentedScheme == null ? "" : presentedScheme;
    }

    private Event(Event e, double expires, AvadIdentity identity) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = e.timestamp;
        this.expires = expires;
        this.reason = e.reason;
        this.hasRuleId = e.hasRuleId; this.hasRef = e.hasRef; this.hasIp = e.hasIp; this.hasAsn = e.hasAsn;
        this.decoyKind = e.decoyKind; this.reportPath = e.reportPath; this.identity = identity;
        this.decoyLocation = e.decoyLocation;
        this.fetchSite = e.fetchSite; this.fetchMode = e.fetchMode; this.presentedHeader = e.presentedHeader; this.presentedScheme = e.presentedScheme;
    }

    private Event(Event e, double timestamp) {
        this.type = e.type; this.action = e.action; this.ruleId = e.ruleId; this.ref = e.ref; this.method = e.method;
        this.path = e.path; this.ip = e.ip; this.asn = e.asn; this.country = e.country; this.userAgent = e.userAgent;
        this.timestamp = timestamp;
        this.expires = e.expires;
        this.reason = e.reason;
        this.hasRuleId = e.hasRuleId; this.hasRef = e.hasRef; this.hasIp = e.hasIp; this.hasAsn = e.hasAsn;
        this.decoyKind = e.decoyKind; this.reportPath = e.reportPath; this.identity = e.identity;
        this.decoyLocation = e.decoyLocation;
        this.fetchSite = e.fetchSite; this.fetchMode = e.fetchMode; this.presentedHeader = e.presentedHeader; this.presentedScheme = e.presentedScheme;
    }

    /** this event stamped at another time (package-private: a response event built on the request thread is stamped
     *  when its contain hook returned) */
    Event withTimestamp(double timestamp) { return new Event(this, timestamp); }

    /** this response event with its expiry (ms; NaN = none) and the verified keyed identity it acted on, or null
     *  (package-private: the guard builds every event) */
    Event withResponse(double expires, AvadIdentity identity) { return new Event(this, expires, identity); }

    Event withDecoyLocation(String location) { return new Event(this, location, 0); }

    /** this decoy_hit with its request verdict fields (package-private: the guard builds every event) */
    Event withRequestMeta(String fetchSite, String fetchMode, String presentedHeader, String presentedScheme) {
        return new Event(this, fetchSite, fetchMode, presentedHeader, presentedScheme);
    }

    /** this event with its AVAD fields (package-private: the guard builds every event) */
    Event withAvad(String decoyKind, String reportPath, AvadIdentity identity) { return new Event(this, decoyKind, reportPath, identity); }

    /** this event with a not_scannable reason (package-private: the guard builds every event) */
    Event withReason(String reason) { return new Event(this, reason); }

    /**
     * An event with JS null semantics for ruleId / ref / ip / asn: {@code null} is absent, {@code ""} (or an asn of 0)
     * is present, exactly as feeds.js reads them. Used to replay a JS-shaped event (the shared feeds golden).
     */
    static Event of(String type, String action, String ruleId, String ref, String method, String path,
                    String ip, Integer asn, String country, String userAgent, double timestamp) {
        Event e = new Event(type, action, ruleId, ref, method, path, ip, asn == null ? 0 : asn, country, userAgent, timestamp);
        return new Event(e, ruleId != null, ref != null, ip != null, asn != null);
    }

    /** whether ruleId is present (JS: not null), an explicit "" included */
    boolean hasRuleId() { return hasRuleId; }
    /** whether ref is present (JS: not null), an explicit "" included */
    boolean hasRef() { return hasRef; }
    /** whether ip is present (JS: not null), an explicit "" included */
    boolean hasIp() { return hasIp; }
    /** whether asn is present (JS: Number.isFinite), an explicit 0 included */
    boolean hasAsn() { return hasAsn; }

    public String type() { return type; }

    public String action() { return action; }

    /** the matched rule id ({@code rule_match}); {@code ""} otherwise */
    public String ruleId() { return ruleId; }

    /** the decoy id ({@code decoy_hit}) or the slam id ({@code slam_blocked}); {@code ""} otherwise */
    public String ref() { return ref; }

    public String method() { return method; }

    /** the request path, no query string */
    public String path() { return path; }

    /** the source IP ({@code ""} when unknown) */
    public String ip() { return ip; }

    /** the source autonomous-system number (0 = absent) */
    public int asn() { return asn; }

    /** the source country code ({@code ""} when unknown) */
    public String country() { return country; }

    public String userAgent() { return userAgent; }

    /** milliseconds since the epoch, from the guard's own clock */
    public double timestamp() { return timestamp; }

    /** a "response" event's expiry (ms since the epoch: when an identity_quarantine comes off the list), NaN when none */
    public double expires() { return expires; }

    /** the decoy kind of a {@code decoy_hit}: {@code "route"}, {@code "canary"} or {@code "honey"}; {@code ""} otherwise */
    public String decoyKind() { return decoyKind; }

    /** the path cut from the RAW request target (query, fragment and every path parameter such as {@code ;jsessionid=}
     *  removed before decoding) when the target carries a path parameter; {@code ""} otherwise. {@link Avad#toAvad}
     *  exports it instead of {@link #path()}, which keeps the decoded parameter as before. */
    public String reportPath() { return reportPath; }

    /** a canary decoy_hit configured with a location: where it was planted; "" otherwise */
    public String decoyLocation() { return decoyLocation; }

    /** a decoy_hit: the request's Sec-Fetch-Site when it is one of cross-site, same-site, same-origin, none (trimmed,
     *  lower-cased); "" otherwise */
    public String fetchSite() { return fetchSite; }

    /** a decoy_hit: the request's Sec-Fetch-Mode when it is one of cors, navigate, no-cors, same-origin, websocket
     *  (trimmed, lower-cased); "" otherwise */
    public String fetchMode() { return fetchMode; }

    /** a canary decoy_hit: the lowercase configured header that presented the canary; "" otherwise */
    public String presentedHeader() { return presentedHeader; }

    /** a canary decoy_hit: how the canary was presented ("bearer", "token", "basic" or "plain"); "" otherwise */
    public String presentedScheme() { return presentedScheme; }

    /** the keyed identity {@link Options#eventIdentity} returned for this request, or {@code null} (off, absent, or not a
     *  well-formed keyed hash); never on a {@code response_tripwire} event */
    public AvadIdentity identity() { return identity; }

    /** why a response_tripwire not_scannable response was not (fully) scanned; {@code ""} on every other event */
    public String reason() { return reason; }

    @Override public String toString() {
        return "Event{" + type + "/" + action + (ruleId.isEmpty() ? "" : " rule=" + ruleId)
                + (ref.isEmpty() ? "" : " ref=" + ref) + (reason.isEmpty() ? "" : " reason=" + reason) + " " + method + " " + path + "}";
    }
}
