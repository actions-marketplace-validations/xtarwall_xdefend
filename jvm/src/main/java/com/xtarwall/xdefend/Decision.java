package com.xtarwall.xdefend;

/** The guard's answer for one request: {@link #respond()} is null when the request goes on to your handler. */
public final class Decision {
    static final Decision PASS = new Decision(null, null);

    private final Response respond;
    private final String rule;
    private final boolean tarpit;
    /** a slammed body-reading rule covers this request: {@link XDefend#answer} applies the block-mode body refusals
     *  (too large, encoding, unscanned) in observe mode too */
    final boolean forcedBody;

    Decision(Response respond, String rule) { this(respond, rule, false); }

    Decision(Response respond, String rule, boolean tarpit) { this(respond, rule, tarpit, false); }

    Decision(Response respond, String rule, boolean tarpit, boolean forcedBody) {
        this.respond = respond;
        this.rule = rule;
        this.tarpit = tarpit;
        this.forcedBody = forcedBody;
    }

    /** true = contain's tarpit is on and this answer (a decoy route's 404, an already-blocked source's 403) should go out
     *  after one bounded wait: call {@link XDefend#tarpit(String)} (sync) or {@link XDefend#tarpitAsync(String)} first.
     *  The servlet filter does this itself. */
    public boolean tarpit() { return tarpit; }

    /** the answer to send instead of your handler (403, 404 / 401 for a decoy, 429), or null to let the request through */
    public Response respond() { return respond; }

    /** the id of the rule that matched (also set in observe mode), or null */
    public String rule() { return rule; }

    public boolean blocked() { return respond != null; }

    @Override public String toString() { return (respond == null ? "pass" : respond.toString()) + (rule == null ? "" : " rule=" + rule); }
}
