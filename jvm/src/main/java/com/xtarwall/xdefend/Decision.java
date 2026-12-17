package com.xtarwall.xdefend;

/** The guard's answer for one request: {@link #respond()} is null when the request goes on to your handler. */
public final class Decision {
    static final Decision PASS = new Decision(null, null);

    private final Response respond;
    private final String rule;

    Decision(Response respond, String rule) {
        this.respond = respond;
        this.rule = rule;
    }

    /** the answer to send instead of your handler (403, 404 / 401 for a decoy, 429), or null to let the request through */
    public Response respond() { return respond; }

    /** the id of the rule that matched (also set in observe mode), or null */
    public String rule() { return rule; }

    public boolean blocked() { return respond != null; }

    @Override public String toString() { return (respond == null ? "pass" : respond.toString()) + (rule == null ? "" : " rule=" + rule); }
}
