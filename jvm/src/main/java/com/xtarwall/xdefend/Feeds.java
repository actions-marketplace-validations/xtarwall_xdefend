package com.xtarwall.xdefend;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * PURE feed formatters that map one minimal guard {@link Event} into the shapes a SIEM / SOAR / identity provider
 * reads — OCSF 1.10.0, ECS (Elastic Common Schema) and a flat Sentinel-style row. Ported from {@code feeds.js}
 * (and the Go / Python ports), byte-for-byte on the keys, the key order and the severity mapping. No dependencies, NO
 * network code, no I/O: these methods only shape a value into an insertion-ordered {@link Map}. Shipping the result
 * anywhere is your app's own job, done with your own network client, OUTSIDE the guard (the guard package stays
 * "standard library only, no network code").
 *
 * <p>Field names and the envelope are matched to what {@code @xtarwall/xwatch} already ships (its OCSF Detection
 * Finding and its Sentinel row), so XDefend live events and XWatch findings speak one schema. XDefend never calls a
 * finding "proven": an observed rule match is Informational/Low, a block is Medium, a decoy or slam hit is High.
 */
public final class Feeds {
    private Feeds() {}

    /** Stamps the tool identity on a formatter's output; override any field. */
    public static final class FeedProduct {
        /** the product name (default {@code "XDefend"}) */
        public String name;
        /** the vendor name (default {@code "Xtarwall"}) */
        public String vendor;
        /** the product URL (default the repo URL) */
        public String url;
        /** the product version (default none) */
        public String version;

        public FeedProduct() {}

        public FeedProduct(String name, String vendor, String url, String version) {
            this.name = name;
            this.vendor = vendor;
            this.url = url;
            this.version = version;
        }
    }

    /**
     * Tunes a formatter: a product override, a product version (its own field so the common case sets only the version)
     * and a repo id (OCSF {@code resources} / {@code unmapped}). The default is the plain XDefend envelope.
     */
    public static final class FeedOptions {
        FeedProduct product;
        String productVersion;
        String repoId;

        public static FeedOptions create() { return new FeedOptions(); }

        public FeedOptions product(FeedProduct p) { product = p; return this; }

        public FeedOptions productVersion(String v) { productVersion = v; return this; }

        public FeedOptions repoId(String r) { repoId = r; return this; }

        FeedProduct resolved() {
            FeedProduct p = new FeedProduct();
            FeedProduct src = product == null ? new FeedProduct() : product;
            // JS `p.name ?? PRODUCT.name` (and productVersion ?? p.version): only null takes the default; "" is kept.
            p.name = src.name != null ? src.name : "XDefend";
            p.vendor = src.vendor != null ? src.vendor : "Xtarwall";
            p.url = src.url != null ? src.url : "https://github.com/xtarwall/xdefend";
            p.version = productVersion != null ? productVersion : src.version;
            return p;
        }
    }

    private static final FeedOptions DEFAULT_OPTS = new FeedOptions();

    private static final Map<String, Integer> OCSF_SEV_ID = mapII("info", 1, "low", 2, "medium", 3, "high", 4, "critical", 5);
    private static final Map<String, String> OCSF_SEV_NAME = mapSS("info", "Informational", "low", "Low", "medium", "Medium", "high", "High", "critical", "Critical");
    // XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
    private static final Map<String, String> SENTINEL_SEV = mapSS("critical", "High", "high", "High", "medium", "Medium", "low", "Low", "info", "Informational");

    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    /**
     * The severity level for an event: a block is weightier than an observe; a decoy touch or a proved-path slam is
     * highest. Never above Low for an un-acted (observe) rule match — XDefend does not claim a match is real.
     */
    public static String feedSeverity(Event ev) {
        // a response is an action the guard took after a near-certain trigger (its hook succeeded): High, an alert
        if (ev.type().equals("response")) return "high";
        // a response tripwire: a refused leak is high, a recorded (delivered) one medium, a body that could not be scanned
        // (compressed) is informational: no marker was found, the operator's mounting needs a look (feeds.js)
        if (ev.type().equals("response_tripwire")) return ev.action().equals("not_scannable") || ev.action().equals("late_write_refused") ? "info" : ev.action().equals("blocked") ? "high" : "medium";
        if (ev.type().equals("decoy_hit") || ev.type().equals("slam_blocked")) return "high";
        if (ev.action().equals("blocked")) return "medium";
        return "low";
    }

    /** A short, body-free sentence describing the event (the OCSF/ECS message and the Sentinel row's Message). */
    public static String describeFeedEvent(Event ev) {
        String method = ev.method().isEmpty() ? "?" : ev.method();
        String path = ev.path().isEmpty() ? "/" : ev.path();
        String where = method + " " + path;
        if (ev.type().equals("response")) {
            String act = responseAction(ev);
            Double x = responseExpires(ev);
            String text = RESPONSE_TEXT.containsKey(act) ? ": " + RESPONSE_TEXT.get(act) : "";
            return "Took response action " + act + text + (x != null ? " until " + iso(x) : "") + " (" + where + ").";
        }
        if (ev.type().equals("decoy_hit")) {
            String ref = ev.hasRef() ? ev.ref() : "?";
            return "Blocked a request that touched decoy " + ref + " (" + where + ").";
        }
        if (ev.type().equals("slam_blocked")) {
            String rule = ev.ruleId().isEmpty() ? "" : " (rule " + ev.ruleId() + ")";
            return "Blocked a request to a path Xtarwall proved for your organisation" + rule + " (" + where + ").";
        }
        if (ev.type().equals("response_tripwire")) {
            if (ev.action().equals("late_write_refused")) {
                return "Refused a write the app made after the guard had finished the response (an async timeout or I/O error decided it first); nothing of it was sent \u2014 write the timeout page before the guard's listener runs (" + where + ").";
            }
            if (ev.action().equals("not_scannable")) {
                if (ev.reason().equals("charset")) return "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (" + where + ").";
                if (ev.reason().equals("partial")) return "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (" + where + ").";
                if (ev.reason().equals("offload")) return "Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (" + where + ").";
                if (ev.reason().equals("upgrade")) return "Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (" + where + ").";
                if (ev.reason().equals("encoding")) return "Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (" + where + ").";
                if (ev.reason().equals("unscanned")) return "Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (" + where + ").";
                if (ev.reason().equals("async")) return "Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (" + where + ").";
                if (ev.reason().equals("file")) return "Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (" + where + ").";
                if (ev.reason().equals("stream")) return "Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (" + where + ").";
                if (ev.reason().equals("buffer")) return "Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (" + where + ").";
                return "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u2014 check the guard's mounting (" + where + ").";
            }
            String ref = ev.hasRef() ? ev.ref() : "?";
            return (ev.action().equals("blocked") ? "Refused an outgoing response carrying " : "Recorded an outgoing response carrying ") + ref + " planted marker(s) (" + where + ").";
        }
        boolean blocked = ev.action().equals("blocked");
        String verb = blocked ? "Blocked a request matching" : "Recorded a match for";
        String mode = blocked ? "block" : "observe";
        String rule = ev.hasRuleId() ? ev.ruleId() : "?";
        return verb + " rule " + rule + " (" + where + ", " + mode + " mode).";
    }

    private static double ms(Event ev) {
        double t = ev.timestamp();
        return Double.isNaN(t) || Double.isInfinite(t) ? System.currentTimeMillis() : t;
    }

    // response events (type "response"): the action the guard took, its expiry and the keyed identity hash it acted on
    private static final Map<String, String> RESPONSE_TEXT = Map.of("session_kill", "ended the session", "key_rotate", "rotated the exposed key",
            "component_isolate", "isolated the component", "identity_quarantine", "quarantined the identity");

    static String responseAction(Event ev) {
        StringBuilder b = new StringBuilder();
        String a = ev.action();
        for (int i = 0; i < a.length() && b.length() < 64; i++) {
            char c = a.charAt(i);
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-') b.append(c);
        }
        return b.length() == 0 ? "?" : b.toString();
    }

    /** an expiry in years 1970-9999 (0 .. 253402300799999 ms): the plain ISO form every port writes the same; else null */
    static Double responseExpires(Event ev) {
        double x = ev.expires();
        return Double.isFinite(x) && x >= 0 && x <= 253402300799999.0 ? x : null;
    }

    static Map<String, Object> responseIdentity(Event ev) {
        AvadIdentity i = ev.identity();
        if (i == null || !IdentityList.isIdentityToken(i.hash())) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        if (i.kind() != null) m.put("kind", i.kind());
        m.put("hash", i.hash());
        if (i.hashKeyId() != null) m.put("hash_key_id", i.hashKeyId());
        return m;
    }

    private static String iso(double ms) { return ISO.format(Instant.ofEpochMilli((long) ms)); }


    /**
     * A stable id for one event (OCSF {@code finding_info.uid}). No crypto (the package forbids it): the kind, the
     * rule/decoy reference, the source and the time tell two events apart and de-duplicate a re-sent one.
     */
    private static String refOr(Event ev, String def) {
        return ev.hasRuleId() ? ev.ruleId() : ev.hasRef() ? ev.ref() : def;
    }

    private static String eventUid(Event ev) {
        String ref = refOr(ev, "-");
        String ip = ev.hasIp() ? ev.ip() : "-";
        return ev.type() + ":" + ref + ":" + ip + ":" + (long) ms(ev);
    }

    /**
     * OCSF Detection Finding (class_uid 2004, category 2 "Findings", activity 1 "Create"), schema 1.10.0, matched to
     * the envelope {@code @xtarwall/xwatch} writes. The request source and path ride along as a standard OCSF Evidence
     * Artifact: {@code url} is always present so the evidence satisfies the Evidence Artifact {@code anyOf} even for an
     * ip-less event (a strict SIEM rejects an evidence whose only key is {@code http_request}, which is a valid
     * property but not an {@code anyOf} branch).
     */
    public static Map<String, Object> toOcsf(Event ev, FeedOptions opts) {
        if (opts == null) opts = DEFAULT_OPTS;
        String sev = feedSeverity(ev);
        FeedProduct pr = opts.resolved();
        double t = ms(ev);
        boolean isAlert = ev.action().equals("blocked") || ev.type().equals("response");
        String uid = eventUid(ev);
        String desc = describeFeedEvent(ev);

        Map<String, Object> productMeta = new LinkedHashMap<>();
        productMeta.put("name", pr.name);
        productMeta.put("vendor_name", pr.vendor);
        productMeta.put("url_string", pr.url);
        if (pr.version != null && !pr.version.isEmpty()) productMeta.put("version", pr.version);

        List<Object> types = new ArrayList<>();
        types.add(ev.type());
        if (!ev.ruleId().isEmpty()) types.add(ev.ruleId());

        // the Evidence Artifact: url is always present (an anyOf branch), src_endpoint only when a source field is set,
        // http_request last — the same insertion order as feeds.js.
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("url", one("path", ev.path()));
        if (!ev.ip().isEmpty() || ev.hasAsn() || !ev.country().isEmpty()) {
            Map<String, Object> src = new LinkedHashMap<>();
            if (!ev.ip().isEmpty()) src.put("ip", ev.ip());
            if (ev.hasAsn()) src.put("autonomous_system", one("number", ev.asn()));
            if (!ev.country().isEmpty()) src.put("location", one("country", ev.country()));
            evidence.put("src_endpoint", src);
        }
        Map<String, Object> httpReq = new LinkedHashMap<>();
        httpReq.put("http_method", ev.method());
        httpReq.put("url", one("path", ev.path()));
        if (!ev.userAgent().isEmpty()) httpReq.put("user_agent", ev.userAgent());
        evidence.put("http_request", httpReq);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("version", "1.10.0");
        metadata.put("product", productMeta);
        metadata.put("uid", uid);
        metadata.put("labels", list(ev.type(), ev.action()));

        Map<String, Object> analytic = new LinkedHashMap<>();
        analytic.put("name", refOr(ev, ev.type()));
        analytic.put("type_id", 1);
        analytic.put("type", "Rule");
        analytic.put("uid", ev.type() + "/" + refOr(ev, "-"));

        Map<String, Object> findingInfo = new LinkedHashMap<>();
        findingInfo.put("uid", uid);
        findingInfo.put("title", desc);
        findingInfo.put("desc", desc);
        findingInfo.put("types", types);
        findingInfo.put("analytic", analytic);

        String resourceUid = opts.repoId != null ? opts.repoId : pr.name;
        String resourceName = ev.path().isEmpty() ? "app" : ev.path();
        Map<String, Object> resource = new LinkedHashMap<>();
        resource.put("name", resourceName);
        resource.put("uid", resourceUid + ":" + resourceName);
        resource.put("type", "application");

        Map<String, Object> unmapped = new LinkedHashMap<>();
        unmapped.put("type", ev.type());
        unmapped.put("action", ev.action());
        if (!ev.ref().isEmpty()) unmapped.put("ref", ev.ref());
        if (opts.repoId != null && !opts.repoId.isEmpty()) unmapped.put("repo", opts.repoId);
        if (ev.type().equals("response") && responseExpires(ev) != null) unmapped.put("expires", responseExpires(ev));
        if (ev.type().equals("response") && responseIdentity(ev) != null) unmapped.put("identity", responseIdentity(ev));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("activity_id", 1);
        out.put("activity_name", "Create");
        out.put("category_uid", 2);
        out.put("category_name", "Findings");
        out.put("class_uid", 2004);
        out.put("class_name", "Detection Finding");
        out.put("type_uid", 200401);
        out.put("type_name", "Detection Finding: Create");
        out.put("time", t);
        out.put("severity_id", OCSF_SEV_ID.get(sev));
        out.put("severity", OCSF_SEV_NAME.get(sev));
        out.put("status_id", 1);
        out.put("status", "New");
        out.put("is_alert", isAlert);
        out.put("message", desc);
        out.put("metadata", metadata);
        out.put("finding_info", findingInfo);
        out.put("evidences", list(evidence));
        out.put("resources", list(resource));
        out.put("unmapped", unmapped);
        return out;
    }

    public static Map<String, Object> toOcsf(Event ev) { return toOcsf(ev, DEFAULT_OPTS); }

    /**
     * An Elastic Common Schema document: an {@code observer=waf} alert/event with source, http, url and user_agent
     * fields any Elastic / OpenSearch SIEM reads. A block is {@code event.kind "alert"}, outcome "success", type
     * "denied"; an observe is {@code event.kind "event"}, outcome "unknown", type "allowed".
     */
    public static Map<String, Object> toEcs(Event ev, FeedOptions opts) {
        if (opts == null) opts = DEFAULT_OPTS;
        String sev = feedSeverity(ev);
        FeedProduct pr = opts.resolved();
        boolean isAlert = ev.action().equals("blocked") || ev.type().equals("response");
        String kind = isAlert ? "alert" : "event";
        String outcome = isAlert ? "success" : "unknown";
        String typ = isAlert ? "denied" : "allowed";

        Map<String, Object> event = new LinkedHashMap<>();
        event.put("kind", kind);
        event.put("category", list("intrusion_detection"));
        event.put("type", list(typ));
        event.put("action", ev.type());
        event.put("outcome", outcome);
        event.put("provider", "xdefend");
        event.put("module", "xdefend");
        event.put("dataset", "xdefend.guard");
        event.put("severity", OCSF_SEV_ID.get(sev));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("@timestamp", iso(ms(ev)));
        out.put("message", describeFeedEvent(ev));
        out.put("event", event);
        if (!ev.ruleId().isEmpty() || !ev.ref().isEmpty()) {
            Map<String, Object> rule = new LinkedHashMap<>();
            if (!ev.ruleId().isEmpty()) { rule.put("id", ev.ruleId()); rule.put("name", ev.ruleId()); }
            if (!ev.ref().isEmpty()) rule.put("uuid", ev.ref());
            rule.put("ruleset", "xdefend");
            out.put("rule", rule);
        }
        Map<String, Object> source = new LinkedHashMap<>();
        if (!ev.ip().isEmpty()) source.put("ip", ev.ip());
        if (ev.hasAsn()) source.put("as", one("number", ev.asn()));
        if (!ev.country().isEmpty()) source.put("geo", one("country_iso_code", ev.country()));
        out.put("source", source);
        out.put("http", one("request", one("method", ev.method())));
        out.put("url", one("path", ev.path()));
        if (!ev.userAgent().isEmpty()) out.put("user_agent", one("original", ev.userAgent()));
        Map<String, Object> observer = new LinkedHashMap<>();
        observer.put("vendor", pr.vendor);
        observer.put("product", pr.name);
        observer.put("type", "waf");
        if (pr.version != null && !pr.version.isEmpty()) observer.put("version", pr.version);
        out.put("observer", observer);
        out.put("tags", list(ev.type(), ev.action()));
        // a response's expiry and the keyed identity hash it acted on, in XDefend's own ECS field set
        if (ev.type().equals("response")) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("action", responseAction(ev));
            if (responseExpires(ev) != null) r.put("expires", iso(responseExpires(ev)));
            if (responseIdentity(ev) != null) r.put("identity", responseIdentity(ev));
            out.put("xdefend", one("response", r));
        }
        return out;
    }

    public static Map<String, Object> toEcs(Event ev) { return toEcs(ev, DEFAULT_OPTS); }

    /**
     * The columns a Sentinel-style flat row carries, reusing {@code @xtarwall/xwatch}'s column names where they overlap
     * (TimeGenerated, Tool, ToolVersion, RuleId, Severity, Method). Stable order; add, never rename.
     */
    public static final List<String> SIEM_COLUMNS = Collections.unmodifiableList(Arrays.asList(
            "TimeGenerated", "Tool", "ToolVersion", "Type", "Action", "RuleId", "Ref",
            "Severity", "Method", "Path", "SourceIp", "Asn", "Country", "UserAgent", "Message"));

    /**
     * A flat, generic SIEM / webhook row (one map), good for Microsoft Sentinel's Logs Ingestion API, Splunk HEC's
     * {@code event} field, a SOAR webhook or any log pipeline. The keys are {@link #SIEM_COLUMNS}; an absent field is
     * {@code ""} (an absent ASN too, so the column is never a stray 0). Reuses XWatch's Sentinel column names.
     */
    public static Map<String, Object> toSiemEvent(Event ev, FeedOptions opts) {
        if (opts == null) opts = DEFAULT_OPTS;
        FeedProduct pr = opts.resolved();
        Object asn = ev.hasAsn() ? (Object) ev.asn() : "";
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("TimeGenerated", iso(ms(ev)));
        row.put("Tool", pr.name);
        row.put("ToolVersion", pr.version == null ? "" : pr.version);
        row.put("Type", ev.type());
        row.put("Action", ev.action());
        row.put("RuleId", ev.ruleId());
        row.put("Ref", ev.ref());
        row.put("Severity", SENTINEL_SEV.get(feedSeverity(ev)));
        row.put("Method", ev.method());
        row.put("Path", ev.path());
        row.put("SourceIp", ev.ip());
        row.put("Asn", asn);
        row.put("Country", ev.country());
        row.put("UserAgent", ev.userAgent());
        row.put("Message", describeFeedEvent(ev));
        return row;
    }

    public static Map<String, Object> toSiemEvent(Event ev) { return toSiemEvent(ev, DEFAULT_OPTS); }

    // ---- small builders ----------------------------------------------------------------------------------------------

    private static Map<String, Object> one(String k, Object v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(k, v);
        return m;
    }

    private static List<Object> list(Object... xs) { return new ArrayList<>(Arrays.asList(xs)); }

    private static Map<String, Integer> mapII(Object... kv) {
        Map<String, Integer> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put((String) kv[i], (Integer) kv[i + 1]);
        return m;
    }

    private static Map<String, String> mapSS(Object... kv) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) m.put((String) kv[i], (String) kv[i + 1]);
        return m;
    }
}
