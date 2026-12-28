package com.xtarwall.xdefend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What the guard needs to know about one request: the method, the RAW request target (still percent-encoded, never a
 * decoded path; or an absolute http(s) URL), the headers (names are case-insensitive), the source IP and the body.
 *
 * <pre>{@code
 * Info info = Info.of("GET", "/.env?x=1").header("User-Agent", ua).ip("203.0.113.5");
 * }</pre>
 */
public final class Info {
    String method = "GET";
    String url = "/";
    /** lower-case name -> value as the rules read it (a repeated header joined as Node's http module joins it) */
    final Map<String, String> headers = new LinkedHashMap<>();
    /** lower-case name -> every value as sent (a decoy canary is looked for in each one) */
    final Map<String, List<String>> rawHeaders = new LinkedHashMap<>();
    String ip = "";
    int asn;
    String country = "";
    Object body;
    /** decoded paths the app's framework routes on, when they differ from the raw path (path rules and decoys check them) */
    final List<String> pathViews = new ArrayList<>();
    /** the framework's own request object (the servlet filter sets the HttpServletRequest), or null */
    Object request;
    /** the adapter did not read the body whole (past maxRead, a content encoding, a part it could not inspect) or read it
     *  the wrong way, and an operator disable toggle dropped that mark: a slammed body-reading rule still refuses it */
    boolean bodyUnread;
    /** failClosedUnknownLength (AUTO-SEC-W11D2 5): the adapter saw body evidence (a Content-Type, a Transfer-Encoding) with
     *  no Content-Length and got no bytes (an earlier reader drained an HTTP/2 stream): read by the core only with the option on */
    boolean lengthUnknown;

    private Info() {}

    /** A request with this method and raw target (path and query as sent). */
    public static Info of(String method, String rawTarget) {
        Info i = new Info();
        i.method = method == null ? "" : method;
        i.url = rawTarget == null ? "" : rawTarget;
        return i;
    }

    /** Sets a header (the name in any case); a header set twice keeps the last value. */
    public Info header(String name, String value) {
        if (name != null && value != null) {
            String n = name.toLowerCase(Locale.ROOT);
            headers.put(n, value);
            if (rawHeaders.containsKey(n)) rawHeaders.put(n, new ArrayList<>(Collections.singletonList(value)));
        }
        return this;
    }

    /** Adds every value of a repeated header as sent; the rules read them joined as Node joins them. */
    public Info headerValues(String name, List<String> values) {
        if (name == null || values == null || values.isEmpty()) return this;
        String n = name.toLowerCase(Locale.ROOT);
        rawHeaders.computeIfAbsent(n, k -> new ArrayList<>()).addAll(values);
        headers.put(n, NodeHeaders.join(n, rawHeaders.get(n)));
        return this;
    }

    /** The source IP ("" or null when unknown: nothing is then counted or blocked for it). */
    public Info ip(String ip) {
        this.ip = ip == null ? "" : ip;
        return this;
    }

    /**
     * Optional source enrichment carried only on an {@link Options#onEvent} feed event (e.g. filled from a Cloudflare
     * request header): the autonomous-system number (0 = absent) and the country code ("" = absent). They never affect
     * a decision; they only ride along on the event the formatters shape.
     */
    public Info asn(int asn) {
        this.asn = asn;
        return this;
    }

    /** The source country code carried only on an {@link Options#onEvent} feed event ("" = absent). */
    public Info country(String country) {
        this.country = country == null ? "" : country;
        return this;
    }

    /**
     * Adds a DECODED path the app's framework routes on, when it differs from the raw target's path (a servlet container
     * strips each segment's ;params, decodes and resolves dot segments). The secret-file and traversal rules and the decoy
     * routes check it as well as the raw path.
     */
    public Info pathView(String decodedPath) {
        if (decodedPath != null && !decodedPath.isEmpty() && !pathViews.contains(decodedPath)) pathViews.add(decodedPath);
        return this;
    }

    /** The body text (null = no body). */
    public Info body(String text) {
        body = text;
        return this;
    }

    /** The body bytes, read as UTF-8. */
    public Info body(byte[] bytes) {
        body = bytes;
        return this;
    }

    /** A body your app already parsed: a Map, List, String, Number or Boolean (an object or array is walked whole). */
    public Info parsedBody(Object value) {
        body = value;
        return this;
    }

    /** A JSON body as text: parsed here, and an object or array walked whole (as a body your app parses). */
    public Info jsonBody(String json) {
        body = json == null ? null : new JsonText(json);
        return this;
    }

    /** Attaches the framework's own request (for Trap.identify); the servlet filter does this itself. */
    public Info request(Object r) { request = r; return this; }

    /** the framework's own request object (an HttpServletRequest under the servlet filter), or null */
    public Object request() { return request; }

    public String method() { return method; }

    public String url() { return url; }

    public String ip() { return ip; }

    public Map<String, String> headers() { return Collections.unmodifiableMap(headers); }

    /**
     * Every value of one header as sent, in order, each kept SEPARATE (the name in any case; an empty list when absent).
     * {@link #headers()} joins a repeated header as Node does ({@code "A, B"}), but a servlet app's
     * {@code getHeader(name)} returns only the FIRST value, so an identity read from the joined form can differ from the
     * identity the app authenticates. An {@link Options#identityOf} should read this for any header that can repeat
     * (an API-key header, a cookie) and return a token for every value. Filled from the servlet request's
     * {@code getHeaders(name)} by the filter, from {@link #headerValues(String, List)}, or from {@link #header} (one value).
     */
    public List<String> headerValues(String name) {
        if (name == null) return Collections.emptyList();
        String n = name.toLowerCase(Locale.ROOT);
        List<String> raw = rawHeaders.get(n);
        if (raw != null && !raw.isEmpty()) return Collections.unmodifiableList(new ArrayList<>(raw));
        String v = headers.get(n);
        return v == null ? Collections.<String>emptyList() : Collections.singletonList(v);
    }

    static final class JsonText {
        final String text;

        JsonText(String t) { text = t; }
    }

    Info copyWithoutBody() {
        Info i = new Info();
        i.method = method;
        i.url = url;
        i.headers.putAll(headers);
        i.rawHeaders.putAll(rawHeaders);
        i.ip = ip;
        i.asn = asn;
        i.country = country;
        i.pathViews.addAll(pathViews);
        return i;
    }
}
