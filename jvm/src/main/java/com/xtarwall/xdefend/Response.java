package com.xtarwall.xdefend;

import java.util.Collections;
import java.util.Map;

/** The answer the guard gives instead of your handler: a status, a plain-text body and extra headers (retry-after on a 429). */
public final class Response {
    private final int status;
    private final String text;
    private final Map<String, String> headers;

    Response(int status, String text, Map<String, String> headers) {
        this.status = status;
        this.text = text;
        this.headers = headers == null ? Collections.emptyMap() : Collections.unmodifiableMap(headers);
    }

    public int status() { return status; }

    public String text() { return text; }

    /** extra headers; the content type is always {@link #contentType()} */
    public Map<String, String> headers() { return headers; }

    /** text/plain (rules.json guard.responses.contentType) */
    public static String contentType() { return XDefend.CONTENT_TYPE; }

    @Override public String toString() { return status + " " + text + (headers.isEmpty() ? "" : " " + headers); }
}
