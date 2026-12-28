package com.xtarwall.xdefend;

/**
 * The minimal, PII-light request a {@link Reporter} gets with each rule match: never a body, a query string, a cookie, a
 * session or any other header. asn 0 / country "" = unknown. A decoy touch may also carry its request verdict
 * ({@link #withRequest}): the Sec-Fetch-Site / Sec-Fetch-Mode values and, for a canary, the header and scheme that
 * presented it; the decoy reporter sends only known values of these (console.js requestMeta).
 */
public final class ReportInfo {
    private final String ip, country, userAgent, method, path;
    private final int asn;
    private final String fetchSite, fetchMode, presentedHeader, presentedScheme;

    public ReportInfo(String ip, int asn, String country, String userAgent, String method, String path) {
        this(ip, asn, country, userAgent, method, path, "", "", "", "");
    }

    private ReportInfo(String ip, int asn, String country, String userAgent, String method, String path,
                       String fetchSite, String fetchMode, String presentedHeader, String presentedScheme) {
        this.ip = ip == null ? "" : ip;
        this.asn = asn;
        this.country = country == null ? "" : country;
        this.userAgent = userAgent == null ? "" : userAgent;
        this.method = method == null ? "" : method;
        this.path = path == null ? "" : path;
        this.fetchSite = fetchSite == null ? "" : fetchSite;
        this.fetchMode = fetchMode == null ? "" : fetchMode;
        this.presentedHeader = presentedHeader == null ? "" : presentedHeader;
        this.presentedScheme = presentedScheme == null ? "" : presentedScheme;
    }

    /** this request with a decoy touch's request verdict: the request's Sec-Fetch-Site and Sec-Fetch-Mode header values
     *  as sent, and, for a canary hit, the header that presented it and its scheme ({@code DecoyGuard.Hit} header /
     *  scheme); null or "" = not set. The decoy reporter keeps only known values, trimmed and lower-cased. */
    public ReportInfo withRequest(String fetchSite, String fetchMode, String presentedHeader, String presentedScheme) {
        return new ReportInfo(ip, asn, country, userAgent, method, path, fetchSite, fetchMode, presentedHeader, presentedScheme);
    }

    public String ip() { return ip; }
    public int asn() { return asn; }
    public String country() { return country; }
    /** at most 512 characters */
    public String userAgent() { return userAgent; }
    public String method() { return method; }
    /** without the query string, non-printable bytes dropped, at most 512 characters */
    public String path() { return path; }
    /** the Sec-Fetch-Site value given to {@link #withRequest} ("" when not set) */
    public String fetchSite() { return fetchSite; }
    /** the Sec-Fetch-Mode value given to {@link #withRequest} ("" when not set) */
    public String fetchMode() { return fetchMode; }
    /** a canary hit's presenting header given to {@link #withRequest} ("" when not set) */
    public String presentedHeader() { return presentedHeader; }
    /** a canary hit's scheme given to {@link #withRequest} ("" when not set) */
    public String presentedScheme() { return presentedScheme; }

    @Override public String toString() { return method + " " + path + " from " + ip; }
}
