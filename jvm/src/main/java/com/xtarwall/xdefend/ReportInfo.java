package com.xtarwall.xdefend;

/**
 * The minimal, PII-light request a {@link Reporter} gets with each rule match: never a body, a query string, a cookie, a
 * session or any other header. asn 0 / country "" = unknown.
 */
public final class ReportInfo {
    private final String ip, country, userAgent, method, path;
    private final int asn;

    public ReportInfo(String ip, int asn, String country, String userAgent, String method, String path) {
        this.ip = ip == null ? "" : ip;
        this.asn = asn;
        this.country = country == null ? "" : country;
        this.userAgent = userAgent == null ? "" : userAgent;
        this.method = method == null ? "" : method;
        this.path = path == null ? "" : path;
    }

    public String ip() { return ip; }
    public int asn() { return asn; }
    public String country() { return country; }
    /** at most 512 characters */
    public String userAgent() { return userAgent; }
    public String method() { return method; }
    /** without the query string, non-printable bytes dropped, at most 512 characters */
    public String path() { return path; }

    @Override public String toString() { return method + " " + path + " from " + ip; }
}
