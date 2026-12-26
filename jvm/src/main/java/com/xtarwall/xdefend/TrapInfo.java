package com.xtarwall.xdefend;

/**
 * One slam action for a {@link TrapReporter}: the same minimal fields as {@link ReportInfo}, the slam's id as
 * {@link #ref()} ("" when no one slam proved it: an unreadable target) and {@link #count()} = how many times it happened
 * since the last event for that (kind, source, slam).
 */
public final class TrapInfo {
    private final String ip, country, userAgent, method, path, ref;
    private final int asn, count;

    public TrapInfo(String ip, int asn, String country, String userAgent, String method, String path, String ref, int count) {
        this.ip = ip == null ? "" : ip;
        this.asn = asn;
        this.country = country == null ? "" : country;
        this.userAgent = userAgent == null ? "" : userAgent;
        this.method = method == null ? "" : method;
        this.path = path == null ? "" : path;
        this.ref = ref == null ? "" : ref;
        this.count = count;
    }

    public String ip() { return ip; }
    public int asn() { return asn; }
    public String country() { return country; }
    public String userAgent() { return userAgent; }
    public String method() { return method; }
    public String path() { return path; }
    public String ref() { return ref; }
    public int count() { return count; }

    @Override public String toString() { return method + " " + path + " ref=" + ref + " x" + count; }
}
