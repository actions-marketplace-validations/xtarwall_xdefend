package com.xtarwall.xdefend.console;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** The wire helpers every console call shares (console/console.js, go/console): keys, signatures, URLs, caps, ids, time. */
final class Wire {
    private Wire() {}

    static final Pattern UUID = Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    static final Pattern SIG = Pattern.compile("^t=(\\d{1,12}),v1=([0-9a-f]{64})$");
    private static final DateTimeFormatter ISO = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    /** base64url (unpadded accepted, standard alphabet too); null when it does not decode */
    static byte[] decodeKey(String s) {
        if (s == null) return null;
        String t = s.trim().replace('-', '+').replace('_', '/');
        while (t.endsWith("=")) t = t.substring(0, t.length() - 1);
        try {
            return Base64.getDecoder().decode(padded(t));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String padded(String t) {
        int r = t.length() % 4;
        if (r == 1) throw new IllegalArgumentException("bad length");
        return r == 0 ? t : t + "==".substring(0, 4 - r);
    }

    static byte[] hmac(byte[] key, byte[]... parts) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) m.update(p);
            return m.doFinal();
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] b) {
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[2 * i] = HEX[(b[i] >> 4) & 15];
            out[2 * i + 1] = HEX[b[i] & 15];
        }
        return new String(out);
    }

    /** hex HMAC-SHA256(key, "<t>.<body>") */
    static String sign(byte[] key, long t, byte[] body) {
        return hex(hmac(key, (t + ".").getBytes(StandardCharsets.US_ASCII), body));
    }

    /**
     * https only, except plain http to this machine's loopback names; no user-info, query or fragment. Returns the URL
     * with any trailing '/' removed.
     */
    static String checkUrl(String raw, String who, String field) {
        IllegalArgumentException bad = new IllegalArgumentException(who + ": " + field + " must be https://<your console>");
        if (raw == null || raw.isEmpty()) throw bad;
        for (int i = 0; i < raw.length(); i++) if (raw.charAt(i) <= ' ' || raw.charAt(i) == 0x7f) throw bad;
        URI u;
        try {
            u = new URI(raw);
        } catch (Exception e) {
            throw bad;
        }
        if (u.isOpaque() || u.getRawAuthority() == null || u.getRawAuthority().isEmpty()) throw bad;
        if (u.getRawUserInfo() != null || u.getRawAuthority().indexOf('@') >= 0)
            throw new IllegalArgumentException(who + ": " + field + " must not carry a user name or password (user@host)");
        if (raw.indexOf('?') >= 0 || raw.indexOf('#') >= 0)
            throw new IllegalArgumentException(who + ": " + field + " must not carry a query or fragment");
        String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(java.util.Locale.ROOT);
        String host = u.getHost() == null ? "" : u.getHost().toLowerCase(java.util.Locale.ROOT);
        if (host.isEmpty()) throw bad;
        boolean loop = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]") || host.equals("::1");
        if (!(scheme.equals("https") || scheme.equals("http") && loop))
            throw new IllegalArgumentException(who + ": " + field + " must be https:// (plain http:// is allowed only for localhost, "
                    + "127.0.0.1 or [::1] in development); got " + scheme + "://" + host);
        String s = raw;
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }

    /** s cut to n UTF-16 code units at most (JS slice), never splitting a surrogate pair */
    static String cut(String s, int n) {
        if (s == null) return "";
        if (s.length() <= n) return s;
        int end = n;
        if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1)) && Character.isLowSurrogate(s.charAt(end))) end--;
        return s.substring(0, end);
    }

    static String uuid4() {
        byte[] b = new byte[16];
        RANDOM.nextBytes(b);
        b[6] = (byte) (b[6] & 0x0f | 0x40);
        b[8] = (byte) (b[8] & 0x3f | 0x80);
        String h = hex(b);
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-" + h.substring(16, 20) + "-" + h.substring(20);
    }

    /** JS Date.prototype.toISOString: YYYY-MM-DDTHH:MM:SS.sssZ */
    static String iso(double ms) {
        return ISO.format(Instant.ofEpochMilli((long) Math.floor(ms)));
    }

    static double clamp(Double v, double d, double lo, double hi) {
        if (v == null || v.isNaN() || v.isInfinite()) return d;
        return Math.max(lo, Math.min(v, hi));
    }

    static int random(int bound) { return RANDOM.nextInt(bound); }
}
