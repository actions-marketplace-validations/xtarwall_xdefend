package com.xtarwall.xdefend;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The identity helper, ported from {@code identity.js} / {@code identity.go} / {@code identity.py}: an OPTIONAL,
 * standalone utility that turns an identity value — a session id, a user id, a revoked API key — into a stable opaque
 * token with HMAC-SHA-256. The guard's {@link Options#denyList} and {@link Options#identityOf} both work on those
 * opaque tokens, so the guard itself never does crypto and never sees a raw identity. This class is deliberately NOT
 * referenced by {@link XDefend} (exactly as {@code identity.js} is never imported by {@code guard.js}).
 *
 * <p>No new dependency and no network code: it uses only the JDK's {@code javax.crypto} ({@code Mac "HmacSHA256"}).
 *
 * <p>Why hash instead of putting a raw id on the deny-list: a short or guessable value (an email, a sequential user id)
 * in a plain list could be recovered by hashing candidate values until one matches. An HMAC under a secret only you
 * hold stops that. Hash the SAME value the same way on BOTH sides — the value you add to the deny-list and the token
 * your {@code identityOf} returns must both go through {@link #hashIdentity} with the same secret, normalising first
 * (for example lower-case an email) so the two tokens line up. The token is byte-for-byte the one {@code identity.js}
 * (Web Crypto), Node's {@code createHmac("sha256", secret).update(value).digest("hex")}, Go's {@code HashIdentity}
 * and Python's {@code hash_identity} produce.
 */
public final class Identity {
    private Identity() {}

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    /**
     * HMAC-SHA-256(secret, value) as a lower-case hex string — the opaque token for an identity value. {@code secret}
     * and {@code value} must both be non-empty (hashed as UTF-8). The result is stable for the same {@code (secret,
     * value)} pair and changes when the secret changes. Build the deny-list with it ahead of time; it is never called
     * on the request path.
     *
     * @throws IllegalArgumentException if {@code secret} or {@code value} is null or empty (matching {@code identity.js},
     *     which throws)
     */
    public static String hashIdentity(String secret, String value) {
        if (secret == null || secret.isEmpty()) throw new IllegalArgumentException("hashIdentity: secret must be a non-empty string");
        if (value == null || value.isEmpty()) throw new IllegalArgumentException("hashIdentity: value must be a non-empty string");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] out = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            char[] hex = new char[out.length * 2];
            for (int i = 0; i < out.length; i++) {
                int b = out[i] & 0xff;
                hex[i * 2] = HEX[b >>> 4];
                hex[i * 2 + 1] = HEX[b & 0xf];
            }
            return new String(hex).toLowerCase(Locale.ROOT);
        } catch (java.security.GeneralSecurityException e) {
            // HmacSHA256 is required of every JDK, so this is unreachable; rethrow rather than return a bad token.
            throw new IllegalStateException("hashIdentity: HMAC-SHA-256 unavailable", e);
        }
    }

    /**
     * An AVAD 0.2 identity (open agent-defence spec section 4.2): {@code kind}, {@code hashIdentity(secret, value)} and
     * {@code keyId}, YOUR name for the secret (rotate the secret, change the key id; never derive it from the secret).
     * Same answer as identity.js's avadIdentity. Throws on an empty kind, key id, secret or value.
     */
    public static AvadIdentity avadIdentity(String kind, String value, String secret, String keyId) {
        if (kind == null || kind.isEmpty()) throw new IllegalArgumentException("avadIdentity: kind must be a non-empty string");
        if (keyId == null || keyId.isEmpty()) throw new IllegalArgumentException("avadIdentity: keyId must be a non-empty string");
        return new AvadIdentity(kind, hashIdentity(secret, value), keyId);
    }
}
