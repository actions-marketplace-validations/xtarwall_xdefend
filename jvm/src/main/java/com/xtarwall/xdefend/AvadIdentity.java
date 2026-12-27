package com.xtarwall.xdefend;

/**
 * An AVAD 0.2 identity (open agent-defence spec section 4.2): what the value was ({@code kind}: "user", "session",
 * "api_key"), its keyed hash ({@code hash}: HMAC-SHA-256 in lower-case hex, made by YOUR code, for example with
 * {@link Identity#avadIdentity}) and your name for the key ({@code hashKeyId}). Return one from
 * {@link Options#eventIdentity}; the guard never sees the raw identity and drops any value that is not this shape.
 */
public record AvadIdentity(String kind, String hash, String hashKeyId) {
    /** whether this is a well-formed keyed identity: a non-empty kind and key id, and 64 lower-case hex characters */
    boolean wellFormed() {
        if (kind == null || kind.isEmpty() || hashKeyId == null || hashKeyId.isEmpty() || hash == null || hash.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = hash.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }
}
