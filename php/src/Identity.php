<?php

declare(strict_types=1);

namespace XDefend;

/**
 * XDefend identity: an OPTIONAL helper, ported from identity.js and the identity path of guard.js, kept OUT of the
 * guard's hot path. It turns an identity value — a session id, a user id, a revoked API key — into a stable opaque
 * token with HMAC-SHA-256, so the guard's denyList and identityOf both work on opaque tokens and the guard itself never
 * does crypto and never sees a raw identity. PHP stdlib only (hash_hmac), no new dependency, no network code.
 *
 * Why hash instead of putting the raw id on the deny-list: a short or guessable value (an email, a sequential user id)
 * in a plain list could be recovered by hashing candidates until one matches. An HMAC under a secret only you hold
 * stops that. Hash the SAME value the same way on BOTH sides: the value you add to the deny-list and the value your
 * identityOf returns must both go through hashIdentity with the same secret (normalise first, e.g. lower-case an email,
 * so the two tokens line up). The token is byte-for-byte identical to identity.js's (Web Crypto HMAC-SHA-256 over
 * UTF-8) and to Node's createHmac("sha256", secret).update(value).digest("hex"); proven in the tests.
 *
 * JS note: identity.js's hashIdentity is async (Web Crypto). PHP's hash_hmac is synchronous, so hashIdentity is a plain
 * function — the one behaviour that does not map 1:1, and the simpler of the two.
 */
final class Identity
{
    /**
     * deny-set membership is tested DURING the scan (hit()), short-circuiting on the first hit, bounded by this many
     * EXAMINED values so a hostile, order-dependent identityOf (e.g. one that bulk-hashes attacker-controlled cookies)
     * cannot push a real deny-listed token past a small index and skip the check, while the scan still stays bounded.
     * Array-key membership is O(1), so the cap sits well above the handful of real tokens an app returns. guard.js:192.
     */
    public const IDENTITY_SCAN_CAP = 1024;

    /** HMAC-SHA-256(secret, value) as a lower-case hex string. `secret` and `value` must both be non-empty strings
     *  (hashed as UTF-8). The result is stable for the same (secret, value) pair and changes when the secret changes. */
    public static function hashIdentity(#[\SensitiveParameter] $secret, #[\SensitiveParameter] $value): string
    {
        if (!is_string($secret) || $secret === '') {
            throw new \InvalidArgumentException('hashIdentity: secret must be a non-empty string');
        }
        if (!is_string($value) || $value === '') {
            throw new \InvalidArgumentException('hashIdentity: value must be a non-empty string');
        }
        return hash_hmac('sha256', $value, $secret);
    }

    /**
     * An AVAD 0.2 identity block (open agent-defence spec section 4.2): ['kind', 'hash', 'hash_key_id'] where hash is
     * hashIdentity(secret, value) and keyId is YOUR name for the secret (rotate the secret, change the key id; never
     * derive it from the secret). `kind` says what the value was ("user", "session", "api_key"). Synchronous, so it can
     * be returned straight from the guard's eventIdentity hook. Same answer as identity.js's avadIdentity.
     */
    public static function avadIdentity(string $kind, #[\SensitiveParameter] $value, #[\SensitiveParameter] $secret, string $keyId): array
    {
        if ($kind === '') {
            throw new \InvalidArgumentException('avadIdentity: kind must be a non-empty string');
        }
        if ($keyId === '') {
            throw new \InvalidArgumentException('avadIdentity: keyId must be a non-empty string');
        }
        return ['kind' => $kind, 'hash' => self::hashIdentity($secret, $value), 'hash_key_id' => $keyId];
    }

    /** hit() against a shared IdentityList (or any object with has()): the same scan, the same cap */
    public static function hitList($v, object $list): bool
    {
        if ($list instanceof IdentityList) { // one store read for every token; non-tokens never reach the store
            if (is_string($v)) {
                return $list->hasAny([$v]);
            }
            if (!is_array($v) && !($v instanceof \stdClass)) {
                return false;
            }
            $want = [];
            $seen = 0;
            foreach ($v as $x) {
                if ($seen >= self::IDENTITY_SCAN_CAP) {
                    break;
                }
                $seen++;
                if (IdentityList::isToken($x)) {
                    $want[] = $x;
                }
            }
            return $list->hasAny($want);
        }
        if (is_string($v)) {
            return $v !== '' && $list->has($v) === true;
        }
        if (!is_array($v) && !($v instanceof \stdClass)) {
            return false;
        }
        $seen = 0;
        foreach ($v as $x) {
            if ($seen >= self::IDENTITY_SCAN_CAP) {
                break;
            }
            $seen++;
            if (is_string($x) && $x !== '' && $list->has($x) === true) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when any opaque token in what identityOf returned (a string, or an array of strings — list or assoc, whose
     * VALUES are scanned) is on the deny-set. Membership is tested DURING iteration and short-circuits on the first
     * hit, so a deny-listed token is caught regardless of its position up to IDENTITY_SCAN_CAP examined values;
     * non-strings and empty strings are skipped but still count toward the cap, so padding cannot make the scan
     * unbounded. Tokens are compared WHOLE (array-key membership on the full string), never truncated — the F3
     * truncation-bypass fix. is_string is checked BEFORE the key test so PHP's array-key type juggling (isset($set[123])
     * matching a stored "123") can never make a non-string value a hit. Reads only what identityOf hands back; never
     * touches the body or a query string and never records a token (raw or hashed).
     *
     * @param array<string,true> $denySet opaque tokens as array keys
     */
    public static function hit($v, array $denySet): bool
    {
        if (is_string($v)) {
            return $v !== '' && isset($denySet[$v]);
        }
        if (!is_array($v) && !($v instanceof \stdClass)) {
            return false; // null, int, other objects, etc.
        }
        $seen = 0;
        // list / assoc array OR a \stdClass (a json_decode'd {session,user,key} object): foreach iterates its values /
        // public properties with NO copy, so a hostile 1M-element return never forces an array_values() allocation.
        foreach ($v as $x) {
            if ($seen >= self::IDENTITY_SCAN_CAP) {
                break;
            }
            $seen++;
            if (is_string($x) && $x !== '' && isset($denySet[$x])) {
                return true;
            }
        }
        return false;
    }
}
