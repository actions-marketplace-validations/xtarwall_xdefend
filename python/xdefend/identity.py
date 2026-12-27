"""XDefend identity: an OPTIONAL helper, ported from identity.js, kept OUT of the guard's hot path and NOT imported by
guard.py (exactly like feeds.py). It turns an identity value -- a session id, a user id, a revoked API key -- into a
stable opaque token with HMAC-SHA-256, so the guard's deny_list and identity_of both work on opaque tokens and the
guard itself never does crypto and never sees a raw identity. Pure Python, stdlib only (hmac + hashlib), no network
code.

Why hash instead of putting the raw id on the deny-list: a short or guessable value (an email, a sequential user id)
in a plain list could be recovered by hashing candidates until one matches. An HMAC under a secret only you hold stops
that. Hash the SAME value the same way on BOTH sides: the value you add to the deny-list and the value your identity_of
returns must both go through hash_identity with the same secret (normalise first, e.g. lower-case an email, so the two
tokens line up). The token is identical to identity.js's (Web Crypto HMAC-SHA-256 over UTF-8) and to Node's
createHmac("sha256", secret).update(value).digest("hex"); proven in the tests.

JS note: identity.js's hashIdentity is async (Web Crypto). Python's hashlib is synchronous, so hash_identity is a
plain function -- the one behaviour that does not map 1:1, and the simpler of the two.
"""

import hashlib
import hmac


def hash_identity(secret, value):
    """HMAC-SHA-256(secret, value) as a lower-case hex string. `secret` and `value` must both be non-empty strings
    (hashed as UTF-8). The result is stable for the same (secret, value) pair and changes when the secret changes."""
    if not isinstance(secret, str) or secret == "":
        raise ValueError("hash_identity: secret must be a non-empty string")
    if not isinstance(value, str) or value == "":
        raise ValueError("hash_identity: value must be a non-empty string")
    return hmac.new(secret.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def avad_identity(kind, value, secret, key_id):
    """An AVAD 0.2 identity block (open agent-defence spec section 4.2): {"kind", "hash", "hash_key_id"} where hash is
    hash_identity(secret, value) and key_id is YOUR name for the secret (rotate the secret, change the key id; never
    derive it from the secret). Same answer as identity.js's avadIdentity."""
    if not isinstance(kind, str) or kind == "":
        raise ValueError("avad_identity: kind must be a non-empty string")
    if not isinstance(key_id, str) or key_id == "":
        raise ValueError("avad_identity: key_id must be a non-empty string")
    return {"kind": kind, "hash": hash_identity(secret, value), "hash_key_id": key_id}
