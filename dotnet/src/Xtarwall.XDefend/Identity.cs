#nullable disable
using System;
using System.Security.Cryptography;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>
/// The identity helper, ported from identity.js / identity.go / identity.py / Identity.java: an OPTIONAL, standalone
/// utility that turns an identity value (a session id, a user id, a revoked API key) into a stable opaque token with
/// HMAC-SHA-256. The guard's <see cref="Options.DenyList"/> and <see cref="Options.IdentityOf(Func{Info, System.Threading.CancellationToken, System.Collections.Generic.IReadOnlyList{string}})"/>
/// both work on those opaque tokens, so the guard itself never does crypto and never sees a raw identity. This class is
/// deliberately NOT used by <see cref="XDefend"/> (exactly as identity.js is never imported by guard.js). It keeps no
/// state: the secret is never stored, logged or put in an exception message.
/// <para>
/// Hash the SAME value the same way on BOTH sides: the value you add to the deny-list and the token your identityOf
/// returns must both go through <see cref="HashIdentity"/> with the same secret, normalising first (for example
/// lower-case an email). The token is byte-for-byte the one Node's
/// <c>createHmac("sha256", secret).update(value).digest("hex")</c>, Go's HashIdentity and Python's hash_identity produce.
/// </para>
/// </summary>
public static class Identity
{
    /// <summary>
    /// HMAC-SHA-256(secret, value) as a lower-case hex string: the opaque token for an identity value. Both are hashed
    /// as UTF-8 and must be non-empty. Build the deny-list with it ahead of time.
    /// </summary>
    /// <exception cref="ArgumentException">secret or value is null or empty (the message never carries either value)</exception>
    public static string HashIdentity(string secret, string value)
    {
        if (string.IsNullOrEmpty(secret)) throw new ArgumentException("hashIdentity: secret must be a non-empty string", nameof(secret));
        if (string.IsNullOrEmpty(value)) throw new ArgumentException("hashIdentity: value must be a non-empty string", nameof(value));
        byte[] key = Encoding.UTF8.GetBytes(secret);
        try
        {
            byte[] mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(value));
            return Convert.ToHexString(mac).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// An AVAD 0.2 identity (open agent-defence spec section 4.2): <paramref name="kind"/>,
    /// <c>HashIdentity(secret, value)</c> and <paramref name="keyId"/>, YOUR name for the secret (rotate the secret, change
    /// the key id; never derive it from the secret). Same answer as identity.js's avadIdentity.
    /// </summary>
    /// <exception cref="ArgumentException">an empty kind, key id, secret or value (the message never carries the secret or value)</exception>
    public static global::Xtarwall.XDefend.AvadIdentity AvadIdentity(string kind, string value, string secret, string keyId)
    {
        if (string.IsNullOrEmpty(kind)) throw new ArgumentException("avadIdentity: kind must be a non-empty string", nameof(kind));
        if (string.IsNullOrEmpty(keyId)) throw new ArgumentException("avadIdentity: keyId must be a non-empty string", nameof(keyId));
        return new global::Xtarwall.XDefend.AvadIdentity(kind, HashIdentity(secret, value), keyId);
    }
}
