//! Identity tokens for the opt-in deny-list: HMAC-SHA-256 under a secret only you hold, so the guard's `deny_list`
//! and your `identity_of` both work on opaque tokens and the guard never sees a raw identity. No new dependency: the
//! HMAC is built on the crate's own SHA-256 (the one canary keys use). Hash the SAME value the same way on both sides
//! (what you put on the deny-list and what `identity_of` returns) with the same secret, and normalise first (for
//! example lower-case an email) so the two tokens line up. The token is identical to JavaScript's
//! `hashIdentity(secret, value)` and to `createHmac("sha256", secret).update(value).digest("hex")`.
//!
//! An `identity_of` that hashes header values must skip empty values (hashing "" is an error, and an error lets the
//! request through), and should return the value your app authenticates with first: the guard examines at most
//! `IDENTITY_SCAN_CAP` (1024) values.
//!
//! ```
//! use std::sync::Arc;
//! use xdefend::{IdentityKey, Mode, Options, XDefend, Info};
//!
//! let key = Arc::new(IdentityKey::new("a-secret-only-you-hold").unwrap());
//! let revoked = key.hash("revoked-api-key").unwrap();
//! let k = key.clone();
//! let g = XDefend::new(Options {
//!     mode: Mode::Block,
//!     hints: false,
//!     deny_list: vec![revoked],
//!     identity_of: Some(Arc::new(move |info: &Info| {
//!         // every value of a repeated header, the one the app authenticates with first; empty values skipped
//!         Ok(info.header_values("x-api-key").into_iter().filter(|v| !v.is_empty()).filter_map(|v| k.hash(v).ok()).collect())
//!     })),
//!     ..Default::default()
//! });
//! let headers = vec![("x-api-key".to_string(), "".to_string()), ("x-api-key".to_string(), "revoked-api-key".to_string())];
//! let d = g.decide(&Info { method: "GET".into(), url: "/".into(), raw_headers: headers, ..Default::default() });
//! assert_eq!(d.rule.as_deref(), Some("identity.denied"));
//! assert_eq!(d.respond.map(|r| r.status), Some(403));
//! ```

use crate::sha256::sha256;
use std::collections::HashSet;
use std::fmt;

/// How many values of what `identity_of` returns are examined, at most (guard.js IDENTITY_SCAN_CAP). The scan stops at
/// the first deny-listed token; empty values are skipped but still count. Past the cap the rest is not examined: an
/// intentional bound on the work one request can cause, the same in every port.
pub const IDENTITY_SCAN_CAP: usize = 1024;

/// Why a token could not be made. The message never holds the secret or the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityError {
    /// the secret was empty
    EmptySecret,
    /// the value was empty
    EmptyValue,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IdentityError::EmptySecret => "hash_identity: secret must be a non-empty string",
            IdentityError::EmptyValue => "hash_identity: value must be a non-empty string",
        })
    }
}

impl std::error::Error for IdentityError {}

/// A secret for `hash`. Its Debug output is redacted and it has no Display, so the secret never lands in a log, a
/// panic message or an error. Its stored key bytes are overwritten when it is dropped (best effort: copies made
/// while hashing, such as the padded blocks inside SHA-256, are not wiped).
#[derive(Clone)]
pub struct IdentityKey {
    secret: Vec<u8>,
}

impl IdentityKey {
    /// A key from a non-empty secret.
    pub fn new(secret: &str) -> Result<IdentityKey, IdentityError> {
        if secret.is_empty() {
            return Err(IdentityError::EmptySecret);
        }
        Ok(IdentityKey { secret: secret.as_bytes().to_vec() })
    }

    /// HMAC-SHA-256(secret, value) as lower-case hex. `value` must be non-empty.
    pub fn hash(&self, value: &str) -> Result<String, IdentityError> {
        if value.is_empty() {
            return Err(IdentityError::EmptyValue);
        }
        Ok(hmac_sha256(&self.secret, value.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect())
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKey { secret: <redacted> }")
    }
}

impl Drop for IdentityKey {
    fn drop(&mut self) {
        for b in self.secret.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&self.secret);
    }
}

/// HMAC-SHA-256(secret, value) as lower-case hex (JavaScript's `hashIdentity`). Both must be non-empty.
pub fn hash_identity(secret: &str, value: &str) -> Result<String, IdentityError> {
    IdentityKey::new(secret)?.hash(value)
}

/// RFC 2104 HMAC over SHA-256 (block size 64).
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    for b in k.iter_mut().chain(inner.iter_mut()) {
        *b = 0;
    }
    sha256(&outer)
}

/// true when any token among the first IDENTITY_SCAN_CAP values is on the deny-set (guard.js identityHit): tested
/// during the scan, stopping at the first hit; "" is skipped but counts toward the cap.
pub(crate) fn identity_hit(tokens: &[String], deny: &HashSet<String>) -> bool {
    tokens.iter().take(IDENTITY_SCAN_CAP).any(|t| !t.is_empty() && deny.contains(t))
}
