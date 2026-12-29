package xdefend

// Identity deny-list (opt-in, default OFF) and the HashIdentity helper, ported from identity.js and the identity path of
// guard.js. The guard does NO crypto and never sees a raw identity: HashIdentity turns an identity value into an opaque
// token, and both the deny-list and IdentityOf work on those opaque tokens. No new dependency, no network code: the
// standard library's crypto/hmac + crypto/sha256 only.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// HashIdentity is HMAC-SHA-256(secret, value) as a lower-case hex string — the opaque token for an identity value (a
// session id, a user id, a revoked API key). secret and value must both be non-empty. The result is stable for the
// same (secret, value) pair and changes when the secret changes; hash the SAME value the same way on BOTH sides (the
// value you add to the deny-list and the token IdentityOf returns), normalising first (e.g. lower-case an email) so the
// two tokens line up. It is byte-for-byte the token identity.js (Web Crypto) and node:crypto produce.
//
// Ported note: identity.js throws on an empty secret/value; this returns an error (Go idiom). Build the deny-list with
// it ahead of time; it is never called on the request path.
func HashIdentity(secret, value string) (string, error) {
	if secret == "" {
		return "", errors.New("hashIdentity: secret must be a non-empty string")
	}
	if value == "" {
		return "", errors.New("hashIdentity: value must be a non-empty string")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// identityScanCap bounds the number of tokens the deny-set membership scan EXAMINES (guard.js IDENTITY_SCAN_CAP = 1024),
// so a hostile IdentityOf that returns a huge slice cannot push a real deny-listed token past a small index and skip the
// check while the scan still stays bounded. A map membership test is O(1), so the cap sits well above the handful of
// real tokens an app returns.
const identityScanCap = 1024

// identityTimeout bounds how long IdentityOf may run on the request path (guard.js IDENTITY_TIMEOUT_MS: default 50 ms,
// min 1, max 5000). It is deliberately NOT a rules.json key, so no port's rules change. A timeout fails OPEN (the token
// is treated as absent, OnError is told), so a slow or hung IdentityOf can never stall or block a request.
var identityTimeout = clampSpec{Default: 50, Min: 1, Max: 5000}

// identityHit reports whether any token IdentityOf returned is on the deny-set. Membership is tested DURING iteration and
// short-circuits on the first hit, so a deny-listed token is caught regardless of its position up to identityScanCap
// examined values; empty strings are skipped but still count toward the cap, so padding cannot make the scan unbounded.
// Tokens are compared WHOLE (no truncation), so a prefix of a deny-listed token never matches.
func identityHit(tokens []string, deny map[string]struct{}) bool {
	end := len(tokens)
	if end > identityScanCap {
		end = identityScanCap
	}
	for i := 0; i < end; i++ {
		if t := tokens[i]; t != "" {
			if _, ok := deny[t]; ok {
				return true
			}
		}
	}
	return false
}

func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, v := range h {
		vv := make([]string, len(v))
		copy(vv, v)
		out[k] = vv
	}
	return out
}

type identityResult struct {
	tokens []string
	err    error
}

// identityDeniedToken runs the operator's IdentityOf bounded by identityTimeout and reports whether a returned token is
// on the deny-set. IdentityOf is synchronous in Go (no promises), so a hostile implementation could hang the request;
// it is raced against a timer on its own goroutine (buffered channel, so the goroutine never blocks on send even after
// the timer wins and is abandoned, exactly as the JS timeout abandons a never-settling promise). Any timeout, panic or
// error inside IdentityOf fails OPEN (returns false, OnError told), so an identity error can never flip a request shut.
// The Info handed to IdentityOf carries CLONED header maps, so a leaked IdentityOf still reading after the timeout can
// never race the next handler's view of the request.
func (g *Guard) identityDeniedToken(info Info) bool {
	ci := info
	ci.Headers = cloneHeader(info.Headers)
	ci.RawHeaders = cloneHeader(info.RawHeaders)

	ch := make(chan identityResult, 1)
	go func() {
		defer func() {
			if e := recover(); e != nil {
				ch <- identityResult{err: fmt.Errorf("live guard: identityOf panicked: %v", e)}
			}
		}()
		ch <- identityResult{tokens: g.identityOf(ci)}
	}()

	timer := time.NewTimer(time.Duration(g.identityTimeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			g.onError(res.err)
			return false
		}
		return (len(g.denySet) > 0 && identityHit(res.tokens, g.denySet)) || g.identityListHit(res.tokens)
	case <-timer.C:
		g.onError(fmt.Errorf("live guard: identityOf timed out after %dms", int(g.identityTimeoutMs)))
		return false
	}
}
