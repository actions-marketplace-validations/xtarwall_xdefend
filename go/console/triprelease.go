package console

// W13U-x6: TripBuffer releases (the send an engine TripBuffer plugs into), as console/console.js makeTripRelease.
//
// POST <console>/api/defend/trip-release with the org id (lower case) in x-xtarwall-defend-org, equal to body.orgId,
// the signature over the exact body bytes and the body {v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action,
// sourceKeySha256, source:{ip, asn, country}}, rows} and nothing else. A 429 is retried up to 3 times after its
// retryAfterSeconds; a 401 means the trip key was rotated (re-pull it). TripRelease returns the release id only when
// the console recorded it and an error on every other outcome, so the buffer keeps its rows.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DefendOrgHeader carries the org id (lower case) the console reads before a trip-release body.
const DefendOrgHeader = "x-xtarwall-defend-org"

const (
	tripReleaseMaxBytes = 3_700_000 // below the console's release body cap (3.8 MB answers 413)
	tripReleaseRetries  = 3
	// W13U-x6F (AUTO-SEC W13UX6 2): releases outstanding (queued or in flight) per reporter, by count and body bytes
	tripReleaseMaxOutstanding      = 8
	tripReleaseMaxOutstandingBytes = 8_000_000
	tripRowMax                     = 10_000 // the console's per-release row cap
	maxSafeInt                     = 1<<53 - 1
)

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TripReleaseSource is the trip's network source; a nil ASN or Country is sent as null.
type TripReleaseSource struct {
	IP      string  `json:"ip"`
	ASN     *int64  `json:"asn"`
	Country *string `json:"country"`
}

// TripReleaseTrip names the sealed trip that released the buffer.
type TripReleaseTrip struct {
	Seq             int64             `json:"seq"`
	Action          string            `json:"action"` // defend.incident_opened or decoy.tripped
	SourceKeySha256 string            `json:"sourceKeySha256"`
	Source          TripReleaseSource `json:"source"`
}

// TripRelease is one TripBuffer release (what an engine TripBuffer hands its send).
type TripRelease struct {
	OrgID    string          `json:"orgId"`
	BufferID string          `json:"bufferId"`
	Trip     TripReleaseTrip `json:"trip"`
	Rows     []any           `json:"rows"`
}

type tripReleaseBody struct {
	V        int             `json:"v"`
	OrgID    string          `json:"orgId"`
	Kind     string          `json:"kind"`
	BufferID string          `json:"bufferId"`
	Trip     TripReleaseTrip `json:"trip"`
	Rows     []tripRow       `json:"rows"`
}

// tripRow (W13U-x6F, AUTO-SEC W13UX6 3): one buffered row as sent, from an explicit allow-list; nil is null.
type tripRow struct {
	At         string  `json:"at"`
	IP         string  `json:"ip"`
	Method     *string `json:"method"`
	Path       *string `json:"path"`
	Status     *int64  `json:"status"`
	Bytes      *int64  `json:"bytes"`
	UserAgent  *string `json:"userAgent"`
	User       *string `json:"user"`
	SessionSha *string `json:"sessionSha"`
	Provenance string  `json:"provenance"`
}

var tripRowCaps = map[string]int{"at": 40, "ip": 64, "method": 16, "path": 512, "userAgent": 300, "user": 128}

// wholeOf: a whole number in any of the forms a decoded or hand-built row carries (never a bool), else false.
func wholeOf(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, x <= maxSafeInt && x >= -maxSafeInt
	case uint32:
		return int64(x), true
	case float64:
		return int64(x), x == math.Trunc(x) && math.Abs(x) <= maxSafeInt
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		return n, err == nil && n <= maxSafeInt && n >= -maxSafeInt
	}
	return 0, false
}

// tripRowOf maps one row through the allow-list (anything else is dropped): every field type-checked and length-capped
// (in code points), the path cut by tripPathOnly, sessionSha 64 lower-case hex; a non-object row or a bad field refuses.
func tripRowOf(x any, i int) (tripRow, error) {
	m, ok := x.(map[string]any)
	if !ok {
		return tripRow{}, refusedBeforeSending(fmt.Sprintf("rows[%d] must be an object", i))
	}
	bad := func(k, want string) error {
		return refusedBeforeSending(fmt.Sprintf("rows[%d].%s must be %s", i, k, want))
	}
	text := func(k string, required bool) (*string, error) {
		v, present := m[k]
		if (!present || v == nil) && !required {
			return nil, nil
		}
		s, ok := v.(string)
		if !ok || (required && s == "") || utf8.RuneCountInString(s) > tripRowCaps[k] {
			return nil, bad(k, fmt.Sprintf("a string of at most %d characters", tripRowCaps[k]))
		}
		return &s, nil
	}
	whole := func(k string, hi int64) (*int64, error) {
		v, present := m[k]
		if !present || v == nil {
			return nil, nil
		}
		n, ok := wholeOf(v)
		if !ok || n < 0 || n > hi {
			return nil, bad(k, fmt.Sprintf("a whole number 0..%d or null", hi))
		}
		return &n, nil
	}
	var e tripRow
	var err error
	var at, ip *string
	if at, err = text("at", true); err != nil {
		return e, err
	}
	if ip, err = text("ip", true); err != nil {
		return e, err
	}
	e.At, e.IP = *at, *ip
	if e.Method, err = text("method", false); err != nil {
		return e, err
	}
	if v, present := m["path"]; present && v != nil {
		s, ok := v.(string)
		if !ok {
			return e, bad("path", "a string or null")
		}
		p := tripPathOnly(s)
		if utf8.RuneCountInString(p) > tripRowCaps["path"] {
			return e, bad("path", fmt.Sprintf("at most %d characters", tripRowCaps["path"]))
		}
		e.Path = &p
	}
	if e.Status, err = whole("status", 999); err != nil {
		return e, err
	}
	if e.Bytes, err = whole("bytes", 1e15); err != nil {
		return e, err
	}
	if e.UserAgent, err = text("userAgent", false); err != nil {
		return e, err
	}
	if e.User, err = text("user", false); err != nil {
		return e, err
	}
	if v, present := m["sessionSha"]; present && v != nil {
		s, ok := v.(string)
		if !ok || !hex64Re.MatchString(s) {
			return e, bad("sessionSha", "64 lower-case hex characters or null")
		}
		e.SessionSha = &s
	}
	e.Provenance = "trip_buffer"
	if v, present := m["provenance"]; present && v != nil {
		s, _ := v.(string)
		if s != "trip_buffer" && s != "customer_logs" {
			return e, bad("provenance", "trip_buffer or customer_logs")
		}
		e.Provenance = s
	}
	return e, nil
}

var tripRawParamRe = regexp.MustCompile(`(?i);|%(?:25)*3b`)

// pctDecodeLenient decodes every valid %XX; anything else stays literal (invalid UTF-8 is dropped with the rest of the
// non-printable characters by the caller).
func pctDecodeLenient(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b = append(b, byte(n))
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

// tripPathOnly is console/console.js pathOnly: absolute form resolved, query and fragment cut, each raw segment cut at
// its first raw or encoded ';' before decoding, decoded, any decoded ';' cut too, printable ASCII only ("/" if empty).
func tripPathOnly(raw string) string {
	s := raw
	if s == "" {
		s = "/"
	}
	if l := strings.ToLower(s); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
		if u, err := url.Parse(s); err == nil {
			s = u.EscapedPath()
		} else {
			s = "/"
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if tripRawParamRe.MatchString(s) {
		segs := strings.Split(s, "/")
		for i, g := range segs {
			if loc := tripRawParamRe.FindStringIndex(g); loc != nil {
				segs[i] = g[:loc[0]]
			}
		}
		s = strings.Join(segs, "/")
	}
	segs := strings.Split(pctDecodeLenient(s), "/")
	for i, g := range segs {
		if j := strings.IndexByte(g, ';'); j >= 0 {
			segs[i] = g[:j]
		}
	}
	s = strings.Join(segs, "/")
	if !strings.HasPrefix(s, "/") {
		s = "/"
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= '!' && c <= '~' {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "/"
	}
	return string(out)
}

func refusedBeforeSending(why string) error {
	return errors.New("console reporter: trip release refused before sending: " + why)
}

func (r *Reporter) tripReleaseBody(rel TripRelease) ([]byte, error) {
	if strings.ToLower(rel.OrgID) != r.org {
		return nil, refusedBeforeSending("orgId is not this reporter's organization")
	}
	if !uuidRe.MatchString(rel.BufferID) {
		return nil, refusedBeforeSending("bufferId must be a lower-case uuid")
	}
	t := rel.Trip
	if t.Seq < 1 || t.Seq > maxSafeInt {
		return nil, refusedBeforeSending("trip.seq must be a whole number of at least 1")
	}
	if t.Action != "defend.incident_opened" && t.Action != "decoy.tripped" {
		return nil, refusedBeforeSending("trip.action must be defend.incident_opened or decoy.tripped")
	}
	if !hex64Re.MatchString(t.SourceKeySha256) {
		return nil, refusedBeforeSending("trip.sourceKeySha256 must be 64 hex characters")
	}
	if t.Source.IP == "" {
		return nil, refusedBeforeSending("trip.source.ip must be an address")
	}
	if t.Source.ASN != nil && (*t.Source.ASN > maxSafeInt || *t.Source.ASN < -maxSafeInt) {
		return nil, refusedBeforeSending("trip.source.asn must be a whole number or null")
	}
	if rel.Rows == nil {
		return nil, refusedBeforeSending("rows must be an array")
	}
	if len(rel.Rows) > tripRowMax {
		return nil, refusedBeforeSending(fmt.Sprintf("at most %d rows per release", tripRowMax))
	}
	rows := make([]tripRow, len(rel.Rows))
	for i, x := range rel.Rows {
		e, err := tripRowOf(x, i)
		if err != nil {
			return nil, err
		}
		rows[i] = e
	}
	b, err := marshal(tripReleaseBody{V: 1, OrgID: r.org, Kind: "trip_release", BufferID: rel.BufferID, Trip: t, Rows: rows})
	if err != nil {
		return nil, refusedBeforeSending(err.Error())
	}
	if len(b) > tripReleaseMaxBytes {
		return nil, refusedBeforeSending(fmt.Sprintf("too big (%d bytes, at most %d)", len(b), tripReleaseMaxBytes))
	}
	return b, nil
}

// retryAfterSeconds: the 429 answer's retryAfterSeconds, else Retry-After, else 1 (1 to 60).
func retryAfterSeconds(h http.Header, body []byte) float64 {
	s := math.NaN()
	var j struct {
		RetryAfterSeconds *float64 `json:"retryAfterSeconds"`
	}
	if len(body) <= 64000 && json.Unmarshal(body, &j) == nil && j.RetryAfterSeconds != nil {
		s = *j.RetryAfterSeconds
	}
	if math.IsNaN(s) || math.IsInf(s, 0) {
		if v, err := strconv.ParseFloat(strings.TrimSpace(h.Get("Retry-After")), 64); err == nil {
			s = v
		}
	}
	if math.IsNaN(s) || math.IsInf(s, 0) {
		s = 1
	}
	return math.Max(1, math.Min(s, 60))
}

// verifiedAnswer: a signed answer of ours, or nil.
func (r *Reporter) verifiedAnswer(h http.Header, body []byte) map[string]any {
	vals := h.Values(SignatureHeader)
	if len(vals) != 1 || len(body) > MaxAnswer {
		return nil
	}
	m := sigRe.FindStringSubmatch(vals[0])
	if m == nil {
		return nil
	}
	t, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || math.Abs(r.stamp()/1000-float64(t)) > ToleranceSeconds {
		return nil
	}
	if r.sign(t, body) != m[2] {
		return nil
	}
	var j map[string]any
	if json.Unmarshal(body, &j) != nil || j == nil {
		return nil
	}
	if o, _ := j["orgId"].(string); o != r.org {
		return nil
	}
	return j
}

// TripRelease sends one TripBuffer release (see the file comment); off unless Options.TripRelease. One release in
// flight at a time per reporter. W13U-x6F: it returns by a wall-clock deadline counted from the call
// (Options.TripReleaseDeadline, default 120 s): the queue wait, each attempt with its body read (run on its own
// goroutine, so a RoundTripper that ignores the context cannot hold it) and every 429 backoff; at most 8 releases and
// 8,000,000 body bytes outstanding per reporter (past either it returns an error at once).
func (r *Reporter) TripRelease(rel TripRelease) (string, error) {
	if !r.tripRelease {
		return "", errors.New("console reporter: trip release is off (set Options.TripRelease to send TripBuffer releases)")
	}
	body, err := r.tripReleaseBody(rel)
	if err != nil {
		return "", err
	}
	r.relCountMu.Lock()
	if r.relOut+1 > tripReleaseMaxOutstanding || r.relOutBytes+len(body) > tripReleaseMaxOutstandingBytes {
		r.relCountMu.Unlock()
		return "", fmt.Errorf("console reporter: trip release not sent: too many releases outstanding (at most %d and %d bytes)", tripReleaseMaxOutstanding, tripReleaseMaxOutstandingBytes)
	}
	r.relOut++
	r.relOutBytes += len(body)
	r.relCountMu.Unlock()
	defer func() {
		r.relCountMu.Lock()
		r.relOut--
		r.relOutBytes -= len(body)
		r.relCountMu.Unlock()
	}()
	deadline := time.Now().Add(r.releaseDeadline)
	late := fmt.Errorf("console reporter: trip release not recorded: no answer by the deadline (%d ms)", r.releaseDeadline.Milliseconds())
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	// the one-in-flight gate is taken by wall clock: a release ahead of us never holds it past our deadline
	select {
	case r.releaseGate <- struct{}{}:
	case <-ctx.Done():
		return "", late
	}
	defer func() { <-r.releaseGate }()
	c := *r.client
	if c.Timeout < 15*time.Second {
		c.Timeout = 15 * time.Second
	}
	type result struct {
		status int
		header http.Header
		body   []byte
		err    error
	}
	for i := 0; ; i++ {
		t := int64(math.Floor(r.stamp() / 1000))
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.releaseURL, bytes.NewReader(body))
		if err != nil {
			return "", fmt.Errorf("console reporter: trip release not sent: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(DefendOrgHeader, r.org)
		req.Header.Set(SignatureHeader, "t="+strconv.FormatInt(t, 10)+",v1="+r.sign(t, body))
		ch := make(chan result, 1)
		go func() {
			res, err := c.Do(req)
			if err != nil {
				ch <- result{err: err}
				return
			}
			rb, _ := io.ReadAll(io.LimitReader(res.Body, MaxAnswer+1))
			res.Body.Close()
			ch <- result{status: res.StatusCode, header: res.Header, body: rb}
		}()
		var out result
		select {
		case out = <-ch:
		case <-ctx.Done():
			return "", late
		}
		if out.err != nil {
			if ctx.Err() != nil {
				return "", late
			}
			return "", fmt.Errorf("console reporter: trip release not sent (console unreachable: %w)", out.err)
		}
		switch {
		case out.status == http.StatusOK:
			j := r.verifiedAnswer(out.header, out.body)
			id, _ := j["releaseId"].(string)
			buf, _ := j["bufferId"].(string)
			// W13U-x6F (AUTO-SEC W13UX6 1): the signed answer must name the buffer we sent and a release id
			if j == nil || j["status"] != "recorded" || id == "" || buf != rel.BufferID {
				return "", errors.New("console reporter: trip release answer did not verify (not counted as recorded)")
			}
			return id, nil
		case out.status == http.StatusTooManyRequests && i < tripReleaseRetries:
			wait := time.Duration(retryAfterSeconds(out.header, out.body) * float64(time.Second))
			if !time.Now().Add(wait).Before(deadline) {
				return "", late
			}
			done := make(chan struct{})
			go func() { r.sleep(wait); close(done) }()
			select {
			case <-done:
			case <-ctx.Done():
				return "", late
			}
			continue
		case out.status == http.StatusUnauthorized:
			return "", errors.New("console reporter: trip release refused (status 401): the trip key was rotated or is wrong; re-pull the trip key from the console")
		}
		return "", fmt.Errorf("console reporter: trip release not recorded (status %d)", out.status)
	}
}
