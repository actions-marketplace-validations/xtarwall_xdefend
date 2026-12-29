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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefendOrgHeader carries the org id (lower case) the console reads before a trip-release body.
const DefendOrgHeader = "x-xtarwall-defend-org"

const (
	tripReleaseMaxBytes = 3_700_000 // below the console's release body cap (3.8 MB answers 413)
	tripReleaseRetries  = 3
	maxSafeInt          = 1<<53 - 1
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
	Rows     []any           `json:"rows"`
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
	b, err := marshal(tripReleaseBody{V: 1, OrgID: r.org, Kind: "trip_release", BufferID: rel.BufferID, Trip: t, Rows: rel.Rows})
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
// flight at a time per reporter.
func (r *Reporter) TripRelease(rel TripRelease) (string, error) {
	if !r.tripRelease {
		return "", errors.New("console reporter: trip release is off (set Options.TripRelease to send TripBuffer releases)")
	}
	body, err := r.tripReleaseBody(rel)
	if err != nil {
		return "", err
	}
	r.releaseMu.Lock()
	defer r.releaseMu.Unlock()
	c := *r.client
	if c.Timeout < 15*time.Second {
		c.Timeout = 15 * time.Second
	}
	for i := 0; ; i++ {
		t := int64(math.Floor(r.stamp() / 1000))
		req, err := http.NewRequest(http.MethodPost, r.releaseURL, bytes.NewReader(body))
		if err != nil {
			return "", fmt.Errorf("console reporter: trip release not sent: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(DefendOrgHeader, r.org)
		req.Header.Set(SignatureHeader, "t="+strconv.FormatInt(t, 10)+",v1="+r.sign(t, body))
		res, err := c.Do(req)
		if err != nil {
			return "", fmt.Errorf("console reporter: trip release not sent (console unreachable: %w)", err)
		}
		rb, _ := io.ReadAll(io.LimitReader(res.Body, MaxAnswer+1))
		res.Body.Close()
		switch {
		case res.StatusCode == http.StatusOK:
			j := r.verifiedAnswer(res.Header, rb)
			id, _ := j["releaseId"].(string)
			if j == nil || j["status"] != "recorded" || id == "" {
				return "", errors.New("console reporter: trip release answer did not verify (not counted as recorded)")
			}
			return id, nil
		case res.StatusCode == http.StatusTooManyRequests && i < tripReleaseRetries:
			r.sleep(time.Duration(retryAfterSeconds(res.Header, rb) * float64(time.Second)))
			continue
		case res.StatusCode == http.StatusUnauthorized:
			return "", errors.New("console reporter: trip release refused (status 401): the trip key was rotated or is wrong; re-pull the trip key from the console")
		}
		return "", fmt.Errorf("console reporter: trip release not recorded (status %d)", res.StatusCode)
	}
}
