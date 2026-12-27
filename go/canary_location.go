package xdefend

// Canary locations (docs/CANARY-LOCATIONS.md): WHERE a canary was planted (operator config, never read from a
// request), so a hit says where the value was stolen from, plus MintCanaries, one distinct value per location.

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// CanaryLocations is the closed list a canary's Location must be on (client.js CANARY_LOCATIONS). guard.go and
// avad.go keep their own copies (canaryLocationsGuard, avadPlacements; canary_location_test.go keeps them equal).
var CanaryLocations = []string{"env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"}

// canaryLocationsGuard: the guard's own copy, so only a listed value is ever copied to an event.
var canaryLocationsGuard = map[string]bool{"env_file": true, "client_bundle": true, "html_comment": true, "api_response": true, "db_row": true, "log_line": true, "config_repo": true, "ci_secret": true}

// vendorKeyPrefixes: real vendor key shapes a canary must never imitate (client.js VENDOR_KEY_PREFIXES, exactly).
var vendorKeyPrefixes = []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_", "sg.", "sq0", "dop_v1_", "hf_"}

const b62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Go's RE2 ^/$ are whole-text anchors without the m flag: "abc\n" never matches.
var canaryPrefixRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,15}$`)

type canaryEntry struct{ id, location string } // location "" = none configured

// LocationOf returns a pointer to loc, for Canary.Location: Canary{DecoyID: "c1", SHA256: h, Location: LocationOf("env_file")}.
func LocationOf(loc string) *string { return &loc }

func isCanaryLocation(s string) bool {
	for _, l := range CanaryLocations {
		if l == s {
			return true
		}
	}
	return false
}

func canaryQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

// addCanaries validates at config time: a location must be on the list ("" refused); one sha256 given two different
// locations (none counts as one) is refused, since a hit would be ambiguous; the same location twice is fine.
func (d *DecoyGuard) addCanaries(list []Canary) error {
	for _, c := range list {
		key := strings.ToLower(c.SHA256)
		loc := ""
		if c.Location != nil {
			if !isCanaryLocation(*c.Location) {
				return fmt.Errorf("decoy guard: canary %s location %s is not one of %s (leave it out for no location)", canaryQuote(c.DecoyID), canaryQuote(*c.Location), strings.Join(CanaryLocations, ", "))
			}
			loc = *c.Location
		}
		if prev, ok := d.canaries[key]; ok && prev.location != loc {
			none := func(s string) string {
				if s == "" {
					return "none"
				}
				return s
			}
			short := key
			if len(short) > 12 {
				short = short[:12]
			}
			return fmt.Errorf("decoy guard: canary sha256 %s... is given two different locations (%s, %s): mint one value per location (MintCanaries)", short, none(prev.location), none(loc))
		}
		d.canaries[key] = canaryEntry{id: c.DecoyID, location: loc}
	}
	return nil
}

// PlantedCanary is one minted value to put in its place: shown once, never given to the decoy guard.
type PlantedCanary struct{ DecoyID, Location, Value string }

// MintOptions for MintCanaries. Prefix is REQUIRED (2-16 characters, a letter first, then letters, digits, _ or -) and
// never a real vendor key shape; IDPrefix defaults to "canary-"; Length (random base62 characters, 16 to 128) defaults to 32 when 0.
type MintOptions struct {
	Prefix   string
	IDPrefix *string
	Length   int
}

// MintCanaries mints one DISTINCT canary per location (so one hit names one location): plant (the values to put in
// place, shown once) and canaries (DecoyID, SHA256, Location; never the value) for DecoyOptions.Canaries.
func MintCanaries(locations []string, o MintOptions) ([]PlantedCanary, []Canary, error) {
	if len(locations) == 0 {
		return nil, nil, fmt.Errorf("MintCanaries: locations must be a non-empty list")
	}
	if !canaryPrefixRe.MatchString(o.Prefix) {
		return nil, nil, fmt.Errorf("MintCanaries: prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)")
	}
	lower := strings.ToLower(o.Prefix)
	for _, v := range vendorKeyPrefixes {
		if strings.HasPrefix(lower, v) {
			return nil, nil, fmt.Errorf("MintCanaries: prefix %s looks like a real vendor key (%s); use a prefix of your own", canaryQuote(o.Prefix), v)
		}
	}
	idPrefix := "canary-"
	if o.IDPrefix != nil {
		idPrefix = *o.IDPrefix
	}
	n := o.Length
	if n == 0 {
		n = 32
	}
	if n < 16 || n > 128 {
		return nil, nil, fmt.Errorf("MintCanaries: length must be an integer from 16 to 128")
	}
	seen := map[string]bool{}
	var plant []PlantedCanary
	var canaries []Canary
	for _, location := range locations {
		if !isCanaryLocation(location) {
			return nil, nil, fmt.Errorf("MintCanaries: location %s is not one of %s", canaryQuote(location), strings.Join(CanaryLocations, ", "))
		}
		if seen[location] {
			return nil, nil, fmt.Errorf("MintCanaries: location %s is listed twice (one canary per location)", location)
		}
		seen[location] = true
		// rejection sampling: 62 does not divide 256, so bytes >= 248 are drawn again (no modulo bias)
		out := make([]byte, 0, n)
		buf := make([]byte, n)
		for len(out) < n {
			if _, err := rand.Read(buf); err != nil {
				return nil, nil, fmt.Errorf("MintCanaries: random source: %w", err)
			}
			for _, b := range buf {
				if b < 248 && len(out) < n {
					out = append(out, b62[b%62])
				}
			}
		}
		value := o.Prefix + string(out)
		decoyID := idPrefix + location
		plant = append(plant, PlantedCanary{DecoyID: decoyID, Location: location, Value: value})
		canaries = append(canaries, Canary{DecoyID: decoyID, SHA256: CanarySHA256(value), Location: LocationOf(location)})
	}
	return plant, canaries, nil
}
