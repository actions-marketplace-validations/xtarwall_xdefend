package xdefend

// AVAD: a PURE mapper, ported from avad.js, from one guard Event to an AVAD event, the open agent-defence spec's wire
// format (github.com/xtarwall/agent-defence-spec, DRAFT 0.2, wire identifier "avad/0.2", section 4.1). Standard library
// only, no network code, no I/O; the guard never calls it. Every port gives the answers in
// conformance/avad-cases.json (generated from avad.js): the required fields (spec, id, time as
// YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind + identity.hash +
// identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind and a key id,
// else dropped), no query string, every copied string made inert (controls, line/paragraph separators and
// text-direction characters removed, then capped by code points), and signals outside the closed list prefixed
// "x-xtarwall." (class "context"; x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is near-certain).

import (
	"crypto/rand"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// AvadSpec is the wire identifier every AVAD event carries.
const AvadSpec = "avad/0.2"

// AvadCaps are the code-point caps applied to copied strings.
var AvadCaps = map[string]int{"path": 512, "user_agent": 256, "method": 16, "ip": 64, "country": 8, "label": 128}

// AvadIdentity is an identity as an already-KEYED hash (AVAD 0.2 section 4.2): Hash = HMAC-SHA-256 in 64 lower-case
// hex, HashKeyID = your name for the secret that made it, Kind = what the value was ("user", "session", "api_key").
type AvadIdentity struct {
	Kind      string `json:"kind"`
	Hash      string `json:"hash"`
	HashKeyID string `json:"hash_key_id"`
}

// AvadOptions: ID pins the event id (a UUID; anything else is ignored and a random one is made); Identity wins over
// the event's own Identity.
type AvadOptions struct {
	ID       string
	Identity *AvadIdentity
}

var (
	avadHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	avadUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	avadTypeRe = regexp.MustCompile(`[^a-z0-9_]`)
)

func avadDrop(r rune) bool {
	return r <= 0x1f || (r >= 0x7f && r <= 0x9f) || r == 0x061c || r == 0x200e || r == 0x200f || r == 0x2028 || r == 0x2029 ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// AvadInert makes one copied string inert (AVAD section 4.1): control, line-break and text-direction characters
// removed, then capped by code points.
func AvadInert(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if avadDrop(r) {
			continue
		}
		if n >= limit {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func avadIdentityBlock(id *AvadIdentity) map[string]any {
	if id == nil || !avadHashRe.MatchString(id.Hash) {
		return nil
	}
	kind, key := AvadInert(id.Kind, AvadCaps["label"]), AvadInert(id.HashKeyID, AvadCaps["label"])
	if kind == "" || key == "" {
		return nil
	}
	return map[string]any{"kind": kind, "hash": id.Hash, "hash_key_id": key}
}

// avadPlacements: the closed canary location list (CanaryLocations), exported as the spec's optional decoy.placement.
var avadPlacements = map[string]bool{"env_file": true, "client_bundle": true, "html_comment": true, "api_response": true, "db_row": true, "log_line": true, "config_repo": true, "ci_secret": true}

// AvadResponses: the closed section 6 response list (AVAD 0.2). An action outside it goes out as
// x-xtarwall.response_<name> (class context), never as a spec response it is not.
var AvadResponses = []string{"session_kill", "key_rotate", "component_isolate", "identity_quarantine", "serve_decoys", "path_slam", "request_refuse", "source_refuse"}

var avadDecoySignal = map[string]string{"route": "decoy.route_touched", "canary": "decoy.canary_used", "honey": "decoy.honey_read"}

func avadSignal(ev Event) (string, string, map[string]any) {
	switch ev.Type {
	case "decoy_hit":
		id := AvadInert(ev.Ref, AvadCaps["label"])
		if id == "" {
			id = "unknown"
		}
		if s, ok := avadDecoySignal[ev.DecoyKind]; ok {
			decoy := map[string]any{"kind": ev.DecoyKind, "id": id}
			// decoy.placement only for a canary whose location is on the closed list; absent otherwise (never "")
			if ev.DecoyKind == "canary" && avadPlacements[ev.DecoyLocation] {
				decoy["placement"] = ev.DecoyLocation
			}
			return s, "near_certain", decoy
		}
		return "x-xtarwall.decoy_touched", "near_certain", map[string]any{"kind": "unknown", "id": id}
	case "rule_match":
		return "rule.signature_match", "context", nil
	case "response_tripwire":
		if (ev.Action == "observed" || ev.Action == "blocked") && ev.Reason == "" {
			return "decoy.marker_in_response", "near_certain", map[string]any{"kind": "marker", "id": "response-tripwire"}
		}
		return "x-xtarwall.response_unscanned", "context", nil
	case "slam_blocked":
		return "x-xtarwall.slam_blocked", "context", nil
	case "identity_denied":
		return "x-xtarwall.identity_denied", "context", nil
	case "response":
		for _, r := range AvadResponses {
			if ev.Action == r {
				return "response." + r, "response", nil
			}
		}
		a := avadTypeRe.ReplaceAllString(AvadInert(ev.Action, AvadCaps["label"]), "")
		if a == "" {
			a = "unknown"
		}
		return "x-xtarwall.response_" + a, "context", nil
	}
	t := avadTypeRe.ReplaceAllString(AvadInert(ev.Type, AvadCaps["label"]), "")
	if t == "" {
		t = "unknown"
	}
	return "x-xtarwall." + t, "context", nil
}

func avadUUID4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on a supported platform
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func avadUpperASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 32
		}
		return r
	}, s)
}

// ToAVAD maps one guard Event to one AVAD 0.2 event (a JSON-ready map; json.Marshal it to ship).
// avadParamRe: where a path parameter starts in one segment of the exported path (a ';' or a '%3B', any case).
var avadParamRe = regexp.MustCompile(`;|%3[bB]`)

func ToAVAD(ev Event, opts *AvadOptions) map[string]any {
	o := AvadOptions{}
	if opts != nil {
		o = *opts
	}
	signal, class, decoy := avadSignal(ev)
	id := avadUUID4()
	if avadUUIDRe.MatchString(o.ID) {
		id = strings.ToLower(o.ID)
	}
	out := map[string]any{"spec": AvadSpec, "id": id, "time": eventISO(eventMs(ev)), "signal": signal, "class": class}
	ident := ev.Identity
	if o.Identity != nil {
		ident = o.Identity
	}
	if b := avadIdentityBlock(ident); b != nil {
		out["identity"] = b
	}
	if decoy != nil {
		out["decoy"] = decoy
	}
	if class == "response" {
		// action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
		// action.expires (optional) when the action has a time limit
		act := map[string]any{"taken": ev.Action, "mode": "auto"}
		if ev.Expires != nil && !math.IsNaN(*ev.Expires) && !math.IsInf(*ev.Expires, 0) {
			act["expires"] = eventISO(*ev.Expires)
		}
		out["action"] = act
	}
	path := ev.Path
	if ev.ReportPath != "" { // cut from the RAW target: no path parameter, never the decoded one
		path = ev.ReportPath
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segs := strings.Split(path, "/") // each segment cut at its first ';' or '%3B' (any case), as avad.js avadPath
	for i, seg := range segs {
		if loc := avadParamRe.FindStringIndex(seg); loc != nil {
			segs[i] = seg[:loc[0]]
		}
	}
	path = AvadInert(strings.Join(segs, "/"), AvadCaps["path"])
	if path == "" {
		path = "/"
	}
	http := map[string]any{"path": path}
	if m := avadUpperASCII(AvadInert(ev.Method, AvadCaps["method"])); m != "" {
		http["method"] = m
	}
	out["http"] = http
	src := map[string]any{}
	if ip := AvadInert(ev.IP, AvadCaps["ip"]); ip != "" {
		src["ip"] = ip
	}
	if (ev.ASN != 0 || ev.HasASN) && ev.ASN >= 0 {
		src["asn"] = ev.ASN
	}
	if c := AvadInert(ev.Country, AvadCaps["country"]); c != "" {
		src["country"] = c
	}
	if ua := AvadInert(ev.UserAgent, AvadCaps["user_agent"]); ua != "" {
		src["user_agent"] = ua
	}
	if len(src) > 0 {
		out["source"] = src
	}
	return out
}

// AvadIdentityOf returns an AVAD identity block for value: Hash = HashIdentity(secret, value), HashKeyID = keyID (YOUR
// name for the secret: rotate the secret, change the key id; never derive it from the secret). Same answer as
// identity.js's avadIdentity.
func AvadIdentityOf(kind, value, secret, keyID string) (*AvadIdentity, error) {
	if kind == "" {
		return nil, fmt.Errorf("AvadIdentityOf: kind must be a non-empty string")
	}
	if keyID == "" {
		return nil, fmt.Errorf("AvadIdentityOf: keyID must be a non-empty string")
	}
	h, err := HashIdentity(secret, value)
	if err != nil {
		return nil, err
	}
	return &AvadIdentity{Kind: kind, Hash: h, HashKeyID: keyID}, nil
}
