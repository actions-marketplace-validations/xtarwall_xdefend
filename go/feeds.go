package xdefend

// Feeds: PURE formatters that map one minimal guard Event (the value the guard hands your OnEvent callback) into the
// shapes a SIEM / SOAR / identity provider reads — OCSF 1.10.0, ECS (Elastic Common Schema) and a flat Sentinel-style
// row. Ported from feeds.js, byte-for-byte on the keys and the severity mapping. No dependencies, NO network code, no
// I/O: these functions only shape a value. Shipping the result anywhere is your app's own job, done with your own
// network client, OUTSIDE the guard (the guard package stays "standard library only, no network code").
//
// The Event every formatter takes is exactly the PII-light fields the guard hands OnEvent (never a body, never a query
// string): the kind, the action, the rule / decoy reference, the request method and path (no query), the source and the
// guard's own timestamp. Field names and the envelope are matched to what @xtarwall/xwatch already ships (its OCSF
// Detection Finding and its Sentinel row), so XDefend live events and XWatch findings speak the same schema. XDefend
// never calls a finding "proven": an observed rule match is Informational/Low, a block is Medium, a decoy or slam hit is
// High.

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Event is one security-relevant event the guard hands OnEvent (and the input to every feed formatter). It mirrors the
// JS event object, with the empty string / 0 standing in for JS null/undefined:
//   - Type: "rule_match" | "decoy_hit" | "slam_blocked" | "identity_denied" | "response_tripwire" (slam_blocked only with a Reporter and
//     Trap.Slam on: a request a verified console slam denied).
//   - Action: "observed" (observe mode, or a response_tripwire marker that was delivered) or "blocked" (block mode);
//     "not_scannable" only for a response_tripwire whose outgoing body could not be (fully) scanned (see Reason);
//     "late_write_refused" for a response_tripwire write after the response was finished (block mode: not delivered).
//   - RuleID: the matched rule id (a rule_match / a slammed rule); "" otherwise.
//   - Ref: the decoy id (decoy_hit), the slam id (slam_blocked) or the count of planted markers found
//     (response_tripwire; "" for a not_scannable one); "" otherwise.
//   - Method, Path: the request method and path; Path carries no query string.
//   - IP, ASN, Country, UserAgent: the PII-light source fields; "" / 0 when unknown (ASN 0 is read as absent unless
//     HasASN is set, as a real autonomous-system number is never 0).
//   - Timestamp: milliseconds since the epoch, from the guard's own clock.
//   - HasRuleID, HasRef, HasIP: mark an EXPLICIT empty string (JS "") as distinct from absent (JS null). A field counts
//     as present when it is non-empty or its flag is true, so the zero value keeps "" = absent (every event the guard
//     builds). Set a flag only when replaying an event whose JS value was "" (feeds.js keeps "" where it reads `??`).
//   - HasASN: marks an EXPLICIT asn 0 as present (feeds.js reads Number.isFinite(asn), so JS 0 is kept); the zero value
//     keeps ASN 0 = absent.
type Event struct {
	Type      string
	Action    string
	RuleID    string
	Ref       string
	Method    string
	Path      string
	IP        string
	ASN       int
	Country   string
	UserAgent string
	Timestamp float64
	// Reason: why a response_tripwire not_scannable response was not (fully) scanned: "encoding", "charset",
	// "partial", "offload" (X-Accel-Redirect / X-Sendfile ...), "upgrade" (101 / hijacked) or "unscanned" (Check);
	// empty on every other event.
	Reason string `json:",omitempty"`
	// DecoyKind: on a decoy_hit only, which kind of decoy was touched ("route" or "canary"); empty otherwise.
	DecoyKind string `json:",omitempty"`
	// DecoyLocation: on a canary decoy_hit whose canary was configured with a location (one of CanaryLocations), where
	// it was planted; empty otherwise. ToAVAD exports it as decoy.placement.
	DecoyLocation string `json:",omitempty"`
	// ReportPath: set only when the RAW request target carried a path parameter (a raw or encoded ';'): the path cut
	// from the raw target exactly as the Reporter gets it ("/a;token=x%2FS3CR3T/.env" is "/a/.env"). Path keeps the
	// decoded request path; ToAVAD exports ReportPath when it is set.
	ReportPath string `json:",omitempty"`
	// Identity: set only when Options.EventIdentity returned a well-formed keyed identity for this request (decoy,
	// rule, slam and identity events; never a response tripwire). Read by ToAVAD (AVAD 0.2 section 4.2).
	Identity *AvadIdentity `json:",omitempty"`
	// Expires: on a "response" event for an action with a time limit (identity_quarantine) only, when the guard lets go
	// (ms since the epoch); nil otherwise. ToAVAD exports it as action.expires, the feeds as the response expiry.
	Expires *float64 `json:",omitempty"`

	HasRuleID bool `json:",omitempty"` // omitempty: json.Marshal of a guard-built event stays as before
	HasRef    bool `json:",omitempty"`
	HasIP     bool `json:",omitempty"`
	HasASN    bool `json:",omitempty"`
}

func (ev Event) ruleIDSet() bool { return ev.RuleID != "" || ev.HasRuleID }
func (ev Event) refSet() bool    { return ev.Ref != "" || ev.HasRef }
func (ev Event) ipSet() bool     { return ev.IP != "" || ev.HasIP }
func (ev Event) asnSet() bool    { return ev.ASN != 0 || ev.HasASN }

// refOr is JS `ev.ruleId ?? ev.ref ?? def`: the first PRESENT one (an explicit "" counts), else def.
func refOr(ev Event, def string) string {
	if ev.ruleIDSet() {
		return ev.RuleID
	}
	if ev.refSet() {
		return ev.Ref
	}
	return def
}

// FeedProduct stamps the tool identity on a formatter's output; override any field. The zero value takes the XDefend
// defaults.
type FeedProduct struct {
	Name, Vendor, URL, Version string
}

// FeedOptions tune a formatter: a product override, a product version (its own field so the common case sets only the
// version) and a repo id (OCSF resources / unmapped). The zero value is the plain XDefend envelope.
type FeedOptions struct {
	Product        FeedProduct
	ProductVersion string
	RepoID         string
}

var feedProductDefault = FeedProduct{Name: "XDefend", Vendor: "Xtarwall", URL: "https://github.com/xtarwall/xdefend"}

func (o FeedOptions) product() FeedProduct {
	p := o.Product
	if p.Name == "" {
		p.Name = feedProductDefault.Name
	}
	if p.Vendor == "" {
		p.Vendor = feedProductDefault.Vendor
	}
	if p.URL == "" {
		p.URL = feedProductDefault.URL
	}
	if o.ProductVersion != "" {
		p.Version = o.ProductVersion
	}
	return p
}

// ---- severity -------------------------------------------------------------------------------------------------------

var (
	ocsfSevID   = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	ocsfSevName = map[string]string{"info": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
	// XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
	sentinelSev = map[string]string{"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
)

// FeedSeverity is the severity level for an event: a block is weightier than an observe; a decoy touch or a proved-path
// slam is highest. Never above Low for an un-acted (observe) rule match — XDefend does not claim a match is real.
func FeedSeverity(ev Event) string {
	if ev.Type == "response" { // an action the guard took (AVAD 0.2 section 6 owner alert)
		return "high"
	}
	if ev.Type == "response_tripwire" { // a refused leak is high, a delivered one medium, an unscannable body info (feeds.js)
		switch ev.Action {
		case "not_scannable", "late_write_refused": // late_write_refused: a write after done was dropped, nothing left
			return "info"
		case "blocked":
			return "high"
		}
		return "medium"
	}
	if ev.Type == "decoy_hit" || ev.Type == "slam_blocked" {
		return "high"
	}
	if ev.Action == "blocked" {
		return "medium"
	}
	return "low"
}

// DescribeFeedEvent is a short, body-free sentence describing the event (the OCSF/ECS message and the Sentinel row's
// Message).
func DescribeFeedEvent(ev Event) string {
	method := ev.Method
	if method == "" {
		method = "?"
	}
	path := ev.Path
	if path == "" {
		path = "/"
	}
	where := method + " " + path
	switch ev.Type {
	case "response":
		act := responseAction(ev)
		text, until := "", ""
		if s, ok := responseText[act]; ok {
			text = ": " + s
		}
		if x, ok := responseExpires(ev); ok {
			until = " until " + eventISO(x)
		}
		return "Took response action " + act + text + until + " (" + where + ")."
	case "decoy_hit":
		ref := ev.Ref
		if !ev.refSet() {
			ref = "?"
		}
		return "Blocked a request that touched decoy " + ref + " (" + where + ")."
	case "slam_blocked":
		rule := ""
		if ev.RuleID != "" {
			rule = " (rule " + ev.RuleID + ")"
		}
		return "Blocked a request to a path Xtarwall proved for your organisation" + rule + " (" + where + ")."
	case "response_tripwire":
		if ev.Action == "late_write_refused" {
			return "Refused a write the app made after the guard had finished the response (CheckWrap's done ran first, or the handler had returned); nothing of it was sent \u2014 call done only after the handler has finished writing (" + where + ")."
		}
		if ev.Action == "not_scannable" {
			switch ev.Reason {
			case "charset":
				return "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (" + where + ")."
			case "partial":
				return "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (" + where + ")."
			case "offload":
				return "Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (" + where + ")."
			case "upgrade":
				return "Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (" + where + ")."
			case "encoding":
				return "Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (" + where + ")."
			case "unscanned":
				return "Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (" + where + ")."
			case "async":
				return "Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (" + where + ")."
			case "file":
				return "Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (" + where + ")."
			case "stream":
				return "Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (" + where + ")."
			case "buffer":
				return "Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (" + where + ")."
			}
			return "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u2014 check the guard's mounting (" + where + ")."
		}
		ref := ev.Ref
		if !ev.refSet() {
			ref = "?"
		}
		verb := "Recorded an outgoing response carrying "
		if ev.Action == "blocked" {
			verb = "Refused an outgoing response carrying "
		}
		return verb + ref + " planted marker(s) (" + where + ")."
	}
	verb := "Recorded a match for"
	mode := "observe"
	if ev.Action == "blocked" {
		verb = "Blocked a request matching"
		mode = "block"
	}
	rule := ev.RuleID
	if !ev.ruleIDSet() {
		rule = "?"
	}
	return verb + " rule " + rule + " (" + where + ", " + mode + " mode)."
}

// ---- response events ------------------------------------------------------------------------------------------------

var responseText = map[string]string{"session_kill": "ended the session", "key_rotate": "rotated the exposed key",
	"component_isolate": "isolated the component", "identity_quarantine": "quarantined the identity"}

var responseNotActionRe = regexp.MustCompile(`[^A-Za-z0-9_.:\-]`)

// responseAction: the action name with everything outside A-Z a-z 0-9 _ . : - dropped, at most 64 characters, "?"
// when nothing is left.
func responseAction(ev Event) string {
	a := responseNotActionRe.ReplaceAllString(ev.Action, "")
	if len(a) > 64 {
		a = a[:64]
	}
	if a == "" {
		return "?"
	}
	return a
}

// responseExpires: a time in years 1970-9999 (0 .. 253402300799999 ms, the plain ISO form every port writes the same).
func responseExpires(ev Event) (float64, bool) {
	if ev.Expires == nil {
		return 0, false
	}
	x := *ev.Expires
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 || x > 253402300799999 {
		return 0, false
	}
	return x, true
}

// responseIdentity: the keyed identity hash on a response event (64 lower-case hex only), else nil.
func responseIdentity(ev Event) map[string]any {
	i := ev.Identity
	if i == nil || !avadHashRe.MatchString(i.Hash) {
		return nil
	}
	out := map[string]any{"hash": i.Hash}
	if i.Kind != "" {
		out["kind"] = i.Kind
	}
	if i.HashKeyID != "" {
		out["hash_key_id"] = i.HashKeyID
	}
	return out
}

func feedIsAlert(ev Event) bool { return ev.Action == "blocked" || ev.Type == "response" }

// ---- helpers --------------------------------------------------------------------------------------------------------

func eventMs(ev Event) float64 {
	if math.IsNaN(ev.Timestamp) || math.IsInf(ev.Timestamp, 0) { // JS Number.isFinite: reject NaN and ±Inf
		return float64(time.Now().UnixNano()) / 1e6
	}
	return ev.Timestamp
}

func eventISO(ms float64) string {
	return time.UnixMilli(int64(ms)).UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// first returns the first non-empty of its arguments ("" when all are empty), matching JS `a ?? b ?? "..."`.
func first(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// eventUID is a stable id for one event (OCSF finding_info.uid). No crypto (the package forbids it): the kind, the
// rule/decoy reference, the source and the time tell two events apart and de-duplicate a re-sent one.
func eventUID(ev Event) string {
	ref := refOr(ev, "-")
	ip := ev.IP
	if !ev.ipSet() {
		ip = "-"
	}
	return ev.Type + ":" + ref + ":" + ip + ":" + strconv.FormatInt(int64(eventMs(ev)), 10)
}

// ---- OCSF -----------------------------------------------------------------------------------------------------------

// ToOCSF is an OCSF Detection Finding (class_uid 2004, category 2 "Findings", activity 1 "Create"), schema 1.10.0,
// matched to the envelope @xtarwall/xwatch writes. The request source and path ride along as a standard OCSF Evidence
// Artifact: url is always present so the evidence satisfies the Evidence Artifact anyOf even for an ip-less event (a
// strict SIEM rejects an evidence whose only key is http_request, which is a valid property but not an anyOf branch).
func ToOCSF(ev Event, opts FeedOptions) map[string]any {
	sev := FeedSeverity(ev)
	pr := opts.product()
	t := eventMs(ev)
	isAlert := feedIsAlert(ev)
	uid := eventUID(ev)
	desc := DescribeFeedEvent(ev)

	productMeta := map[string]any{"name": pr.Name, "vendor_name": pr.Vendor, "url_string": pr.URL}
	if pr.Version != "" {
		productMeta["version"] = pr.Version
	}

	types := []any{ev.Type}
	if ev.RuleID != "" {
		types = append(types, ev.RuleID)
	}

	// the Evidence Artifact: url is always present (an anyOf branch), src_endpoint only when a source field is set.
	evidence := map[string]any{
		"url":          map[string]any{"path": ev.Path},
		"http_request": map[string]any{"http_method": ev.Method, "url": map[string]any{"path": ev.Path}},
	}
	if ev.UserAgent != "" {
		evidence["http_request"].(map[string]any)["user_agent"] = ev.UserAgent
	}
	if ev.IP != "" || ev.asnSet() || ev.Country != "" {
		src := map[string]any{}
		if ev.IP != "" {
			src["ip"] = ev.IP
		}
		if ev.asnSet() {
			src["autonomous_system"] = map[string]any{"number": ev.ASN}
		}
		if ev.Country != "" {
			src["location"] = map[string]any{"country": ev.Country}
		}
		evidence["src_endpoint"] = src
	}

	resourceUID := first(opts.RepoID, pr.Name)
	resourceName := ev.Path
	if resourceName == "" {
		resourceName = "app"
	}

	unmapped := map[string]any{"type": ev.Type, "action": ev.Action}
	if ev.Ref != "" {
		unmapped["ref"] = ev.Ref
	}
	if opts.RepoID != "" {
		unmapped["repo"] = opts.RepoID
	}
	if ev.Type == "response" {
		if x, ok := responseExpires(ev); ok {
			unmapped["expires"] = x
		}
		if id := responseIdentity(ev); id != nil {
			unmapped["identity"] = id
		}
	}

	return map[string]any{
		"activity_id":   1,
		"activity_name": "Create",
		"category_uid":  2,
		"category_name": "Findings",
		"class_uid":     2004,
		"class_name":    "Detection Finding",
		"type_uid":      200401,
		"type_name":     "Detection Finding: Create",
		"time":          t,
		"severity_id":   ocsfSevID[sev],
		"severity":      ocsfSevName[sev],
		"status_id":     1,
		"status":        "New",
		"is_alert":      isAlert,
		"message":       desc,
		"metadata": map[string]any{
			"version": "1.10.0",
			"product": productMeta,
			"uid":     uid,
			"labels":  []any{ev.Type, ev.Action},
		},
		"finding_info": map[string]any{
			"uid":   uid,
			"title": desc,
			"desc":  desc,
			"types": types,
			"analytic": map[string]any{
				"name":    refOr(ev, ev.Type),
				"type_id": 1,
				"type":    "Rule",
				"uid":     ev.Type + "/" + refOr(ev, "-"),
			},
		},
		"evidences": []any{evidence},
		"resources": []any{map[string]any{"name": resourceName, "uid": resourceUID + ":" + resourceName, "type": "application"}},
		"unmapped":  unmapped,
	}
}

// ---- ECS ------------------------------------------------------------------------------------------------------------

// ToECS is an Elastic Common Schema document: an observer=waf alert/event with source, http, url and user_agent fields
// any Elastic / OpenSearch SIEM reads. A block is event.kind "alert", outcome "success", type "denied"; an observe is
// event.kind "event", outcome "unknown", type "allowed".
func ToECS(ev Event, opts FeedOptions) map[string]any {
	sev := FeedSeverity(ev)
	pr := opts.product()
	isAlert := feedIsAlert(ev)

	kind, outcome, typ := "event", "unknown", "allowed"
	if isAlert {
		kind, outcome, typ = "alert", "success", "denied"
	}

	out := map[string]any{
		"@timestamp": eventISO(eventMs(ev)),
		"message":    DescribeFeedEvent(ev),
		"event": map[string]any{
			"kind":     kind,
			"category": []any{"intrusion_detection"},
			"type":     []any{typ},
			"action":   ev.Type,
			"outcome":  outcome,
			"provider": "xdefend",
			"module":   "xdefend",
			"dataset":  "xdefend.guard",
			"severity": ocsfSevID[sev],
		},
		"http": map[string]any{"request": map[string]any{"method": ev.Method}},
		"url":  map[string]any{"path": ev.Path},
		"observer": func() map[string]any {
			o := map[string]any{"vendor": pr.Vendor, "product": pr.Name, "type": "waf"}
			if pr.Version != "" {
				o["version"] = pr.Version
			}
			return o
		}(),
		"tags": []any{ev.Type, ev.Action},
	}
	if ev.RuleID != "" || ev.Ref != "" {
		rule := map[string]any{"ruleset": "xdefend"}
		if ev.RuleID != "" {
			rule["id"] = ev.RuleID
			rule["name"] = ev.RuleID
		}
		if ev.Ref != "" {
			rule["uuid"] = ev.Ref
		}
		out["rule"] = rule
	}
	source := map[string]any{}
	if ev.IP != "" {
		source["ip"] = ev.IP
	}
	if ev.asnSet() {
		source["as"] = map[string]any{"number": ev.ASN}
	}
	if ev.Country != "" {
		source["geo"] = map[string]any{"country_iso_code": ev.Country}
	}
	out["source"] = source
	if ev.UserAgent != "" {
		out["user_agent"] = map[string]any{"original": ev.UserAgent}
	}
	if ev.Type == "response" { // its expiry and the keyed identity hash, in XDefend's own ECS field set
		r := map[string]any{"action": responseAction(ev)}
		if x, ok := responseExpires(ev); ok {
			r["expires"] = eventISO(x)
		}
		if id := responseIdentity(ev); id != nil {
			r["identity"] = id
		}
		out["xdefend"] = map[string]any{"response": r}
	}
	return out
}

// ---- flat SIEM row --------------------------------------------------------------------------------------------------

// SIEMColumns are the columns a Sentinel-style flat row carries, reusing @xtarwall/xwatch's column names where they
// overlap (TimeGenerated, Tool, ToolVersion, RuleId, Severity, Method). Stable order; add, never rename.
var SIEMColumns = []string{
	"TimeGenerated", "Tool", "ToolVersion", "Type", "Action", "RuleId", "Ref",
	"Severity", "Method", "Path", "SourceIp", "Asn", "Country", "UserAgent", "Message",
}

// ToSIEMEvent is a flat, generic SIEM / webhook row (one map), good for Microsoft Sentinel's Logs Ingestion API,
// Splunk HEC's `event` field, a SOAR webhook or any log pipeline. The keys are SIEMColumns; an absent field is "" (an
// absent ASN too, so the column is never a stray 0; HasASN keeps an explicit 0). Reuses XWatch's Sentinel column names.
func ToSIEMEvent(ev Event, opts FeedOptions) map[string]any {
	pr := opts.product()
	asn := any("")
	if ev.asnSet() {
		asn = ev.ASN
	}
	return map[string]any{
		"TimeGenerated": eventISO(eventMs(ev)),
		"Tool":          pr.Name,
		"ToolVersion":   pr.Version,
		"Type":          ev.Type,
		"Action":        ev.Action,
		"RuleId":        ev.RuleID,
		"Ref":           ev.Ref,
		"Severity":      sentinelSev[FeedSeverity(ev)],
		"Method":        ev.Method,
		"Path":          ev.Path,
		"SourceIp":      ev.IP,
		"Asn":           asn,
		"Country":       ev.Country,
		"UserAgent":     ev.UserAgent,
		"Message":       DescribeFeedEvent(ev),
	}
}

// ---- the event the guard builds -------------------------------------------------------------------------------------

var nonPrintableRe = regexp.MustCompile(`[^!-~]`)

// eventPath is the one path shape every guard event carries: a leading-slash path with every non-printable byte
// dropped, cut to 512 chars, "/" when empty — the same cleaning guard.js applies before an event leaves.
func eventPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/"
	}
	p = jsSlice(nonPrintableRe.ReplaceAllString(p, ""), 512)
	if p == "" {
		return "/"
	}
	return p
}
