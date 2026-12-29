package xdefend

// The console side of the guard, ported from guard.js (applyConsole, slam, trapEvent): still NO network code here. A
// Reporter (console.New from the sub-package github.com/xtarwall/xdefend/go/console, the ONLY code of XDefend for Go
// that talks to the network) is handed each rule match and, when the console answers with a VERIFIED answer (signature,
// time window, org: the reporter's job), gives the guard that answer through the sink it was attached with. The guard
// bounds every field again here: a mode of "observe" or "block" only, only the console toggles switched off, at most
// 1,000 blocks for 1 s .. a day, and (only with Trap.Slam) the slam list.

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ReportInfo is the minimal, PII-light request a Reporter gets with each rule match: never a body, a query string, a
// cookie, a session or any other header. ASN 0 / Country "" = unknown.
type ReportInfo struct {
	IP        string
	ASN       int
	Country   string
	UserAgent string // at most 512 characters
	Method    string
	Path      string // without the query string, non-printable bytes dropped, at most 512 characters
}

// TrapInfo is one slam action (rule_slammed / slam_blocked) for a TrapReporter: the same minimal fields, the slam's
// id as Ref and Count = how many times it happened since the last event for that (kind, source, slam).
type TrapInfo struct {
	IP        string
	ASN       int
	Country   string
	UserAgent string
	Method    string
	Path      string
	Ref       string
	Count     int
}

// Sink is what a guard hands its Reporter, once, at New: the ONLY way to apply a console answer. Apply takes the
// fields of an answer the reporter has already verified (decoded JSON: mode, disable, block, blockSeconds, slam, rising) and
// is safe to call from any goroutine; OnError is the guard's OnError.
type Sink struct {
	Apply   func(answer map[string]any)
	OnError func(error)
}

// Reporter is the console plug-in a guard reports to (Options.Reporter). Every method must return at once: they are
// called on the request path and may only queue work for the reporter's own goroutines. One reporter per guard:
// Attach returns an error when it is attached a second time (New then panics).
type Reporter interface {
	// Attach is called once by New with the guard's sink.
	Attach(s Sink) error
	// Event: one rule match; action is "observed" or "blocked".
	Event(ruleID, action string, info ReportInfo)
	// Tick is called on every request: a reporter starts a pull when one is due.
	Tick()
	// Pull asks the console for its answer now.
	Pull()
	// Drain waits at most timeout for every report still queued or in flight; true when nothing is left.
	Drain(timeout time.Duration) bool
}

// TrapReporter is the optional slam side of a Reporter: a reporter that has it gets each slam the guard applies
// (kind "rule_slammed") and each request a slam blocked (kind "slam_blocked").
type TrapReporter interface {
	Trap(kind string, info TrapInfo)
}

// SlamEntry is one slam in force (Guard.Slam). Path "" = a rule slam only; RuleID "" = a path slam only.
type SlamEntry struct {
	ID, Path, Method, RuleID string
	Until                    float64  // the guard's clock, in milliseconds
	folds                    []string // the deny comparison's folded forms of the case-preserved path (never reported)
}

// SlamState is Guard.Slam(): whether slams are switched on (Trap.Slam), and the slams in force now.
type SlamState struct {
	On    bool
	Slams []SlamEntry
}

const (
	trapCoalesceMs = 60000
	trapSources    = 5000
	slamMax        = 100
	consoleBlocks  = 1000
	slamSeenMax    = 1000
)

var (
	uuidRe        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	slamMethodRe  = regexp.MustCompile(`^[A-Z]{3,7}$`)
	slamBadRe     = regexp.MustCompile(`[?#*` + jsSpace + `]`)
	slamBadCanon  = regexp.MustCompile(`[*` + jsSpace + `]`)
	consoleBlockC = clampSpec{Default: 600, Min: 1, Max: 86400} // rules.json guard.consoleBlockSeconds
)

// consoleState is everything a verified answer sets that Decide reads, swapped whole (copy on write), so Decide and
// Mode read one consistent snapshot without a lock while an answer is applied from the reporter's goroutine.
type consoleState struct {
	mode  Mode            // "" = none yet (the local mode applies)
	off   map[string]bool // the console toggles the org switched off
	slams []SlamEntry     // the last verified slam list
	// the rising rules of the last verified answer carrying "rising" (W13U-x5)
	rising []RisingRule
}

type trapSeen struct {
	at float64
	n  int
}

// consoleSide is the guard's console state; zero value = local-only.
type consoleSide struct {
	reporter     Reporter
	trapper      TrapReporter // the reporter's optional trap side; nil = none
	slamOn       bool
	slamCase     bool
	state        atomic.Pointer[consoleState]
	applyMu      sync.Mutex      // serialises answers (each one replaces the state built from the last)
	slamSeen     map[string]bool // under g.mu
	slamWarned   map[string]bool // slam IDs already warned as unenforceable on the body (slam_ineffective), under g.mu
	trapSeenTab  *omap[*trapSeen]
	trapDrops    int     // trap events dropped since the last report (under g.mu)
	trapDropAt   float64 // when that report went to OnError (under g.mu)
	consoleToggl map[string]bool
}

// CanonPath is the ONE canonical form a slam compares (guard.js canonPath), used on both sides, each already
// percent-decoded once: '\' read as '/', repeated slashes collapsed, ';params' stripped from every segment, '.' and
// '..' resolved (clamped at the root), the trailing slash dropped, lower case (as JS toLowerCase) unless caseSensitive.
func CanonPath(p string, caseSensitive bool) string {
	out := []string{}
	for _, raw := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
		seg := raw
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, seg)
	}
	c := "/" + strings.Join(out, "/")
	if caseSensitive {
		return c
	}
	return jsLower(c) // JS toLowerCase, special casing included (İ, final sigma): identical slam paths in every port
}

// SlamPath is a slam path in its canonical form; "" = refused ("/" or anything that canonicalises to it, empty, a
// wildcard, a query or fragment, whitespace, over 256 characters). guard.js slamPath.
func SlamPath(p string, caseSensitive bool) (out string) {
	defer func() {
		if recover() != nil {
			out = ""
		}
	}()
	if jsLen(p) < 2 || jsLen(p) > 256 || !strings.HasPrefix(p, "/") || slamBadRe.MatchString(p) {
		return ""
	}
	n := newRequestContext(&Info{Method: "GET", URL: p}, false, 0).path
	c := CanonPath(n, caseSensitive)
	if jsLen(c) >= 2 && strings.HasPrefix(c, "/") && !slamBadCanon.MatchString(c) {
		return c
	}
	return ""
}

// jsNum is JS Number(v) for a decoded JSON value; present=false is JS undefined (NaN).
func jsNum(v any, present bool) float64 {
	if !present {
		return math.NaN()
	}
	switch x := v.(type) {
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case interface{ Float64() (float64, error) }: // json.Number
		f, err := x.Float64()
		if err != nil {
			return math.NaN()
		}
		return f
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0
		}
		if s == "Infinity" || s == "+Infinity" || s == "-Infinity" {
			return math.Inf(1)
		}
		low := strings.ToLower(s)
		if strings.Contains(low, "inf") || strings.Contains(low, "nan") || strings.Contains(s, "_") || strings.Contains(low, "p") {
			return math.NaN()
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return math.NaN()
		}
		return f
	case []any:
		if len(x) == 0 {
			return 0
		}
		if len(x) == 1 {
			switch e := x[0].(type) {
			case string, float64, bool:
				return jsNum(e, true)
			case nil:
				return 0
			}
		}
		return math.NaN()
	}
	return math.NaN()
}

func jsClamp(v any, present bool, c clampSpec) float64 {
	n := jsNum(v, present)
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return c.Default
	}
	return math.Max(c.Min, math.Min(n, c.Max))
}

// parseSlams bounds the slam list of a verified answer again (guard.js parseSlams): at most 100, uuid ids, a known
// rule id and/or a refused-if-broad path, the one method proven (HEAD read as GET), 1 s .. a day. An entry with
// anything wrong is dropped whole.
func parseSlams(list []any, t float64, caseSensitive bool) []SlamEntry {
	out := []SlamEntry{}
	if len(list) > slamMax {
		list = list[:slamMax]
	}
	for _, x := range list {
		s, ok := x.(map[string]any)
		if !ok {
			continue
		}
		id, _ := s["id"].(string)
		if !uuidRe.MatchString(id) {
			continue
		}
		sec, has := s["seconds"]
		ms := jsClamp(sec, has, clampSpec{Default: 0, Min: 0, Max: 86400}) * 1000
		if !(ms > 0) {
			continue
		}
		rv, hasRule := s["ruleId"]
		hasRule = hasRule && rv != nil
		pv, hasPath := s["path"]
		hasPath = hasPath && pv != nil
		ruleID := ""
		if rs, ok := rv.(string); hasRule && ok && knownRule(rs) {
			ruleID = rs
		}
		path := ""
		if ps, ok := pv.(string); hasPath && ok {
			path = SlamPath(ps, caseSensitive)
		}
		if (hasRule && ruleID == "") || (hasPath && path == "") || (ruleID == "" && path == "") {
			continue
		}
		m, _ := s["method"].(string)
		if !slamMethodRe.MatchString(m) {
			continue
		}
		if m == "HEAD" {
			m = "GET"
		}
		e := SlamEntry{ID: id, Path: path, Method: m, RuleID: ruleID, Until: t + ms}
		if path != "" {
			e.folds = slamFolds(SlamPath(pv.(string), true), caseSensitive)
		}
		out = append(out, e)
	}
	return out
}

func knownRule(id string) bool {
	for _, r := range allRules {
		if r.ID == id {
			return true
		}
	}
	return false
}

// setupConsole wires Options.Reporter and Trap.Slam at New.
func (g *Guard) setupConsole(o Options) {
	c := &g.console
	c.consoleToggl = map[string]bool{}
	for _, id := range spec.Constants.ConsoleToggles {
		c.consoleToggl[id] = true
	}
	c.slamSeen = map[string]bool{}
	c.slamWarned = map[string]bool{}
	c.trapSeenTab = newOmap[*trapSeen]()
	c.state.Store(&consoleState{})
	if o.Trap != nil {
		c.slamOn = o.Trap.Slam
		c.slamCase = o.Trap.CaseSensitivePaths
	}
	if o.Reporter == nil {
		return
	}
	c.reporter = o.Reporter
	c.trapper, _ = o.Reporter.(TrapReporter)
	// the reporter gets the only way to apply an answer, once, here; it is never exposed on the guard
	if err := o.Reporter.Attach(Sink{Apply: g.applySafely, OnError: g.onError}); err != nil {
		panic("live guard: " + err.Error())
	}
}

func (g *Guard) applySafely(j map[string]any) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(errors.New("live guard: applying a console answer: " + toString(e)))
		}
	}()
	g.applyConsole(j)
}

// applyConsole applies an answer the reporter verified; the guard still bounds every field.
func (g *Guard) applyConsole(j map[string]any) {
	if j == nil {
		return
	}
	c := &g.console
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	old := c.state.Load()
	ns := &consoleState{mode: old.mode, off: old.off, slams: old.slams, rising: old.rising}
	if m, _ := j["mode"].(string); m == "observe" || m == "block" {
		ns.mode = Mode(m)
	}
	if d, ok := j["disable"].([]any); ok {
		off := map[string]bool{}
		for _, x := range d {
			if s, ok := x.(string); ok && c.consoleToggl[s] {
				off[s] = true
			}
		}
		ns.off = off
	}
	if b, ok := j["block"].([]any); ok {
		bs, has := j["blockSeconds"]
		ms := jsClamp(bs, has, consoleBlockC) * 1000
		if len(b) > consoleBlocks {
			b = b[:consoleBlocks]
		}
		refused := 0
		g.mu.Lock()
		for _, x := range b {
			if ip, ok := x.(string); ok && !g.blockIP(ip, ms) {
				refused++
			}
		}
		g.mu.Unlock()
		if refused > 0 { // reported once, after the lock: a slow or re-entrant OnError never stalls or deadlocks requests
			g.onError(errors.New("live guard: block table full of longer blocks; " + strconv.Itoa(refused) + " console blocks not added"))
		}
	}
	var fresh []SlamEntry
	// SLAM: only when the app opted in (Trap.Slam) and blocking is allowed; the list replaces the old one ([] clears)
	if sl, ok := j["slam"].([]any); ok && c.slamOn && g.allowBlock {
		lst := parseSlams(sl, g.stamp(), c.slamCase)
		g.mu.Lock()
		for _, s := range lst {
			if !c.slamSeen[s.ID] {
				if len(c.slamSeen) >= slamSeenMax {
					c.slamSeen = map[string]bool{}
				}
				c.slamSeen[s.ID] = true
				fresh = append(fresh, s)
			}
		}
		g.mu.Unlock()
		ns.slams = lst
	}
	// RISING (W13U-x5), last so a bad value never stops the fields above: the list replaces the old one; anything that
	// is not a list, or a panic while reading it, = no rules (never the old list)
	if v, has := j["rising"]; has {
		ns.rising = g.readRising(v)
	}
	c.state.Store(ns)
	for _, s := range fresh {
		g.trapEvent("rule_slammed", Info{}, s.Path, s.ID)
	}
}

// ---- RISING rules (W13U-x5; guard.js parseRising, shared vectors conformance/rising-cases.json) ------------------
// The console's signed pull carries "rising": [{"id": "g2.v1.<slug>", "match": [rule ids], "action": ...}]. A rule TAGS a
// match of a listed rule (one more event, RuleID = the rising id, same action); action "block" (exactly) also blocks it
// in observe mode, never with AllowBlock false. Not a list (or a pull answer without it) = no rules.

// RisingRule is one rising rule in force (Guard.Rising). Action is "block" or "observe".
type RisingRule struct {
	ID     string
	Match  []string
	Action string
}

// RisingMax is the most rising rules a guard keeps from one answer.
const RisingMax = 64

// RisingTagsMax is the most rising tags (extra events) one matched request gets: the first ones, in list order.
const RisingTagsMax = 8

// RisingIDRe is the brain's rising rule id pattern (an id over 64 characters is ignored too).
var RisingIDRe = regexp.MustCompile(`^g2\.v1\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$`)

// ParseRising bounds the rising list of a verified console answer again; nil (no rules) for anything that is not a list.
func ParseRising(v any) []RisingRule {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	if len(list) > RisingMax {
		list = list[:RisingMax]
	}
	var out []RisingRule
	seen := map[string]bool{}
	for _, x := range list {
		r, ok := x.(map[string]any)
		if !ok {
			continue
		}
		id, ok := r["id"].(string)
		if !ok || len(id) > 64 || !RisingIDRe.MatchString(id) || seen[id] {
			continue
		}
		ms, ok := r["match"].([]any)
		if !ok {
			continue
		}
		if len(ms) > len(allRules)*2 {
			ms = ms[:len(allRules)*2]
		}
		var match []string
		for _, m := range ms {
			s, ok := m.(string)
			if !ok || !knownRule(s) || containsStr(match, s) {
				continue
			}
			match = append(match, s)
		}
		if len(match) == 0 {
			continue
		}
		seen[id] = true
		action := "observe"
		if a, _ := r["action"].(string); a == "block" {
			action = "block"
		}
		out = append(out, RisingRule{ID: id, Match: match, Action: action})
	}
	return out
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// readRising is ParseRising for applyConsole: a panic while reading = no rules (never the old list), told to OnError.
func (g *Guard) readRising(v any) (out []RisingRule) {
	defer func() {
		if e := recover(); e != nil {
			out = nil
			g.onError(errors.New("live guard: reading the rising rules: " + toString(e)))
		}
	}()
	return ParseRising(v)
}

// Rising is the rising rules in force (W13U-x5), a copy.
func (g *Guard) Rising() []RisingRule {
	st := g.console.state.Load()
	out := []RisingRule{}
	if st == nil {
		return out
	}
	for _, x := range st.rising {
		out = append(out, RisingRule{ID: x.ID, Match: append([]string{}, x.Match...), Action: x.Action})
	}
	return out
}

// risingTags: the rising rule ids that tag a match of rule id.
func risingTags(st *consoleState, id string) []string {
	var out []string
	for _, x := range st.rising {
		if containsStr(x.Match, id) {
			out = append(out, x.ID)
			if len(out) == RisingTagsMax {
				break
			}
		}
	}
	return out
}

// risingBlockIDs: the rule ids a rising "block" rule covers (none while AllowBlock is false: then rising rules only tag).
func (g *Guard) risingBlockIDs(st *consoleState) map[string]bool {
	if !g.allowBlock || len(st.rising) == 0 {
		return nil
	}
	var s map[string]bool
	for _, x := range st.rising {
		if x.Action == "block" {
			if s == nil {
				s = map[string]bool{}
			}
			for _, m := range x.Match {
				s[m] = true
			}
		}
	}
	return s
}

func (g *Guard) activeSlams(st *consoleState) []SlamEntry {
	c := &g.console
	if !c.slamOn || !g.allowBlock || len(st.slams) == 0 {
		return nil
	}
	t := g.stamp()
	var out []SlamEntry
	for _, s := range st.slams {
		if s.Until > t {
			out = append(out, s)
		}
	}
	return out
}

func slamMethodHit(s *SlamEntry, m string) bool {
	return s.Method == m || (s.Method == "GET" && m == "HEAD")
}

// slamPathHit: a PATH-ONLY slam whose path the request reaches under any reading and fold (slamReadings / slamFolds)
// with the slam's one method (HEAD hits a GET slam); EXACT, never the paths below it. An entry with a rule too denies
// only through that rule (slamRulesFor).
func (g *Guard) slamPathHit(ctx *requestContext, lst []SlamEntry, forms func() [][]string) *SlamEntry {
	m := strings.ToUpper(ctx.method)
	for i := range lst {
		s := &lst[i]
		if s.Path != "" && s.RuleID == "" && slamMethodHit(s, m) {
			if slamFoldHit(forms(), s) {
				return s
			}
		}
	}
	return nil
}

// slamRulesFor: the rule ids slammed for THIS request: a rule-only entry for its one method; an entry with a path and a
// rule only when the path and the method match too (never a wider slam than the one Xtarwall proved).
func (g *Guard) slamRulesFor(ctx *requestContext, lst []SlamEntry, forms func() [][]string) map[string]bool {
	m := strings.ToUpper(ctx.method)
	out := map[string]bool{}
	for i := range lst {
		s := &lst[i]
		if s.RuleID == "" || !slamMethodHit(s, m) {
			continue
		}
		if s.Path != "" && !slamFoldHit(forms(), s) {
			continue
		}
		out[s.RuleID] = true
	}
	return out
}

// trapEvent reports one slam action through the reporter's optional Trap: one per (kind, source, slam) a minute,
// repeats ride along as a count. Never panics; the reporter is called outside the guard's lock.
func (g *Guard) trapEvent(kind string, info Info, path, ref string) {
	c := &g.console
	if c.trapper == nil {
		return
	}
	sk := sourceKey(info.IP)
	if sk == "" {
		sk = "-"
	}
	if ref == "" {
		ref = "-"
	}
	k := kind + "|" + sk + "|" + ref
	g.mu.Lock()
	t := g.now()
	s, ok := c.trapSeenTab.get(k)
	if ok && t-s.at < trapCoalesceMs {
		s.n++
		g.mu.Unlock()
		return
	}
	// rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id)
	if !ok && kind != "rule_slammed" && c.trapSeenTab.size() >= trapSources {
		ok0, ov, _ := c.trapSeenTab.first()
		if t-ov.at < trapCoalesceMs {
			// counted, and told at most once a second: never one OnError per dropped event on the request path
			c.trapDrops++
			n := 0
			if t-c.trapDropAt >= 1000 || t < c.trapDropAt {
				n, c.trapDrops, c.trapDropAt = c.trapDrops, 0, t
			}
			g.mu.Unlock()
			if n > 0 {
				g.onError(errors.New("live guard: too many trap sources this minute; " + strconv.Itoa(n) + " trap events dropped"))
			}
			return
		}
		c.trapSeenTab.del(ok0)
	}
	count := 1
	if ok {
		count = s.n + 1
	}
	c.trapSeenTab.del(k)
	c.trapSeenTab.set(k, &trapSeen{at: t})
	g.mu.Unlock()
	if ref == "-" {
		ref = ""
	}
	ti := TrapInfo{IP: info.IP, ASN: info.ASN, Country: info.Country, UserAgent: jsSlice(headerOf(info.Headers, "user-agent"), 512),
		Method: info.Method, Path: path, Ref: ref, Count: count}
	g.fire(func() { c.trapper.Trap(kind, ti) })
}

// fire runs one reporter call: a panic never reaches the request (OnError is told).
func (g *Guard) fire(f func()) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(errors.New("live guard: reporter: " + toString(e)))
		}
	}()
	f()
}

// report hands one rule match to the reporter (when one is plugged in); its path is reportPath of the raw target.
func (g *Guard) report(ruleID, action string, info Info, ctx *requestContext) {
	rep := g.console.reporter
	if rep == nil {
		return
	}
	ri := ReportInfo{IP: info.IP, ASN: info.ASN, Country: info.Country, UserAgent: jsSlice(ctx.header("user-agent"), 512),
		Method: ctx.method, Path: reportPath(info.URL)} // the raw target, ';params' cut (never the decoded path OnEvent shows)
	g.fire(func() { rep.Event(ruleID, action, ri) })
}

// Pull asks the console for its answer now (with a Reporter); nothing in local-only mode.
func (g *Guard) Pull() {
	if rep := g.console.reporter; rep != nil {
		g.fire(rep.Pull)
	}
}

// Drain waits at most timeout for every report the Reporter still has queued or in flight (tests; a graceful
// shutdown). true when nothing is left (local-only mode: always).
func (g *Guard) Drain(timeout time.Duration) (ok bool) {
	rep := g.console.reporter
	if rep == nil {
		return true
	}
	ok = false
	g.fire(func() { ok = rep.Drain(timeout) })
	return ok
}

// Slam reports whether slams are switched on (Trap.Slam) and the slams in force now.
func (g *Guard) Slam() SlamState {
	st := g.console.state.Load()
	act := g.activeSlams(st)
	out := make([]SlamEntry, len(act))
	copy(out, act)
	for i := range out {
		out[i].folds = nil
	}
	return SlamState{On: g.console.slamOn, Slams: out}
}

// ConsoleDisabled is the rules the org switched off in its console (console toggles only), from the last verified
// answer.
func (g *Guard) ConsoleDisabled() []string {
	st := g.console.state.Load()
	out := []string{}
	for _, r := range allRules {
		if st.off[r.ID] {
			out = append(out, r.ID)
		}
	}
	return out
}

// Local reports whether the guard is local-only (no Reporter).
func (g *Guard) Local() bool { return g.console.reporter == nil }
