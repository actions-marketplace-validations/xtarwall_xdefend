// Latency micro-bench for the Go guard: the per-request cost of g.Decide(info), the call the net/http middleware
// (Wrap / Check) makes per request. Its own module, outside go/, so nothing here ships in the library module.
//
//	cd bench/latency/go && go run . [-passes 50] [-warmup 10] [-out ../results-go.json]
//
// Method: the same as bench/latency/js.mjs (read its header) and docs/LATENCY.md: the conformance corpus, one long-lived
// guard (Block, Contain on, hints off, no reporter, other options default), the conformance decoys, an injected clock
// (+60,000 ms per call), validation before and after timing, warm-up, then N passes timing each request with the guard
// and then with a no-op of the same shape (the "guard off" baseline). GOMAXPROCS(1). Microseconds, rounded UP.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	xdefend "github.com/xtarwall/xdefend/go"
)

type confReq struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	IP      *string           `json:"ip"`
	Body    json.RawMessage   `json:"body"`
}
type confDecision struct {
	Respond *struct {
		Status int    `json:"status"`
		Text   string `json:"text"`
	} `json:"respond"`
	Rule *string `json:"rule"`
}
type confCases struct {
	Version string `json:"xdefendVersion"`
	Decoys  struct {
		Routes   []struct{ DecoyID, Path string }
		Canaries []struct {
			DecoyID string
			SHA256  string `json:"sha256"`
		}
		Records []struct{ DecoyID, Ref string }
	} `json:"decoys"`
	Requests []struct {
		ID      string       `json:"id"`
		Request confReq      `json:"request"`
		Block   confDecision `json:"block"`
	} `json:"requests"`
}

func info(r confReq) xdefend.Info {
	h := http.Header{}
	for k, v := range r.Headers {
		if k == strings.ToLower(k) { // as the conformance test: Node never hands the guard a capitalised key
			h[k] = []string{v}
		}
	}
	in := xdefend.Info{Method: r.Method, URL: r.URL, Headers: h}
	if r.IP != nil {
		in.IP = *r.IP
	}
	b := bytes.TrimSpace(r.Body)
	switch {
	case len(b) == 0 || string(b) == "null":
	case b[0] == '"':
		var s string
		_ = json.Unmarshal(b, &s)
		in.Body = s
	default:
		in.Body = json.RawMessage(b) // a body the app already parsed into an object or array
	}
	return in
}

//go:noinline
func off(_ xdefend.Info) xdefend.Decision { return xdefend.Decision{} }

type stat struct {
	N                        int
	P50, P95, P99, Max, Mean float64
}

func stats(a []float64) stat {
	s := append([]float64(nil), a...)
	sort.Float64s(s)
	pct := func(q float64) float64 {
		i := int(math.Ceil(q*float64(len(s)))) - 1
		if i < 0 {
			i = 0
		}
		return s[i]
	}
	sum := 0.0
	for _, x := range s {
		sum += x
	}
	return stat{len(s), pct(0.5), pct(0.95), pct(0.99), s[len(s)-1], sum / float64(len(s))}
}
func up(x float64) float64 { return math.Ceil(x*10) / 10 }
func (s stat) round() map[string]any {
	return map[string]any{"n": s.N, "p50": up(s.P50), "p95": up(s.P95), "p99": up(s.P99), "max": up(s.Max), "mean": up(s.Mean)}
}

func loadavg() []float64 {
	var txt string
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		txt = string(b)
	} else if out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output(); err == nil {
		txt = strings.Trim(strings.TrimSpace(string(out)), "{} ")
	}
	var v []float64
	for _, f := range strings.Fields(txt) {
		var x float64
		if _, err := fmt.Sscan(f, &x); err == nil && len(v) < 3 {
			v = append(v, x)
		}
	}
	return v
}

func cpuModel() string {
	if out, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil && len(out) > 0 {
		return strings.TrimSpace(string(out))
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				return strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
			}
		}
	}
	return "unknown"
}

func osName() string {
	if out, err := exec.Command("uname", "-sr").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	return runtime.GOOS
}

func main() {
	passes := flag.Int("passes", 50, "timed passes")
	warmup := flag.Int("warmup", 10, "warm-up passes")
	outPath := flag.String("out", filepath.Join("..", "results-go.json"), "output file")
	flag.Parse()
	runtime.GOMAXPROCS(1)

	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "cases.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "run from bench/latency/go:", err)
		os.Exit(1)
	}
	var c confCases
	if err := json.Unmarshal(raw, &c); err != nil {
		panic(err)
	}
	do := xdefend.DecoyOptions{}
	for _, r := range c.Decoys.Routes {
		do.Routes = append(do.Routes, xdefend.DecoyRoute{DecoyID: r.DecoyID, Path: r.Path})
	}
	for _, k := range c.Decoys.Canaries {
		do.Canaries = append(do.Canaries, xdefend.Canary{DecoyID: k.DecoyID, SHA256: k.SHA256})
	}
	for _, r := range c.Decoys.Records {
		do.Records = append(do.Records, xdefend.HoneyRecord{DecoyID: r.DecoyID, Ref: r.Ref})
	}
	clock := 1_700_000_000_000.0
	g := xdefend.New(xdefend.Options{Mode: xdefend.Block, Contain: true, Hints: xdefend.Bool(false), Decoys: xdefend.NewDecoys(do),
		Now: func() float64 { clock += 60_000; return clock }})

	n := len(c.Requests)
	infos, cls := make([]xdefend.Info, n), make([]string, n)
	for i, r := range c.Requests {
		infos[i] = info(r.Request)
		switch {
		case r.Block.Rule != nil:
			cls[i] = "attack"
		case r.Block.Respond != nil:
			cls[i] = "decoy"
		default:
			cls[i] = "benign"
		}
	}
	validate := func(when string) {
		var bad []string
		for i, r := range c.Requests {
			d := g.Decide(infos[i])
			w := r.Block
			wr := ""
			if w.Rule != nil {
				wr = *w.Rule
			}
			ok := d.Rule == wr && (d.Respond == nil) == (w.Respond == nil)
			if ok && d.Respond != nil {
				ok = d.Respond.Status == w.Respond.Status && d.Respond.Text == w.Respond.Text
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("%s: got rule=%q respond=%v want rule=%q respond=%v", r.ID, d.Rule, d.Respond, wr, w.Respond))
			}
		}
		if len(bad) > 0 {
			if len(bad) > 20 {
				bad = bad[:20]
			}
			fmt.Fprintf(os.Stderr, "validation failed %s timing:\n%s\n", when, strings.Join(bad, "\n"))
			os.Exit(1)
		}
	}
	load0 := loadavg()
	validate("before")
	G, B := make([]float64, n**passes), make([]float64, n**passes)
	for p := 0; p < *warmup+*passes; p++ {
		k0, timed := (p-*warmup)*n, p >= *warmup
		for i := 0; i < n; i++ {
			t0 := time.Now()
			g.Decide(infos[i])
			el := time.Since(t0)
			if timed {
				G[k0+i] = float64(el.Nanoseconds()) / 1000
			}
		}
		for i := 0; i < n; i++ {
			t0 := time.Now()
			off(infos[i])
			el := time.Since(t0)
			if timed {
				B[k0+i] = float64(el.Nanoseconds()) / 1000
			}
		}
	}
	validate("after")
	load1 := loadavg()

	results := map[string]any{}
	counts := map[string]int{}
	for _, k := range cls {
		counts[k]++
	}
	var allMean float64
	for _, k := range []string{"all", "benign", "attack", "decoy"} {
		var gs, bs []float64
		for p := 0; p < *passes; p++ {
			for i := 0; i < n; i++ {
				if k == "all" || cls[i] == k {
					gs, bs = append(gs, G[p*n+i]), append(bs, B[p*n+i])
				}
			}
		}
		gst, bst := stats(gs), stats(bs)
		if k == "all" {
			allMean = gst.Mean
		}
		results[k] = map[string]any{"guard": gst.round(), "baseline": bst.round(), "added": map[string]float64{
			"p50": up(gst.P50 - bst.P50), "p95": up(gst.P95 - bst.P95), "p99": up(gst.P99 - bst.P99), "max": up(gst.Max - bst.Max), "mean": up(gst.Mean - bst.Mean)}}
	}
	sum := sha256.Sum256(raw)
	out := map[string]any{
		"format": "xdefend-latency", "formatVersion": 1, "runtime": "go", "runtimeVersion": runtime.Version(), "guardVersion": "go/ module at this checkout (conformance file " + c.Version + ")",
		"call": "g.Decide(info)", "generatedAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"machine":     map[string]any{"os": osName(), "arch": runtime.GOARCH, "cpu": cpuModel(), "cores": runtime.NumCPU()},
		"loadAverage": map[string]any{"before": load0, "after": load1},
		"corpus":      map[string]any{"file": "conformance/cases.json", "sha256": hex.EncodeToString(sum[:]), "requests": n, "classes": counts},
		"options": map[string]any{"mode": "block", "contain": true, "hints": false, "reporter": "none (console off)", "decoys": "conformance decoys, default options",
			"clock": "injected, +60000 ms per decide call", "other": "defaults", "GOMAXPROCS": 1},
		"method": map[string]any{"warmupPasses": *warmup, "timedPasses": *passes, "timedCallsPerSide": n * *passes, "timer": "time.Now / time.Since (monotonic)",
			"percentile": "nearest rank", "rounding": "up to 0.1 us", "added": "guard minus baseline at each percentile"},
		"validation":               map[string]any{"checked": n * 2, "mismatches": 0},
		"unit":                     "microseconds",
		"results":                  results,
		"requestsPerSecondOneCore": int(math.Floor(1e6 / allMean)),
	}
	js, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(*outPath, append(js, '\n'), 0o644); err != nil {
		panic(err)
	}
	a, b := results["all"].(map[string]any)["added"].(map[string]float64), results["benign"].(map[string]any)["added"].(map[string]float64)
	fmt.Printf("go: all p50 +%.1f us, p99 +%.1f us | benign p50 +%.1f us, p99 +%.1f us | %d req/s one core | load %v -> %v | %s\n",
		a["p50"], a["p99"], b["p50"], b["p99"], out["requestsPerSecondOneCore"], load0, load1, *outPath)
}
