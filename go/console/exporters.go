package console

// Opt-in network exporters for the guard's events, the Go port of @xtarwall/xdefend-console/exporters (row 67). OFF by
// default: nothing is sent unless you build an exporter and call Push(ev) from your guard's OnEvent. Standard library only.
//
//	NewOtlpLogExporter(OtlpOptions{Endpoint: "https://collector:4318/v1/logs"})  OpenTelemetry logs, OTLP/HTTP JSON,
//	    POST to the exact endpoint you give. Redirects are refused. The transport is its own: no proxy (HTTP_PROXY /
//	    HTTPS_PROXY are ignored), certificate always verified (RootCAs for a private CA), nothing kept alive.
//	NewSyslogExporter(SyslogOptions{Host: "siem.example"})  syslog RFC 5424 over TLS (RFC 5425 octet-counting framing,
//	    port 6514), certificate always verified (RootCAs for a private CA). The same bytes as the JavaScript and Python
//	    exporters for the shared test records (number formatting and a false or missing type can still differ).
//
// Every exporter: a bounded queue (MaxQueue, default 1000): Push never blocks and never panics; a full queue DROPS the
// new event (counted, OnError told at most once a second). One send in flight at a time; a failed send drops that batch
// (counted; nothing is retried, so a dead collector never grows memory). Egress goes only to the configured endpoint.
// Plain http / plain TCP is refused except to localhost, 127.0.0.1 or ::1 (a local relay or a test). Errors name the
// host only: never a header value, a token, a query string or an event.
//
// Formatting: by default a record carries an allow-list of event fields (type, action, ruleId, method, path, ip,
// timestamp, expires, identity.hash); pass Describe / Severity / Fields for richer shapes. Formatters see the path cut
// from the raw target (Event.ReportPath when it is set), never the raw path.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	xdefend "github.com/xtarwall/xdefend/go"
)

// Field is one record attribute: Value is a string, a float64, an int or a bool (anything else is left out).
type Field struct {
	Key   string
	Value any
}

// Record is one queued event as the exporters send it.
type Record struct {
	TS     float64 // ms since the epoch
	Sev    string  // critical, high, medium, low or info
	Msg    string
	Fields []Field
}

// ExporterOptions are the queue and formatting options every exporter shares.
type ExporterOptions struct {
	MaxQueue      int           // 1..100000, default 1000
	BatchSize     int           // 1..1000, default 100
	FlushInterval time.Duration // 10 ms..60 s, default 1 s
	Timeout       time.Duration // per connect / request / write, 100 ms..60 s, default 5 s
	OnError       func(error)   // told about drops and failed sends; a panic in it is swallowed
	Describe      func(xdefend.Event) string
	Severity      func(xdefend.Event) string
	Fields        func(xdefend.Event) []Field
}

// ExporterStats counts what an exporter did.
type ExporterStats struct{ Queued, Sent, Dropped, Failed int }

// Exporter is a built exporter: Push from OnEvent, Close at shutdown.
type Exporter struct {
	Kind string
	q    *exportQueue
}

// Push queues one guard event; false = dropped (queue full, closed, or a formatter panicked). Never blocks.
func (x *Exporter) Push(ev xdefend.Event) bool { return x.q.push(ev) }

// Flush sends everything queued now and returns when it is sent or dropped.
func (x *Exporter) Flush() { x.q.flush() }

// Close stops taking events, sends what is queued (bounded by Timeout per batch) and releases the connection.
func (x *Exporter) Close() { x.q.close() }

// Stats is a snapshot of the counters.
func (x *Exporter) Stats() ExporterStats { return x.q.snapshot() }

var sevTable = map[string]struct {
	num  int
	text string
	sys  int
}{"critical": {21, "FATAL", 2}, "high": {17, "ERROR", 3}, "medium": {13, "WARN", 4}, "low": {9, "INFO", 5}, "info": {9, "INFO", 6}}

func clampInt(v, lo, hi, d int) int {
	if v == 0 {
		return d
	}
	return max(lo, min(hi, v))
}

func clampDur(v, lo, hi, d time.Duration) time.Duration {
	if v == 0 {
		return d
	}
	return max(lo, min(hi, v))
}

func invisible(r rune) bool {
	return r <= 0x1f || (r >= 0x7f && r <= 0x9f) || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// inert drops control, C1 and bidi characters and cuts to max UTF-16 code units, as the JavaScript String.slice does (a
// cut through a surrogate pair leaves a lone surrogate there, which UTF-8 encodes as U+FFFD).
func inert(s string, maxUnits int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if invisible(r) {
			continue
		}
		w := 1
		if r > 0xffff {
			w = 2
		}
		if n+w > maxUnits {
			if n < maxUnits {
				b.WriteRune('\uFFFD')
			}
			break
		}
		n += w
		b.WriteRune(r)
	}
	return b.String()
}

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DefaultFields is the allow-list a record carries when ExporterOptions.Fields is nil.
func DefaultFields(ev xdefend.Event) []Field {
	var f []Field
	str := func(k, v string, set bool) {
		if set {
			f = append(f, Field{k, inert(v, 512)})
		}
	}
	str("type", ev.Type, ev.Type != "")
	str("action", ev.Action, ev.Action != "")
	str("ruleId", ev.RuleID, ev.RuleID != "" || ev.HasRuleID)
	str("method", ev.Method, ev.Method != "")
	str("path", ev.Path, ev.Path != "")
	str("ip", ev.IP, ev.IP != "" || ev.HasIP)
	if !math.IsNaN(ev.Timestamp) && !math.IsInf(ev.Timestamp, 0) {
		f = append(f, Field{"timestamp", ev.Timestamp})
	}
	if ev.Expires != nil && !math.IsNaN(*ev.Expires) && !math.IsInf(*ev.Expires, 0) {
		f = append(f, Field{"expires", *ev.Expires})
	}
	if ev.Identity != nil && hexHash.MatchString(ev.Identity.Hash) {
		f = append(f, Field{"identity.hash", ev.Identity.Hash})
	}
	return f
}

func defaultSeverity(ev xdefend.Event) string {
	switch {
	case ev.Type == "response" || ev.Type == "decoy_hit" || ev.Type == "slam_blocked":
		return "high"
	case ev.Action == "blocked":
		return "medium"
	}
	return "low"
}

func defaultDescribe(ev xdefend.Event) string {
	s := ev.Type
	if s == "" {
		s = "event"
	}
	for _, p := range []string{ev.Action, ev.Method, ev.Path} {
		if p != "" {
			s += " " + p
		}
	}
	return s
}

// maxISOms keeps a record time inside what RFC 3339 can write (year 9999); anything else is the push time.
const maxISOms = 253402300799999

type exportQueue struct {
	name            string
	maxQueue, batch int
	flushEvery      time.Duration
	onError         func(error)
	describe        func(xdefend.Event) string
	severity        func(xdefend.Event) string
	fields          func(xdefend.Event) []Field
	send            func([]Record) error
	after           func() // run once by the worker when it ends (Close)
	mu              sync.Mutex
	q               []Record
	closed          bool
	stats           ExporterStats
	dropTold        time.Time
	wake            chan struct{}
	flushReq        chan chan struct{}
	done            chan struct{}
	closeOnce       sync.Once
}

func newQueue(o ExporterOptions, name string, send func([]Record) error, after func()) *exportQueue {
	x := &exportQueue{name: name, maxQueue: clampInt(o.MaxQueue, 1, 100000, 1000), batch: clampInt(o.BatchSize, 1, 1000, 100),
		flushEvery: clampDur(o.FlushInterval, 10*time.Millisecond, time.Minute, time.Second), describe: o.Describe,
		severity: o.Severity, fields: o.Fields, send: send, after: after,
		wake: make(chan struct{}, 1), flushReq: make(chan chan struct{}), done: make(chan struct{})}
	user := o.OnError
	x.onError = func(e error) {
		if user == nil {
			return
		}
		defer func() { _ = recover() }() // never break the caller
		user(e)
	}
	if x.describe == nil {
		x.describe = defaultDescribe
	}
	if x.severity == nil {
		x.severity = defaultSeverity
	}
	if x.fields == nil {
		x.fields = DefaultFields
	}
	go x.run()
	return x
}

func (x *exportQueue) format(ev xdefend.Event) (r Record, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if ev.ReportPath != "" { // formatters see the path cut from the RAW target, never the raw path (ev is a copy)
		ev.Path = ev.ReportPath
	}
	sev := strings.ToLower(x.severity(ev))
	if _, known := sevTable[sev]; !known {
		sev = "low"
	}
	ts := ev.Timestamp
	if math.IsNaN(ts) || math.IsInf(ts, 0) || ts < 0 || ts > maxISOms {
		ts = float64(time.Now().UnixMilli())
	}
	return Record{TS: ts, Sev: sev, Msg: inert(x.describe(ev), 2048), Fields: x.fields(ev)}, true
}

func (x *exportQueue) push(ev xdefend.Event) bool {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return false
	}
	if len(x.q) >= x.maxQueue {
		x.stats.Dropped++
		tell := time.Since(x.dropTold) >= time.Second
		if tell {
			x.dropTold = time.Now()
		}
		n := x.stats.Dropped
		x.mu.Unlock()
		if tell {
			x.onError(fmt.Errorf("%s: queue full (%d); events dropped (%d so far)", x.name, x.maxQueue, n))
		}
		return false
	}
	x.mu.Unlock()
	r, ok := x.format(ev)
	x.mu.Lock()
	if !ok || x.closed {
		if !ok {
			x.stats.Dropped++
		}
		x.mu.Unlock()
		if !ok {
			x.onError(fmt.Errorf("%s: formatter failed; event dropped", x.name))
		}
		return false
	}
	if len(x.q) >= x.maxQueue { // filled while this event was formatted: still bounded
		x.stats.Dropped++
		x.mu.Unlock()
		return false
	}
	x.q = append(x.q, r)
	x.stats.Queued = len(x.q)
	full := len(x.q) >= x.batch
	x.mu.Unlock()
	if full {
		select {
		case x.wake <- struct{}{}:
		default:
		}
	}
	return true
}

func (x *exportQueue) take() []Record {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.q) == 0 {
		return nil
	}
	n := min(x.batch, len(x.q))
	b := append([]Record(nil), x.q[:n]...)
	x.q = append(x.q[:0], x.q[n:]...)
	x.stats.Queued = len(x.q)
	return b
}

func (x *exportQueue) drain() {
	for b := x.take(); b != nil; b = x.take() {
		err := x.send(b)
		x.mu.Lock()
		if err != nil {
			x.stats.Failed += len(b)
		} else {
			x.stats.Sent += len(b)
		}
		x.mu.Unlock()
		if err != nil {
			x.onError(fmt.Errorf("%s: send failed, %d event(s) dropped (%s)", x.name, len(b), inert(err.Error(), 200)))
		}
	}
}

// run is the one sender: a batch goes out when the queue reaches BatchSize, every FlushInterval, on Flush and on Close.
func (x *exportQueue) run() {
	defer close(x.done)
	t := time.NewTicker(x.flushEvery)
	defer t.Stop()
	for {
		select {
		case <-x.wake:
			x.drain()
		case <-t.C:
			x.drain()
		case reply := <-x.flushReq:
			x.drain()
			x.mu.Lock()
			closed := x.closed
			x.mu.Unlock()
			close(reply)
			if closed {
				if x.after != nil {
					x.after()
				}
				return
			}
		}
	}
}

func (x *exportQueue) flush() {
	reply := make(chan struct{})
	select {
	case x.flushReq <- reply:
		<-reply
	case <-x.done:
	}
}

func (x *exportQueue) close() {
	x.closeOnce.Do(func() {
		x.mu.Lock()
		x.closed = true
		x.mu.Unlock()
		x.flush()
		<-x.done
	})
}

func (x *exportQueue) snapshot() ExporterStats {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.stats
}

var loopback = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
var headerName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
var printableName = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)

// OtlpOptions configure NewOtlpLogExporter.
type OtlpOptions struct {
	ExporterOptions
	Endpoint    string            // https://collector:4318/v1/logs (plain http only for localhost, 127.0.0.1, [::1])
	Headers     map[string]string // e.g. Authorization; names and values checked (no CR, LF or NUL)
	ServiceName string            // resource service.name, default "xdefend"
	RootCAs     *x509.CertPool    // a private CA; nil = the system roots
}

func otlpAttr(k string, v any) map[string]any {
	val := map[string]any{}
	switch t := v.(type) {
	case float64:
		switch {
		case math.IsNaN(t) || math.IsInf(t, 0):
			val["doubleValue"] = nil // JSON.stringify writes null
		case t == math.Trunc(t):
			val["intValue"] = jsNumber(t)
		default:
			val["doubleValue"] = t
		}
	case int:
		val["intValue"] = strconv.Itoa(t)
	case bool:
		val["boolValue"] = t
	case string:
		val["stringValue"] = inert(t, 1024)
	default:
		return nil
	}
	return map[string]any{"key": k, "value": val}
}

// NewOtlpLogExporter builds an OpenTelemetry logs exporter (OTLP/HTTP, JSON). Off until built; a bad option is an error.
func NewOtlpLogExporter(o OtlpOptions) (*Exporter, error) {
	const name = "otlp exporter"
	u, err := url.Parse(o.Endpoint)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, errors.New(name + ": endpoint must be an absolute URL")
	}
	if u.User != nil {
		return nil, errors.New(name + ": endpoint must not carry a user name or password (use headers)")
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	if scheme != "https" && !(scheme == "http" && loopback[host]) {
		return nil, errors.New(name + ": endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])")
	}
	headers := http.Header{}
	for k, v := range o.Headers {
		if !headerName.MatchString(k) || strings.ContainsAny(v, "\r\n\x00") {
			shown := "(bad name)"
			if printableName.MatchString(k) {
				shown = k
			}
			return nil, fmt.Errorf("%s: header %s is not a valid header", name, shown)
		}
		headers.Set(k, v)
	}
	headers.Set("Content-Type", "application/json")
	timeout := clampDur(o.Timeout, 100*time.Millisecond, time.Minute, 5*time.Second)
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // a 3xx is an error
		Timeout:       timeout,
	}
	service := inert(o.ServiceName, 128)
	if service == "" {
		service = "xdefend"
	}
	endpoint, where := u.String(), u.Host
	send := func(batch []Record) error {
		recs := make([]any, 0, len(batch))
		now := time.Now().UnixMilli()
		for _, r := range batch {
			attrs := []any{}
			for _, f := range r.Fields {
				if a := otlpAttr("xdefend."+inert(f.Key, 64), f.Value); a != nil {
					attrs = append(attrs, a)
				}
			}
			s := sevTable[r.Sev]
			recs = append(recs, map[string]any{"timeUnixNano": strconv.FormatInt(int64(math.Floor(r.TS)), 10) + "000000",
				"observedTimeUnixNano": strconv.FormatInt(now, 10) + "000000", "severityNumber": s.num, "severityText": s.text,
				"body": map[string]any{"stringValue": r.Msg}, "attributes": attrs})
		}
		body, err := jsonBody(map[string]any{"resourceLogs": []any{map[string]any{
			"resource":  map[string]any{"attributes": []any{otlpAttr("service.name", service)}},
			"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "xdefend"}, "logRecords": recs}}}}})
		if err != nil {
			return errors.New("could not encode the batch")
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(string(body)))
		if err != nil {
			return fmt.Errorf("request to %s failed", where)
		}
		req.Header = headers.Clone()
		res, err := client.Do(req)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return fmt.Errorf("timed out after %d ms (%s)", timeout.Milliseconds(), where)
			}
			return fmt.Errorf("request to %s failed", where)
		}
		res.Body.Close() // never read: a collector cannot make us buffer a large body
		if res.StatusCode < 200 || res.StatusCode > 299 {
			return fmt.Errorf("HTTP %d from %s", res.StatusCode, where)
		}
		return nil
	}
	return &Exporter{Kind: "otlp", q: newQueue(o.ExporterOptions, name, send, client.CloseIdleConnections)}, nil
}

// SyslogFormat is the RFC 5424 header of FormatSyslog. Zero values: facility 13 (log audit), app "xdefend", host and
// process "-", SD-ID "xdefend@32473".
type SyslogFormat struct {
	Facility                  *int
	AppName, Hostname, ProcID string
	SDID                      string
}

func printUs(s string, maxUnits int, d string) string {
	t := strings.Map(func(r rune) rune {
		if r < 0x21 || r > 0x7e {
			return -1
		}
		return r
	}, inert(s, maxUnits))
	if t == "" {
		return d
	}
	return t
}

func sdName(k string) string {
	var b strings.Builder
	for _, r := range inert(k, 32) {
		switch {
		case r > 0xffff:
			b.WriteString("__") // two UTF-16 units, as the JavaScript replace sees them
		case r < 0x21 || r > 0x7e || r == '=' || r == ']' || r == '"':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

func sdValue(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(inert(v, 512))
}

func fieldString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		return jsNumber(t), true
	case int:
		return strconv.Itoa(t), true
	case bool:
		return strconv.FormatBool(t), true
	}
	return "", false
}

// FormatSyslog writes one record as an RFC 5424 message (no framing): the same bytes as the JavaScript formatSyslog for the shared test records (strings, field names and severities); number formatting and a false or missing type can still differ.
func FormatSyslog(r Record, f SyslogFormat) string {
	facility := 13
	if f.Facility != nil {
		facility = *f.Facility
	}
	s, ok := sevTable[r.Sev]
	if !ok {
		s = sevTable["low"]
	}
	app, host, proc, sdid := f.AppName, f.Hostname, f.ProcID, f.SDID
	if app == "" {
		app = "xdefend"
	}
	if host == "" {
		host = "-"
	}
	if proc == "" {
		proc = "-"
	}
	if sdid == "" {
		sdid = "xdefend@32473"
	}
	msgID := "event"
	params := []string{}
	for _, fl := range r.Fields {
		v, ok := fieldString(fl.Value)
		if !ok {
			continue
		}
		if fl.Key == "type" && msgID == "event" {
			msgID = printUs(v, 32, "event")
		}
		params = append(params, sdName(fl.Key)+`="`+sdValue(v)+`"`)
	}
	sd := "-"
	if len(params) > 0 {
		sd = "[" + sdid + " " + strings.Join(params, " ") + "]"
	}
	ts := time.UnixMilli(int64(math.Trunc(r.TS))).UTC().Format("2006-01-02T15:04:05.000Z")
	return fmt.Sprintf("<%d>1 %s %s %s %s %s %s \uFEFF%s", facility*8+s.sys, ts, printUs(host, 255, "-"), printUs(app, 48, "-"),
		printUs(proc, 128, "-"), msgID, sd, inert(r.Msg, 2048))
}

// SyslogOptions configure NewSyslogExporter.
type SyslogOptions struct {
	ExporterOptions
	Host       string         // host name or address (an IPv6 address may be in brackets)
	Port       int            // default 6514 (TLS) or 601 (plain TCP)
	PlainTCP   bool           // plain TCP: only for localhost, 127.0.0.1 or ::1
	RootCAs    *x509.CertPool // a private CA; nil = the system roots. Certificate checks cannot be turned off.
	ServerName string         // when it differs from Host
	Facility   *int           // 0..23, default 13
	AppName    string         // default "xdefend"
	Hostname   string         // default os.Hostname()
}

var syslogHost = regexp.MustCompile(`^[A-Za-z0-9.:\-\[\]]{1,253}$`)

// NewSyslogExporter builds a syslog RFC 5424 exporter over TLS (RFC 5425 framing). Off until built; a bad option is an error.
func NewSyslogExporter(o SyslogOptions) (*Exporter, error) {
	const name = "syslog exporter"
	if !syslogHost.MatchString(o.Host) {
		return nil, errors.New(name + ": host must be a host name or address")
	}
	host := strings.TrimSuffix(strings.TrimPrefix(o.Host, "["), "]")
	if o.PlainTCP && !loopback[o.Host] && !loopback[host] {
		return nil, errors.New(name + ": plain TCP only for localhost, 127.0.0.1 or ::1; use TLS")
	}
	port := 6514
	if o.PlainTCP {
		port = 601
	}
	if o.Port != 0 {
		port = max(1, min(65535, o.Port))
	}
	facility := 13
	if o.Facility != nil {
		facility = max(0, min(23, *o.Facility))
	}
	hn := o.Hostname
	if hn == "" {
		hn, _ = os.Hostname()
	}
	fmtOpts := SyslogFormat{Facility: &facility, AppName: o.AppName, Hostname: hn, ProcID: strconv.Itoa(os.Getpid())}
	timeout := clampDur(o.Timeout, 100*time.Millisecond, time.Minute, 5*time.Second)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	where := o.Host + ":" + strconv.Itoa(port)
	sn := o.ServerName
	if sn == "" {
		sn = host
	}
	var conn net.Conn // only the sender goroutine touches it
	dial := func() (net.Conn, error) {
		d := &net.Dialer{Timeout: timeout}
		if o.PlainTCP {
			return d.Dial("tcp", addr)
		}
		return tls.DialWithDialer(d, "tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs, ServerName: sn})
	}
	send := func(batch []Record) error {
		if conn == nil {
			c, err := dial()
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					return fmt.Errorf("timed out after %d ms (%s)", timeout.Milliseconds(), where)
				}
				return fmt.Errorf("connect to %s failed", where)
			}
			conn = c
		}
		var b strings.Builder
		for _, r := range batch {
			m := FormatSyslog(r, fmtOpts)
			b.WriteString(strconv.Itoa(len(m)) + " " + m)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte(b.String())); err != nil {
			conn.Close()
			conn = nil
			return fmt.Errorf("write to %s failed", where)
		}
		return nil
	}
	after := func() {
		if conn != nil {
			conn.Close()
			conn = nil
		}
	}
	return &Exporter{Kind: "syslog", q: newQueue(o.ExporterOptions, name, send, after)}, nil
}

// jsNumber writes a number as JavaScript's String(n) does for the values events carry (no exponent below 1e21).
func jsNumber(n float64) string {
	switch {
	case math.IsNaN(n):
		return "NaN"
	case math.IsInf(n, 1):
		return "Infinity"
	case math.IsInf(n, -1):
		return "-Infinity"
	case n == 0:
		return "0"
	}
	return strconv.FormatFloat(n, 'f', -1, 64)
}

// jsonBody is JSON.stringify for the OTLP body (no HTML escaping, no trailing newline).
func jsonBody(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}
