// Package metrics keeps the small number of counters that answer "is the
// gateway healthy right now": request rate, latency, error rate, and aborts.
//
// Deliberately no Prometheus dependency. Four numbers behind a JSON endpoint
// is the right size for this service, and adding a metrics stack would be the
// largest dependency in the repo by an order of magnitude.
package metrics

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Registry holds counters. It is safe for concurrent use.
type Registry struct {
	mu           sync.Mutex
	started      time.Time
	total        int64
	errors       int64
	aborted      int64
	tokens       int64
	latencySumMS float64
	byStatus     map[int]int64
}

// New returns an empty Registry.
func New() *Registry {
	return &Registry{started: time.Now(), byStatus: make(map[int]int64)}
}

// Observe records one completed request. A status of 500 or above counts as an
// error; 4xx does not, because a refused caller is the gateway working.
func (r *Registry) Observe(status int, durationMS float64, aborted bool, tokens int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total++
	r.latencySumMS += durationMS
	r.byStatus[status]++
	if status >= 500 {
		r.errors++
	}
	if aborted {
		r.aborted++
	}
	if tokens > 0 {
		r.tokens += int64(tokens)
	}
}

// Snapshot is a point-in-time view, safe to serialise.
type Snapshot struct {
	UptimeSeconds float64         `json:"uptime_seconds"`
	Requests      int64           `json:"requests"`
	Errors        int64           `json:"errors"`
	ErrorRate     float64         `json:"error_rate"`
	Aborted       int64           `json:"aborted"`
	AbortRate     float64         `json:"abort_rate"`
	TokensTotal   int64           `json:"tokens_total"`
	MeanLatencyMS float64         `json:"mean_latency_ms"`
	ByStatus      map[string]int64 `json:"by_status"`
}

// Snapshot returns the current counters.
func (r *Registry) Snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	s := Snapshot{
		UptimeSeconds: time.Since(r.started).Seconds(),
		Requests:      r.total,
		Errors:        r.errors,
		Aborted:       r.aborted,
		TokensTotal:   r.tokens,
		ByStatus:      make(map[string]int64, len(r.byStatus)),
	}
	if r.total > 0 {
		s.ErrorRate = float64(r.errors) / float64(r.total)
		s.AbortRate = float64(r.aborted) / float64(r.total)
		s.MeanLatencyMS = r.latencySumMS / float64(r.total)
	}
	codes := make([]int, 0, len(r.byStatus))
	for c := range r.byStatus {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	for _, c := range codes {
		s.ByStatus[itoa(c)] = r.byStatus[c]
	}
	return s
}

// Handler serves the counters as JSON at /metrics and a liveness probe at
// /healthz.
func (r *Registry) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r.Snapshot())
	})
	return mux
}

// itoa avoids pulling strconv in for one call site in a hot-ish path.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
