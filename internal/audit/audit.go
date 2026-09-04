// Package audit records one structured line per proxied request.
//
// Every request produces exactly one event, including the ones that failed and
// the ones the client abandoned. An audit log with holes in it where things
// went wrong is worse than none, because it looks complete.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event is one proxied request, from arrival to completion or abort.
type Event struct {
	Time  time.Time `json:"time"`
	Login string    `json:"login,omitempty"`
	Node  string    `json:"node,omitempty"`
	Model string    `json:"model,omitempty"`

	// Outcome is the gateway's own classification: allow, deny_quota,
	// upstream_error, client_gone_mid_stream, and so on. It is not the HTTP
	// status, because several distinct situations share a status.
	Outcome string `json:"outcome"`
	Status  int    `json:"status"`

	// Tokens is the approximate count generated upstream. See proxy.streamSSE
	// for how it is derived and why it is approximate.
	Tokens int   `json:"tokens"`
	Bytes  int64 `json:"bytes"`

	DurationMS float64 `json:"duration_ms"`

	// Aborted marks a request the client hung up on. These are the ones worth
	// looking at: they cost money and produce no visible error anywhere else.
	Aborted bool   `json:"aborted,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Sink receives audit events. Implementations must be safe for concurrent use
// and must not block the request path for long.
type Sink interface {
	Write(Event)
}

// JSONLines writes one JSON object per line. Line-oriented output is chosen so
// the log can be tailed, grepped, and fed to jq without a parser.
type JSONLines struct {
	mu  sync.Mutex
	enc *json.Encoder
}

// NewJSONLines returns a Sink writing to w.
func NewJSONLines(w io.Writer) *JSONLines {
	return &JSONLines{enc: json.NewEncoder(w)}
}

// Write implements Sink. Encoding failures are dropped rather than propagated:
// an audit sink must never be able to fail a request.
func (j *JSONLines) Write(e Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	_ = j.enc.Encode(e)
}

// Discard is a Sink that drops everything. Useful in tests.
type Discard struct{}

// Write implements Sink.
func (Discard) Write(Event) {}
