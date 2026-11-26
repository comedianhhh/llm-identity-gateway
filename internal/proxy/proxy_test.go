package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comedianhhh/llm-identity-gateway/internal/audit"
	"github.com/comedianhhh/llm-identity-gateway/internal/identity"
	"github.com/comedianhhh/llm-identity-gateway/internal/metrics"
	"github.com/comedianhhh/llm-identity-gateway/internal/policy"
)

// capture is an audit.Sink that keeps events so tests can assert on the
// gateway's own classification, not just the HTTP status. Several distinct
// situations share a status code; the outcome field is what tells them apart.
type capture struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *capture) Write(e audit.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *capture) last(t *testing.T) audit.Event {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		t.Fatal("no audit events were recorded; every request must produce exactly one")
	}
	return c.events[len(c.events)-1]
}

func resolverFor(login string) identity.Resolver {
	return identity.ResolverFunc(func(context.Context, string) (identity.Identity, error) {
		if login == "" {
			return identity.Identity{}, identity.ErrUnidentified
		}
		return identity.Identity{Login: login, Node: "test-node"}, nil
	})
}

// deadUpstreamURL returns a URL that is guaranteed to refuse connections.
func deadUpstreamURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	return url
}

func TestRequestsAreRefusedBeforeReachingUpstream(t *testing.T) {
	const body = `{"model":"gpt-4o-mini","stream":true}`

	tests := []struct {
		name        string
		login       string
		rules       []policy.Rule
		preRecord   int
		body        string
		method      string
		wantStatus  int
		wantOutcome string
	}{
		{
			name:        "caller cannot be identified",
			login:       "",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}}},
			body:        body,
			wantStatus:  http.StatusUnauthorized,
			wantOutcome: "unidentified",
		},
		{
			name:        "identified caller has no policy",
			login:       "mallory@example.com",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}}},
			body:        body,
			wantStatus:  http.StatusForbidden,
			wantOutcome: "deny_unknown_identity",
		},
		{
			name:        "model is not permitted for this caller",
			login:       "alice@example.com",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"gpt-4o"}}},
			body:        body,
			wantStatus:  http.StatusForbidden,
			wantOutcome: "deny_model",
		},
		{
			name:        "hourly token budget is exhausted",
			login:       "alice@example.com",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 10}},
			preRecord:   10,
			body:        body,
			wantStatus:  http.StatusTooManyRequests,
			wantOutcome: "deny_quota",
		},
		{
			name:        "body is not JSON",
			login:       "alice@example.com",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}}},
			body:        `not json at all`,
			wantStatus:  http.StatusBadRequest,
			wantOutcome: "bad_request",
		},
		{
			name:        "body has no model field",
			login:       "alice@example.com",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}}},
			body:        `{"stream":true}`,
			wantStatus:  http.StatusBadRequest,
			wantOutcome: "bad_request",
		},
		{
			name:        "method other than POST",
			login:       "alice@example.com",
			rules:       []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}}},
			body:        body,
			method:      http.MethodGet,
			wantStatus:  http.StatusMethodNotAllowed,
			wantOutcome: "method_not_allowed",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var reached bool
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			engine := policy.New(tc.rules)
			if tc.preRecord > 0 {
				engine.Record(tc.login, tc.preRecord)
			}
			sink := &capture{}
			p := New(
				Upstream{BaseURL: upstream.URL, APIKey: "test-key"},
				resolverFor(tc.login), engine, sink, metrics.New(), Options{},
			)

			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			req := httptest.NewRequest(method, "/v1/chat/completions", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d (body: %q)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := sink.last(t).Outcome; got != tc.wantOutcome {
				t.Errorf("audit outcome = %q, want %q", got, tc.wantOutcome)
			}
			if reached {
				t.Error("request reached the upstream; refusals must be decided before anything is forwarded")
			}
		})
	}
}

func TestUpstreamFailuresAreClassified(t *testing.T) {
	rules := []policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}}}

	t.Run("connection refused is a bad gateway", func(t *testing.T) {
		sink := &capture{}
		p := New(
			Upstream{BaseURL: deadUpstreamURL(t)},
			resolverFor("alice@example.com"), policy.New(rules), sink, metrics.New(), Options{},
		)

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusBadGateway)
		}
		if got := sink.last(t).Outcome; got != "upstream_error" {
			t.Errorf("audit outcome = %q, want %q", got, "upstream_error")
		}
	})

	t.Run("slow headers are a gateway timeout", func(t *testing.T) {
		release := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer func() { close(release); upstream.Close() }()

		sink := &capture{}
		p := New(
			Upstream{BaseURL: upstream.URL},
			resolverFor("alice@example.com"), policy.New(rules), sink, metrics.New(),
			Options{ResponseHeaderTimeout: 50 * time.Millisecond},
		)

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)

		if rec.Code != http.StatusGatewayTimeout {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusGatewayTimeout)
		}
		if got := sink.last(t).Outcome; got != "upstream_timeout" {
			t.Errorf("audit outcome = %q, want %q", got, "upstream_timeout")
		}
	})

	t.Run("upstream error status is forwarded unchanged", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"upstream said no"}`)
		}))
		defer upstream.Close()

		p := New(
			Upstream{BaseURL: upstream.URL},
			resolverFor("alice@example.com"), policy.New(rules), &capture{}, metrics.New(), Options{},
		)

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
		}
		if !strings.Contains(rec.Body.String(), "upstream said no") {
			t.Errorf("upstream error body was not forwarded: %q", rec.Body.String())
		}
	})
}

func TestStreamIsForwardedAndFramesCounted(t *testing.T) {
	const frames = 5
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for i := 0; i < frames; i++ {
			fmt.Fprintf(w, "data: {\"delta\":%d}\n\n", i)
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	engine := policy.New([]policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 1000}})
	sink := &capture{}
	p := New(
		Upstream{BaseURL: upstream.URL},
		resolverFor("alice@example.com"), engine, sink, metrics.New(), Options{},
	)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m","stream":true}`))
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	ev := sink.last(t)
	if ev.Tokens != frames {
		t.Errorf("counted %d frames, want %d (the [DONE] sentinel must not be counted)", ev.Tokens, frames)
	}
	if got := engine.Remaining("alice@example.com"); got != 1000-frames {
		t.Errorf("remaining budget = %d, want %d; usage must be recorded after the stream", got, 1000-frames)
	}
	if !strings.Contains(rec.Body.String(), `{"delta":4}`) {
		t.Errorf("stream body was not forwarded verbatim: %q", rec.Body.String())
	}
}

// TestClientHangupCancelsUpstream is the regression test for the bug this
// gateway exists to avoid: without the inbound context threaded into the
// upstream call, hanging up stops nothing and the tokens keep being billed.
func TestClientHangupCancelsUpstream(t *testing.T) {
	upstreamCancelled := make(chan struct{}, 1)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				upstreamCancelled <- struct{}{}
				return
			default:
			}
			fmt.Fprintf(w, "data: {\"delta\":%d}\n\n", i)
			flusher.Flush()
			time.Sleep(5 * time.Millisecond)
		}
	}))
	defer upstream.Close()

	engine := policy.New([]policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 100000}})
	sink := &capture{}
	gateway := httptest.NewServer(New(
		Upstream{BaseURL: upstream.URL},
		resolverFor("alice@example.com"), engine, sink, metrics.New(), Options{},
	))
	defer gateway.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		gateway.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","stream":true}`))
	if err != nil {
		t.Fatalf("building request: %v", err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("calling gateway: %v", err)
	}

	// Read enough to know the stream is genuinely flowing, then hang up the
	// way a real client does: stop reading and go away.
	buf := make([]byte, 32)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("reading first chunk: %v", err)
	}
	cancel()
	_ = resp.Body.Close()

	select {
	case <-upstreamCancelled:
		// The upstream saw the cancellation. This is the whole point.
	case <-time.After(3 * time.Second):
		t.Fatal("upstream request was not cancelled after the client hung up: " +
			"the inbound context is not reaching the upstream call, and tokens are still being generated for nobody")
	}
}

// TestUsageIsRecordedOnAbort covers the accounting half of the same bug: the
// tokens produced before the client left were still generated and still billed.
func TestUsageIsRecordedOnAbort(t *testing.T) {
	proceed := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "data: {\"delta\":%d}\n\n", i)
			flusher.Flush()
		}
		<-proceed
		<-r.Context().Done()
	}))
	defer func() { close(proceed); upstream.Close() }()

	engine := policy.New([]policy.Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 1000}})
	sink := &capture{}
	gateway := httptest.NewServer(New(
		Upstream{BaseURL: upstream.URL},
		resolverFor("alice@example.com"), engine, sink, metrics.New(), Options{},
	))
	defer gateway.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		gateway.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","stream":true}`))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("calling gateway: %v", err)
	}
	buf := make([]byte, 32)
	if _, err := resp.Body.Read(buf); err != nil {
		t.Fatalf("reading first chunk: %v", err)
	}
	cancel()
	_ = resp.Body.Close()

	deadline := time.After(3 * time.Second)
	for {
		if used := 1000 - engine.Remaining("alice@example.com"); used > 0 {
			return // usage was charged despite the abort
		}
		select {
		case <-deadline:
			t.Fatal("no usage was recorded for an aborted stream: tokens generated before the client left are still billable")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
