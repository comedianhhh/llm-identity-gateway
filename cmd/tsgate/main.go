// Command tsgate runs an identity-aware LLM gateway on a tailnet.
//
// This file is the only place in the repository that imports tsnet. Everything
// below internal/ talks to an identity.Resolver interface instead, which keeps
// the tailnet coupling in one reviewable file and lets the whole request path
// be tested with nothing but net/http/httptest.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tailscale.com/tsnet"

	"github.com/comedianhhh/llm-identity-gateway/internal/audit"
	"github.com/comedianhhh/llm-identity-gateway/internal/identity"
	"github.com/comedianhhh/llm-identity-gateway/internal/metrics"
	"github.com/comedianhhh/llm-identity-gateway/internal/policy"
	"github.com/comedianhhh/llm-identity-gateway/internal/proxy"
)

// config is the on-disk configuration. The upstream API key is deliberately
// absent: it comes from the environment so it never lands in a file that some
// future person will paste into a ticket.
type config struct {
	Hostname              string        `json:"hostname"`
	Listen                string        `json:"listen"`
	StateDir              string        `json:"state_dir"`
	UpstreamBaseURL       string        `json:"upstream_base_url"`
	ResponseHeaderTimeout string        `json:"response_header_timeout"`
	AuditLog              string        `json:"audit_log"`
	Rules                 []policy.Rule `json:"rules"`
}

const apiKeyEnv = "TSGATE_UPSTREAM_API_KEY"

func main() {
	if err := run(); err != nil {
		log.Fatalf("tsgate: %v", err)
	}
}

func run() error {
	configPath := flag.String("config", "config.json", "path to the configuration file")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	apiKey := os.Getenv(apiKeyEnv)
	if apiKey == "" {
		return fmt.Errorf("%s is not set; the gateway holds the upstream credential so callers do not have to", apiKeyEnv)
	}

	headerTimeout := 30 * time.Second
	if cfg.ResponseHeaderTimeout != "" {
		headerTimeout, err = time.ParseDuration(cfg.ResponseHeaderTimeout)
		if err != nil {
			return fmt.Errorf("response_header_timeout: %w", err)
		}
	}

	auditSink, closeAudit, err := openAudit(cfg.AuditLog)
	if err != nil {
		return err
	}
	defer closeAudit()

	ts := &tsnet.Server{
		Hostname: cfg.Hostname,
		Dir:      cfg.StateDir,
		Logf:     func(string, ...any) {}, // tsnet is chatty; the audit log is the record that matters
	}
	defer ts.Close()

	ln, err := ts.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listening on the tailnet: %w", err)
	}
	defer ln.Close()

	registry := metrics.New()
	engine := policy.New(cfg.Rules)
	gateway := proxy.New(
		proxy.Upstream{BaseURL: cfg.UpstreamBaseURL, APIKey: apiKey},
		tsnetResolver(ts),
		engine,
		auditSink,
		registry,
		proxy.Options{ResponseHeaderTimeout: headerTimeout},
	)

	mux := http.NewServeMux()
	mux.Handle("/healthz", registry.Handler())
	mux.Handle("/metrics", registry.Handler())
	mux.Handle("/", gateway)

	srv := &http.Server{
		Handler: mux,
		// No WriteTimeout. It would cap the length of a generation, and a slow
		// answer is not a broken one. Cancellation is the client's to decide;
		// slow-to-start upstreams are handled by ResponseHeaderTimeout.
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("tsgate: serving on tailnet host %q at %s -> %s", cfg.Hostname, cfg.Listen, cfg.UpstreamBaseURL)
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		log.Print("tsgate: shutting down; in-flight streams have 30s to finish")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func loadConfig(path string) (config, error) {
	var cfg config
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("reading config: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields() // a typo in a policy file should fail loudly, not silently allow everything
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parsing config: %w", err)
	}

	if cfg.Hostname == "" {
		cfg.Hostname = "tsgate"
	}
	if cfg.Listen == "" {
		cfg.Listen = ":80"
	}
	if cfg.UpstreamBaseURL == "" {
		return cfg, errors.New("upstream_base_url is required")
	}
	if len(cfg.Rules) == 0 {
		return cfg, errors.New("no rules configured; a gateway that allows nobody is safer than one that allows everybody, but you probably meant to add some")
	}
	return cfg, nil
}

func openAudit(path string) (audit.Sink, func(), error) {
	if path == "" {
		return audit.NewJSONLines(os.Stdout), func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("opening audit log: %w", err)
	}
	return audit.NewJSONLines(f), func() { _ = f.Close() }, nil
}

// tsnetResolver answers "who is on the other end of this connection" using the
// tailnet itself.
//
// The important property is what it does not read. There is no header, no
// bearer token, and no request field involved: the answer comes from WhoIs on
// the connection's remote address. A caller cannot claim to be someone else
// without actually being them on the tailnet.
func tsnetResolver(ts *tsnet.Server) identity.Resolver {
	return identity.ResolverFunc(func(ctx context.Context, remoteAddr string) (identity.Identity, error) {
		lc, err := ts.LocalClient()
		if err != nil {
			return identity.Identity{}, fmt.Errorf("%w: local client unavailable: %v", identity.ErrUnidentified, err)
		}
		who, err := lc.WhoIs(ctx, remoteAddr)
		if err != nil {
			return identity.Identity{}, fmt.Errorf("%w: whois %s: %v", identity.ErrUnidentified, remoteAddr, err)
		}

		var id identity.Identity
		if who.UserProfile != nil {
			id.Login = who.UserProfile.LoginName
		}
		if who.Node != nil {
			id.Node = strings.TrimSuffix(who.Node.Name, ".")
			id.Tags = who.Node.Tags
		}
		if id.Login == "" {
			// Tagged nodes have no human owner. They are legitimate callers,
			// but they must be given policy under their tag rather than
			// silently inheriting someone's account.
			if len(id.Tags) > 0 {
				id.Login = id.Tags[0]
			} else {
				return identity.Identity{}, identity.ErrUnidentified
			}
		}
		return id, nil
	})
}
