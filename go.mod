module github.com/comedianhhh/llm-identity-gateway

go 1.22

// tailscale.com is required only by cmd/tsgate. Run `go mod tidy` to resolve
// it; everything under internal/ builds and tests against the standard library
// alone, which is deliberate — see the "Layout" section of the README.
