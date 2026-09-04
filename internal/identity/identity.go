// Package identity resolves the caller behind a network connection.
//
// This package exists to enforce one rule: identity comes from the connection,
// never from the request. A header, a bearer token pasted into a body, a query
// parameter — those are data the caller controls, and a gateway that trusts
// them is an open relay with extra steps.
//
// The Resolver interface is the seam. tsnet supplies the real implementation
// (see cmd/tsgate), tests supply a fake, and nothing else in the codebase has
// to know which one it is talking to.
package identity

import (
	"context"
	"errors"
	"net"
)

// Identity is a caller resolved from the network connection.
type Identity struct {
	// Login is the canonical account, e.g. "alice@example.com". It is the key
	// every policy and quota decision is made against.
	Login string `json:"login"`
	// Node is the device the call came from, if the resolver knows it.
	Node string `json:"node,omitempty"`
	// Tags are ACL tags on the calling node, for tagged (non-human) devices.
	Tags []string `json:"tags,omitempty"`
}

// ErrUnidentified means the caller could not be resolved. Callers of Resolve
// should treat it as a hard failure, never as an anonymous caller.
var ErrUnidentified = errors.New("identity: caller could not be resolved")

// Resolver maps a remote address to the identity behind it.
//
// Implementations must derive identity from the connection. An implementation
// that reads request headers is a bug, not a variation.
type Resolver interface {
	Resolve(ctx context.Context, remoteAddr string) (Identity, error)
}

// ResolverFunc adapts an ordinary function to Resolver.
type ResolverFunc func(ctx context.Context, remoteAddr string) (Identity, error)

// Resolve implements Resolver.
func (f ResolverFunc) Resolve(ctx context.Context, remoteAddr string) (Identity, error) {
	return f(ctx, remoteAddr)
}

// Host strips the port from a "host:port" remote address. Address forms that
// do not carry a port are returned unchanged.
func Host(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
