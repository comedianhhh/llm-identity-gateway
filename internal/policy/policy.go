// Package policy decides whether a resolved identity may call a given model,
// and tracks how much of its token budget it has spent.
//
// Two design notes worth stating, because they are the parts that bite:
//
//   - Check and Record are separate calls. You cannot know the true cost of a
//     request before it runs, and a request that the client abandons partway
//     still generated — and still billed — whatever the model produced before
//     it stopped. So the gateway checks the budget up front and records actual
//     usage afterwards, including on abort.
//
//   - An identity with no rule is denied, not defaulted. A gateway whose
//     unknown-caller path is "allow" fails open, which is the one direction a
//     policy engine must never fail.
package policy

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Rule is the policy for one identity.
type Rule struct {
	// Login is matched case-insensitively against Identity.Login.
	Login string `json:"login"`
	// AllowedModels lists model names this identity may call. The single
	// entry "*" allows any model.
	AllowedModels []string `json:"allowed_models"`
	// TokensPerHour is the rolling budget. Zero means unlimited.
	TokensPerHour int `json:"tokens_per_hour"`
}

// Outcome is the reason a request was allowed or refused.
type Outcome int

// Outcome values.
const (
	Allow Outcome = iota
	DenyUnknownIdentity
	DenyModel
	DenyQuota
)

// String implements fmt.Stringer and doubles as the audit-log outcome field.
func (o Outcome) String() string {
	switch o {
	case Allow:
		return "allow"
	case DenyUnknownIdentity:
		return "deny_unknown_identity"
	case DenyModel:
		return "deny_model"
	case DenyQuota:
		return "deny_quota"
	default:
		return "unknown"
	}
}

// Decision is the result of a Check.
type Decision struct {
	Outcome Outcome
	// Reason is safe to return to the caller. It never contains policy
	// belonging to another identity.
	Reason string
	// Remaining is the token budget left in the current window. It is -1 when
	// the identity has no budget cap.
	Remaining int
}

// Allowed reports whether the request may proceed.
func (d Decision) Allowed() bool { return d.Outcome == Allow }

// Engine evaluates rules and tracks usage. It is safe for concurrent use.
type Engine struct {
	mu     sync.Mutex
	rules  map[string]Rule
	usage  map[string]*bucket
	now    func() time.Time
	window time.Duration
}

type bucket struct {
	tokens  int
	resetAt time.Time
}

// New builds an Engine from a rule set. Later rules for the same login win.
func New(rules []Rule) *Engine {
	e := &Engine{
		rules:  make(map[string]Rule, len(rules)),
		usage:  make(map[string]*bucket),
		now:    time.Now,
		window: time.Hour,
	}
	for _, r := range rules {
		e.rules[key(r.Login)] = r
	}
	return e
}

// SetClock replaces the time source. Tests use it to advance windows without
// sleeping; production never calls it.
func (e *Engine) SetClock(now func() time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = now
}

// Check evaluates whether login may call model right now. It does not consume
// budget — see Record.
func (e *Engine) Check(login, model string) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()

	rule, ok := e.rules[key(login)]
	if !ok {
		return Decision{
			Outcome:   DenyUnknownIdentity,
			Reason:    "no policy is configured for this identity",
			Remaining: 0,
		}
	}

	if !modelAllowed(rule.AllowedModels, model) {
		return Decision{
			Outcome:   DenyModel,
			Reason:    fmt.Sprintf("model %q is not permitted for this identity", model),
			Remaining: e.remainingLocked(rule),
		}
	}

	remaining := e.remainingLocked(rule)
	if rule.TokensPerHour > 0 && remaining <= 0 {
		return Decision{
			Outcome:   DenyQuota,
			Reason:    "hourly token budget exhausted",
			Remaining: 0,
		}
	}

	return Decision{Outcome: Allow, Reason: "", Remaining: remaining}
}

// Record adds tokens actually generated for login to the current window.
//
// This is called after the response finishes, and deliberately also when the
// client hung up mid-stream: those tokens existed and were paid for whether or
// not anyone read them.
func (e *Engine) Record(login string, tokens int) {
	if tokens <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	k := key(login)
	if _, ok := e.rules[k]; !ok {
		return
	}
	b := e.bucketLocked(k)
	b.tokens += tokens
}

// Remaining reports the token budget left for login, or -1 if uncapped and 0
// if the identity is unknown.
func (e *Engine) Remaining(login string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	rule, ok := e.rules[key(login)]
	if !ok {
		return 0
	}
	return e.remainingLocked(rule)
}

func (e *Engine) remainingLocked(rule Rule) int {
	if rule.TokensPerHour <= 0 {
		return -1
	}
	b := e.bucketLocked(key(rule.Login))
	remaining := rule.TokensPerHour - b.tokens
	if remaining < 0 {
		return 0
	}
	return remaining
}

// bucketLocked returns the live bucket for k, rolling it over if the window
// has elapsed. The caller must hold e.mu.
func (e *Engine) bucketLocked(k string) *bucket {
	now := e.now()
	b, ok := e.usage[k]
	if !ok {
		b = &bucket{resetAt: now.Add(e.window)}
		e.usage[k] = b
		return b
	}
	if !now.Before(b.resetAt) {
		b.tokens = 0
		b.resetAt = now.Add(e.window)
	}
	return b
}

func modelAllowed(allowed []string, model string) bool {
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, model) {
			return true
		}
	}
	return false
}

func key(login string) string { return strings.ToLower(strings.TrimSpace(login)) }
