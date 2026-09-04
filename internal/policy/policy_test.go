package policy

import (
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	rules := []Rule{
		{Login: "alice@example.com", AllowedModels: []string{"gpt-4o", "gpt-4o-mini"}, TokensPerHour: 100},
		{Login: "Bot@example.com", AllowedModels: []string{"*"}},
	}

	tests := []struct {
		name      string
		login     string
		model     string
		preRecord int
		want      Outcome
	}{
		{"allowed model within budget", "alice@example.com", "gpt-4o", 0, Allow},
		{"login match is case-insensitive", "ALICE@example.com", "gpt-4o", 0, Allow},
		{"model match is case-insensitive", "alice@example.com", "GPT-4o", 0, Allow},
		{"model outside the allow list", "alice@example.com", "o1-preview", 0, DenyModel},
		{"identity with no rule fails closed", "mallory@example.com", "gpt-4o", 0, DenyUnknownIdentity},
		{"empty identity fails closed", "", "gpt-4o", 0, DenyUnknownIdentity},
		{"budget exactly exhausted", "alice@example.com", "gpt-4o", 100, DenyQuota},
		{"budget overshot by a long stream", "alice@example.com", "gpt-4o", 250, DenyQuota},
		{"budget partially spent", "alice@example.com", "gpt-4o", 99, Allow},
		{"wildcard allows any model", "bot@example.com", "anything-at-all", 0, Allow},
		{"uncapped identity is never quota-denied", "bot@example.com", "anything", 1_000_000, Allow},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			e := New(rules)
			if tc.preRecord > 0 {
				e.Record(tc.login, tc.preRecord)
			}
			got := e.Check(tc.login, tc.model)
			if got.Outcome != tc.want {
				t.Errorf("outcome = %v, want %v (reason: %q)", got.Outcome, tc.want, got.Reason)
			}
			if got.Outcome != Allow && got.Reason == "" {
				t.Error("a refusal must carry a reason the caller can act on")
			}
		})
	}
}

func TestBudgetRollsOverWithTheWindow(t *testing.T) {
	e := New([]Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 100}})

	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	e.SetClock(func() time.Time { return now })

	e.Record("alice@example.com", 100)
	if d := e.Check("alice@example.com", "m"); d.Outcome != DenyQuota {
		t.Fatalf("outcome = %v, want DenyQuota once the budget is spent", d.Outcome)
	}

	// Still inside the window.
	now = now.Add(59 * time.Minute)
	if d := e.Check("alice@example.com", "m"); d.Outcome != DenyQuota {
		t.Errorf("outcome = %v, want DenyQuota 59 minutes into a one-hour window", d.Outcome)
	}

	// Window elapsed.
	now = now.Add(2 * time.Minute)
	if d := e.Check("alice@example.com", "m"); d.Outcome != Allow {
		t.Errorf("outcome = %v, want Allow after the window rolled over", d.Outcome)
	}
	if got := e.Remaining("alice@example.com"); got != 100 {
		t.Errorf("remaining = %d, want the full budget back after rollover", got)
	}
}

func TestRecordIgnoresUnknownAndNonPositive(t *testing.T) {
	e := New([]Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 100}})

	e.Record("mallory@example.com", 50) // no rule: must not create a bucket
	e.Record("alice@example.com", 0)
	e.Record("alice@example.com", -10) // a miscount must never refund budget

	if got := e.Remaining("alice@example.com"); got != 100 {
		t.Errorf("remaining = %d, want 100", got)
	}
	if got := e.Remaining("mallory@example.com"); got != 0 {
		t.Errorf("remaining for an unknown identity = %d, want 0", got)
	}
}

func TestRemainingIsNegativeOneWhenUncapped(t *testing.T) {
	e := New([]Rule{{Login: "bot@example.com", AllowedModels: []string{"*"}}})
	if got := e.Remaining("bot@example.com"); got != -1 {
		t.Errorf("remaining = %d, want -1 to mean uncapped", got)
	}
}

func TestConcurrentUse(t *testing.T) {
	e := New([]Rule{{Login: "alice@example.com", AllowedModels: []string{"*"}, TokensPerHour: 1_000_000}})

	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 500; j++ {
				e.Check("alice@example.com", "m")
				e.Record("alice@example.com", 1)
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}

	if got := e.Remaining("alice@example.com"); got != 1_000_000-4_000 {
		t.Errorf("remaining = %d, want %d; recorded usage was lost under concurrency", got, 1_000_000-4_000)
	}
}
