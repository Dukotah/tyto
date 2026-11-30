package engine

import (
	"context"
	"testing"

	"github.com/dukotah/tyto/internal/run"
)

func TestEstimateTokens(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"a", 1},
		{"abcd", 1},     // 4 chars / 4
		{"abcde", 2},    // ceil(5/4)
		{"abcdefgh", 2}, // 8 / 4
	}
	for _, tc := range tests {
		if got := estimateTokens(tc.in); got != tc.want {
			t.Errorf("estimateTokens(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestTokenCeilingIsAccountedInTheEnvelope replaces the old per-engine budget
// struct test: the token ceiling now lives in the ONE accounted envelope
// (internal/run), alongside the five other budget classes.
func TestTokenCeilingIsAccountedInTheEnvelope(t *testing.T) {
	// Unlimited by default: any usage is fine when no ceiling is set.
	env := run.NewEnvelope(run.Budget{})
	env.SpendTokens(1_000_000)
	if class, spent := env.Exhausted(); spent {
		t.Fatalf("a zero token ceiling must mean unlimited, got %q exhausted", class)
	}
	// With a ceiling, exhaustion triggers at or above it.
	env = run.NewEnvelope(run.Budget{MaxTokens: 10})
	if _, spent := env.Exhausted(); spent {
		t.Fatal("fresh envelope should not be exhausted")
	}
	env.SpendTokens(estimateTokens("0123456789012345678901234567890123456789")) // 40 chars -> 10 tokens
	class, spent := env.Exhausted()
	if !spent || class != run.ClassTokens {
		t.Fatalf("budget should be exhausted on tokens at the ceiling, got %q/%v (usage=%+v)", class, spent, env.Usage())
	}
	if term := env.Terminal(class); term.Reason != run.ReasonBudget || term.BudgetClass != run.ClassTokens {
		t.Fatalf("an exhausted token budget must be a typed budget ending, got %+v", term)
	}
}

func TestEstimatorIsSwappable(t *testing.T) {
	// A custom estimator that charges a flat 100 tokens per fragment blows a small
	// ceiling in one cycle, proving Options.EstimateTokens is honored.
	client := &countingClient{}
	var events []Event
	e, _ := termEngine(t, client, Options{
		MaxCycles:      5,
		MaxTokens:      50,
		EstimateTokens: func(string) int { return 100 },
		OnEvent:        func(ev Event) { events = append(events, ev) },
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Cycle 1 runs (prompt+response each cost 100 under the custom estimator), so by
	// cycle 2 the budget is spent and the run stops.
	if client.calls != 1 {
		t.Fatalf("custom estimator should halt after 1 planning turn, got %d", client.calls)
	}
	if !hasTerminalReason(events, reasonTokenBudget) {
		t.Fatalf("want a budget event with reason %q; events=%v", reasonTokenBudget, events)
	}
}

func TestTokenBudgetTerminates(t *testing.T) {
	client := &countingClient{}
	var events []Event
	// A tiny ceiling (1) is blown by the first cycle's real prompt, so the run stops
	// cleanly at the top of cycle 2 with the token-budget terminal reason.
	e, _ := termEngine(t, client, Options{
		MaxCycles: 10,
		MaxTokens: 1,
		OnEvent:   func(ev Event) { events = append(events, ev) },
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.calls != 1 {
		t.Fatalf("token budget should halt after 1 planning turn, got %d", client.calls)
	}
	if !hasTerminalReason(events, reasonTokenBudget) {
		t.Fatalf("want terminal reason %q on a done/budget event; events=%v", reasonTokenBudget, events)
	}
}

func TestCycleBudgetTerminates(t *testing.T) {
	client := &countingClient{}
	var events []Event
	// No-progress limit set above MaxCycles so it can't fire first; the loop then
	// runs to its cycle ceiling and halts with the cycle-budget terminal reason.
	e, _ := termEngine(t, client, Options{
		MaxCycles:            3,
		NoProgressCycleLimit: 99,
		OnEvent:              func(ev Event) { events = append(events, ev) },
	})
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.calls != 3 {
		t.Fatalf("want exactly MaxCycles=3 planning turns, got %d", client.calls)
	}
	if !hasTerminalReason(events, reasonCycleBudget) {
		t.Fatalf("want terminal reason %q; events=%v", reasonCycleBudget, events)
	}
}

// hasTerminalReason reports whether any emitted event carries the given terminal
// reason (budget events, and the final done event, both set Event.Reason).
func hasTerminalReason(events []Event, reason string) bool {
	for _, ev := range events {
		if ev.Reason == reason {
			return true
		}
	}
	return false
}
