package engine

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// failingClient is a planner backend that cannot answer — the error ending.
type failingClient struct{}

func (failingClient) Name() string { return "failing" }
func (failingClient) Generate(context.Context, string, string) (string, error) {
	return "", errors.New("model backend unreachable")
}

// advancingClock returns base on its first call (envelope construction) and
// base+jump on every call after, so a wall-clock budget can be proven exhausted
// without a test sleeping through it.
func advancingClock(jump time.Duration) func() time.Time {
	base := time.Now().UTC()
	first := true
	return func() time.Time {
		if first {
			first = false
			return base
		}
		return base.Add(jump)
	}
}

const inScopePlan = `{"actions":[{"tool":"scanner","category":"scan","target":"h","risk":"medium","params":{},"rationale":"x"}]}`

// TestTerminalReasonScenarios is item B7's done-when: every budget class and
// every blocking condition must produce a CLEAN typed ending — never a hang,
// never an untyped stop. Each scenario drives the real engine, and the table
// below is checked for TOTALITY against run.AllTerminalReasons(), so adding a
// seventh ending to the taxonomy fails here until a scenario exercises it.
func TestTerminalReasonScenarios(t *testing.T) {
	cases := []struct {
		name      string
		want      run.TerminalReason
		wantClass run.BudgetClass
		wantErr   bool
		build     func(t *testing.T) (*Engine, context.Context)
	}{
		{
			name:      "cycle budget",
			want:      run.ReasonBudget,
			wantClass: run.ClassCycles,
			build: func(t *testing.T) (*Engine, context.Context) {
				e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 2, NoProgressCycleLimit: 99})
				return e, context.Background()
			},
		},
		{
			name:      "token budget",
			want:      run.ReasonBudget,
			wantClass: run.ClassTokens,
			build: func(t *testing.T) (*Engine, context.Context) {
				e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 10, MaxTokens: 1, NoProgressCycleLimit: 99})
				return e, context.Background()
			},
		},
		{
			name:      "action budget",
			want:      run.ReasonBudget,
			wantClass: run.ClassActions,
			build: func(t *testing.T) (*Engine, context.Context) {
				e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 10, NoProgressCycleLimit: 99,
					Envelope: run.NewEnvelope(run.Budget{MaxActions: 1})})
				return e, context.Background()
			},
		},
		{
			name:      "model-call budget",
			want:      run.ReasonBudget,
			wantClass: run.ClassModelCalls,
			build: func(t *testing.T) (*Engine, context.Context) {
				e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 10, NoProgressCycleLimit: 99,
					Envelope: run.NewEnvelope(run.Budget{MaxModelCalls: 1})})
				return e, context.Background()
			},
		},
		{
			name:      "wall-clock budget",
			want:      run.ReasonBudget,
			wantClass: run.ClassWallClock,
			build: func(t *testing.T) (*Engine, context.Context) {
				env := run.NewEnvelopeWithClock(run.Budget{MaxWallClock: time.Second}, advancingClock(time.Hour))
				e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 10, NoProgressCycleLimit: 99, Envelope: env})
				return e, context.Background()
			},
		},
		{
			name: "operator stopped the run",
			want: run.ReasonBlockedOnOperator,
			// Run returns the context error: the caller must still see the
			// cancellation, and the typed ending is what makes a partial report
			// possible anyway.
			wantErr: true,
			build: func(t *testing.T) (*Engine, context.Context) {
				e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 5})
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return e, ctx
			},
		},
		{
			name: "guard wall",
			want: run.ReasonGuardWall,
			build: func(t *testing.T) (*Engine, context.Context) {
				// Every proposed action targets a host outside the authorized
				// scope, so the guard refuses them all.
				plan := `{"actions":[{"tool":"scanner","category":"scan","target":"not-in-scope.example.com","risk":"medium","params":{},"rationale":"x"}]}`
				e, _ := termEngine(t, &llm.Mock{Responses: []string{plan}}, Options{MaxCycles: 5, NoProgressCycleLimit: 99})
				return e, context.Background()
			},
		},
		{
			name: "blocked on an approval decision",
			want: run.ReasonBlockedOnApproval,
			build: func(t *testing.T) (*Engine, context.Context) {
				return approvalBlockedEngine(t), context.Background()
			},
		},
		{
			name:    "unrecoverable error",
			want:    run.ReasonError,
			wantErr: true,
			build: func(t *testing.T) (*Engine, context.Context) {
				e, _ := termEngine(t, failingClient{}, Options{MaxCycles: 3})
				return e, context.Background()
			},
		},
		{
			name: "nothing further to pursue",
			want: run.ReasonGoalsMet,
			build: func(t *testing.T) (*Engine, context.Context) {
				// An empty plan: the run has run out of things to propose.
				e, _ := termEngine(t, &llm.Mock{Responses: []string{`{"actions":[]}`}}, Options{MaxCycles: 5})
				return e, context.Background()
			},
		},
	}

	covered := map[run.TerminalReason]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, ctx := tc.build(t)
			// Every scenario must RETURN, not hang. A generous bound still fails
			// fast if a budget class ever stops ending the loop.
			done := make(chan error, 1)
			go func() { done <- e.Run(ctx) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the run hung instead of ending with a terminal reason")
			}
			if tc.wantErr && err == nil {
				t.Fatal("this scenario must still surface its error to the caller")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := e.Terminal()
			if err := got.Validate(); err != nil {
				t.Fatalf("the recorded ending is not representable: %v (%+v)", err, got)
			}
			if got.Reason != tc.want {
				t.Fatalf("terminal reason = %q, want %q (detail %q)", got.Reason, tc.want, got.Detail)
			}
			if got.BudgetClass != tc.wantClass {
				t.Fatalf("budget class = %q, want %q", got.BudgetClass, tc.wantClass)
			}
			if got.Detail == "" {
				t.Fatal("an ending must explain itself")
			}
			// The partial report B8 writes needs a usable ledger on every path.
			if u := e.Usage(); u.StartedAt.IsZero() || u.Elapsed < 0 {
				t.Fatalf("the usage ledger must be readable after any ending: %+v", u)
			}
			covered[got.Reason] = true
			t.Logf("%s → %s", tc.name, got)
		})
	}

	// TOTALITY, derived from the taxonomy itself rather than a hardcoded count:
	// every reason the taxonomy admits is exercised by a scenario above.
	for _, r := range run.AllTerminalReasons() {
		if !covered[r] {
			t.Fatalf("terminal reason %q has no scenario — %d of %d reasons covered",
				r, len(covered), len(run.AllTerminalReasons()))
		}
	}
	t.Logf("all %d terminal reasons exercised by %d scenarios", len(run.AllTerminalReasons()), len(cases))
}

// approvalBlockedEngine builds a run whose only available action forces an
// approval gate with nobody wired to decide it — work paused, not refused.
func approvalBlockedEngine(t *testing.T) *Engine {
	t.Helper()
	eng := termEngagement()
	reg := tool.NewRegistry()
	ran := false
	reg.MustRegister(gaterTool{ran: &ran})
	g := guard.New(eng, map[string]guard.ToolMeta{"gater": {Category: action.CategoryRecon, MaxRisk: action.RiskLow}}, nil)
	plan := `{"actions":[{"tool":"gater","category":"recon","target":"h","risk":"low","params":{"command":"x"},"rationale":"y"}]}`
	return New(eng, g, planner.New(&llm.Mock{Responses: []string{plan}}), reg, state.New(),
		audit.NewLog(io.Discard), io.Discard, Options{MaxCycles: 5, NoProgressCycleLimit: 99})
}

// TestUsageLedgerAccountsEveryClass proves the ledger is real: a short run
// records cycles, actions, model calls and requests, not just the two classes
// the old per-engine budget knew about.
func TestUsageLedgerAccountsEveryClass(t *testing.T) {
	e, _ := termEngine(t, &countingClient{}, Options{MaxCycles: 2, MaxTokens: 100000, NoProgressCycleLimit: 99})
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	u := e.Usage()
	if u.Cycles != 2 {
		t.Fatalf("cycles=%d, want 2", u.Cycles)
	}
	if u.ModelCalls != 2 {
		t.Fatalf("model calls=%d, want 2", u.ModelCalls)
	}
	if u.Actions < 1 {
		t.Fatalf("actions=%d, want at least 1", u.Actions)
	}
	if u.Tokens <= 0 {
		t.Fatalf("tokens=%d, want a positive estimate", u.Tokens)
	}
	if u.Requests != int(e.throttle.granted()) {
		t.Fatalf("requests=%d must come from the rate authority (%d)", u.Requests, e.throttle.granted())
	}
	if u.Elapsed <= 0 {
		t.Fatal("elapsed must be positive after a run")
	}
	// The footer renders without a panic and names every class.
	footer := run.RenderLedger(u, e.Envelope().Budget())
	for _, c := range run.AllBudgetClasses() {
		if !contains(footer, string(c)) {
			t.Fatalf("the ledger footer omits class %q:\n%s", c, footer)
		}
	}
	t.Logf("ledger footer:\n%s", footer)
}

func contains(hay, needle string) bool {
	return len(hay) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(hay); i++ {
			if hay[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
