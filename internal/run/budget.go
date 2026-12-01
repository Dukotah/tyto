package run

import (
	"fmt"
	"time"
)

// BudgetClass names one accounted resource in a run's envelope. The set is
// closed and ordered; AllBudgetClasses is the source of truth for anything that
// needs every class.
type BudgetClass string

const (
	// ClassCycles is plan/act iterations.
	ClassCycles BudgetClass = "cycles"
	// ClassActions is actions admitted for execution (not actions proposed).
	ClassActions BudgetClass = "actions"
	// ClassRequests is requests released by the rate authority (internal/pace).
	ClassRequests BudgetClass = "requests"
	// ClassModelCalls is planner turns that actually reached a model.
	ClassModelCalls BudgetClass = "model_calls"
	// ClassTokens is approximate planner token spend (prompt + response).
	ClassTokens BudgetClass = "tokens"
	// ClassWallClock is elapsed real time since the run started.
	ClassWallClock BudgetClass = "wall_clock"
)

// AllBudgetClasses returns every accounted class, in ledger order. Derive from
// this rather than restating the list.
func AllBudgetClasses() []BudgetClass {
	return []BudgetClass{ClassCycles, ClassActions, ClassRequests, ClassModelCalls, ClassTokens, ClassWallClock}
}

// Budget is one run's ceilings. A zero or negative ceiling means UNLIMITED for
// that class, so the zero Budget changes nothing about how a run behaves — which
// is what makes it safe to give every existing run one.
type Budget struct {
	MaxCycles     int           `json:"max_cycles,omitempty"`
	MaxActions    int           `json:"max_actions,omitempty"`
	MaxRequests   int           `json:"max_requests,omitempty"`
	MaxModelCalls int           `json:"max_model_calls,omitempty"`
	MaxTokens     int           `json:"max_tokens,omitempty"`
	MaxWallClock  time.Duration `json:"max_wall_clock,omitempty"`
}

// Limit returns the ceiling for one class as an integer (wall-clock in
// milliseconds) and whether that class is bounded at all.
func (b Budget) Limit(c BudgetClass) (int64, bool) {
	var v int64
	switch c {
	case ClassCycles:
		v = int64(b.MaxCycles)
	case ClassActions:
		v = int64(b.MaxActions)
	case ClassRequests:
		v = int64(b.MaxRequests)
	case ClassModelCalls:
		v = int64(b.MaxModelCalls)
	case ClassTokens:
		v = int64(b.MaxTokens)
	case ClassWallClock:
		v = b.MaxWallClock.Milliseconds()
	}
	return v, v > 0
}

// Bounded reports whether any class is bounded. An unbounded budget never ends a
// run; something else (the planner, no-progress, the operator) does.
func (b Budget) Bounded() bool {
	for _, c := range AllBudgetClasses() {
		if _, ok := b.Limit(c); ok {
			return true
		}
	}
	return false
}

// Validate rejects a negative ceiling, which would otherwise read as
// "unlimited" and quietly discard an operator's intent to bound the run.
func (b Budget) Validate() error {
	for _, c := range AllBudgetClasses() {
		if v, _ := b.Limit(c); v < 0 {
			return fmt.Errorf("budget %s must not be negative (use 0 for unlimited), got %d", c, v)
		}
	}
	return nil
}

// Ledger is a run's accounted usage — the queryable half of item B7. One number
// per budget class, plus the clock, so a report footer and an operator asking
// "what did that cost?" read the same figures. Written by Envelope (envelope.go)
// and persisted on the Session, so the usage of an interrupted run survives it.
type Ledger struct {
	Cycles     int           `json:"cycles"`
	Actions    int           `json:"actions"`
	Requests   int           `json:"requests"`
	ModelCalls int           `json:"model_calls"`
	Tokens     int           `json:"tokens"`
	StartedAt  time.Time     `json:"started_at,omitempty"`
	EndedAt    time.Time     `json:"ended_at,omitempty"`
	Elapsed    time.Duration `json:"elapsed,omitempty"`
	// Denials counts guard refusals. It is NOT a budget class — nothing is
	// capped by it and no new gating hangs off it. It is here because a run that
	// ends at the guard wall needs to be able to say so with a number.
	Denials int `json:"denials,omitempty"`
}

// Used returns the ledger's figure for one class (wall-clock in milliseconds),
// so an accounting loop over AllBudgetClasses needs no switch of its own.
func (l Ledger) Used(c BudgetClass) int64 {
	switch c {
	case ClassCycles:
		return int64(l.Cycles)
	case ClassActions:
		return int64(l.Actions)
	case ClassRequests:
		return int64(l.Requests)
	case ClassModelCalls:
		return int64(l.ModelCalls)
	case ClassTokens:
		return int64(l.Tokens)
	case ClassWallClock:
		return l.Elapsed.Milliseconds()
	}
	return 0
}
