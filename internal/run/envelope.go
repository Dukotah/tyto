package run

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Envelope is one run's accounted budget (item B7): every ceiling in one place,
// every spend written to one ledger, and a single question — Exhausted — that
// the loop asks instead of each budget class having its own private check in its
// own corner of the engine.
//
// Before this, the engine had a cycle cap in a for-loop bound and a token
// estimate in a struct field; wall-clock lived in a context deadline set by the
// CLI; request rate lived in the throttle; model calls were not counted at all;
// and actions were unbounded. Four of the six were unaccounted, so "what did
// that run cost?" had no answer and "stop at X" could only be said about X in
// {cycles, tokens}.
//
// Every method is nil-safe, so a caller with no envelope (a test, an embedder)
// behaves exactly as before rather than needing a nil check at every spend site.
// Nothing here can allow or deny an action: an exhausted envelope ends a run
// cleanly with a typed reason, which is the opposite of a gate — it stops tyto,
// not the operator.
type Envelope struct {
	budget Budget
	now    func() time.Time

	mu      sync.Mutex
	ledger  Ledger
	started time.Time
}

// NewEnvelope opens an envelope over a budget. The clock starts now, so
// wall-clock accounting covers the whole run including its first planning turn.
func NewEnvelope(b Budget) *Envelope {
	return newEnvelopeAt(b, nil)
}

// NewEnvelopeWithClock is NewEnvelope with a swappable clock, so a wall-clock
// budget can be tested without sleeping through it.
func NewEnvelopeWithClock(b Budget, now func() time.Time) *Envelope {
	return newEnvelopeAt(b, now)
}

func newEnvelopeAt(b Budget, now func() time.Time) *Envelope {
	e := &Envelope{budget: b, now: now}
	e.started = e.clock()
	e.ledger.StartedAt = e.started
	return e
}

func (e *Envelope) clock() time.Time {
	if e == nil || e.now == nil {
		return time.Now().UTC()
	}
	return e.now().UTC()
}

// Budget returns the ceilings this envelope enforces.
func (e *Envelope) Budget() Budget {
	if e == nil {
		return Budget{}
	}
	return e.budget
}

// ── spending ────────────────────────────────────────────────────────────────

// SpendCycle accounts one plan/act cycle.
func (e *Envelope) SpendCycle() { e.add(func(l *Ledger) { l.Cycles++ }) }

// SpendActions accounts n admitted actions.
func (e *Envelope) SpendActions(n int) { e.add(func(l *Ledger) { l.Actions += n }) }

// SpendModelCall accounts one planner turn that reached a model.
func (e *Envelope) SpendModelCall() { e.add(func(l *Ledger) { l.ModelCalls++ }) }

// SpendTokens accounts approximate planner tokens.
func (e *Envelope) SpendTokens(n int) { e.add(func(l *Ledger) { l.Tokens += n }) }

// RecordDenial counts a guard refusal. Not a budget class — nothing is capped by
// it. It exists so a run that ends at the guard wall can say so with a number.
func (e *Envelope) RecordDenial() { e.add(func(l *Ledger) { l.Denials++ }) }

// SetRequests records the request count from the rate authority, which is the
// component that actually releases requests (internal/pace). It is a SET, not an
// add, because the authority is the counter of record and may be shared with
// other consumers — adding would double-count.
func (e *Envelope) SetRequests(n int) { e.add(func(l *Ledger) { l.Requests = n }) }

func (e *Envelope) add(f func(*Ledger)) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	f(&e.ledger)
}

// ── querying ────────────────────────────────────────────────────────────────

// Usage returns the ledger, with the clock filled in. It is the queryable
// per-run usage record: the report footer, the session and an operator asking
// "what did that cost?" all read these same numbers.
func (e *Envelope) Usage() Ledger {
	if e == nil {
		return Ledger{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.ledger
	l.StartedAt = e.started
	l.EndedAt = e.clock()
	l.Elapsed = l.EndedAt.Sub(e.started)
	return l
}

// Remaining reports how much of one class is left (wall-clock in milliseconds)
// and whether that class is bounded at all.
func (e *Envelope) Remaining(c BudgetClass) (int64, bool) {
	limit, bounded := e.Budget().Limit(c)
	if !bounded {
		return 0, false
	}
	left := limit - e.Usage().Used(c)
	if left < 0 {
		left = 0
	}
	return left, true
}

// Exhausted reports the FIRST budget class (in AllBudgetClasses order) that has
// reached or passed its ceiling. The loop asks this one question, so adding a
// seventh class needs no new check anywhere.
func (e *Envelope) Exhausted() (BudgetClass, bool) {
	if e == nil {
		return "", false
	}
	usage := e.Usage()
	budget := e.budget
	for _, c := range AllBudgetClasses() {
		limit, bounded := budget.Limit(c)
		if !bounded {
			continue
		}
		if usage.Used(c) >= limit {
			return c, true
		}
	}
	return "", false
}

// Terminal renders an exhausted class as a typed ending, with the numbers in the
// detail so the report footer does not have to re-derive them.
func (e *Envelope) Terminal(c BudgetClass) Terminal {
	limit, _ := e.Budget().Limit(c)
	used := e.Usage().Used(c)
	detail := fmt.Sprintf("%s budget exhausted (%s of %s)", c, amount(c, used), amount(c, limit))
	return Terminal{Reason: ReasonBudget, BudgetClass: c, Detail: detail}
}

// amount formats one class's figure in its own unit.
func amount(c BudgetClass, v int64) string {
	if c == ClassWallClock {
		return (time.Duration(v) * time.Millisecond).Round(time.Millisecond).String()
	}
	return fmt.Sprintf("%d", v)
}

// RenderLedger renders the usage ledger as the report's footer block: one line
// per accounted class, each showing usage against its ceiling (or "unbounded").
// Denials are reported alongside, because a run's refusal count is part of
// reading its cost honestly.
func RenderLedger(l Ledger, b Budget) string {
	var sb strings.Builder
	sb.WriteString("Run budget ledger\n")
	for _, c := range AllBudgetClasses() {
		used := amount(c, l.Used(c))
		if limit, ok := b.Limit(c); ok {
			pct := 0
			if limit > 0 {
				pct = int(l.Used(c) * 100 / limit)
			}
			fmt.Fprintf(&sb, "  %-12s %s / %s (%d%%)\n", c, used, amount(c, limit), pct)
			continue
		}
		fmt.Fprintf(&sb, "  %-12s %s / unbounded\n", c, used)
	}
	fmt.Fprintf(&sb, "  %-12s %d\n", "denials", l.Denials)
	if !l.StartedAt.IsZero() {
		fmt.Fprintf(&sb, "  %-12s %s → %s\n", "clock",
			l.StartedAt.Format(time.RFC3339), l.EndedAt.Format(time.RFC3339))
	}
	return sb.String()
}

// EnsureCycleCeiling records a cycle ceiling the CALLER resolved (the engine's
// default of 10, say) when the envelope itself was left unbounded on cycles. It
// only ever narrows an unbounded class, never widens a bound one, so an
// operator's explicit ceiling cannot be raised by a default.
func (e *Envelope) EnsureCycleCeiling(n int) {
	if e == nil || n <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.budget.MaxCycles <= 0 {
		e.budget.MaxCycles = n
	}
}
