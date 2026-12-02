package run

import "fmt"

// TerminalReason is the typed ending of a run (item B7's taxonomy). Before this,
// "why did it stop?" was a free-text sentence in one audit record and nothing
// else: a UI could not branch on it, a report could not footer it, and two
// different stops could read the same. The taxonomy is CLOSED — six endings,
// and every exit path must map to one of them, so "it just stopped" is not a
// representable outcome.
type TerminalReason string

const (
	// ReasonGoalsMet — every tracked goal reached a terminal status. The only
	// ending that is a success on its own terms.
	ReasonGoalsMet TerminalReason = "goals_met"
	// ReasonBudget — a budget class in the run's envelope was exhausted. The
	// class is carried separately (Terminal.BudgetClass) so "out of cycles" and
	// "out of wall-clock" are distinguishable without parsing prose.
	ReasonBudget TerminalReason = "budget"
	// ReasonBlockedOnApproval — the run cannot proceed without an approval
	// decision that nobody made. NOT a denial: the work is paused, not refused.
	ReasonBlockedOnApproval TerminalReason = "blocked_on_approval"
	// ReasonBlockedOnOperator — the operator stopped the run (SIGINT, the
	// console's stop button, a cancelled context).
	ReasonBlockedOnOperator TerminalReason = "blocked_on_operator"
	// ReasonGuardWall — every remaining avenue was refused by the Scope Guard, so
	// there is nothing left in scope to do. An expected, legitimate ending; it
	// means the engagement's boundary was reached, not that anything failed.
	ReasonGuardWall TerminalReason = "guard_wall"
	// ReasonError — an unrecoverable fault (planner error, audit-write failure,
	// tool backend gone). The one ending whose report is an incident, not a
	// result.
	ReasonError TerminalReason = "error"
)

// AllTerminalReasons returns the closed taxonomy, in reporting order. It is the
// SOURCE OF TRUTH: anything that needs "every reason" (a totality test, a UI
// legend, a docs table) derives it from here rather than restating the list,
// so appending a seventh reason cannot silently leave a consumer behind.
func AllTerminalReasons() []TerminalReason {
	return []TerminalReason{
		ReasonGoalsMet,
		ReasonBudget,
		ReasonBlockedOnApproval,
		ReasonBlockedOnOperator,
		ReasonGuardWall,
		ReasonError,
	}
}

// Valid reports whether r is a member of the closed taxonomy. The empty reason
// is not valid: a finished run always has an ending.
func (r TerminalReason) Valid() bool {
	for _, k := range AllTerminalReasons() {
		if k == r {
			return true
		}
	}
	return false
}

// Headline is the one-line operator-facing phrasing of a reason.
func (r TerminalReason) Headline() string {
	switch r {
	case ReasonGoalsMet:
		return "all tracked goals reached a terminal status"
	case ReasonBudget:
		return "a run budget was exhausted"
	case ReasonBlockedOnApproval:
		return "blocked awaiting an approval decision"
	case ReasonBlockedOnOperator:
		return "stopped by the operator"
	case ReasonGuardWall:
		return "every remaining avenue is out of scope"
	case ReasonError:
		return "stopped by an unrecoverable error"
	default:
		return "ended for an unrecorded reason"
	}
}

// Partial reports whether a report written for this ending must carry the
// "partial" banner — i.e. the run stopped before it could say it was done.
// Only ReasonGoalsMet is complete.
func (r TerminalReason) Partial() bool { return r != ReasonGoalsMet }

// Terminal is a run's recorded ending: the typed reason, the budget class when
// the reason is ReasonBudget, and a human-readable detail for the report.
type Terminal struct {
	Reason      TerminalReason `json:"reason"`
	BudgetClass BudgetClass    `json:"budget_class,omitempty"`
	Detail      string         `json:"detail,omitempty"`
}

// String renders the ending for an operator: the reason, its class when it has
// one, and the detail.
func (t Terminal) String() string {
	s := string(t.Reason)
	if t.BudgetClass != "" {
		s += " (" + string(t.BudgetClass) + ")"
	}
	if t.Detail != "" {
		s += ": " + t.Detail
	}
	return s
}

// Validate rejects an ending that is not representable, so a bad reason fails at
// the write rather than becoming an unreadable report footer. ReasonBudget must
// name its class; nothing else may.
func (t Terminal) Validate() error {
	if !t.Reason.Valid() {
		return fmt.Errorf("terminal reason %q is not in the taxonomy", t.Reason)
	}
	if t.Reason == ReasonBudget && t.BudgetClass == "" {
		return fmt.Errorf("a budget ending must name the exhausted budget class")
	}
	if t.Reason != ReasonBudget && t.BudgetClass != "" {
		return fmt.Errorf("budget class %q set on a %q ending", t.BudgetClass, t.Reason)
	}
	return nil
}
