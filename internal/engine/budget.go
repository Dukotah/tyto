package engine

import (
	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/run"
)

// Terminal reasons name why a run's plan/act loop stopped. They ride the final
// "done" event's Reason and (for the budget cases) a dedicated audit record, so a
// live UI and the audit trail agree on why the engine halted. They extend the
// existing stop conditions (empty plan, no-progress) rather than replacing them.
const (
	reasonPlannerDone = "planner proposed no further actions"
	reasonNoProgress  = "no progress for the configured number of cycles"
	reasonCycleBudget = "cycle budget exhausted"
	reasonTokenBudget = "token budget exhausted"
	// The remaining endings the typed taxonomy (internal/run) distinguishes: a
	// cycle in which the guard allowed nothing at all, either because the
	// engagement's boundary was reached or because a person owes an approval
	// decision. Both used to spend the no-progress limit re-proposing work that
	// could not run.
	reasonGuardWall    = "every remaining avenue is out of scope"
	reasonApprovalWall = "blocked awaiting an approval decision"
)

// budgetReason renders one accounted budget class as the free-text terminal
// reason the live event feed has always carried, so an existing UI keeps
// reading the strings it knows while the typed Terminal carries the taxonomy.
func budgetReason(c run.BudgetClass) string {
	switch c {
	case run.ClassCycles:
		return reasonCycleBudget
	case run.ClassTokens:
		return reasonTokenBudget
	default:
		return string(c) + " budget exhausted"
	}
}

// estimateTokens approximates an LLM token count as chars/4 — the standard rough
// rule for English text. It is deliberately simple; Options.EstimateTokens swaps
// in a real tokenizer when a caller has one. Kept out of the hot path: it runs
// once per planning turn, not per byte.
func estimateTokens(s string) int {
	return (len(s) + 3) / 4
}

// responseCost approximates the model's response size from the actions it yielded,
// so the token budget reflects output as well as input. It mirrors the fields the
// model actually emits (tool, category, target, risk, params, rationale) without
// needing the raw response, which the engine never sees.
func responseCost(actions []action.Action) string {
	var n int
	for i := range actions {
		a := &actions[i]
		n += len(a.Tool) + len(a.Category) + len(a.Target) + len(a.Risk.String()) + len(a.Rationale)
		for k, v := range a.Params {
			n += len(k) + len(v)
		}
	}
	// A fixed-length placeholder of the summed size; estimateTokens only reads len.
	return string(make([]byte, n))
}
