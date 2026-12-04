package action

import (
	"fmt"
	"time"
)

// The no-op result path (the evidence contract, adapter side)
// -----------------------------------------------------------
// A finding is a statement about the TARGET. "This invocation had nothing to
// work on" is a statement about the INVOCATION, and the two are not the same
// kind of fact. Adapters used to blur them: dispatched at a surface they could
// not test, they emitted an INFO finding saying so, often with Validated set,
// which asserted a proof for something nobody observed.
//
// That is where the report noise comes from. A measured range run produced 31
// withheld findings under the quality gate and 30 of them were exactly this:
// adapters reporting "I had nothing to test" as a finding. The gate could not be
// turned on while the adapters were manufacturing claims, so the fix belongs
// here, upstream, not in the report.
//
// NothingToTest is the replacement. The fact is still recorded, three times
// over: res.Output carries it, the audit log keeps the result, and the coverage
// ledger counts the action and the tool — so "dispatched but unfed" stays
// diagnosable without a row in a client's finding table.

// NothingToTest marks the result as a successful no-op: the adapter ran, had
// nothing it could test, and is reporting that as a status rather than as a
// finding. It stamps FinishedAt when the caller has not, so the one-line
// `return res.NothingToTest(...), nil` form is complete.
//
// It clears any findings already accumulated, deliberately: a result that says
// "nothing to test" must not also carry claims.
func (r Result) NothingToTest(format string, args ...any) Result {
	r.Success = true
	r.Output = fmt.Sprintf(format, args...)
	r.Findings = nil
	if r.FinishedAt.IsZero() {
		r.FinishedAt = time.Now().UTC()
	}
	return r
}
