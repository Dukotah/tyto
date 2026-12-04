package action

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

func TestNothingToTestIsASuccessfulNoOp(t *testing.T) {
	res := Result{ActionID: "A1", Tool: "ssti"}.
		NothingToTest("%s: no parameters to test", "http://127.0.0.1:8080/")
	if !res.Success {
		t.Error("an adapter that ran and had nothing to do succeeded")
	}
	if !strings.Contains(res.Output, "no parameters to test") {
		t.Errorf("the fact must survive in the status: %q", res.Output)
	}
	if res.FinishedAt.IsZero() {
		t.Error("a returned result must be stamped")
	}
}

// A no-op must not also carry claims: the two statements contradict each other,
// and the contradiction is exactly what put "I had nothing to test" rows in
// client reports with Validated set.
func TestNothingToTestCarriesNoFindings(t *testing.T) {
	res := Result{Findings: []state.Finding{{Title: "leftover", Validated: true}}}.
		NothingToTest("nothing to test")
	if len(res.Findings) != 0 {
		t.Fatalf("a no-op result must carry no findings, got %+v", res.Findings)
	}
}
