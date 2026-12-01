package report

import (
	"testing"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

func buildWithConfidence(t *testing.T) (Report, *state.State) {
	t.Helper()
	st := state.New()
	st.SetDiscoveryContext("act-1", "sqliexploit", "http://127.0.0.1:8080/s")
	st.AddFinding(state.Finding{ID: "a", Title: "SQL injection", Target: "http://127.0.0.1:8080/s",
		Tool: "sqliexploit", Severity: state.SeverityHigh, Validated: true})
	st.AddFinding(state.Finding{ID: "b", Title: "Possible SSTI", Target: "http://127.0.0.1:8080/s",
		Tool: "ssti", Severity: state.SeverityMedium})
	eng := &engagement.Engagement{ID: "e1", Client: "lab"}
	return Build(eng, st), st
}

func TestReportCarriesConfidenceFromProvenance(t *testing.T) {
	r, _ := buildWithConfidence(t)
	if r.Totals.Observed != 1 || r.Totals.Inferred != 1 {
		t.Fatalf("totals = %d observed / %d inferred, want 1/1", r.Totals.Observed, r.Totals.Inferred)
	}
	for _, f := range r.Findings {
		if f.Confidence == "" || f.Origin == "" || f.OriginAt.IsZero() {
			t.Errorf("finding %q carries no origin/confidence: %+v", f.Title, f)
		}
		if f.ConfidenceScore == 0 {
			t.Errorf("finding %q has no confidence score", f.Title)
		}
	}
}

// TestFilterObservedRecountsAndWithholds: the filter is a filter, not a drop —
// and the header must describe the document it is attached to.
func TestFilterObservedRecountsAndWithholds(t *testing.T) {
	r, _ := buildWithConfidence(t)
	f := FilterObserved(r)
	if len(f.Findings) != 1 || f.Findings[0].Title != "SQL injection" {
		t.Fatalf("filtered findings = %v, want only the observed one", f.Findings)
	}
	if f.Totals.Findings != 1 || f.Totals.Inferred != 0 || f.Totals.Observed != 1 {
		t.Errorf("totals not recounted: %+v", f.Totals)
	}
	if len(f.Withheld) != 1 || f.Withheld[0].ProofNote == "" {
		t.Errorf("the inferred finding must be withheld WITH a reason, got %v", f.Withheld)
	}
	if !f.ObservedOnly {
		t.Error("a filtered report must say so")
	}
	if md := RenderReport(f); md == "" {
		t.Error("a filtered report must still render")
	}
	// The unfiltered report is untouched: this is opt-in.
	if len(r.Findings) != 2 {
		t.Errorf("FilterObserved mutated its input: %d findings left", len(r.Findings))
	}
}

// TestFilterObservedKeepsUngradedFindings: a report built before C6 carries no
// grades, and filtering it must not silently empty the deliverable.
func TestFilterObservedKeepsUngradedFindings(t *testing.T) {
	r := Report{Findings: []FindingView{{Title: "old", Severity: "low"}}}
	f := FilterObserved(r)
	if len(f.Findings) != 1 {
		t.Fatalf("ungraded findings = %d, want them kept", len(f.Findings))
	}
}
