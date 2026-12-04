package run

import (
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// The gate runs INSIDE the wrap-up pass now, so it is applied after the evidence
// fill and after the evidence contract has re-judged each claim. These tests pin
// that ordering, which is the whole reason the gate could not be turned on
// before: it used to withhold findings whose proof the very next step bound.

func TestGateWithholdsOnlyWhatHasNoProof(t *testing.T) {
	st := state.New()
	store := evidence.NewMemStore()

	// A proven finding: it cites the exchange that shows the condition.
	st.AddFinding(state.Finding{ID: "F-proven", Title: "Reflected XSS in parameter q",
		Severity: state.SeverityHigh, Target: "http://127.0.0.1:8080/s?q=1", Tool: "webinject",
		Validated: true, Repro: "GET /s?q=<script>", Impact: "session theft",
		FoundAt: time.Now().UTC()})
	id := store.Put(evidence.Record{Tool: "webinject", Host: "127.0.0.1:8080",
		Method: "GET", URL: "http://127.0.0.1:8080/s?q=1", Status: 200, CapturedAt: time.Now().UTC()})
	store.Associate("F-proven", id)

	// A bare claim: nothing captured, nothing bound.
	st.AddFinding(state.Finding{ID: "F-bare", Title: "Server-side template injection",
		Severity: state.SeverityHigh, Target: "http://127.0.0.2:9999/x", Tool: "ssti",
		Validated: true, FoundAt: time.Now().UTC()})

	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st, Evidence: store,
		Session: wrapSession(t, Terminal{Reason: ReasonGoalsMet}), Gate: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Withheld != len(res.Report.Withheld) || res.Withheld == 0 {
		t.Fatalf("the gate must report what it withheld: %d / %d", res.Withheld, len(res.Report.Withheld))
	}
	titles := func(fs []string) string { return strings.Join(fs, ", ") }
	var kept, held []string
	for _, f := range res.Report.Findings {
		kept = append(kept, f.Title)
	}
	for _, f := range res.Report.Withheld {
		held = append(held, f.Title)
	}
	if len(kept) != 1 || !strings.Contains(kept[0], "Reflected XSS") {
		t.Fatalf("the proven finding must survive the gate, kept: %s", titles(kept))
	}
	if len(held) != 1 || !strings.Contains(held[0], "template injection") {
		t.Fatalf("only the evidence-less claim is withheld, held: %s", titles(held))
	}
	// Withheld is retained, never dropped: an operator reading their own copy is
	// entitled to see what the gate took out.
	if !strings.Contains(res.Markdown, "template injection") {
		t.Error("a withheld finding must still be listed for the operator")
	}
}

// The gate off is the pre-existing behaviour: everything is reported, scored.
func TestGateOffWithholdsNothing(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{ID: "F-bare", Title: "Server-side template injection",
		Severity: state.SeverityHigh, Target: "127.0.0.1:8080", Tool: "ssti", Validated: true})
	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st,
		Session: wrapSession(t, Terminal{Reason: ReasonGoalsMet})})
	if err != nil {
		t.Fatal(err)
	}
	if res.Withheld != 0 || len(res.Report.Withheld) != 0 {
		t.Fatalf("with the gate off nothing is withheld, got %d", res.Withheld)
	}
}

// FillEvidence is the half of the pass the non-markdown formats need: bind what
// the run captured, then re-judge the claims over it.
func TestFillEvidenceRestoresAClaimItCanProve(t *testing.T) {
	st := state.New()
	store := evidence.NewMemStore()
	st.SetProofOracle(func(f state.Finding) bool { return evidence.HasProof(store, f.ID) })

	// The exchange exists in the archive but was never associated, which is how
	// a finding ends up looking unproven when the run did observe it.
	store.Put(evidence.Record{Tool: "webcheck", Host: "127.0.0.1:8080",
		Method: "GET", URL: "http://127.0.0.1:8080/", Status: 200, CapturedAt: time.Now().UTC()})
	st.AddFinding(state.Finding{ID: "F-1", Title: "Missing security header: CSP",
		Severity: state.SeverityMedium, Target: "http://127.0.0.1:8080/", Tool: "webcheck",
		Validated: true, FoundAt: time.Now().UTC()})
	if st.Findings()[0].Validated {
		t.Fatal("precondition: it entered advisory because nothing was bound")
	}

	filled, restored, withdrawn := FillEvidence(st, store)
	if filled == 0 || restored != 1 || withdrawn != 0 {
		t.Fatalf("filled=%d restored=%d withdrawn=%d, want >0/1/0", filled, restored, withdrawn)
	}
	if !st.Findings()[0].Validated {
		t.Fatal("the claim must be restored once its proof is bound")
	}
}
