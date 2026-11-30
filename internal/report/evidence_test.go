package report

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// A report built with an evidence store must render the captured request/response
// under the finding it is bound to (by finding ID), in both Markdown and JSON.
func TestRenderWithEvidenceAttachesCapturedTraffic(t *testing.T) {
	eng := &engagement.Engagement{ID: "ENG-1", Client: "Acme"}
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "HTTP-x1", Title: "SSRF", Severity: state.SeverityHigh, Target: "http://h/",
		Tool: "webinject", Validated: true,
	})

	ev := evidence.NewMemStore()
	id := ev.Put(evidence.Record{
		Method:          http.MethodGet,
		URL:             "http://h/fetch?url=http://169.254.169.254/",
		Status:          200,
		RequestHeaders:  http.Header{"User-Agent": []string{"tyto-webinject"}},
		ResponseHeaders: http.Header{"Content-Type": []string{"text/plain"}},
		ResponseBody:    "ami-id\niam/security-credentials/",
	})
	ev.Associate("HTTP-x1", id)

	md := RenderWithEvidence(eng, st, ev)
	for _, want := range []string{
		"evidence (" + id + ")",
		"GET http://h/fetch?url=http://169.254.169.254/ -> 200",
		"```http",
		"User-Agent: tyto-webinject",
		"iam/security-credentials/",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown report missing %q:\n%s", want, md)
		}
	}

	raw, err := RenderJSONWithEvidence(eng, st, ev)
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got.Findings))
	}
	recs := got.Findings[0].EvidenceRecords
	if len(recs) != 1 {
		t.Fatalf("expected 1 evidence record in JSON, got %d", len(recs))
	}
	if recs[0].EvidenceID != id {
		t.Errorf("JSON evidence_id = %q, want %q", recs[0].EvidenceID, id)
	}
	if recs[0].FindingID != "HTTP-x1" {
		t.Errorf("JSON finding_id = %q, want %q", recs[0].FindingID, "HTTP-x1")
	}
	if recs[0].Status != 200 {
		t.Errorf("JSON evidence status = %d, want 200", recs[0].Status)
	}
}

// A report built WITHOUT an evidence store must render exactly as the plain
// renderers — no regressions for callers that pass nil.
//
// Note the asymmetry between nil and empty, which is deliberate (E3): a nil
// store means "no archive was kept, so this report makes no claim about proof",
// while an EMPTY archive means "traffic was recorded and this finding cites
// none of it" — which is a proof gap worth printing. An earlier version of this
// test asserted empty was byte-identical to plain; that assertion is what the
// unproven flag supersedes, and TestUnprovenValidatedFindingIsFlagged in
// proof_test.go now pins the empty-archive behaviour.
func TestRenderWithoutEvidenceMatchesPlain(t *testing.T) {
	eng := &engagement.Engagement{ID: "E", Client: "C"}
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "F-1", Title: "SSRF", Severity: state.SeverityHigh, Target: "http://h/",
		Tool: "webinject", Validated: true, Impact: "x", Repro: "y",
	})

	if RenderWithEvidence(eng, st, nil) != Render(eng, st) {
		t.Errorf("RenderWithEvidence(nil) diverged from Render")
	}

	plainJSON, err := RenderJSON(eng, st)
	if err != nil {
		t.Fatal(err)
	}
	nilJSON, err := RenderJSONWithEvidence(eng, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(plainJSON) != string(nilJSON) {
		t.Errorf("JSON with a nil evidence store diverged from plain JSON")
	}

	// An UNVALIDATED finding claims no proof, so even an empty archive must
	// leave it byte-identical to plain: the gate only ever fires on a claim.
	st2 := state.New()
	st2.AddFinding(state.Finding{
		ID: "F-2", Title: "Possible IDOR", Severity: state.SeverityMedium,
		Target: "http://h/", Tool: "accesscontrol", Validated: false,
	})
	withEmpty := RenderWithEvidence(eng, st2, evidence.NewMemStore())
	if withEmpty != Render(eng, st2) {
		t.Errorf("an unvalidated finding diverged under an empty archive:\n%s", withEmpty)
	}
}
