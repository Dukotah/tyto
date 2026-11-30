package report

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

func proofFixture(t *testing.T) (*engagement.Engagement, *state.State, *evidence.MemStore) {
	t.Helper()
	eng := &engagement.Engagement{ID: "ENG-PROOF", Client: "Lab"}
	st := state.New()
	// Proven: validated and bound to a real exchange.
	st.AddFinding(state.Finding{
		ID: "F-proven", Title: "SQL injection in id", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080/item", Tool: "webinject", Validated: true,
	})
	// Unproven, and its tool DID speak HTTP this run — a binding gap.
	st.AddFinding(state.Finding{
		ID: "F-unbound", Title: "Reflected XSS", Severity: state.SeverityMedium,
		Target: "http://127.0.0.1:8080/search", Tool: "webinject", Validated: true,
	})
	// Unproven, from a tool that issued no HTTP at all — a non-HTTP artefact.
	st.AddFinding(state.Finding{
		ID: "F-nonhttp", Title: "TLS 1.0 enabled", Severity: state.SeverityLow,
		Target: "127.0.0.1:443", Tool: "tlscheck", Validated: true,
	})
	// A candidate finding cites nothing and is NOT a proof gap: it never
	// claimed to be observed.
	st.AddFinding(state.Finding{
		ID: "F-candidate", Title: "Possible IDOR", Severity: state.SeverityMedium,
		Target: "http://127.0.0.1:8080/acct", Tool: "accesscontrol", Validated: false,
	})

	arc := evidence.NewMemStore()
	id := arc.Put(evidence.Record{
		Method: http.MethodGet, URL: "http://127.0.0.1:8080/item?id=1%27", Status: 500,
		Tool: "webinject", ActionID: "A-1",
		RequestHeaders:  http.Header{"User-Agent": []string{"tyto-webinject"}},
		ResponseHeaders: http.Header{"Content-Type": []string{"text/html"}},
		ResponseBody:    "error in your SQL syntax near \"'\"",
	})
	arc.Associate("F-proven", id)
	return eng, st, arc
}

// TestUnprovenValidatedFindingIsFlagged is the E3 gate: a finding claiming
// Validated with no bound exchange is marked unproven, counted, and called out
// in the rendered report — while a proof-backed finding and an honest candidate
// are left alone.
func TestUnprovenValidatedFindingIsFlagged(t *testing.T) {
	eng, st, arc := proofFixture(t)
	r := BuildWithEvidence(eng, st, arc)

	by := map[string]FindingView{}
	for _, f := range r.Findings {
		by[f.Title] = f
	}

	if f := by["SQL injection in id"]; f.Unproven {
		t.Error("a finding with a bound exchange was flagged unproven")
	} else if len(f.EvidenceRecords) != 1 {
		t.Errorf("proven finding carries %d exchanges, want 1", len(f.EvidenceRecords))
	}
	if f := by["Possible IDOR"]; f.Unproven {
		t.Error("an unvalidated candidate was flagged unproven; only a proof CLAIM can be unproven")
	}

	gap := by["Reflected XSS"]
	if !gap.Unproven {
		t.Fatal("validated finding with no exchange was not flagged unproven")
	}
	if !strings.Contains(gap.ProofNote, "did issue HTTP traffic") {
		t.Errorf("binding-gap note should say the tool spoke HTTP: %q", gap.ProofNote)
	}
	nonHTTP := by["TLS 1.0 enabled"]
	if !nonHTTP.Unproven {
		t.Fatal("validated non-HTTP finding was not flagged unproven")
	}
	if !strings.Contains(nonHTTP.ProofNote, "non-HTTP artefact") {
		t.Errorf("non-HTTP note should name the limit: %q", nonHTTP.ProofNote)
	}

	if r.Totals.Validated != 3 {
		t.Errorf("validated total = %d, want 3", r.Totals.Validated)
	}
	if r.Totals.Proven != 1 || r.Totals.Unproven != 2 {
		t.Errorf("proven/unproven = %d/%d, want 1/2", r.Totals.Proven, r.Totals.Unproven)
	}
	if r.Totals.Proven+r.Totals.Unproven != r.Totals.Validated {
		t.Error("proven + unproven must account for every validated finding")
	}
	if r.Totals.Exchanges != 1 {
		t.Errorf("exchange total = %d, want 1", r.Totals.Exchanges)
	}

	if gaps := ProofGaps(r); len(gaps) != 2 {
		t.Errorf("ProofGaps returned %d, want 2", len(gaps))
	}

	md := RenderWithEvidence(eng, st, arc)
	for _, want := range []string{
		"**[UNPROVEN]**",
		"proof gap:",
		"HTTP exchanges archived: 1",
		"Validated findings backed by a captured exchange: 1 of 3",
		"2 validated finding(s) cite no exchange",
		// the proving request/response still renders inline for the proven one
		"error in your SQL syntax",
		"GET http://127.0.0.1:8080/item?id=1%27 -> 500",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown report missing %q:\n%s", want, md)
		}
	}
}

// TestNoArchiveMakesNoProofClaim: a report built without an archive must not
// label anything unproven. Absence of evidence is not evidence of absence, and
// `tyto run --no-archive` must not start branding every finding a fabrication.
func TestNoArchiveMakesNoProofClaim(t *testing.T) {
	eng, st, _ := proofFixture(t)
	r := Build(eng, st)
	for _, f := range r.Findings {
		if f.Unproven || f.ProofNote != "" {
			t.Errorf("finding %q flagged unproven with no archive supplied", f.Title)
		}
	}
	if r.Totals.Unproven != 0 || r.Totals.Proven != 0 || r.Totals.Exchanges != 0 {
		t.Errorf("proof totals should be absent without an archive: %+v", r.Totals)
	}
	if len(ProofGaps(r)) != 0 {
		t.Error("ProofGaps should be empty without an archive")
	}
}
