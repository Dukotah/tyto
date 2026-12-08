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
	if !strings.Contains(nonHTTP.ProofNote, "no artefact") {
		t.Errorf("non-HTTP note should say nothing recomputable was captured: %q", nonHTTP.ProofNote)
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

// TestArtefactProvenFindingIsNotUnproven is the correction of a contradiction
// between two definitions of "proof" that cost a real capability its credit.
//
// internal/state decides whether a finding may be Validated at all by asking
// evidence.HasProof, which counts an archived exchange OR a hashed artefact.
// internal/evidence built RecordTranscript/BindTranscriptProof so that the half
// of the arsenal speaking no HTTP — a port scan, a TLS handshake, a shell
// command, a chain's capability grant — could carry proof of its own. The
// report, however, only ever looked at exchanges, so every one of those
// findings read "validated but cites no exchange" and the benchmark's proof
// gate refused to pay for it: on the segmented lab that withheld the priv-esc
// class the run had demonstrably crossed.
//
// The bar is not lowered. An artefact is addressed by the SHA-256 of its own
// bytes and carried in a manifest with a hash over the set, which is exactly
// what lets a client recompute the evidence instead of trusting it. The
// distinction stays visible: the note says which kind of proof it is, and the
// totals count the two kinds separately.
func TestArtefactProvenFindingIsNotUnproven(t *testing.T) {
	eng, st, arc := proofFixture(t)
	// The non-HTTP finding gets what its kind of tool can actually produce: the
	// command it ran and what that printed, hashed and stored.
	if _, err := evidence.RecordTranscript(arc, "F-nonhttp",
		"tlscheck 127.0.0.1:443", []byte("TLSv1.0   offered (deprecated)\n"),
		evidence.Artifact{Tool: "tlscheck", ActionID: "A-2"}); err != nil {
		t.Fatalf("record transcript: %v", err)
	}
	r := BuildWithEvidence(eng, st, arc)

	by := map[string]FindingView{}
	for _, f := range r.Findings {
		by[f.Title] = f
	}
	nonHTTP := by["TLS 1.0 enabled"]
	if nonHTTP.Unproven {
		t.Fatalf("a finding proven by a hashed transcript was still flagged unproven: %q", nonHTTP.ProofNote)
	}
	if nonHTTP.Manifest == nil || nonHTTP.Manifest.Empty() {
		t.Fatal("the artefact did not reach the finding's manifest")
	}
	if !strings.Contains(nonHTTP.ProofNote, "hashed artefact") {
		t.Errorf("the note must say WHICH kind of proof this is: %q", nonHTTP.ProofNote)
	}
	if !strings.Contains(nonHTTP.ProofNote, "no traffic") {
		t.Errorf("the note must still say no exchange backs it: %q", nonHTTP.ProofNote)
	}

	// The two kinds are counted separately, so "proven" can still be read for
	// what it rests on.
	if r.Totals.ProvenByExchange != 1 {
		t.Errorf("proven-by-exchange = %d, want 1", r.Totals.ProvenByExchange)
	}
	if r.Totals.ProvenByArtefact != 1 {
		t.Errorf("proven-by-artefact = %d, want 1", r.Totals.ProvenByArtefact)
	}
	if r.Totals.Proven != r.Totals.ProvenByExchange+r.Totals.ProvenByArtefact {
		t.Errorf("the split must account for every proven finding: %d != %d+%d",
			r.Totals.Proven, r.Totals.ProvenByExchange, r.Totals.ProvenByArtefact)
	}
	if r.Totals.Proven+r.Totals.Unproven != r.Totals.Validated {
		t.Error("proven + unproven must still account for every validated finding")
	}
	// And the binding gap is untouched: a tool that DID speak HTTP and bound
	// nothing is still a gap worth chasing, artefact or not.
	if gap := by["Reflected XSS"]; !gap.Unproven {
		t.Error("the HTTP binding gap stopped being reported")
	}
}
