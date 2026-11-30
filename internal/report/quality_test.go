package report

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

func TestScoreFindingDimensions(t *testing.T) {
	manifest := &evidence.Manifest{
		FindingID: "F-1",
		Entries:   []evidence.Artifact{{Hash: evidence.HashPrefix + "aa", Kind: evidence.KindExchange, Size: 10}},
		Hash:      evidence.HashPrefix + "mm",
	}
	cases := []struct {
		name  string
		f     FindingView
		score int
		grade string
		ready bool
	}{
		{
			name: "complete finding scores full marks",
			f: FindingView{
				Manifest: manifest, Repro: "POST /login with admin'--", Impact: "Full database read",
				CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSS: 9.8,
			},
			score: 100, grade: "A", ready: true,
		},
		{
			name:  "nothing at all scores zero and is never report-ready",
			f:     FindingView{Title: "A claim"},
			score: 0, grade: "F", ready: false,
		},
		{
			name: "artefact evidence plus reconstructed repro plus class impact clears the bar",
			f: FindingView{
				Manifest: manifest,
				Repro:    "curl -i 'http://127.0.0.1:8080/x'", ReproDerived: true,
				Impact: "The database can be read directly.", ImpactDerived: true,
			},
			score: WeightEvidence + (WeightRepro - 10) + (WeightImpact - 5), grade: "C", ready: true,
		},
		{
			name: "prose alone cannot reach the bar without proof",
			f: FindingView{
				Evidence: "observed in the response", Repro: "visit /admin", Impact: "Admin takeover",
			},
			score: 15 + WeightRepro + WeightImpact, grade: "C", ready: false,
		},
		{
			name: "exchanges without a manifest lose the attestation credit",
			f: FindingView{
				EvidenceRecords: []evidence.Record{{URL: "http://x"}},
				Repro:           "curl http://x", Impact: "bad",
			},
			score: (WeightEvidence - 10) + WeightRepro + WeightImpact, grade: "B", ready: true,
		},
		{
			name: "an unparseable CVSS vector earns nothing",
			f: FindingView{
				Manifest: manifest, Repro: "r", Impact: "i",
				// CVSSVector is only set by BuildWithEvidence on a successful
				// parse, so a bad vector arrives here as absent.
				CVSS: 9.9,
			},
			score: WeightEvidence + WeightRepro + WeightImpact, grade: "B", ready: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q := ScoreFinding(tc.f, 0)
			if q.Score != tc.score {
				t.Fatalf("score = %d, want %d (checks: %+v)", q.Score, tc.score, q.Checks)
			}
			if q.Grade != tc.grade {
				t.Fatalf("grade = %q, want %q", q.Grade, tc.grade)
			}
			if q.ReportReady != tc.ready {
				t.Fatalf("report-ready = %v, want %v", q.ReportReady, tc.ready)
			}
			if q.Threshold != DefaultThreshold {
				t.Fatalf("threshold = %d, want the default %d", q.Threshold, DefaultThreshold)
			}
			if len(q.Checks) != 4 {
				t.Fatalf("expected all 4 dimensions reported, got %d", len(q.Checks))
			}
			for _, c := range q.Checks {
				if c.Note == "" {
					t.Fatalf("dimension %s scored with no explanation", c.Dimension)
				}
			}
			if !q.ReportReady && q.Reason() == "" {
				t.Fatal("a sub-threshold finding must carry a reason")
			}
		})
	}
}

func TestWeightsSumTo100(t *testing.T) {
	if got := WeightEvidence + WeightRepro + WeightImpact + WeightCVSS; got != 100 {
		t.Fatalf("dimension weights sum to %d, not 100 — a score would not be out of 100", got)
	}
}

func TestNoProofCannotReachTheBar(t *testing.T) {
	// The load-bearing bias: a finding with nothing to show must not be
	// shippable to a client however well it is written.
	best := FindingView{
		Repro: "detailed operator steps", Impact: "specific client impact",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSS: 9.8,
	}
	q := ScoreFinding(best, 0)
	if q.ReportReady {
		t.Fatalf("a finding with no evidence reached the bar at %d/100", q.Score)
	}
	// Adding free-text evidence still must not be enough on its own.
	best.Evidence = "I saw it"
	if q := ScoreFinding(best, 0); q.ReportReady {
		t.Fatalf("free-text evidence alone reached the bar at %d/100", q.Score)
	}
}

// qualityFixture is a report with one strong finding, one weak one and one with
// nothing, plus a real archive so enrichment has something to reconstruct from.
func qualityFixture(t *testing.T) Report {
	t.Helper()
	eng, st, arc := proofFixture(t)
	// Give the strong finding an operator-written write-up.
	st.AddFinding(state.Finding{
		ID: "F-strong", Title: "Exposed .git directory", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080", Tool: "dotgit", Validated: true,
		Repro:  "curl http://127.0.0.1:8080/.git/HEAD",
		Impact: "The whole source history, including committed credentials, is downloadable.",
		CVSS:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	})
	id := arc.Put(evidence.Record{
		Method: http.MethodGet, URL: "http://127.0.0.1:8080/.git/HEAD", Status: 200,
		Tool: "dotgit", ResponseBody: "ref: refs/heads/main\n",
		ResponseHeaders: http.Header{"Content-Type": []string{"text/plain"}},
	})
	arc.Associate("F-strong", id)
	return BuildWithEvidence(eng, st, arc)
}

// TestGatedReportHasZeroSubThresholdFindings is H2's done-when.
func TestGatedReportHasZeroSubThresholdFindings(t *testing.T) {
	r := qualityFixture(t)
	before := len(r.Findings)

	gated := BuildClient(r, ClientOptions{Enrich: true})

	if gaps := SubThreshold(gated); len(gaps) != 0 {
		var names []string
		for _, f := range gaps {
			names = append(names, f.Title)
		}
		t.Fatalf("gated report still carries %d sub-threshold finding(s): %v", len(gaps), names)
	}
	if len(gated.Findings) == 0 {
		t.Fatal("the gate removed every finding; that is a broken gate, not a clean report")
	}
	// Score shown per finding, for every finding that shipped.
	for _, f := range gated.Findings {
		if f.Quality == nil {
			t.Fatalf("finding %q shipped with no quality score", f.Title)
		}
		if !f.Quality.ReportReady {
			t.Fatalf("finding %q shipped while below the bar", f.Title)
		}
	}
	// Nothing is lost: kept + withheld accounts for every input finding.
	if got := len(gated.Findings) + len(gated.Withheld); got != before {
		t.Fatalf("gate lost findings: %d in, %d kept + %d withheld", before, len(gated.Findings), len(gated.Withheld))
	}
	if gated.Totals.Withheld != len(gated.Withheld) || gated.Totals.ReportReady != len(gated.Findings) {
		t.Fatalf("totals disagree with the sets: %+v", gated.Totals)
	}
	// Every withheld finding must explain itself.
	for _, f := range gated.Withheld {
		if f.Quality == nil || f.Quality.Reason() == "" {
			t.Fatalf("withheld finding %q carries no reason", f.Title)
		}
		if len(f.Quality.Missing) == 0 {
			t.Fatalf("withheld finding %q names no missing dimension", f.Title)
		}
	}
	if gated.Totals.MeanQuality == 0 || len(gated.Totals.ByGrade) == 0 {
		t.Fatalf("quality totals were not computed: %+v", gated.Totals)
	}
}

func TestWithheldFindingsAreVisibleNotHidden(t *testing.T) {
	gated := BuildClient(qualityFixture(t), ClientOptions{Enrich: true})
	if len(gated.Withheld) == 0 {
		t.Skip("fixture produced nothing withheld; the visibility assertion needs one")
	}
	md := RenderReport(gated)
	if !strings.Contains(md, "## Withheld from the client report") {
		t.Fatalf("withheld findings do not appear in the rendered report:\n%s", md)
	}
	if !strings.Contains(md, "finding(s) withheld from this report") {
		t.Fatal("the summary does not disclose that findings were withheld")
	}
	for _, f := range gated.Withheld {
		if !strings.Contains(md, f.Title) {
			t.Fatalf("withheld finding %q was dropped silently from the report", f.Title)
		}
	}
	if !strings.Contains(md, "quality: ") {
		t.Fatal("per-finding quality scores are not rendered")
	}
}

func TestEnrichmentIsHonest(t *testing.T) {
	r := qualityFixture(t)
	gated := BuildClient(r, ClientOptions{Enrich: true})

	var derived, written int
	for _, f := range append(append([]FindingView{}, gated.Findings...), gated.Withheld...) {
		switch {
		case f.Title == "Exposed .git directory":
			// An operator wrote this one; enrichment must not overwrite it.
			written++
			if f.ReproDerived || f.ImpactDerived {
				t.Fatal("enrichment overwrote an operator's own repro or impact")
			}
			if !strings.Contains(f.Repro, "curl http://127.0.0.1:8080/.git/HEAD") {
				t.Fatalf("operator repro was altered: %q", f.Repro)
			}
		case f.ReproDerived:
			derived++
			if !strings.Contains(f.Repro, "reconstructed from recorded exchange") {
				t.Fatalf("a derived repro does not disclose that it was reconstructed: %q", f.Repro)
			}
			if !strings.HasPrefix(f.Repro, "curl ") {
				t.Fatalf("a derived repro is not a runnable command: %q", f.Repro)
			}
			if len(f.EvidenceRecords) == 0 {
				t.Fatal("a repro was derived with no recorded exchange to derive it from")
			}
		}
	}
	if written != 1 {
		t.Fatalf("expected exactly 1 operator-written finding in the fixture, saw %d", written)
	}
	if derived == 0 {
		t.Fatal("enrichment reconstructed no repro at all; it is not wired up")
	}

	// Vectors (H3). Every finding now carries one, which is the point of H3 —
	// but the honesty rule that wave 12 wrote down still holds in a stronger
	// form: a vector tyto filled in must never masquerade as one the observing
	// tool supplied. So an adapter's vector must survive byte-identical and be
	// labelled "adapter", and every other vector must be labelled derived, with
	// a source and a justification a reader can argue with.
	for _, f := range append(append([]FindingView{}, gated.Findings...), gated.Withheld...) {
		if f.CVSSVector == "" {
			t.Fatalf("finding %q shipped with no CVSS vector", f.Title)
		}
		if f.Title == "Exposed .git directory" {
			// The fixture's only adapter-supplied vector.
			if f.CVSSDerived || f.CVSSSource != "adapter" {
				t.Fatalf("an adapter-supplied vector was relabelled: derived=%v source=%q", f.CVSSDerived, f.CVSSSource)
			}
			continue
		}
		if !f.CVSSDerived {
			t.Fatalf("finding %q presents a filled-in vector %q as adapter-supplied", f.Title, f.CVSSVector)
		}
		if f.CVSSSource != "class" && f.CVSSSource != "severity-band" {
			t.Fatalf("finding %q has derived vector of unknown provenance %q", f.Title, f.CVSSSource)
		}
		if f.CVSSNote == "" {
			t.Fatalf("finding %q has a derived vector with no justification", f.Title)
		}
	}
}

func TestEnrichmentOffByDefaultAndGateIsOptIn(t *testing.T) {
	r := qualityFixture(t)

	// Build/BuildWithEvidence must not score or gate anything.
	for _, f := range r.Findings {
		if f.Quality != nil {
			t.Fatalf("BuildWithEvidence scored finding %q; the gate must be opt-in", f.Title)
		}
		if f.ReproDerived || f.ImpactDerived {
			t.Fatalf("BuildWithEvidence enriched finding %q", f.Title)
		}
	}
	if r.Totals.QualityThreshold != 0 || r.Totals.Withheld != 0 {
		t.Fatalf("an unscored report carries quality totals: %+v", r.Totals)
	}
	if md := RenderReport(r); strings.Contains(md, "Withheld from the client report") || strings.Contains(md, "quality: ") {
		t.Fatal("an unscored report rendered quality output")
	}

	// Without Enrich, the gate still works but withholds more — proving the two
	// are independent and that enrichment is what closes the derivable gaps.
	bare := BuildClient(r, ClientOptions{})
	rich := BuildClient(r, ClientOptions{Enrich: true})
	if len(bare.Findings) >= len(rich.Findings) {
		t.Fatalf("enrichment did not raise the number of shippable findings: %d bare vs %d enriched",
			len(bare.Findings), len(rich.Findings))
	}
	if len(SubThreshold(bare)) != 0 {
		t.Fatal("the un-enriched gated report still carries sub-threshold findings")
	}
}

func TestScoreReportShowsScoresWithoutGating(t *testing.T) {
	r := qualityFixture(t)
	scored := ScoreReport(r, ClientOptions{Enrich: true})
	if len(scored.Findings) != len(r.Findings) {
		t.Fatalf("ScoreReport dropped findings: %d -> %d", len(r.Findings), len(scored.Findings))
	}
	if len(scored.Withheld) != 0 {
		t.Fatal("ScoreReport must withhold nothing")
	}
	for _, f := range scored.Findings {
		if f.Quality == nil {
			t.Fatalf("finding %q is unscored", f.Title)
		}
	}
	if scored.Totals.QualityThreshold != DefaultThreshold {
		t.Fatalf("scored report does not record the bar: %d", scored.Totals.QualityThreshold)
	}
	// It must still COUNT what a gate would withhold, so an operator can see the
	// consequence before enforcing it.
	if scored.Totals.Withheld == 0 {
		t.Fatal("ScoreReport reports nothing as would-be-withheld on a fixture that has weak findings")
	}
	if scored.Totals.ReportReady+scored.Totals.Withheld != len(scored.Findings) {
		t.Fatalf("ready + would-be-withheld != findings: %+v", scored.Totals)
	}
}

func TestCustomThresholdAndDisabledGate(t *testing.T) {
	r := qualityFixture(t)
	// A threshold of 100 admits only a flawless finding.
	strict := BuildClient(r, ClientOptions{Threshold: 100, Enrich: true})
	if len(SubThreshold(strict)) != 0 {
		t.Fatal("a strict gate still shipped sub-threshold findings")
	}
	for _, f := range strict.Findings {
		if f.Quality.Score != 100 {
			t.Fatalf("threshold 100 admitted a finding scoring %d", f.Quality.Score)
		}
	}
	// A negative threshold means "score but do not gate".
	open := BuildClient(r, ClientOptions{Threshold: -1, Enrich: true})
	if len(open.Withheld) != 0 || len(open.Findings) != len(r.Findings) {
		t.Fatalf("a negative threshold withheld %d findings", len(open.Withheld))
	}
}

func TestGatedArtefactTotalsDescribeWhatShipped(t *testing.T) {
	// The header must not promise evidence the client did not receive.
	r := qualityFixture(t)
	strict := BuildClient(r, ClientOptions{Threshold: 100, Enrich: true})
	want, wantBytes := artifactTotals(strict.Findings)
	if strict.Totals.Artifacts != want || strict.Totals.ArtifactBytes != wantBytes {
		t.Fatalf("gated artefact totals describe the ungated set: %d/%d, want %d/%d",
			strict.Totals.Artifacts, strict.Totals.ArtifactBytes, want, wantBytes)
	}
	if strict.Totals.Artifacts >= r.Totals.Artifacts && len(strict.Withheld) > 0 {
		t.Fatalf("withholding findings did not reduce the advertised artefact count (%d vs %d)",
			strict.Totals.Artifacts, r.Totals.Artifacts)
	}
}

func TestDeriveReproNeedsARecordedExchange(t *testing.T) {
	if _, ok := deriveRepro(nil); ok {
		t.Fatal("a repro was derived from no exchange")
	}
	if _, ok := deriveRepro([]evidence.Record{{Method: "GET"}}); ok {
		t.Fatal("a repro was derived from a record with no URL")
	}
	got, ok := deriveRepro([]evidence.Record{{
		Method: http.MethodPost, URL: "http://127.0.0.1:8080/s?q=1'", Status: 500,
		RequestBody: "name=a'b", EvidenceID: "EV-9",
		// A redacted header must not be replayed into the command.
		RequestHeaders: http.Header{"Authorization": []string{"[REDACTED]"}},
	}})
	if !ok {
		t.Fatal("deriveRepro refused a complete record")
	}
	for _, want := range []string{"curl -i", "-X POST", "--data-raw 'name=a'", "EV-9", "expect HTTP 500"} {
		if !strings.Contains(got, want) {
			t.Fatalf("derived repro %q is missing %q", got, want)
		}
	}
	if strings.Contains(got, "REDACTED") || strings.Contains(got, "Authorization") {
		t.Fatalf("derived repro replays a redacted header, so it would not run: %q", got)
	}
}

func TestShellQuoteSurvivesAwkwardValues(t *testing.T) {
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("shellQuote(%q) = %q", "a'b", got)
	}
}

func TestEvidenceFloorBlocksAProseOnlyPass(t *testing.T) {
	// The exact regression the floor exists for: repro + impact + CVSS sum to
	// 60, hit the threshold, and must still not ship.
	f := FindingView{
		Repro: "steps", Impact: "consequence",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSS: 9.8,
	}
	q := ScoreFinding(f, 0)
	if q.Score < DefaultThreshold {
		t.Fatalf("fixture no longer reaches the threshold (%d); the regression it guards is gone", q.Score)
	}
	if q.ReportReady {
		t.Fatal("a finding with no captured proof cleared the gate on prose alone")
	}
	if !q.BelowEvidenceFloor {
		t.Fatal("the evidence floor was not recorded as the reason")
	}
	if !strings.Contains(q.Reason(), "no captured proof") {
		t.Fatalf("reason does not name the real remedy: %q", q.Reason())
	}
	// Give it captured traffic and the same finding ships.
	f.EvidenceRecords = []evidence.Record{{URL: "http://127.0.0.1:8080/x"}}
	if q := ScoreFinding(f, 0); !q.ReportReady || q.BelowEvidenceFloor {
		t.Fatalf("captured proof did not lift the floor: %+v", q)
	}
}
