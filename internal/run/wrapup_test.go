package run

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

func wrapSession(t *testing.T, term Terminal) *Session {
	t.Helper()
	s, err := NewSession(testEngagement(), Budget{MaxCycles: 3})
	if err != nil {
		t.Fatal(err)
	}
	s.Usage = Ledger{Cycles: 1, Actions: 4, ModelCalls: 1, Requests: 9}
	s.Terminal = term
	s.EndedAt = time.Now().UTC()
	return s
}

// TestWrapUpOnAnInterruptedRunStillProducesAReport is item B8's done-when: the
// run was stopped by the operator mid-flight, and the deliverable is complete,
// scored and clearly banner-marked as partial.
func TestWrapUpOnAnInterruptedRunStillProducesAReport(t *testing.T) {
	st := seedState(t)
	sess := wrapSession(t, Terminal{Reason: ReasonBlockedOnOperator, Detail: "SIGINT"})
	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st, Session: sess})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Partial {
		t.Fatal("a run stopped by the operator must produce a PARTIAL report")
	}
	if !strings.Contains(res.Markdown, PartialBanner) {
		t.Fatalf("the partial banner must be the first thing a reader sees:\n%s", res.Markdown[:200])
	}
	if !strings.HasPrefix(res.Markdown, PartialBanner) {
		t.Fatal("the banner must come before the report body, not after it")
	}
	if res.Scored != len(res.Report.Findings) || res.Scored == 0 {
		t.Fatalf("every finding must carry a quality score: %d scored of %d", res.Scored, len(res.Report.Findings))
	}
	// The findings gathered before the interruption are all still in the report.
	if len(res.Report.Findings) != 2 {
		t.Fatalf("an interrupted run must not lose findings: got %d, want 2", len(res.Report.Findings))
	}
	for _, want := range []string{"SQL injection", "Run summary", "Budget ledger", "blocked_on_operator", "Objectives"} {
		if !strings.Contains(res.Markdown, want) {
			t.Fatalf("the partial report is missing %q", want)
		}
	}
}

// TestWrapUpWithholdsNothing is the wave-12 lesson applied: a MANDATORY pass must
// not drop findings. Scoring is shown; gating stays the operator's explicit,
// separate choice.
func TestWrapUpWithholdsNothing(t *testing.T) {
	st := state.New()
	// A finding with no evidence, no repro and no impact — exactly the shape the
	// quality gate would withhold.
	st.AddFinding(state.Finding{ID: "F-weak", Title: "Server-side template injection",
		Severity: state.SeverityHigh, Target: "127.0.0.1:8080", Tool: "ssti", Validated: true})
	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st,
		Session: wrapSession(t, Terminal{Reason: ReasonGoalsMet})})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.Withheld) != 0 {
		t.Fatalf("the mandatory wrap-up must withhold nothing, withheld %d", len(res.Report.Withheld))
	}
	if len(res.Report.Findings) != 1 {
		t.Fatalf("the sub-threshold finding must still be in the report, got %d", len(res.Report.Findings))
	}
	if res.Report.Findings[0].Quality == nil {
		t.Fatal("it must still be scored, so the weakness is visible")
	}
	if !strings.Contains(res.Markdown, "Server-side template injection") {
		t.Fatal("the finding must appear in the rendered report")
	}
}

// TestDedupMergesNearDuplicates — state already dedups exact (target, title)
// matches, so the pass exists for the near-misses two code paths produce.
func TestDedupMergesNearDuplicates(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{ID: "F-1", Title: "Missing  security headers.",
		Severity: state.SeverityLow, Target: "127.0.0.1:8080", Tool: "headers",
		Repro: "curl -I http://127.0.0.1:8080/"})
	st.AddFinding(state.Finding{ID: "F-2", Title: "Missing security headers",
		Severity: state.SeverityMedium, Target: "127.0.0.1:8080", Tool: "headers",
		Validated: true, Impact: "Clickjacking and MIME sniffing remain possible."})
	// A genuinely different issue on the same target must NOT be merged.
	st.AddFinding(state.Finding{ID: "F-3", Title: "SQL injection",
		Severity: state.SeverityHigh, Target: "127.0.0.1:8080", Tool: "sqli"})
	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st,
		Session: wrapSession(t, Terminal{Reason: ReasonGoalsMet})})
	if err != nil {
		t.Fatal(err)
	}
	if res.Deduped != 1 {
		t.Fatalf("the two spellings of one issue should merge once, got %d merges", res.Deduped)
	}
	if len(res.Report.Findings) != 2 {
		t.Fatalf("want 2 findings after dedup (headers + sqli), got %d", len(res.Report.Findings))
	}
	var headers *struct {
		sev       string
		validated bool
		repro     string
		impact    string
	}
	for _, f := range res.Report.Findings {
		if f.Tool == "headers" {
			headers = &struct {
				sev       string
				validated bool
				repro     string
				impact    string
			}{f.Severity, f.Validated, f.Repro, f.Impact}
		}
	}
	if headers == nil {
		t.Fatal("the merged finding disappeared")
	}
	// The merge keeps the stronger claim on every axis.
	if headers.sev != "medium" {
		t.Fatalf("merge must keep the higher severity, got %q", headers.sev)
	}
	if !headers.validated {
		t.Fatal("merge must keep validation if either copy was validated")
	}
	if headers.repro == "" || headers.impact == "" {
		t.Fatalf("merge must keep both copies' filled fields: repro=%q impact=%q", headers.repro, headers.impact)
	}
	if res.Report.Totals.Findings != 2 {
		t.Fatalf("the header totals must be recounted after a merge, got %d", res.Report.Totals.Findings)
	}
}

func TestNormalizeTitle(t *testing.T) {
	cases := [][2]string{
		{"Missing  security headers.", "missing security headers"},
		{"MISSING SECURITY HEADERS", "missing security headers"},
		{"missing-security-headers!", "missing security headers"},
		{"  SQL  Injection  ", "sql injection"},
	}
	for _, c := range cases {
		if got := normalizeTitle(c[0]); got != c[1] {
			t.Fatalf("normalizeTitle(%q) = %q, want %q", c[0], got, c[1])
		}
	}
	if normalizeTitle("SQL injection") == normalizeTitle("Command injection") {
		t.Fatal("different issues must not normalize to the same key")
	}
}

// TestFillMissingEvidenceBindsUnreferencedTraffic covers the common real cause of
// an unproven finding: the adapter captured the exchange and never called
// Associate.
func TestFillMissingEvidenceBindsUnreferencedTraffic(t *testing.T) {
	arch := evidence.NewMemStore()
	arch.Put(evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/?q=%27", Status: 500,
		Host: "127.0.0.1:8080", Tool: "sqli", CapturedAt: time.Now().UTC(),
		ResponseHeaders: http.Header{"Content-Type": {"text/html"}}})
	arch.Put(evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/", Status: 200,
		Host: "127.0.0.1:8080", Tool: "headers", CapturedAt: time.Now().UTC()})

	st := state.New()
	st.AddFinding(state.Finding{ID: "F-sqli", Title: "SQL injection", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080/", Tool: "sqli", Validated: true})

	if n := len(arch.For("F-sqli")); n != 0 {
		t.Fatalf("precondition: the finding should start with no evidence, has %d", n)
	}
	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st, Evidence: arch,
		Session: wrapSession(t, Terminal{Reason: ReasonGoalsMet})})
	if err != nil {
		t.Fatal(err)
	}
	if res.EvidenceFilled != 1 {
		t.Fatalf("the sqli exchange should be attributed to the sqli finding, filled %d", res.EvidenceFilled)
	}
	if n := len(arch.For("F-sqli")); n != 1 {
		t.Fatalf("the finding should now cite 1 exchange, cites %d", n)
	}
	// It must NOT have grabbed the other tool's traffic.
	for _, rec := range arch.For("F-sqli") {
		if rec.Tool != "sqli" {
			t.Fatalf("attribution crossed tools: bound a %q exchange", rec.Tool)
		}
	}
	// Attribution is circumstantial and the report must say so.
	if !strings.Contains(res.Markdown, "circumstantial") {
		t.Fatal("the report must label filled evidence as circumstantial attribution")
	}
}

// TestFillDoesNotFabricateValidation — filling evidence must never upgrade a
// finding's proof claim. Only a tool's direct observation sets Validated.
func TestFillDoesNotFabricateValidation(t *testing.T) {
	arch := evidence.NewMemStore()
	arch.Put(evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/", Status: 200,
		Host: "127.0.0.1:8080", Tool: "guess", CapturedAt: time.Now().UTC()})
	st := state.New()
	st.AddFinding(state.Finding{ID: "F-maybe", Title: "Possible issue", Severity: state.SeverityLow,
		Target: "http://127.0.0.1:8080/", Tool: "guess", Validated: false})
	res, err := WrapUp(WrapUpInput{Engagement: testEngagement(), State: st, Evidence: arch,
		Session: wrapSession(t, Terminal{Reason: ReasonGoalsMet})})
	if err != nil {
		t.Fatal(err)
	}
	if res.EvidenceFilled != 1 {
		t.Fatalf("expected the exchange to be attributed, filled %d", res.EvidenceFilled)
	}
	for _, f := range res.Report.Findings {
		if f.Validated {
			t.Fatal("filling evidence must not make an unvalidated finding validated")
		}
	}
}

func TestWrapUpNeedsState(t *testing.T) {
	if _, err := WrapUp(WrapUpInput{}); err == nil {
		t.Fatal("wrap-up with no state must fail loudly rather than write an empty deliverable")
	}
}

// TestPartialWhenGoalsUnmet — "the planner ran out of ideas" must not read like
// "the objectives were met".
func TestPartialWhenGoalsUnmet(t *testing.T) {
	s := wrapSession(t, Terminal{Reason: ReasonGoalsMet, Detail: "planner proposed no further actions"})
	s.Goals = Decompose([]string{"Assess the API"})
	if !s.Partial() {
		t.Fatal("a goals_met ending with 0/4 sub-goals met must still be a partial report")
	}
	for i := range s.Goals.Goals {
		if len(s.Goals.Children(s.Goals.Goals[i].ID)) == 0 {
			s.Goals.Goals[i].Status = GoalMet
		}
	}
	if s.Partial() {
		t.Fatal("a goals_met ending with every sub-goal met is a complete report")
	}
	var nilSession *Session
	if !nilSession.Partial() {
		t.Fatal("no session at all is the most partial case of them all")
	}
}
