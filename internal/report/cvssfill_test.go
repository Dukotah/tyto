package report

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/cvss"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

// publicEngagement is an engagement whose scope is a routable host, so no
// internal-only context adjustment applies.
func publicEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		ID: "E-1", Client: "Client",
		Scope: engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetDomain, Value: "example.test"}}},
	}
}

func labEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		ID: "E-2", Client: "Lab",
		Scope: engagement.Scope{InScope: []engagement.Target{
			{Type: engagement.TargetURL, Value: "http://127.0.0.1:8080"},
			{Type: engagement.TargetIP, Value: "127.0.0.1"},
		}},
	}
}

// TestNoFindingShipsWithoutAVector is H3's done-when, asserted over one finding
// per severity for every tool in the class table PLUS tools that are not in it,
// with the totals derived from the table rather than hardcoded.
func TestNoFindingShipsWithoutAVector(t *testing.T) {
	st := state.New()
	severities := []state.Severity{
		state.SeverityInfo, state.SeverityLow, state.SeverityMedium,
		state.SeverityHigh, state.SeverityCritical,
	}
	n := 0
	add := func(tool, title string, sev state.Severity) {
		// Unique per (tool, title, severity): state dedups on (target, title).
		title = tool + ": " + title
		if !st.AddFinding(state.Finding{
			ID: tool + title + sev.String(), Title: title, Tool: tool, Severity: sev,
			Target: "http://127.0.0.1:8080", Validated: true,
		}) {
			t.Fatalf("fixture finding %q was deduplicated; the coverage total would be wrong", title)
		}
		n++
	}
	// Every tool named in the class table, at every severity.
	for _, r := range cvss.ClassRules() {
		for _, sev := range severities {
			add(r.Tool, r.Title+" probe "+sev.String(), sev)
		}
	}
	// And tools the table has never heard of, so the band fallback is exercised.
	for _, sev := range severities {
		add("a-brand-new-adapter", "something nobody classified "+sev.String(), sev)
	}
	if n == 0 {
		t.Fatal("fixture built no findings")
	}

	r := Build(publicEngagement(), st)
	if len(r.Findings) != n {
		t.Fatalf("built %d finding views from %d findings", len(r.Findings), n)
	}
	for _, f := range r.Findings {
		if f.CVSSVector == "" {
			t.Fatalf("finding %q (%s/%s) shipped with no CVSS vector", f.Title, f.Tool, f.Severity)
		}
		score, err := cvss.BaseScore(f.CVSSVector)
		if err != nil {
			t.Fatalf("finding %q shipped unparseable vector %q: %v", f.Title, f.CVSSVector, err)
		}
		if score != f.CVSS {
			t.Errorf("finding %q: vector scores %.1f but the report says %.1f", f.Title, score, f.CVSS)
		}
		if f.CVSSSeverity != cvss.Severity(score) {
			t.Errorf("finding %q: vector band %q disagrees with the score %.1f", f.Title, f.CVSSSeverity, score)
		}
		if f.CVSSSource == "" || f.CVSSNote == "" {
			t.Errorf("finding %q: vector with no source/justification", f.Title)
		}
		// Nothing here was adapter-supplied, so everything must say so.
		if !f.CVSSDerived || f.CVSSSource == "adapter" {
			t.Errorf("finding %q: derived vector presented as adapter-supplied", f.Title)
		}
	}
}

// TestAdapterVectorSurvivesTheReport: a vector an adapter wrote reaches the
// report byte-identical and labelled as observed.
func TestAdapterVectorSurvivesTheReport(t *testing.T) {
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "F-1", Title: "Reflected XSS in parameter q", Tool: "webinject",
		Severity: state.SeverityHigh, Target: "http://127.0.0.1:8080", CVSS: vector, Validated: true,
	})
	r := Build(publicEngagement(), st)
	f := r.Findings[0]
	if f.CVSSVector != vector {
		t.Fatalf("adapter vector changed: %q", f.CVSSVector)
	}
	if f.CVSSDerived || f.CVSSSource != string(cvss.SourceAdapter) {
		t.Fatalf("adapter vector mislabelled: derived=%v source=%q", f.CVSSDerived, f.CVSSSource)
	}
}

// TestUnparseableAdapterVectorIsReplacedNotDropped: before H3 a malformed
// adapter vector silently left the finding with no vector at all.
func TestUnparseableAdapterVectorIsReplacedNotDropped(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "F-1", Title: "Exposed .git directory", Tool: "dotgit",
		Severity: state.SeverityHigh, Target: "http://127.0.0.1:8080",
		CVSS: "CVSS:9.9/NOPE", Validated: true,
	})
	f := Build(publicEngagement(), st).Findings[0]
	if f.CVSSVector == "" || f.CVSSVector == "CVSS:9.9/NOPE" {
		t.Fatalf("malformed adapter vector left %q", f.CVSSVector)
	}
	if !f.CVSSDerived {
		t.Fatal("replacement vector claims to be adapter-supplied")
	}
}

// TestEngagementContextAdjustsOnlyInternalOnlyScopes checks the
// engagement-context half of H3 end to end through Build.
func TestEngagementContextAdjustsOnlyInternalOnlyScopes(t *testing.T) {
	st := state.New()
	st.AddFinding(state.Finding{
		ID: "F-1", Title: "Exposed .git directory", Tool: "dotgit",
		Severity: state.SeverityHigh, Target: "http://127.0.0.1:8080", Validated: true,
	})

	pub := Build(publicEngagement(), st).Findings[0]
	if !strings.Contains(pub.CVSSVector, "AV:N") {
		t.Fatalf("routable scope should keep AV:N, got %q", pub.CVSSVector)
	}

	lab := Build(labEngagement(), st).Findings[0]
	if !strings.Contains(lab.CVSSVector, "AV:A") {
		t.Fatalf("loopback-only scope should adjust to AV:A, got %q", lab.CVSSVector)
	}
	if lab.CVSS >= pub.CVSS {
		t.Errorf("internal-only adjustment did not lower the score: %.1f -> %.1f", pub.CVSS, lab.CVSS)
	}
	if !strings.Contains(lab.CVSSNote, "engagement context") {
		t.Errorf("adjustment not disclosed in the note: %q", lab.CVSSNote)
	}
}

// TestIsPrivateTargetClassification pins the scope-derived context, including
// the cases that must NOT count as internal.
func TestIsPrivateTargetClassification(t *testing.T) {
	cases := []struct {
		target engagement.Target
		want   bool
	}{
		{engagement.Target{Type: engagement.TargetIP, Value: "127.0.0.1"}, true},
		{engagement.Target{Type: engagement.TargetIP, Value: "10.1.2.3"}, true},
		{engagement.Target{Type: engagement.TargetIP, Value: "192.168.5.5"}, true},
		{engagement.Target{Type: engagement.TargetIP, Value: "8.8.8.8"}, false},
		{engagement.Target{Type: engagement.TargetURL, Value: "http://127.0.0.1:8080"}, true},
		{engagement.Target{Type: engagement.TargetURL, Value: "https://example.test"}, false},
		{engagement.Target{Type: engagement.TargetCIDR, Value: "10.0.0.0/24"}, true},
		{engagement.Target{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}, false},
		// A hostname is never credited as internal: that would depend on DNS at
		// render time.
		{engagement.Target{Type: engagement.TargetDomain, Value: "intranet.local"}, false},
	}
	for _, c := range cases {
		if got := isPrivateTarget(c.target); got != c.want {
			t.Errorf("isPrivateTarget(%s %q) = %v, want %v", c.target.Type, c.target.Value, got, c.want)
		}
	}
	// One routable target in scope disables the adjustment entirely.
	mixed := &engagement.Engagement{Scope: engagement.Scope{InScope: []engagement.Target{
		{Type: engagement.TargetIP, Value: "127.0.0.1"},
		{Type: engagement.TargetIP, Value: "8.8.8.8"},
	}}}
	if engagementCVSSContext(mixed).InternalOnly {
		t.Error("a mixed scope was treated as internal-only")
	}
	if engagementCVSSContext(nil).InternalOnly {
		t.Error("a nil engagement was treated as internal-only")
	}
	if engagementCVSSContext(&engagement.Engagement{}).InternalOnly {
		t.Error("an empty scope was treated as internal-only")
	}
}

// TestDerivedVectorsScoreLessThanObserved keeps H3 from making the quality
// scorer's CVSS dimension free.
func TestDerivedVectorsScoreLessThanObserved(t *testing.T) {
	observed := scoreCVSS(FindingView{CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CVSS: 7.5})
	derived := scoreCVSS(FindingView{CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CVSS: 7.5,
		CVSSDerived: true, CVSSSource: "class"})
	none := scoreCVSS(FindingView{})
	if !(observed.Points > derived.Points && derived.Points > none.Points) {
		t.Fatalf("CVSS dimension does not rank observed > derived > absent: %d/%d/%d",
			observed.Points, derived.Points, none.Points)
	}
	if observed.Points != WeightCVSS {
		t.Errorf("an observed vector should score the full %d, got %d", WeightCVSS, observed.Points)
	}
}
