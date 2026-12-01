package cvss

import (
	"strings"
	"testing"
)

// TestEveryTableVectorParses is the parser test H3 requires: every vector tyto
// can emit is fed through the real parser. The totals are DERIVED from the
// tables, never hardcoded, so adding a rule without a valid vector fails here.
func TestEveryTableVectorParses(t *testing.T) {
	rules := ClassRules()
	if len(rules) == 0 {
		t.Fatal("class table is empty: H3 would ship nothing")
	}
	checked := 0
	for _, r := range rules {
		score, err := BaseScore(r.Vector)
		if err != nil {
			t.Errorf("class rule %s/%s: vector %q does not parse: %v", r.Tool, r.Title, r.Vector, err)
			continue
		}
		if !strings.HasPrefix(r.Vector, "CVSS:3.1/") {
			t.Errorf("class rule %s/%s: vector %q omits the version prefix", r.Tool, r.Title, r.Vector)
		}
		if r.Why == "" {
			t.Errorf("class rule %s/%s: no justification for the metric choices", r.Tool, r.Title)
		}
		if got := Severity(score); got != r.Severity {
			t.Errorf("class rule %s/%s: vector %q scores %.1f (%s) but the table claims %s",
				r.Tool, r.Title, r.Vector, score, got, r.Severity)
		}
		checked++
	}
	if checked != len(rules) {
		t.Errorf("checked %d of %d class rules", checked, len(rules))
	}

	bands := SeverityBands()
	if len(bands) == 0 {
		t.Fatal("severity-band table is empty: Classify could return no vector")
	}
	for sev, vector := range bands {
		if _, err := BaseScore(vector); err != nil {
			t.Errorf("severity band %q: vector %q does not parse: %v", sev, vector, err)
		}
	}
}

// TestSeverityBandsLandInTheirOwnBand keeps a band default from contradicting the
// severity it was derived from: a "low" finding must not come out medium.
func TestSeverityBandsLandInTheirOwnBand(t *testing.T) {
	want := map[string]string{
		"critical": "critical", "high": "high", "medium": "medium",
		"low": "low", "info": "none", "none": "none",
	}
	bands := SeverityBands()
	for sev, vector := range bands {
		score, err := BaseScore(vector)
		if err != nil {
			t.Fatalf("band %q unparseable: %v", sev, err)
		}
		expect, ok := want[sev]
		if !ok {
			t.Fatalf("band %q has no expectation recorded; add one deliberately", sev)
		}
		if got := Severity(score); got != expect {
			t.Errorf("band %q: vector scores %.1f (%s), want band %s", sev, score, got, expect)
		}
	}
	// Totality: every expectation must correspond to a real band, so a renamed
	// band cannot leave a stale expectation passing.
	for sev := range want {
		if _, ok := bands[sev]; !ok {
			t.Errorf("expectation for band %q but no such band in the table", sev)
		}
	}
}

// TestClassifyAlwaysReturnsAVector is the "no finding ships without a vector"
// invariant at the classifier level, including for inputs nothing in the table
// matches.
func TestClassifyAlwaysReturnsAVector(t *testing.T) {
	cases := []struct{ tool, title, sev, adapter string }{
		{"webcheck", "Missing security header: Content-Security-Policy", "medium", ""},
		{"dotgit", "Exposed .git directory", "high", ""},
		{"graphqlcheck", "No GraphQL endpoint found", "info", ""},
		{"", "", "", ""},
		{"a-tool-that-does-not-exist", "something new", "high", ""},
		{"a-tool-that-does-not-exist", "something new", "not-a-severity", ""},
		{"webinject", "Reflected XSS in parameter q", "high", "garbage-vector"},
	}
	for _, c := range cases {
		a := Classify(c.tool, c.title, c.sev, c.adapter)
		if a.Vector == "" {
			t.Fatalf("Classify(%q,%q,%q,%q) returned no vector", c.tool, c.title, c.sev, c.adapter)
		}
		if _, err := BaseScore(a.Vector); err != nil {
			t.Errorf("Classify(%q,%q,%q) returned unparseable %q: %v", c.tool, c.title, c.sev, a.Vector, err)
		}
		if a.Why == "" {
			t.Errorf("Classify(%q,%q,%q) returned a vector with no justification", c.tool, c.title, c.sev)
		}
	}
}

// TestAdapterVectorWins: a vector from the tool that observed the condition is
// never replaced by a class default.
func TestAdapterVectorWins(t *testing.T) {
	const adapter = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"
	a := Classify("webinject", "SQL injection (error-based) in parameter id", "high", adapter)
	if a.Vector != adapter {
		t.Fatalf("adapter vector replaced: got %q", a.Vector)
	}
	if a.Source != SourceAdapter || a.Derived() {
		t.Fatalf("adapter vector marked derived: source=%s", a.Source)
	}
}

// TestInfoFindingsGetTheZeroVector: a negative result must not inherit its
// tool's class vector, which would turn "no GraphQL endpoint found" into a
// GraphQL exposure.
func TestInfoFindingsGetTheZeroVector(t *testing.T) {
	a := Classify("graphqlcheck", "No GraphQL endpoint found", "info", "")
	if a.Vector != ZeroVector {
		t.Fatalf("info finding got %q, want the zero vector", a.Vector)
	}
	if a.Score != 0 || a.Severity != "none" {
		t.Fatalf("zero vector scored %.1f (%s)", a.Score, a.Severity)
	}
}

// TestClassRuleSpecificityOrder: a title-qualified rule must beat the catch-all
// rule for the same tool, or the refinements are dead code.
func TestClassRuleSpecificityOrder(t *testing.T) {
	xss := Classify("webinject", "Reflected XSS in parameter q", "high", "")
	sqli := Classify("webinject", "SQL injection (error-based) in parameter id", "critical", "")
	if xss.Vector == sqli.Vector {
		t.Fatalf("XSS and SQLi resolved to the same vector %q", xss.Vector)
	}
	if sqli.Score <= xss.Score {
		t.Errorf("SQLi (%.1f) should outscore reflected XSS (%.1f)", sqli.Score, xss.Score)
	}
	hdr := Classify("webcheck", "Missing security header: Content-Security-Policy", "medium", "")
	disc := Classify("webcheck", "Server version disclosed", "low", "")
	if hdr.Score <= disc.Score {
		t.Errorf("a missing header (%.1f) should outscore version disclosure (%.1f)", hdr.Score, disc.Score)
	}
}

// TestInternalOnlyContextLowersTheAttackVector checks the engagement-context
// adjustment: an internal-only engagement is AV:A, never AV:N, and the
// adjustment only ever lowers the score.
func TestInternalOnlyContextLowersTheAttackVector(t *testing.T) {
	base := Classify("dotgit", "Exposed .git directory", "high", "")
	adj := Context{InternalOnly: true}.Apply(base)
	if !strings.Contains(adj.Vector, "AV:A") {
		t.Fatalf("internal-only context left the vector at %q", adj.Vector)
	}
	if adj.Score >= base.Score {
		t.Errorf("context adjustment raised the score: %.1f -> %.1f", base.Score, adj.Score)
	}
	if adj.ContextNote == "" {
		t.Error("adjustment applied with no note explaining it")
	}
	if _, err := BaseScore(adj.Vector); err != nil {
		t.Errorf("adjusted vector %q does not parse: %v", adj.Vector, err)
	}
	// No context, no change.
	same := Context{}.Apply(base)
	if same.Vector != base.Vector || same.ContextNote != "" {
		t.Errorf("empty context changed the vector: %q", same.Vector)
	}
	// An already-Adjacent vector is left alone.
	local := Assessment{Vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", Score: 6.2}
	if got := (Context{InternalOnly: true}).Apply(local); got.Vector != local.Vector {
		t.Errorf("non-network vector adjusted to %q", got.Vector)
	}
}

// TestRewriteMetricPreservesOrder guards the vector rewrite against mangling the
// rest of the string.
func TestRewriteMetricPreservesOrder(t *testing.T) {
	in := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	out := rewriteMetric(in, "AV", "A")
	if out != "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" {
		t.Fatalf("rewrite produced %q", out)
	}
	// The "A" (availability) metric must not be hit by the "AV" rewrite.
	if strings.Contains(out, "A:A") {
		t.Fatal("rewrite corrupted the availability metric")
	}
}
