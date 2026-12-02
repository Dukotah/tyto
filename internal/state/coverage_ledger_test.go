package state

import (
	"testing"
	"time"
)

func TestCoverageOfRollsUpToolsAndTimes(t *testing.T) {
	s := New()
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	s.AddCoverage(CoverageAnchor{AssetRef: "http://127.0.0.1:8080/login", Kind: CoverageAction,
		Ref: "webcheck", Tool: "webcheck", Direction: "header audit", At: t0})
	s.AddCoverage(CoverageAnchor{AssetRef: "HTTP://127.0.0.1:8080/login", Kind: CoverageAction,
		Ref: "sqliexploit", Tool: "sqliexploit", At: t0.Add(time.Minute)})
	s.AddFinding(Finding{ID: "f1", Title: "sqli", Target: "http://127.0.0.1:8080/login",
		Tool: "sqliexploit", FoundAt: t0.Add(2 * time.Minute)})

	row, ok := s.CoverageOf("http://127.0.0.1:8080/LOGIN")
	if !ok {
		t.Fatal("CoverageOf should find the asset (normalized lookup)")
	}
	if row.Actions != 2 || row.Findings != 1 {
		t.Errorf("actions/findings = %d/%d, want 2/1", row.Actions, row.Findings)
	}
	if len(row.Tools) != 2 || row.Tools[0] != "sqliexploit" || row.Tools[1] != "webcheck" {
		t.Errorf("tools = %v, want [sqliexploit webcheck]", row.Tools)
	}
	if len(row.Directions) != 1 || row.Directions[0] != "header audit" {
		t.Errorf("directions = %v, want [header audit]", row.Directions)
	}
	if !row.First.Equal(t0) || !row.Last.Equal(t0.Add(2*time.Minute)) {
		t.Errorf("first/last = %v/%v, want %v/%v", row.First, row.Last, t0, t0.Add(2*time.Minute))
	}
	if _, ok := s.CoverageOf("http://127.0.0.1:8080/other"); ok {
		t.Error("an untouched asset must not have a coverage row")
	}
}

func TestCoverageByAssetIsSortedAndComplete(t *testing.T) {
	s := New()
	for _, ref := range []string{"c.example.com", "a.example.com", "b.example.com"} {
		s.AddCoverage(CoverageAnchor{AssetRef: ref, Kind: CoverageAction, Ref: "httpx", Tool: "httpx"})
	}
	rows := s.CoverageByAsset()
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	for i, want := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if rows[i].AssetRef != want {
			t.Errorf("row %d = %q, want %q", i, rows[i].AssetRef, want)
		}
	}
}

// TestUntestedAssetsAnswersTheNeverTestedParam is C3's reason to exist: a param
// discovered and never checked must be nameable.
func TestUntestedAssetsAnswersTheNeverTestedParam(t *testing.T) {
	s := New()
	s.SetDiscoveryContext("formfind", "formfind", "127.0.0.1")
	s.Observe(Observation{Kind: KindEndpoint, Value: "http://127.0.0.1:8080/search"})
	s.Observe(Observation{Kind: KindParam, Value: "q",
		Attrs: map[string]string{"endpoint": "http://127.0.0.1:8080/search"}})
	s.Observe(Observation{Kind: KindParam, Value: "debug",
		Attrs: map[string]string{"endpoint": "http://127.0.0.1:8080/search"}})
	// Only "q" was ever tested. A param's graph value is qualified by its
	// endpoint ("<endpoint>#<name>"), which is what makes two params of the same
	// name on different endpoints separately answerable.
	s.AddCoverage(CoverageAnchor{AssetRef: "http://127.0.0.1:8080/search#q",
		Kind: CoverageAction, Ref: "webinject", Tool: "webinject"})

	var sawDebug, sawQ bool
	for _, n := range s.UntestedAssets() {
		if n.Kind == KindParam && n.Value == "http://127.0.0.1:8080/search#debug" {
			sawDebug = true
		}
		if n.Kind == KindParam && n.Value == "http://127.0.0.1:8080/search#q" {
			sawQ = true
		}
	}
	if !sawDebug {
		t.Error(`UntestedAssets must name the never-tested param "debug"`)
	}
	if sawQ {
		t.Error(`the tested param "q" must not be listed as untested`)
	}

	st := s.CoverageLedger()
	if st.GraphAssets == 0 || st.Untested == 0 {
		t.Fatalf("ledger stats = %+v, want a surface with untested assets", st)
	}
	if st.Checked+st.Untested != st.GraphAssets {
		t.Errorf("checked(%d)+untested(%d) != surface(%d)", st.Checked, st.Untested, st.GraphAssets)
	}
	if st.Tools != 1 {
		t.Errorf("tools = %d, want 1", st.Tools)
	}
	// A finding node is a result, not a surface, and must not count as untested.
	s.AddFinding(Finding{ID: "f1", Title: "reflected", Target: "http://127.0.0.1:8080/search"})
	for _, n := range s.UntestedAssets() {
		if n.Kind == KindFinding {
			t.Error("a finding node must never be reported as an untested asset")
		}
	}
}

// TestCoverageToolIsNotPartOfTheDedupKey pins the choice: re-touching an asset
// with the same tool key is one row, so the ledger does not inflate.
func TestCoverageToolIsNotPartOfTheDedupKey(t *testing.T) {
	s := New()
	a := CoverageAnchor{AssetRef: "h", Kind: CoverageAction, Ref: "nmap", Tool: "nmap"}
	if !s.AddCoverage(a) {
		t.Fatal("first anchor should be new")
	}
	b := a
	b.Tool = "nmap-but-renamed"
	if s.AddCoverage(b) {
		t.Fatal("same (asset, kind, ref, direction) with a different tool must dedup")
	}
}
