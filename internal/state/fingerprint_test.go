package state

import (
	"testing"
	"time"
)

func TestFingerprintIsStableAcrossRunNoise(t *testing.T) {
	a := Finding{Title: "SQL injection in search", Target: "http://127.0.0.1:8080/search",
		Param: "q", Evidence: "sqlite error after 3 payloads in 41ms, session a1b2c3d4e5f6"}
	b := Finding{Title: "SQL injection in search", Target: "http://127.0.0.1:8080/search/",
		Param: "q", Evidence: "sqlite error after 7 payloads in 912ms, session ff00aa11bb22"}
	if a.ComputeFingerprint() != b.ComputeFingerprint() {
		t.Errorf("run-to-run noise changed the identity:\n%v\n%v",
			a.FingerprintParts(), b.FingerprintParts())
	}
}

func TestFingerprintSeparatesDifferentFacts(t *testing.T) {
	base := Finding{Title: "SQL injection", Target: "http://h/s", Param: "q", Evidence: "err"}
	for _, tc := range []struct {
		name string
		mod  func(Finding) Finding
	}{
		{"class", func(f Finding) Finding { f.Title = "Reflected XSS"; return f }},
		{"asset", func(f Finding) Finding { f.Target = "http://h/other"; return f }},
		{"param", func(f Finding) Finding { f.Param = "id"; return f }},
		{"evidence shape", func(f Finding) Finding { f.Evidence = "wholly different proof text"; return f }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mod(base).ComputeFingerprint() == base.ComputeFingerprint() {
				t.Errorf("a different %s must not share the fingerprint", tc.name)
			}
		})
	}
}

// TestRerunUpdatesInsteadOfDuplicating is C5's done-when in miniature: the same
// finding, seen again, is one finding with a bumped last_seen.
func TestRerunUpdatesInsteadOfDuplicating(t *testing.T) {
	s := New()
	t0 := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	f := Finding{ID: "f1", Title: "Missing security headers", Target: "http://127.0.0.1:8080/",
		Tool: "webcheck", Severity: SeverityLow, Evidence: "no CSP", FoundAt: t0}
	if !s.AddFinding(f) {
		t.Fatal("first sighting should be new")
	}
	again := f
	again.ID = "f2" // a fresh run mints a new row id; identity is the fingerprint
	again.FoundAt = t0.Add(time.Hour)
	again.LastSeen = t0.Add(time.Hour)
	again.Validated = true
	again.Repro = "curl -I http://127.0.0.1:8080/"
	if s.AddFinding(again) {
		t.Fatal("a re-sighting must not be reported as a new finding")
	}
	got := s.Findings()
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	if !got[0].FoundAt.Equal(t0) {
		t.Errorf("FoundAt = %v, want the EARLIEST sighting %v", got[0].FoundAt, t0)
	}
	if !got[0].LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("LastSeen = %v, want it bumped to %v", got[0].LastSeen, t0.Add(time.Hour))
	}
	if got[0].Occurrences != 2 {
		t.Errorf("Occurrences = %d, want 2", got[0].Occurrences)
	}
	if !got[0].Validated {
		t.Error("a later sighting that validated the issue must upgrade it")
	}
	if got[0].Repro == "" {
		t.Error("detail the later sighting added must be filled in")
	}
	if got[0].Age() != time.Hour {
		t.Errorf("Age = %v, want 1h", got[0].Age())
	}
	if _, ok := s.FindingByFingerprint(got[0].Fingerprint); !ok {
		t.Error("the finding must be reachable by its fingerprint")
	}
}

// TestFingerprintNeverWeakensDedup pins the direction of the change: anything
// the pre-C5 (target, title) key collapsed must still collapse, even when the
// evidence differs enough to give a different fingerprint.
func TestFingerprintNeverWeakensDedup(t *testing.T) {
	s := New()
	s.AddFinding(Finding{ID: "a", Title: "Open redirect", Target: "http://h/go", Evidence: "Location: //evil"})
	if s.AddFinding(Finding{ID: "b", Title: "Open redirect", Target: "http://h/go",
		Evidence: "a completely unrelated proof string with no shared shape"}) {
		t.Fatal("the legacy (target, title) key must still collapse the pair")
	}
	if n := len(s.Findings()); n != 1 {
		t.Fatalf("findings = %d, want 1 — dedup got weaker", n)
	}
	// And a later sighting spelled either way still lands on the same row.
	s.AddFinding(Finding{ID: "c", Title: "Open redirect", Target: "http://h/go", Evidence: "Location: //evil"})
	if n := len(s.Findings()); n != 1 {
		t.Fatalf("findings = %d, want 1", n)
	}
	if occ := s.Findings()[0].Occurrences; occ != 3 {
		t.Errorf("occurrences = %d, want 3", occ)
	}
}

// TestAddFindingFillsIdentity: a caller never has to compute a fingerprint, and
// is never trusted to (same contract as the graph's dedup key).
func TestAddFindingFillsIdentity(t *testing.T) {
	s := New()
	s.AddFinding(Finding{ID: "f1", Title: "t", Target: "h"})
	f := s.Findings()[0]
	if f.Fingerprint == "" {
		t.Error("AddFinding must compute a missing fingerprint")
	}
	if f.Occurrences != 1 || f.LastSeen.IsZero() {
		t.Errorf("identity defaults not set: %+v", f)
	}
}
