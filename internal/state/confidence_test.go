package state

import "testing"

func TestConfidenceDegradesForInferred(t *testing.T) {
	observed := Provenance{Action: "httpprobe", Tool: "httpx"}
	derived := Provenance{Action: "httpprobe", Tool: "httpx", Derived: true}
	none := Provenance{}
	if got := observed.Confidence(); got != ConfObserved {
		t.Errorf("observed provenance graded %q", got)
	}
	if got := derived.Confidence(); got != ConfInferred {
		t.Errorf("a derived (auto-created ancestor) fact must degrade, got %q", got)
	}
	if got := none.Confidence(); got != ConfUnattributed {
		t.Errorf("unattributed provenance graded %q", got)
	}
	if (Provenance{Action: ProvUnattributed}).Confidence() != ConfUnattributed {
		t.Error("the sentinel action must not read as an attribution")
	}
	if !(ConfObserved.Score() > ConfInferred.Score() && ConfInferred.Score() > ConfUnattributed.Score()) {
		t.Error("confidence scores must strictly degrade observed > inferred > unattributed")
	}
	if !ConfObserved.Observed() || ConfInferred.Observed() {
		t.Error("Observed() must be true only for the observed grade")
	}
}

func TestFindingConfidenceFromProvenanceAndValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Finding
		want Confidence
	}{
		{"validated + attributed", Finding{Validated: true, Prov: Provenance{Action: "sqliexploit"}}, ConfObserved},
		{"candidate is an inference", Finding{Prov: Provenance{Action: "sqliexploit"}}, ConfInferred},
		{"derived origin degrades", Finding{Validated: true, Prov: Provenance{Action: "x", Derived: true}}, ConfInferred},
		{"no origin", Finding{Validated: true}, ConfUnattributed},
	} {
		if got := tc.f.Confidence(); got != tc.want {
			t.Errorf("%s: confidence = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestAddFindingAttributesEveryFinding is C6's contract: every fact carries an
// origin action and a timestamp, so confidence is never a guess.
func TestAddFindingAttributesEveryFinding(t *testing.T) {
	s := New()
	// 1. Inside an executing action: the finding inherits that action.
	s.SetDiscoveryContext("act-7", "sqliexploit", "http://h/s")
	s.AddFinding(Finding{ID: "f1", Title: "SQLi", Target: "http://h/s", Tool: "sqliexploit", Validated: true})
	got := s.Findings()[0]
	if got.Prov.Action != "act-7" {
		t.Errorf("origin = %q, want the executing action act-7", got.Prov.Action)
	}
	if got.Prov.At.IsZero() {
		t.Error("origin carries no timestamp")
	}
	if got.Confidence() != ConfObserved {
		t.Errorf("validated finding from a named action graded %q", got.Confidence())
	}

	// 2. With no action context, the producing tool is still a real origin.
	s2 := New()
	s2.AddFinding(Finding{ID: "f2", Title: "headers", Target: "http://h/", Tool: "webcheck"})
	if a := s2.Findings()[0].Prov.Action; a != "webcheck" {
		t.Errorf("origin = %q, want the producing tool webcheck", a)
	}

	// 3. Nothing at all: the sentinel, not an empty string pretending to attribute.
	s3 := New()
	s3.AddFinding(Finding{ID: "f3", Title: "mystery", Target: "http://h/"})
	f3 := s3.Findings()[0]
	if f3.Prov.Action != ProvUnattributed || f3.Confidence() != ConfUnattributed {
		t.Errorf("unattributable finding = %+v, want the sentinel and unattributed", f3.Prov)
	}
}

func TestObservedFindingsFilterAndCounts(t *testing.T) {
	s := New()
	s.SetDiscoveryContext("act-1", "sqliexploit", "http://h/s")
	s.AddFinding(Finding{ID: "a", Title: "SQLi", Target: "http://h/s", Validated: true})
	s.AddFinding(Finding{ID: "b", Title: "maybe XSS", Target: "http://h/s"})
	obs := s.ObservedFindings()
	if len(obs) != 1 || obs[0].Title != "SQLi" {
		t.Fatalf("observed-only = %v, want just the validated finding", obs)
	}
	counts := s.ConfidenceCounts()
	if counts[ConfObserved] != 1 || counts[ConfInferred] != 1 {
		t.Errorf("counts = %v, want 1 observed and 1 inferred", counts)
	}
}
