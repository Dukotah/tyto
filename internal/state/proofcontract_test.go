package state

import "testing"

// proofOf is a test oracle: the findings whose IDs are in the set have proof.
func proofOf(ids ...string) ProofOracle {
	have := map[string]bool{}
	for _, id := range ids {
		have[id] = true
	}
	return func(f Finding) bool { return have[f.ID] }
}

func TestContractIsInertWithoutAnOracle(t *testing.T) {
	s := New()
	s.AddFinding(Finding{ID: "F1", Title: "x", Target: "t", Validated: true})
	got := s.Findings()[0]
	if !got.Validated || got.ProofGap != "" {
		t.Fatalf("no oracle must change nothing: validated=%v gap=%q", got.Validated, got.ProofGap)
	}
}

func TestValidatedWithoutProofEntersAsAdvisory(t *testing.T) {
	s := New()
	s.SetProofOracle(proofOf("F-proven"))

	s.AddFinding(Finding{ID: "F-proven", Title: "proven", Target: "t", Validated: true})
	s.AddFinding(Finding{ID: "F-bare", Title: "bare", Target: "t", Validated: true})

	byID := map[string]Finding{}
	for _, f := range s.Findings() {
		byID[f.ID] = f
	}
	if f := byID["F-proven"]; !f.Validated || f.ProofGap != "" {
		t.Errorf("a finding WITH proof must stay validated: %+v", f)
	}
	if f := byID["F-bare"]; f.Validated {
		t.Errorf("a claim with no proof must not be validated: %+v", f)
	} else if f.ProofGap == "" {
		t.Errorf("the downgrade must say why: %+v", f)
	}
}

// An adapter that never claimed validation is untouched: the contract enforces
// the claim, it does not invent one.
func TestUnvalidatedFindingIsNotAnnotated(t *testing.T) {
	s := New()
	s.SetProofOracle(proofOf())
	s.AddFinding(Finding{ID: "F1", Title: "advisory by choice", Target: "t"})
	if got := s.Findings()[0]; got.ProofGap != "" {
		t.Fatalf("an unvalidated finding needs no proof gap: %q", got.ProofGap)
	}
}

func TestReapplyRestoresAClaimWhenProofIsBoundLater(t *testing.T) {
	s := New()
	bound := false
	s.SetProofOracle(func(f Finding) bool { return bound })

	s.AddFinding(Finding{ID: "F1", Title: "late proof", Target: "t", Validated: true})
	if s.Findings()[0].Validated {
		t.Fatal("precondition: the finding entered unproven")
	}

	bound = true // the wrap-up pass binds the exchange it belongs to
	restored, withdrawn := s.ReapplyProofContract()
	if restored != 1 || withdrawn != 0 {
		t.Fatalf("restored=%d withdrawn=%d, want 1/0", restored, withdrawn)
	}
	got := s.Findings()[0]
	if !got.Validated || got.ProofGap != "" {
		t.Fatalf("a restored claim must be clean: %+v", got)
	}
}

func TestReapplyWithdrawsAClaimThatStillHasNothing(t *testing.T) {
	s := New()
	s.AddFinding(Finding{ID: "F1", Title: "never proven", Target: "t", Validated: true})
	s.SetProofOracle(proofOf()) // installed after the fact: nothing has proof
	restored, withdrawn := s.ReapplyProofContract()
	if restored != 0 || withdrawn != 1 {
		t.Fatalf("restored=%d withdrawn=%d, want 0/1", restored, withdrawn)
	}
	if s.Findings()[0].Validated {
		t.Fatal("the claim must be withdrawn")
	}
}

// A second sighting that passes the contract closes the first one's proof gap:
// the issue IS proven, it just took two observations to bind the proof.
func TestSecondSightingWithProofClosesTheGap(t *testing.T) {
	s := New()
	s.SetProofOracle(proofOf("F2"))
	s.AddFinding(Finding{ID: "F1", Title: "same issue", Target: "t", Validated: true})
	s.AddFinding(Finding{ID: "F2", Title: "same issue", Target: "t", Validated: true})

	all := s.Findings()
	if len(all) != 1 {
		t.Fatalf("dedup should have merged the sightings, got %d", len(all))
	}
	if !all[0].Validated || all[0].ProofGap != "" {
		t.Fatalf("the merged finding is proven: %+v", all[0])
	}
}
