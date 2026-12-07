package chain

import (
	"strings"
	"testing"
)

// TestDeniedStageRendersNoGain pins the client-facing half of the ledger/finding
// split. The "gained" column used to print a stage's DECLARED gains whatever
// happened to it, so a stage the Scope Guard denied rendered as
// "| deny | denied | enumerate (recon) |" — a row asserting in one breath that
// the action was refused and that it gained something. Depth and the ledger were
// always right; the table a client reads was the part that lied.
func TestDeniedStageRendersNoGain(t *testing.T) {
	c := New("CH-R1", "denied stage renders honestly",
		&Stage{ID: "s1", Name: "refused", Status: StatusDenied, Verdict: "deny",
			Action: StageAction{Tool: "httpprobe", Target: "http://evil.example/"},
			Gains:  []Capability{{Kind: KindEnumerate}}})
	md := Markdown([]*Chain{c})
	if strings.Contains(md, "enumerate (recon)") {
		t.Fatalf("a denied stage rendered a gain it never got:\n%s", md)
	}
	if !strings.Contains(md, "none") {
		t.Fatalf("a denied stage with declared gains should say none, not leave the cell blank:\n%s", md)
	}
}

// TestSucceededStageRendersWhatTheLedgerTook is the other direction: a stage
// that really ran reports the capabilities the ledger ACCEPTED, so the table and
// the ledger cannot disagree.
func TestSucceededStageRendersWhatTheLedgerTook(t *testing.T) {
	c := New("CH-R2", "succeeded stage renders its grant",
		&Stage{ID: "s1", Name: "ran", Status: StatusSucceeded, Verdict: "allow",
			Action:  StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:1/"},
			Gains:   []Capability{{Kind: KindEnumerate}},
			Granted: []Capability{{Kind: KindEnumerate}}})
	md := Markdown([]*Chain{c})
	if !strings.Contains(md, "enumerate (recon)") {
		t.Fatalf("a succeeded stage did not render the capability the ledger took:\n%s", md)
	}
}

// TestReProvenCapabilityRendersNone closes the gap between the two: a stage that
// succeeded but whose capability the ledger already held granted nothing new,
// and the table must say so rather than imply a second grant.
func TestReProvenCapabilityRendersNone(t *testing.T) {
	c := New("CH-R3", "re-proof renders none",
		&Stage{ID: "s1", Name: "re-proved", Status: StatusSucceeded, Verdict: "allow",
			Action: StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:1/"},
			Gains:  []Capability{{Kind: KindEnumerate}}})
	md := Markdown([]*Chain{c})
	if strings.Contains(md, "enumerate (recon)") {
		t.Fatalf("a re-proof rendered as a fresh grant:\n%s", md)
	}
}
