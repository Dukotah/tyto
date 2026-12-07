package report

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/state"
)

// This is the test that would have caught the defect: score a finished chain's
// findings against the capabilities its own ledger holds, and fail when the
// ledger claims a rung the findings cannot support.
//
// The shape of the original failure, exactly: a stage escalated to root, its
// adapter emitted nothing (cmdexec reports injection once per parameter and not
// again), the ledger recorded privileged_exec — and the report's finding list
// said nothing about root. A report must not be able to hold that silently.

// privEscStage is the stage the defect was found on: it granted the priv-esc
// rung, and its adapter spoke for nothing.
func privEscStage() *chain.Stage {
	return &chain.Stage{ID: "s4-privesc", Name: "escalate through the NOPASSWD binary",
		Status: chain.StatusSucceeded,
		Action: chain.StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8081/diag"},
		Output: "uid=0(root) gid=0(root)",
		Granted: []chain.Capability{{Kind: chain.KindPrivilegedExec, Tier: "priv-esc",
			Target: "http://127.0.0.1:8081/diag", Source: "CH/s4-privesc"}}}
}

func TestLedgerClaimTheFindingsCannotSupportIsAGap(t *testing.T) {
	st := state.New()
	// The foothold RCE finding the adapter DID emit, on the very same URL the
	// priv-esc capability applies to. It must not be accepted as support: if a
	// shared target counted, the split would have read healthy.
	st.AddFinding(state.Finding{ID: "f1", Title: "Remote command execution via parameter host",
		Target: "http://127.0.0.1:8081/diag", Tool: "cmdexec", Severity: state.SeverityCritical})

	r := Build(capEngagement(), st)
	c := chain.New("CH", "the ladder", privEscStage())
	c.LedgerCaps = c.Stages[0].Granted
	r.AttachChains([]*chain.Chain{c})

	if len(r.Gaps) != 1 {
		t.Fatalf("gaps = %+v, want exactly 1: the ledger claims privileged_exec and no\n"+
			"finding in the report rests on the stage that granted it", r.Gaps)
	}
	g := r.Gaps[0]
	if g.Kind != string(chain.KindPrivilegedExec) || g.Source != "CH/s4-privesc" {
		t.Fatalf("gap = %+v, want privileged_exec from CH/s4-privesc", g)
	}
	if md := RenderReport(r); !strings.Contains(md, "Capabilities no finding supports") {
		t.Fatal("the gap is not printed in the deliverable; a reader handed the chain table\n" +
			"must be told on the same page that no finding supports it")
	}
}

// The other direction: the stage's own capability finding closes the gap. This
// is what the fix produces — the finding is attributed to the stage, which is
// the link CapabilityGaps checks.
func TestTheStagesOwnCapabilityFindingClosesTheGap(t *testing.T) {
	s := privEscStage()
	st := state.New()
	for _, f := range chain.New("CH", "the ladder", s).CapabilityFindings() {
		st.AddFinding(f)
	}

	r := Build(capEngagement(), st)
	c := chain.New("CH", "the ladder", s)
	c.LedgerCaps = s.Granted
	r.AttachChains([]*chain.Chain{c})

	if len(r.Gaps) != 0 {
		t.Fatalf("gaps = %+v, want none once the stage contributes its own finding", r.Gaps)
	}
	var found bool
	for _, f := range r.Findings {
		if f.Origin == "CH/s4-privesc" {
			found = true
			if !strings.Contains(f.Evidence, "uid=0(root)") {
				t.Errorf("the capability finding's evidence = %q, want the stage's output", f.Evidence)
			}
		}
	}
	if !found {
		t.Fatal("no finding is attributed to the stage that granted the capability")
	}
}

// When the adapter DID speak for the stage, its finding is the support — that is
// the other half of the no-double-counting rule, and the gap report has to agree
// with it or every suppressed stage would read as a gap.
func TestAnAdapterFindingOnTheCapabilityTargetIsSupport(t *testing.T) {
	s := privEscStage()
	s.AdapterFindings = []chain.AdapterFinding{{Title: "Remote command execution via parameter host",
		Identities: []string{"the-adapters-own-finding"}}}
	st := state.New()
	st.AddFinding(state.Finding{ID: "f1", Title: "Remote command execution via parameter host",
		Target: "http://127.0.0.1:8081/diag", Tool: "cmdexec", Severity: state.SeverityCritical})

	r := Build(capEngagement(), st)
	c := chain.New("CH", "the ladder", s)
	c.LedgerCaps = s.Granted
	r.AttachChains([]*chain.Chain{c})

	if len(r.Gaps) != 0 {
		t.Fatalf("gaps = %+v, want none: the adapter emitted a finding from this stage's\n"+
			"tool on this capability's target, so the corpus does represent the crossing", r.Gaps)
	}
}

// A finding the adapter merely RE-reported is not support. This is the original
// defect's real shape: cmdexec reports its RCE at the foothold and re-reports the
// identical finding at the escalation, the corpus holds one row, and a check that
// accepted "the adapter emitted something here" would have called the split
// healthy on the very run where root went unreported.
func TestARepeatedAdapterFindingIsNotSupport(t *testing.T) {
	rce := chain.AdapterFinding{Title: "Remote command execution via parameter host",
		Identities: []string{"fp-rce", "legacy-rce"}}
	foothold := &chain.Stage{ID: "s2-foothold", Status: chain.StatusSucceeded,
		Action:          chain.StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8081/diag"},
		AdapterFindings: []chain.AdapterFinding{rce},
		Granted: []chain.Capability{{Kind: chain.KindCommandExec, Tier: "foothold",
			Target: "http://127.0.0.1:8081/diag"}}}
	privesc := privEscStage()
	privesc.AdapterFindings = []chain.AdapterFinding{rce} // the same row, reported again

	st := state.New()
	st.AddFinding(state.Finding{ID: "f1", Title: rce.Title,
		Target: "http://127.0.0.1:8081/diag", Tool: "cmdexec", Severity: state.SeverityCritical})

	r := Build(capEngagement(), st)
	c := chain.New("CH", "the ladder", foothold, privesc)
	c.LedgerCaps = append(foothold.Granted, privesc.Granted...)
	r.AttachChains([]*chain.Chain{c})

	if len(r.Gaps) != 1 {
		t.Fatalf("gaps = %+v, want exactly 1: the foothold's own finding supports the\n"+
			"foothold, and nothing supports the escalation", r.Gaps)
	}
	if r.Gaps[0].Source != "CH/s4-privesc" {
		t.Fatalf("gap = %+v, want the escalation stage", r.Gaps[0])
	}
}

// A stage that granted nothing is scored against nothing. A chain that was
// denied end to end must not produce a wall of gaps.
func TestAStageThatGrantedNothingIsNotAGap(t *testing.T) {
	st := state.New()
	r := Build(capEngagement(), st)
	c := chain.New("CH", "denied", &chain.Stage{ID: "s1", Status: chain.StatusDenied,
		Action: chain.StageAction{Tool: "cmdexec", Target: "http://10.0.0.9/"}})
	r.AttachChains([]*chain.Chain{c})

	if len(r.Gaps) != 0 {
		t.Fatalf("gaps = %+v, want none for a chain that granted nothing", r.Gaps)
	}
}
