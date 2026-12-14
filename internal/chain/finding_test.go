package chain

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// These tests exist because the defect they cover shipped: the ledger held
// privileged_exec, stage 4's output read uid=0(root), and the report's findings
// said nothing about root. Every test here drives the REAL executor, so what is
// asserted is the condition the grant itself ran under — not a hand-built Stage
// that could claim a state the executor never produces.

// stageFor builds a one-stage chain that gains cap on the lab target.
func stageFor(id string, k Kind, proof string) *Stage {
	return &Stage{ID: id, Name: "a stage", Proof: proof,
		Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/diag"},
		Gains:  []Capability{{Kind: k}}}
}

// runOne drives the real executor with a stub runner that returns out and the
// same adapter findings on every stage — which is the real adapters' behaviour:
// cmdexec re-reports the RCE it already proved for every later stage that uses
// the same shell.
//
// It also answers tyto's OWN identity readback (`id`), the authority R1 puts
// behind a privilege-on-identity grant. These are GENUINE-escalation tests, so
// the stub models a genuine escalation: the readback issued BEFORE the escape
// reads the entry identity and the one issued AFTER reads root. Keying that on
// call order rather than on `out` is what keeps a shared-output test honest —
// the baseline must differ from the confirm for the same stage. (The adversarial
// case, where the readback DISAGREES with a fabricated transcript, is proven in
// exec_readback_test.go.)
func runOne(t *testing.T, c *Chain, out string, findings int) *Chain {
	t.Helper()
	fs := make([]state.Finding, findings)
	for i := range fs {
		fs[i] = state.Finding{ID: "adapter-finding", Title: "the adapter spoke",
			Target: "http://127.0.0.1:8080/diag", Tool: "cmdexec"}
	}
	idCalls := 0
	ex := &Executor{
		Guard: realGuard(t, "high", ""),
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			if strings.TrimSpace(a.Params["command"]) == "id" {
				// tyto's own readback. The first (the baseline, before the escape)
				// reads the entry identity; the one after reads root.
				idCalls++
				id := "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n"
				if idCalls >= 2 {
					id = "uid=0(root) gid=0(root) groups=0(root)\n"
				}
				return &action.Result{Success: true, Output: id}, nil
			}
			return &action.Result{Success: true, Output: out, Findings: fs}, nil
		},
	}
	done, err := ex.Execute(context.Background(), c)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return done
}

// The headline test: a stage that escalated to root contributes a finding that
// carries the artefact only that stage could produce. Without this, a report can
// claim a root shell no finding supports.
func TestGrantedCapabilityContributesAFinding(t *testing.T) {
	c := New("CH-T", "t", stageFor("s4-privesc", KindPrivilegedExec, `uid=0\(root\)`))
	// A genuine before→after transition: the baseline id, the escape, then the
	// readback id tyto's chain issues to confirm the session is now root. A bare
	// "# id\nuid=0(root)" no longer proves the rung — see privesc_audit_test.go.
	done := runOne(t, c, "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n"+
		"# tar escape\n# id\nuid=0(root) gid=0(root) groups=0(root)\n", 0)

	if got := done.Stages[0].Status; got != StatusSucceeded {
		t.Fatalf("stage status = %q, want succeeded", got)
	}
	fs := done.CapabilityFindings()
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1 for a stage that granted privileged_exec", len(fs))
	}
	f := fs[0]
	if f.Severity != state.SeverityCritical {
		t.Errorf("severity = %v, want critical for the priv-esc tier", f.Severity)
	}
	if !strings.Contains(f.Evidence, "uid=0(root)") {
		t.Errorf("evidence = %q, want the stage's own output (the uid string is what an\n"+
			"answer key and a human both read)", f.Evidence)
	}
	if !f.Validated {
		t.Error("Validated = false; the finding must CLAIM direct observation and let the\n" +
			"evidence contract at the state boundary decide whether the claim survives")
	}
	if f.Prov.Action != "CH-T/s4-privesc" {
		t.Errorf("Prov.Action = %q, want the stage that granted the capability", f.Prov.Action)
	}
	if f.ID != CapabilityFindingID("CH-T", "s4-privesc") {
		t.Errorf("id = %q, want the deterministic per-stage id so a re-run folds\n"+
			"onto the same finding", f.ID)
	}
}

// The no-double-counting rule, direction one: the adapter contributed a finding
// the chain had not seen, so the stage contributes nothing of its own.
func TestAFreshAdapterFindingSuppressesTheCapabilityFinding(t *testing.T) {
	c := New("CH-T", "t", stageFor("s2-foothold", KindCommandExec, `uid=`))
	done := runOne(t, c, "uid=1001(svc-deploy)\n", 1)

	if got := len(done.Stages[0].AdapterFindings); got != 1 {
		t.Fatalf("AdapterFindings = %d identities, want the 1 the adapter emitted", got)
	}
	if fs := done.CapabilityFindings(); len(fs) != 0 {
		t.Fatalf("findings = %d, want 0: the adapter's finding IS this stage's\n"+
			"representation in the corpus, and a second one would be the duplicate", len(fs))
	}
}

// THE DEFECT, in its exact shape. The adapter reports the RCE it proved at the
// foothold and re-reports the identical finding at the escalation, where it says
// nothing new. Counting emissions says "the adapter spoke for the priv-esc
// stage" and suppresses the finding — which is how a run ended with uid=0(root)
// in a stage's output, privileged_exec in the ledger and no finding about root.
func TestARepeatedAdapterFindingDoesNotSpeakForTheNextRung(t *testing.T) {
	c := New("CH-T", "t",
		stageFor("s2-foothold", KindCommandExec, `uid=`),
		stageFor("s4-privesc", KindPrivilegedExec, `uid=0\(root\)`))
	// runOne replays the same output at every stage: the foothold identity proof
	// (`uid=`) is satisfied by the baseline readout, and the escalation proof
	// (`uid=0\(root\)`) by the before→after transition the two readouts form.
	done := runOne(t, c, "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n"+
		"uid=0(root) gid=0(root) groups=0(root)\n", 1)

	if n := len(done.Stages[1].AdapterFindings); n != 1 {
		t.Fatalf("the escalation stage recorded %d adapter identities, want 1", n)
	}
	fs := done.CapabilityFindings()
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want exactly 1 — nothing for the foothold (the adapter\n"+
			"spoke there) and one for the escalation (it did not speak again)", len(fs))
	}
	if fs[0].Prov.Action != "CH-T/s4-privesc" {
		t.Fatalf("the finding came from %q, want the escalation stage", fs[0].Prov.Action)
	}
	if fs[0].Severity != state.SeverityCritical {
		t.Fatalf("severity = %v, want critical", fs[0].Severity)
	}
}

// The no-double-counting rule, direction two: the ledger already held the
// capability, so re-proving it is not a second crossing and mints nothing.
func TestReProvingACapabilityMintsNothingTwice(t *testing.T) {
	c := New("CH-T", "t",
		stageFor("s1", KindCommandExec, `uid=`),
		stageFor("s2", KindCommandExec, `uid=`))
	done := runOne(t, c, "uid=1001(svc-deploy)\n", 0)

	if n := len(done.Stages[0].Granted); n != 1 {
		t.Fatalf("stage 1 Granted = %d, want 1", n)
	}
	if n := len(done.Stages[1].Granted); n != 0 {
		t.Fatalf("stage 2 Granted = %d, want 0: the ledger refused the repeat, so the\n"+
			"stage record must not claim a grant either", n)
	}
	if fs := done.CapabilityFindings(); len(fs) != 1 {
		t.Fatalf("findings = %d, want 1 across both stages", len(fs))
	}
}

// Proof-gated only. A stage that ran, reported success and did NOT match its
// proof pattern grants nothing — and must therefore contribute nothing. Ledger
// inflation and corpus inflation are the same defect and this is the one
// condition that stops both.
func TestAFailedProofContributesNoFinding(t *testing.T) {
	c := New("CH-T", "t", stageFor("s4-privesc", KindPrivilegedExec, `uid=0\(root\)`))
	done := runOne(t, c, "uid=1001(svc-deploy)\n", 0)

	if got := done.Stages[0].Status; got != StatusFailed {
		t.Fatalf("status = %q, want failed on an unmatched proof pattern", got)
	}
	if n := len(done.Stages[0].Granted); n != 0 {
		t.Fatalf("Granted = %d, want 0", n)
	}
	if fs := done.CapabilityFindings(); len(fs) != 0 {
		t.Fatalf("findings = %d, want 0 for a stage that granted nothing", len(fs))
	}
}

// A stage with no declared gains is a step, not a crossing: it contributes
// nothing however well it ran.
func TestAStageWithNoGainsContributesNothing(t *testing.T) {
	s := &Stage{ID: "s3-enumerate", Proof: `NOPASSWD`,
		Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/diag"}}
	c := New("CH-T", "t", s)
	done := runOne(t, c, "(ALL) NOPASSWD: /usr/bin/tar\n", 0)

	if got := done.Stages[0].Status; got != StatusSucceeded {
		t.Fatalf("status = %q, want succeeded", got)
	}
	if fs := done.CapabilityFindings(); len(fs) != 0 {
		t.Fatalf("findings = %d, want 0", len(fs))
	}
}

// A denied stage is the guard's answer, and nothing downstream of it may turn
// into a reportable claim.
func TestADeniedStageContributesNothing(t *testing.T) {
	s := stageFor("s1", KindCommandExec, "")
	s.Action.Target = "http://10.0.0.9/diag" // off scope for the lab engagement
	c := New("CH-T", "t", s)
	done := runOne(t, c, "uid=0(root)", 0)

	if got := done.Stages[0].Status; got != StatusDenied {
		t.Fatalf("status = %q, want denied", got)
	}
	if fs := done.CapabilityFindings(); len(fs) != 0 {
		t.Fatalf("findings = %d, want 0 for a stage the guard stopped", len(fs))
	}
}

// Severity follows the CAPABILITY, not the tool: the same adapter is a foothold
// at one stage and a root shell at the next.
func TestSeverityFollowsTheCapabilityTier(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		want state.Severity
	}{
		{KindEnumerate, state.SeverityLow},
		{KindCommandExec, state.SeverityHigh},
		{KindPrivilegedExec, state.SeverityCritical},
		{KindNetworkPivot, state.SeverityCritical},
		{KindDBRead, state.SeverityCritical},
		{KindCredentialHeld, state.SeverityInfo},
	} {
		tier, ok := TierOf(tc.kind)
		if !ok {
			t.Fatalf("%s is not a known kind", tc.kind)
		}
		if got := severityForTier(tier); got != tc.want {
			t.Errorf("%s (%s): severity = %v, want %v", tc.kind, tier, got, tc.want)
		}
	}
}

// Every tier on the ladder must map to a severity. Derived from Tiers(), so
// adding a rung fails here rather than silently grading as info.
func TestEveryTierHasASeverity(t *testing.T) {
	for _, tr := range Tiers() {
		if severityForTier(tr) == state.SeverityInfo {
			t.Errorf("tier %s grades as info; a countable rung needs a severity of its own", tr)
		}
	}
}
