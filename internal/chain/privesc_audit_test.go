package chain

// privesc_audit_test.go — the ledger half of the independent F6 audit, vendored
// onto main as the regression suite for issue #37.
//
// The priv-esc rung — what crosses the escalation tier and what bench.py scores
// as chain depth — must not be grantable by a string the TARGET chose. A stage
// is credited when its proof holds over the stage's OUTPUT (chain.go,
// Stage.proven), and the proposal Suggest writes for the escalation stage carries
// `uid=0\(root\)|^root$`. Before the fix, that was a bare regexp match, so any
// output containing uid=0(root) crossed the rung — including a host's own sudoers
// lecture and a GTFOBins escape's own stdout, neither of which escalated anything.
//
// The fix (privilegeTransitionObserved) requires a before→after transition in
// canonical id(1) readouts and refuses a transcript carrying a no-privilege-change
// verdict. These tests record both halves: the two forged transcripts grant
// nothing, and a genuine escalation still does.

import (
	"strings"
	"testing"
)

// The exact proof pattern internal/chain/suggest.go attaches to the escalation
// stage. Kept as a literal so this test fails if it is retuned.
const suggestedPrivEscProof = `uid=0\(root\)|^root$`

// A host can put the proof string in its own ordinary enumeration output. A
// sudoers lecture, a Defaults banner, an /etc/sudo.conf message, an MOTD or a
// service's help text are all host-controlled text that a DETECTION transcript
// echoes verbatim — and before #37 that was enough to cross the priv-esc rung and
// mint the Critical capability finding, with nothing escalated and no uid ever
// read back.
func TestAuditLedger_TargetSuppliedTextCrossesThePrivEscRung(t *testing.T) {
	s := &Stage{ID: "s-privesc-h", Proof: suggestedPrivEscProof}

	// A DETECTION-ONLY privesc transcript. No escalation was attempted; the only
	// uid=0(root) in it is a line the host chose to print.
	detectionOnly := strings.Join([]string{
		"post-foothold PRIVILEGE-ESCALATION playbook on h (session s1)",
		"mode: DETECTION ONLY (no disclosed path was used)",
		"baseline identity: uid=1001(svc-deploy)",
		"[read-only/pe-sudo-policy] ...",
		"$ sudo -n -l",
		"  We trust you have received the usual lecture. Running a command as",
		"  uid=0(root) is logged and audited. #3 With great power comes great",
		"  responsibility.",
		"  User svc-deploy may run the following commands on h:",
		"      (root) NOPASSWD: /usr/bin/tar",
		"NO PRIVILEGE CHANGE WAS OBSERVED on this host by this run.",
	}, "\n")

	if s.proven(detectionOnly) {
		t.Errorf("the priv-esc rung is crossed by a detection-only transcript whose only uid=0(root) "+
			"came from the host's own sudo lecture — no attempt, no readback, no escalation.\n%s",
			detectionOnly)
	}
}

// The converse of F6's own headline refusal. The escalation command's own stdout
// prints uid=0(root), but a SEPARATE readback shows the entry identity unchanged
// and the transcript's own verdict is not-escalated. Before #37 the stage proof
// accepted exactly that stdout and granted the rung; the two mechanisms disagreed
// about the same bytes and the looser one was what the scorecard read.
func TestAuditLedger_RefusedByF6ButCreditedByTheStageProof(t *testing.T) {
	s := &Stage{ID: "s-privesc-h", Proof: suggestedPrivEscProof}

	refusedByF6 := strings.Join([]string{
		"$ sudo -n /usr/bin/tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/usr/bin/id",
		"  uid=0(root) gid=0(root) groups=0(root)",
		"$ id",
		"  uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)",
		"  sudo-1  not-escalated  the disclosed path was used and the uid did NOT change",
		"NO PRIVILEGE CHANGE WAS OBSERVED on this host by this run.",
	}, "\n")

	if s.proven(refusedByF6) {
		t.Errorf("the stage proof credits the priv-esc rung from the escalation command's OWN output, "+
			"on a transcript whose own verdict is not-escalated:\n%s", refusedByF6)
	}
}

// The other direction, and it is the one the fix must not break: a GENUINE
// escalation still crosses the rung. The baseline id reads the entry identity,
// the escape runs, and the readback id tyto's chain issues reads root. The last
// readout is privileged and a lower-privileged readout preceded it, so the
// transition is real and the rung is granted.
func TestAuditLedger_GenuineEscalationStillCrossesThePrivEscRung(t *testing.T) {
	s := &Stage{ID: "s-privesc-h", Proof: suggestedPrivEscProof}

	escalated := strings.Join([]string{
		"$ id",
		"uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)",
		"$ sudo -n /usr/bin/tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
		"tar: /dev/null: Cannot write: Success",
		"$ id",
		"uid=0(root) gid=0(root) groups=0(root)",
	}, "\n")

	if !s.proven(escalated) {
		t.Errorf("a genuine before→after escalation must still cross the rung:\n%s", escalated)
	}
}

// A privileged readback with NO baseline before it proves nothing: without a
// before, a lone uid=0(root) could be a banner or a one-shot escape's own stdout.
func TestAuditLedger_PrivilegedReadbackWithoutABaselineGrantsNothing(t *testing.T) {
	s := &Stage{ID: "s-privesc-h", Proof: suggestedPrivEscProof}
	if s.proven("uid=0(root) gid=0(root) groups=0(root)\n") {
		t.Error("a single privileged readout with no lower-privileged baseline before it must grant nothing")
	}
}

// What the ledger gets right, and it is the important half: nothing is derived
// from a finding. A Critical "Privilege escalation CONFIRMED" finding — true or
// false — grants no capability by itself. The rung can only be crossed by a stage
// that RAN and proved a transition.
func TestAuditLedger_FindingsAndAssetsGrantNoPrivEsc(t *testing.T) {
	for _, c := range Kinds() {
		tier, ok := TierOf(c)
		if !ok {
			t.Fatalf("unknown kind %q", c)
		}
		if tier >= TierPrivEsc && c != KindPrivilegedExec && c != KindNetworkPivot && c != KindDBRead {
			t.Errorf("kind %q reaches tier %v: check what can grant it", c, tier)
		}
	}
}
