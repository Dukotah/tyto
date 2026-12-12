package chain

// privesc_audit_test.go — the ledger half of the independent F6 audit.
//
// F6's whole precision argument is that the discriminator for "privilege was
// escalated" must be the uid a SEPARATE command reports, never the escalation
// command's own output, "which a refusal could have quoted". The capability
// ledger — which is what crosses the priv-esc rung and what bench.py scores as
// chain depth — does not use that discriminator. A stage is credited when its
// Proof regexp matches the stage's OUTPUT (chain.go, Stage.proven), and the
// proposal `Suggest` writes for the escalation stage carries
// `uid=0\(root\)|^root$`.
//
// So the rung is crossed by a string match on raw target output. These tests
// record what that means.

import (
	"strings"
	"testing"
)

// The exact proof pattern internal/chain/suggest.go attaches to the
// escalation stage. Kept as a literal so this test fails if it is retuned.
const suggestedPrivEscProof = `uid=0\(root\)|^root$`

// A host can put the proof string in its own ordinary enumeration output. A
// sudoers lecture file, a `Defaults` banner, an /etc/sudo.conf message, an MOTD
// or a service's own help text are all host-controlled text that a DETECTION
// transcript echoes verbatim — and that is enough to cross the priv-esc rung
// and mint the Critical capability finding, with nothing escalated and no uid
// ever read back.
//
// CLAUDE.md states the rule this breaks: chain synthesis "keys on TYTO'S OWN
// finding vocabulary, not on anything a target said ... Finding text is
// quarantined untrusted input, so a target must not be able to steer synthesis
// by choosing what to say." The proof regexp is applied to the target's words.
func TestAuditLedger_TargetSuppliedTextCrossesThePrivEscRung(t *testing.T) {
	s := &Stage{ID: "s-privesc-h", Proof: suggestedPrivEscProof}

	// A DETECTION-ONLY privesc transcript. No escalation was attempted; the
	// only `uid=0(root)` in it is a line the host chose to print.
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

// The converse of F6's own headline refusal. The playbook deliberately REFUSES
// to accept the escalation command's own stdout as proof and records
// not-escalated. A chain stage over the same transcript accepts exactly that
// stdout and grants the rung. The two mechanisms in this repo disagree about
// the same bytes, and the looser one is the one the scorecard reads.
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

// What the ledger gets right, and it is the important half: nothing is derived
// from a finding. A Critical "Privilege escalation CONFIRMED" finding — true or
// false — grants no capability by itself, and F6's root@host asset raises only
// the recon rung. The rung can only be crossed by a stage that RAN.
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
