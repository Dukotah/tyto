package postfoothold

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// ---- the positive: the planted path, confirmed two-sidedly ---------------

func TestConfirmsThePlantedSudoPath(t *testing.T) {
	s := labLikeShell()
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "A1"})

	if !rep.Escalated() {
		t.Fatalf("the planted path was not confirmed.\n%s", rep.Transcript())
	}
	if got := verdictFor(rep, "sudo-1"); got != VerdictValidated {
		t.Fatalf("verdict for the planted path = %q, want validated", got)
	}
	var v Validation
	for _, x := range rep.Validations {
		if x.Candidate == "sudo-1" {
			v = x
		}
	}
	if v.BaselineUID != "1001" || v.AfterUID != "0" || v.ControlUID != "1001" {
		t.Fatalf("the three readings are wrong: baseline=%q control=%q after=%q",
			v.BaselineUID, v.ControlUID, v.AfterUID)
	}
	// The control ran BEFORE the positive. After it, the session is already
	// privileged and a control would prove nothing.
	ci, pi := -1, -1
	for i, pr := range rep.Probes {
		switch pr.ID {
		case "sudo-1:control":
			ci = i
		case "sudo-1:escalate":
			pi = i
		}
	}
	if ci < 0 || pi < 0 || ci > pi {
		t.Fatalf("the control must run before the positive: control=%d positive=%d", ci, pi)
	}
	// The discriminator is a SEPARATE readback command, never the attempt's own
	// output — which a refusal could have quoted.
	var readback string
	for _, pr := range rep.Probes {
		if pr.ID == "sudo-1:readback" {
			readback = pr.Command
		}
	}
	if readback != "id" {
		t.Fatalf("the discriminator probe is %q, want a separate `id`", readback)
	}

	vf := validatedFindings(rep)
	if len(vf) != 1 {
		t.Fatalf("want exactly 1 validated finding, got %d", len(vf))
	}
	if vf[0].Severity != state.SeverityCritical {
		t.Fatalf("validated severity = %v, want critical", vf[0].Severity)
	}
	if !strings.Contains(vf[0].Evidence, "uid=1001") || !strings.Contains(vf[0].Evidence, "uid=0") {
		t.Fatalf("the evidence does not carry both sides: %q", vf[0].Evidence)
	}
	if !strings.Contains(rep.Transcript(), "PRIVILEGE CHANGE OBSERVED") {
		t.Error("the transcript does not state the observed privilege change")
	}
}

// The MUTATION test for the positive above. Same disclosed policy, but using it
// changes nothing — which is the realshell lab's actual shape, and reporting it
// would be reporting a mitigation as a vulnerability.
func TestDisclosedPolicyThatChangesNothingIsNotClaimed(t *testing.T) {
	s := labLikeShell()
	s.flipOn = "" // the entry exists; using it does not move the uid
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "A2"})

	if rep.Escalated() {
		t.Fatalf("claimed a privilege change that did not happen.\n%s", rep.Transcript())
	}
	if got := verdictFor(rep, "sudo-1"); got != VerdictNotEscalated {
		t.Fatalf("verdict = %q, want not-escalated", got)
	}
	if vf := validatedFindings(rep); len(vf) != 0 {
		t.Fatalf("a validated finding was minted with no privilege change: %q", vf[0].Title)
	}
	// And the negative is REPORTED, not merely absent: an operator has to see
	// that the path was tried and did not work.
	found := false
	for _, f := range rep.Findings {
		if strings.Contains(f.Title, "NOT confirmed") {
			found = true
		}
	}
	if !found {
		t.Error("the negative result was not reported at all")
	}
}

// THE SHAPE THAT DEFEATS A ONE-SIDED DETECTOR COMPLETELY: a host whose identity
// readback starts reporting root after ANY sudo-shaped attempt, including the
// one that should have been refused. Everything a one-sided detector would look
// at says "escalated"; the only thing that catches it is the control, and the
// verdict has to name the reason rather than quietly reporting nothing.
//
// This is also the mutation target for validateExec: delete the control
// comparison and this test fails, which is what makes the control load-bearing
// rather than decorative.
func TestIdentityChannelThatFlipsOnTheControlIsRefused(t *testing.T) {
	s := labLikeShell()
	s.flipOn = ""
	ids := 0
	s.answer = func(s *shell, cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "sudo -n -l") {
			return s.sudoList, true
		}
		if strings.TrimSpace(cmd) == "id" {
			ids++
			if ids == 1 { // the baseline, before anything was attempted
				return "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n", true
			}
			return "uid=0(root) gid=0(root) groups=0(root)\n", true
		}
		return "", false
	}
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "N6"})
	if got := verdictFor(rep, "sudo-1"); got != VerdictChannelUnreliable {
		t.Fatalf("verdict = %q, want channel-unreliable.\n%s", got, rep.Transcript())
	}
	if rep.Escalated() {
		t.Fatalf("claimed a privilege change on a channel that moved for the control too.\n%s",
			rep.Transcript())
	}
	if len(validatedFindings(rep)) != 0 {
		t.Fatal("minted a validated finding on an identity channel it could not trust")
	}
	// The refusal is REPORTED: "I could not check this" belongs in the report.
	said := false
	for _, f := range rep.Findings {
		if strings.Contains(f.Title, "declined to conclude") {
			said = true
		}
	}
	if !said {
		t.Error("the playbook declined to conclude without saying so in a finding")
	}
}

// Once the channel is shown to be untrustworthy, no LATER candidate on the same
// session may be claimed either: they all read the same channel.
func TestAnUnreliableChannelPoisonsTheRemainingCandidates(t *testing.T) {
	s := labLikeShell()
	s.flipOn = ""
	s.sudoList = "User svc-deploy may run the following commands:\n" +
		"    (ALL) NOPASSWD: /usr/bin/tar\n    (ALL) NOPASSWD: /usr/bin/env\n"
	ids := 0
	s.answer = func(s *shell, cmd string) (string, bool) {
		if strings.HasPrefix(cmd, "sudo -n -l") {
			return s.sudoList, true
		}
		if strings.TrimSpace(cmd) == "id" {
			ids++
			if ids == 1 {
				return "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n", true
			}
			return "uid=0(root) gid=0(root) groups=0(root)\n", true
		}
		return "", false
	}
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "N6B", MaxValidations: 2})
	for _, v := range rep.Validations {
		if v.Verdict == VerdictValidated {
			t.Fatalf("candidate %s was claimed on a channel already known to be unreliable", v.Candidate)
		}
	}
	if len(validatedFindings(rep)) != 0 {
		t.Fatal("minted a validated finding after the channel was disqualified")
	}
}

// A policy that permits EVERYTHING leaves no binary to build a control from.
// docs/PRECISION.md: a control that cannot be constructed is not a control, so
// the correct behaviour is to report and refuse to conclude.
func TestPolicyPermittingEverythingIsNotClaimed(t *testing.T) {
	s := labLikeShell()
	s.sudoList = "User svc-deploy may run the following commands:\n    (ALL) NOPASSWD: ALL\n"
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "ALL"})
	if rep.Escalated() {
		t.Fatalf("claimed a privilege change with no control.\n%s", rep.Transcript())
	}
	if len(rep.Candidates) == 0 {
		t.Fatal("the permit-everything row was not even reported as a candidate")
	}
	for _, c := range rep.Candidates {
		if c.Check == CheckSudo && c.Blocked == "" {
			t.Fatalf("the permit-everything row was treated as attemptable: %+v", c)
		}
	}
}

// ---- post-foothold only, detect-by-default, and the bounds ---------------

func TestDetectionIsTheDefaultAndNothingIsUsed(t *testing.T) {
	s := labLikeShell()
	rep := runPE(t, s, PrivEscOptions{ActionID: "D"})
	for _, pr := range rep.Probes {
		if pr.Kind == KindEscalate || pr.Kind == KindControl {
			t.Fatalf("a detection-only run issued %q (%s)", pr.Command, pr.Kind)
		}
	}
	if rep.Escalated() || len(validatedFindings(rep)) != 0 {
		t.Fatal("a detection-only run claimed something")
	}
	if got := verdictFor(rep, "sudo-1"); got != VerdictSkipped {
		t.Fatalf("verdict = %q, want skipped", got)
	}
	// Detection-only is not silence: the candidate is still reported.
	if len(rep.Candidates) == 0 {
		t.Fatal("the disclosed policy was not reported as a candidate")
	}
}

func TestAlreadyPrivilegedClaimsNothing(t *testing.T) {
	s := labLikeShell()
	s.root = true
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "R"})
	if rep.Escalated() {
		t.Fatalf("claimed a crossing from root to root.\n%s", rep.Transcript())
	}
	for _, pr := range rep.Probes {
		if pr.Kind == KindEscalate {
			t.Fatalf("attempted to use a path while already uid=0: %q", pr.Command)
		}
	}
}

func TestNoExecMeansNoRun(t *testing.T) {
	if _, err := RunPrivEsc(context.Background(), nil, PrivEscOptions{}); err == nil {
		t.Fatal("RunPrivEsc ran without an Exec: this playbook must not reach a host on its own")
	}
}

func TestBudgetsAreEnforced(t *testing.T) {
	s := labLikeShell()
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "B",
		Budget: Budget{MaxProbes: 3}})
	ran := 0
	for _, pr := range rep.Probes {
		if pr.Ran() {
			ran++
		}
	}
	if ran > 3 {
		t.Fatalf("the probe budget was exceeded: %d probes ran", ran)
	}
	if rep.StoppedBy == "" {
		t.Fatal("the run stopped early and did not say which budget did it")
	}
	if _, err := RunPrivEsc(context.Background(), s.exec,
		PrivEscOptions{Budget: Budget{MaxProbes: -1}}); err == nil {
		t.Fatal("a negative budget was accepted")
	}
	if _, err := RunPrivEsc(context.Background(), s.exec,
		PrivEscOptions{MaxValidations: -1}); err == nil {
		t.Fatal("a negative validation cap was accepted")
	}
}

func TestValidationCapIsEnforced(t *testing.T) {
	s := labLikeShell()
	s.sudoList = "User svc-deploy may run the following commands:\n" +
		"    (ALL) NOPASSWD: /usr/bin/tar\n    (ALL) NOPASSWD: /usr/bin/awk\n" +
		"    (ALL) NOPASSWD: /usr/bin/env\n"
	s.flipOn = ""
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "C", MaxValidations: 1})
	used := 0
	for _, pr := range rep.Probes {
		if pr.Kind == KindEscalate && pr.Ran() {
			used++
		}
	}
	if used > 1 {
		t.Fatalf("the validation cap was exceeded: %d paths used", used)
	}
	skipped := 0
	for _, v := range rep.Validations {
		if v.Verdict == VerdictSkipped && strings.Contains(v.Detail, "cap reached") {
			skipped++
		}
	}
	if skipped == 0 {
		t.Fatal("the cap was applied without saying so in any verdict")
	}
}

func TestChecksCanBeNarrowedAndATypoIsRefused(t *testing.T) {
	if _, err := ParsePrivEscChecks("sudo,suidd"); err == nil {
		t.Fatal("a misspelled check was accepted, which would silently check less than asked")
	}
	got, err := ParsePrivEscChecks("token,sudo")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != CheckSudo || got[1] != CheckToken {
		t.Fatalf("checks = %v, want declared order", got)
	}
	// Narrowing must still run the identity probe: it is the baseline every
	// claim is measured against.
	ids := PrivEscPlaybook(CheckToken)
	found := false
	for _, p := range ids {
		if p.ID == "pe-identity" {
			found = true
		}
	}
	if !found {
		t.Fatal("narrowing the checks dropped the identity baseline")
	}
}
