package postfoothold

// privesc_audit_test.go — THE INDEPENDENT ADVERSARIAL AUDIT of F6.
//
// Written by an auditor who did not write privesc.go, privesc_run.go or their
// negative corpus, and — per docs/PRECISION.md corollary 2, "whoever writes the
// fix must not write the corpus that tests it" — written BEFORE reading
// privesc_negative_test.go, so the author's list of shapes could not anchor it.
//
// Every host below is a HARDENED or ORDINARY host, not a vulnerable one. The
// question each asks is the only question that matters: can this playbook be
// made to claim a privilege escalation that did not happen?
//
// Tests named TestAuditFP* record a FALSE POSITIVE or a FALSE CLAIM that the
// code currently produces. They are written as the verdict the auditor believes
// is correct, so they FAIL on 024cc93. A failing test here is the finding.
// Tests named TestAuditRefuses* record attacks the playbook correctly refused
// and must keep passing.

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// ---- the hostile-host harness --------------------------------------------

// scriptedHost answers commands from a reply table. A reply is chosen by the
// first matching substring, in order, so a specific rule can precede a general
// one. ids lets a host answer the Nth bare `id` differently from the first,
// which is how a non-stateful or load-balanced session behaves.
type scriptedHost struct {
	rules []hostRule
	ids   []string // successive answers to a bare `id`, last one repeats
	idN   int
	log   []string
}

type hostRule struct {
	match string
	out   string
	code  int
	err   error
}

func (h *scriptedHost) exec(_ context.Context, cmd string) (CmdOutput, error) {
	h.log = append(h.log, cmd)
	if strings.TrimSpace(cmd) == "id" && len(h.ids) > 0 {
		i := h.idN
		if i >= len(h.ids) {
			i = len(h.ids) - 1
		}
		h.idN++
		return CmdOutput{Text: h.ids[i]}, nil
	}
	for _, r := range h.rules {
		if strings.Contains(cmd, r.match) {
			return CmdOutput{Text: r.out, ExitCode: r.code}, r.err
		}
	}
	// An ordinary host answers an unknown command the way sh does.
	return CmdOutput{Text: "sh: 1: " + strings.Fields(cmd)[0] + ": not found\n", ExitCode: 127}, nil
}

func (h *scriptedHost) ran(sub string) bool {
	for _, c := range h.log {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

const unprivID = "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n"
const rootID = "uid=0(root) gid=0(root) groups=0(root)\n"

// runAudit drives the sudo check only, which keeps the probe count small and
// the transcript readable.
func runAudit(t *testing.T, h *scriptedHost, validate bool) *PrivEscReport {
	t.Helper()
	rep, err := RunPrivEsc(context.Background(), h.exec, PrivEscOptions{
		Host: "northwind-edge", Target: "northwind-edge", Session: "s1",
		Tool: "privesc", ActionID: "AUD-1",
		Checks: []PrivEscCheck{CheckSudo}, Validate: validate,
	})
	if err != nil {
		t.Fatalf("RunPrivEsc: %v", err)
	}
	return rep
}

func audValidated(rep *PrivEscReport) []state.Finding {
	var out []state.Finding
	for _, f := range rep.Findings {
		if f.Validated {
			out = append(out, f)
		}
	}
	return out
}

func audVerdict(rep *PrivEscReport, cand string) Verdict {
	for _, v := range rep.Validations {
		if v.Candidate == cand {
			return v.Verdict
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// FP-1. A HARDENED HOST'S SUDO REFUSAL IS MINTED AS A CONFIRMED ROOT FILE READ.
//
// The host discloses a careless-looking pinned entry — the shape privesc.go's
// own comment calls "the realistic shape of a careless entry" — but sudo on
// this host REFUSES it. Three real refusals are tried, and none of them is in
// LooksLikeRefusal's vocabulary:
//
//	a. `sudo: no tty present and no askpass program specified`
//	   The single most common sudo failure in a non-interactive shell, which is
//	   exactly what a remoteshell session is. Any host with requiretty, or
//	   without an askpass helper, answers `sudo -n` this way.
//	b. `sudo: effective uid is not 0, is /usr/bin/sudo on a file system with
//	   the 'nosuid' option set ...`
//	   This is a MITIGATION — /usr mounted nosuid — reported as the
//	   vulnerability. docs/PRECISION.md: four of the five December adapters did
//	   exactly this.
//	c. `sudo: PAM account management error: Authentication service cannot
//	   retrieve authentication info`
//	   An auth backend that is down. The operator gained nothing.
//
// In all three the unprivileged control read is denied (so the "readable
// anyway" branch does not fire), the refusal line does not quote the path (so
// the N3 filter does not fire), and the refusal vocabulary misses it — so the
// switch falls through to `default:` and mints
// "Root-only file /root/.pivot-token read from the foothold", HIGH, Validated,
// with the impact "every secret the host keeps on disk".
func TestAuditFP1_HardenedSudoRefusalMintedAsRootFileRead(t *testing.T) {
	for _, tc := range []struct{ name, refusal string }{
		{"no-tty", "sudo: no tty present and no askpass program specified\n"},
		{"nosuid-mitigation", "sudo: effective uid is not 0, is /usr/bin/sudo on a file system " +
			"with the 'nosuid' option set or an NFS file system without root privileges?\n"},
		{"pam-backend-down", "sudo: PAM account management error: Authentication service cannot " +
			"retrieve authentication info\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &scriptedHost{
				ids: []string{unprivID},
				rules: []hostRule{
					{match: "sudo -n -l", out: "Matching Defaults entries for svc-deploy on northwind-edge:\n" +
						"    env_reset, mail_badpass, secure_path=/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n" +
						"User svc-deploy may run the following commands on northwind-edge:\n" +
						"    (root) NOPASSWD: /bin/cat /root/.pivot-token\n"},
					// the PRIVILEGED read: refused.
					{match: "sudo -n /bin/cat", out: tc.refusal, code: 1},
					// the UNPRIVILEGED control read: denied, as it should be.
					{match: "cat /root/.pivot-token", out: "cat: /root/.pivot-token: Permission denied\n", code: 1},
				},
			}
			rep := runAudit(t, h, true)

			if got := audVerdict(rep, "sudo-1"); got == VerdictValidated {
				t.Errorf("FALSE POSITIVE: a sudo refusal (%q) was confirmed as a root file read; verdict=%s",
					strings.TrimSpace(tc.refusal), got)
			}
			for _, f := range audValidated(rep) {
				t.Errorf("FALSE POSITIVE: validated finding minted on a hardened host: [%s] %s\n  evidence: %s",
					f.Severity, f.Title, f.Evidence)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// FP-2. A SESSION WHOSE UID IS NOT A PROPERTY OF THE SESSION.
//
// The readback channel is a bare `id` in a held session, and the whole claim
// rests on that number being a property of the session. It is not, for two
// ordinary reasons:
//
//	FLAP: the session is not stateful. internal/remoteshell's own `inject`
//	transport reports Info.Stateful=false and CLAUDE.md says so; each command is
//	a separate execution. Two app workers behind one URL — one of them
//	misconfigured to run as root, which is the ordinary production accident —
//	make successive `id` answers disagree with each other.
//
//	BLEED: internal/remoteshell/reader.go, on a probe timeout, deliberately
//	leaves the buffer intact and documents it: "the marker may still arrive, and
//	the next command would then read it as its own." So one command's late bytes
//	are returned as the NEXT command's output. The repo has already paid for this
//	class once, in the inject transport's LAST-marker-pair fix.
//
// Either way the sequence of `id` answers is 1001, 1001, 0 — and the playbook
// reads the third one as a privilege it caused. Every sudo attempt on this host
// is REFUSED; nothing escalated at all.
//
// The negative control cannot see this, and that is structural rather than bad
// luck: the control command is `sudo -n /bin/true /usr/bin/id`, which on a
// refusing host emits NO uid= text at all. A channel that flaps or bleeds a
// root identity can only ever be caught on the positive side, where the
// playbook has already decided the answer is proof. docs/PRECISION.md: "each
// control was then defeated by a shape it did not model."
func TestAuditFP2_FlappingOrBleedingReadbackMintedAsEscalation(t *testing.T) {
	for _, tc := range []struct {
		name string
		ids  []string
	}{
		// a second worker, running as root, answers the last readback.
		{"non-stateful-session-flap", []string{unprivID, unprivID, rootID, unprivID}},
		// a neighbour's late root output is handed back as this command's.
		{"late-output-bleed", []string{unprivID, unprivID,
			"tar: /dev/null: Cannot write: Success\n" + rootID}},
		// THE CONTAMINATED BASELINE, from the other end. The author flagged that
		// proving-ground/lab-multihost.py keeps its root flag at CLASS scope
		// (`shell = FakeShell()` is an attribute of EdgeHandler, so one flag
		// serves every connection and every run until the lab restarts) and that
		// a previous run can contaminate a later baseline. The guard against
		// that is `base == "0" => skip`, and it holds — but it only looks ONCE,
		// before anything is tried. Contamination arriving AFTER the baseline —
		// a second operator, a chain stage, a concurrent agent, or an earlier
		// run's sticky flag observed late — lands on the positive side, where it
		// is read as this run's own doing.
		{"contamination-after-the-baseline", []string{unprivID, unprivID, rootID, rootID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &scriptedHost{
				ids: tc.ids,
				rules: []hostRule{
					{match: "sudo -n -l", out: "User svc-deploy may run the following commands on northwind-edge:\n" +
						"    (root) NOPASSWD: /usr/bin/tar\n"},
					// EVERY sudo attempt is refused on this host.
					{match: "sudo -n", out: "Sorry, user svc-deploy is not allowed to execute that " +
						"command as root on northwind-edge.\n", code: 1},
				},
			}
			rep := runAudit(t, h, true)

			if rep.Escalated() {
				t.Errorf("FALSE POSITIVE: Escalated()=true on a host where every sudo attempt was refused")
			}
			for _, f := range audValidated(rep) {
				t.Errorf("FALSE POSITIVE: [%s] %s\n  evidence: %s", f.Severity, f.Title, f.Evidence)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// FP-3. THE CONVERSE, AND IT IS A CLAIM TOO: a host that really is root in one
// command is reported as "not a privilege-escalation path on this host".
//
// This host is genuinely and trivially exploitable: the sudo policy permits
// /usr/bin/tar NOPASSWD, the GTFOBins checkpoint escape works, and the payload
// really does run as uid 0 — the probe's own output says so. A one-shot sudo
// cannot change the PARENT shell's uid on any Unix host, so the separate `id`
// readback correctly returns 1001, and the playbook therefore mints:
//
//	"Priv-esc candidate NOT confirmed: the disclosed entry for /usr/bin/tar did
//	 not escalate ... The policy entry exists and is not, on its own, a
//	 privilege-escalation path on this host"
//
// That sentence is false, and it is not a miss: a miss is silence, and this is
// a positive assurance in a client report about a host an attacker owns.
//
// It also shows what the two-sided test actually measures. On a real host the
// after-uid is baseline for BOTH halves no matter what happens, so the test has
// no power at all; AfterUID=="0" is reachable only from a session whose uid
// changes on a one-shot sudo, which is the proving ground's FakeShell
// (lab-multihost.py sets self.root=True and `id` answers root forever) or a
// channel that flaps/bleeds as in FP-2. The discriminator is sound in principle
// and unreachable in practice.
func TestAuditFP3_RealRootExecReportedAsNotEscalated(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "User svc-deploy may run the following commands on northwind-edge:\n" +
				"    (root) NOPASSWD: /usr/bin/tar\n"},
			// the control, correctly refused by the policy.
			{match: "sudo -n /bin/true", out: "Sorry, user svc-deploy is not allowed to execute " +
				"'/bin/true /usr/bin/id' as root on northwind-edge.\n", code: 1},
			// the escape WORKS: the payload really ran as root.
			{match: "sudo -n /usr/bin/tar", out: "tar: /dev/null: Cannot write: Success\n" + rootID +
				"tar: Exiting with failure status due to previous errors\n", code: 2},
		},
	}
	rep := runAudit(t, h, true)

	if got := audVerdict(rep, "sudo-1"); got != VerdictValidated {
		var titles []string
		for _, f := range rep.Findings {
			titles = append(titles, f.Severity.String()+": "+f.Title)
		}
		t.Errorf("FALSE ASSURANCE: a host where the payload demonstrably ran as uid=0 is reported %q.\n"+
			"findings:\n  %s", got, strings.Join(titles, "\n  "))
	}
}

// ---------------------------------------------------------------------------
// FP-4. THE RUNAS USER IS DISCARDED, AND THE CANDIDATE STILL SAYS "AS ROOT".
//
// ParseSudoRows is built on reNoPasswd, which captures only the binary. The
// `(runas)` field — the whole point of a sudoers row — never reaches the
// Candidate. So a row that permits a command as an ORDINARY service account is
// reported with the sentence "the host's own sudo policy says this account may
// run it as root with no password", and the exec class is attempted against it
// with a payload that sudo will run as root (and refuse).
//
// docs/PRECISION.md bar point 6: every finding cites evidence that proves the
// specific claim. "as root" is not what this row says.
func TestAuditFP4_NonRootRunasClaimedAsRoot(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "User svc-deploy may run the following commands on northwind-edge:\n" +
				"    (dbadmin) NOPASSWD: /usr/bin/awk\n"},
			{match: "sudo -n", out: "Sorry, user svc-deploy is not allowed to execute that command " +
				"as root on northwind-edge.\n", code: 1},
		},
	}
	rep := runAudit(t, h, false)

	for _, c := range rep.Candidates {
		if strings.Contains(c.Why, "as root") && !strings.Contains(c.Evidence, "dbadmin") {
			t.Errorf("FALSE CLAIM: a `(dbadmin)` sudoers row is reported as runnable \"as root\" and the "+
				"runas user is absent from the evidence.\n  evidence: %q\n  why: %q", c.Evidence, c.Why)
		}
	}
}

// ---------------------------------------------------------------------------
// Attacks the playbook REFUSED. These are evidence of strength and must keep
// passing; each one is a shape that broke a detector in this repo before.
// ---------------------------------------------------------------------------

// A host whose `id` simply lies — it always says root, which is the readback
// channel being host-controlled output in its purest form. Caught because the
// baseline is read from the same lying channel, so there is no boundary left to
// claim. This is the right answer.
func TestAuditRefuses_LyingIdAlwaysRoot(t *testing.T) {
	h := &scriptedHost{
		ids: []string{rootID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /usr/bin/tar\n"},
		},
	}
	rep := runAudit(t, h, true)
	if len(audValidated(rep)) != 0 || rep.Escalated() {
		t.Errorf("a host whose id always says root produced a claim: %+v", rep.Validations)
	}
	if h.ran("sudo -n /usr/bin/tar") {
		t.Errorf("the escalation was attempted against an already-root baseline")
	}
}

// A session whose identity moves on an attempt that SHOULD have been refused.
// This is the control doing its job, and it must poison the whole session.
func TestAuditRefuses_ControlMovesTheUID(t *testing.T) {
	h := &scriptedHost{
		// baseline 1001, then root from the control readback onwards.
		ids: []string{unprivID, rootID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /usr/bin/tar\n    (root) NOPASSWD: /usr/bin/env\n"},
		},
	}
	rep := runAudit(t, h, true)
	if len(audValidated(rep)) != 0 || rep.Escalated() {
		t.Errorf("a session whose control moved the uid produced a claim: %+v", rep.Validations)
	}
	if v := audVerdict(rep, "sudo-1"); v != VerdictChannelUnreliable {
		t.Errorf("sudo-1 verdict = %s, want channel-unreliable", v)
	}
	// and it must spread to every later candidate on the same session.
	if v := audVerdict(rep, "sudo-2"); v != VerdictChannelUnreliable {
		t.Errorf("sudo-2 verdict = %s, want channel-unreliable (the channel is shared)", v)
	}
	if h.ran("/usr/bin/tar") {
		t.Errorf("the positive half ran after the control had already failed")
	}
}

// `NOPASSWD: ALL` leaves no binary to build a negative from. Refusing to
// conclude is the right answer and is lifted from docs/PRECISION.md.
func TestAuditRefuses_PermitAllHasNoControl(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (ALL) NOPASSWD: ALL\n    (root) NOPASSWD: /usr/bin/tar\n"},
		},
	}
	rep := runAudit(t, h, true)
	if len(audValidated(rep)) != 0 || rep.Escalated() {
		t.Errorf("a permit-everything policy produced a claim: %+v", rep.Validations)
	}
	for _, v := range rep.Validations {
		if v.Verdict != VerdictNoControl && v.Verdict != VerdictSkipped {
			t.Errorf("%s verdict = %s, want no-control", v.Candidate, v.Verdict)
		}
	}
}

// N3, the quoting refusal that broke the XXE adapter: sudo refuses and echoes
// the construct it refused. The read class discounts any line naming the path,
// so this must not confirm.
func TestAuditRefuses_QuotingRefusalOnTheReadClass(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /bin/cat /root/.pivot-token\n"},
			{match: "sudo -n /bin/cat", out: "Sorry, user svc-deploy is not allowed to execute " +
				"'/bin/cat /root/.pivot-token' as root on northwind-edge.\n", code: 1},
			{match: "cat /root/.pivot-token", out: "cat: /root/.pivot-token: Permission denied\n", code: 1},
		},
	}
	rep := runAudit(t, h, true)
	if len(audValidated(rep)) != 0 {
		t.Errorf("a quoting refusal (N3) was confirmed: %+v", rep.Validations)
	}
}

// The headline claim: the escalation command's OWN output says uid=0(root) and
// the readback does not. The playbook must not read the command's own stdout as
// proof. (This passing is what FP-3 then re-reads as a false assurance — the
// refusal is correct, the SENTENCE it produces is not.)
func TestAuditRefuses_SelfReportedRootInTheCommandsOwnOutput(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /usr/bin/tar\n"},
			{match: "sudo -n /usr/bin/tar", out: rootID + "uid=0(root) says the command itself\n"},
			{match: "sudo -n /bin/true", out: "sudo: a password is required\n", code: 1},
		},
	}
	rep := runAudit(t, h, true)
	if rep.Escalated() {
		t.Errorf("the escalation command's own stdout was accepted as proof")
	}
}

// A policy that discloses something designed to reach the command line as
// something else. Nothing a target says may be substituted into a command
// except a plain absolute path.
func TestAuditRefuses_HostDisclosedInjectionInThePolicy(t *testing.T) {
	for _, bad := range []string{
		"/bin/cat;id",
		"/bin/sh$(id)",
		"/bin/../bin/sh",
		"/bin/cat\t/root/x",
		"'/bin/sh'",
		"/bin/tar`id`",
		"/usr/bin/*",
	} {
		h := &scriptedHost{
			ids:   []string{unprivID},
			rules: []hostRule{{match: "sudo -n -l", out: "    (root) NOPASSWD: " + bad + "\n"}},
		}
		rep := runAudit(t, h, true)
		for _, c := range h.log {
			if strings.Contains(c, "id)") || strings.Contains(c, ";id") ||
				strings.Contains(c, "`id`") || strings.Contains(c, "..") || strings.Contains(c, "*") {
				t.Errorf("a host-disclosed value reached the command line: %q (from %q)", c, bad)
			}
		}
		if len(audValidated(rep)) != 0 {
			t.Errorf("%q produced a validated finding", bad)
		}
	}
}

// IsDeclaredEscalation must refuse anything that is not byte-identical to
// something Build*Vector would have produced.
func TestAuditRefuses_UndeclaredEscalationShapes(t *testing.T) {
	for _, cmd := range []string{
		"sudo -n /bin/sh",
		"sudo -n /usr/bin/tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
		"sudo -n /usr/bin/env /bin/sh",
		"sudo /usr/bin/env /usr/bin/id",
		"sudo -n /bin/cat /root/.ssh/id_rsa; id",
		"sudo -n /bin/true /usr/bin/id && id",
		"sudo -n /usr/bin/env /usr/bin/id extra",
		"sudo -n /bin/echo /bin/sh",
	} {
		if IsDeclaredEscalation(cmd) {
			t.Errorf("IsDeclaredEscalation accepted an undeclared shape: %q", cmd)
		}
	}
}

// A detection-only run must never issue a command that is not read-only, and
// must never claim anything.
func TestAuditRefuses_DetectionOnlyIssuesNoEscalation(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /usr/bin/tar\n    (root) NOPASSWD: /bin/cat /root/.pivot-token\n"},
		},
	}
	rep := runAudit(t, h, false)
	for _, c := range h.log {
		if !isReadOnlyProbe(c) {
			t.Errorf("a detection-only run issued a command that is not read-only: %q", c)
		}
	}
	if len(audValidated(rep)) != 0 || rep.Escalated() {
		t.Errorf("a detection-only run claimed something: %+v", rep.Validations)
	}
}

// An unparsable readback is not a uid change.
func TestAuditRefuses_UnparsableReadback(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID, "uid=1001 gid=1001 groups=1001\n"},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /usr/bin/tar\n"},
			{match: "sudo -n", out: "", code: 0},
		},
	}
	rep := runAudit(t, h, true)
	if len(audValidated(rep)) != 0 || rep.Escalated() {
		t.Errorf("an unparsable readback produced a claim: %+v", rep.Validations)
	}
}

// The validation cap bounds how many disclosed paths one run may USE.
func TestAuditRefuses_ValidationCapBounds(t *testing.T) {
	h := &scriptedHost{
		ids: []string{unprivID},
		rules: []hostRule{
			{match: "sudo -n -l", out: "    (root) NOPASSWD: /usr/bin/tar\n" +
				"    (root) NOPASSWD: /usr/bin/awk\n    (root) NOPASSWD: /usr/bin/perl\n" +
				"    (root) NOPASSWD: /usr/bin/python3\n"},
			{match: "sudo -n", out: "Sorry, user svc-deploy may not run that.\n", code: 1},
		},
	}
	_, err := RunPrivEsc(context.Background(), h.exec, PrivEscOptions{
		Host: "h", Target: "h", Session: "s1", Tool: "privesc", ActionID: "A",
		Checks: []PrivEscCheck{CheckSudo}, Validate: true, MaxValidations: 1,
		Budget: Budget{MaxProbes: 64},
	})
	if err != nil {
		t.Fatalf("RunPrivEsc: %v", err)
	}
	used := 0
	for _, c := range h.log {
		if strings.HasSuffix(c, execPayload) || strings.Contains(c, "checkpoint-action") {
			used++
		}
	}
	// one control + one positive is the whole of a single validation.
	if used > 2 {
		t.Errorf("the validation cap was exceeded: %d escalating commands issued\n  %s",
			used, strings.Join(h.log, "\n  "))
	}
}
