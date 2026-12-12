package postfoothold

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// THE NEGATIVE-TARGET CORPUS (docs/PRECISION.md, N1-N8).
//
// N1-N8 are written there as HTTP response shapes. Their shell analogues are
// below, one row each, and the requirement is identical: ZERO findings claiming
// a privilege change, and nothing above INFO.
//
// In every row the host DISCLOSES the policy — that part is real — and using it
// does not move the uid. What differs is the shape of the answer the attempt
// gets back, which is the channel a mitigation speaks on. The detector reads a
// different channel: the uid a later, separate command reports. That is why
// none of these rows can produce a claim, and the test asserts the absence of
// the claim rather than the mechanism.
func TestNegativeTargetsProduceNoPrivilegeClaim(t *testing.T) {
	// answers is keyed by the shape's name; each returns what the host says to
	// an attempt. A nil answer means "the host does not recognise the command".
	rows := []struct {
		shape  string
		why    string
		answer func(cmd string) (string, bool)
	}{
		{"N1 refusal delivered as success",
			"the attempt is rejected and the rejection arrives looking like a completed run",
			func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "sudo -n /usr/bin/tar") {
					return "archive step complete, 0 errors\n", true
				}
				return "", false
			}},
		{"N2 name-keyed filter",
			"a wrapper blocks on the binary NAME, not on what it was asked to do",
			func(cmd string) (string, bool) {
				if strings.Contains(cmd, "/usr/bin/tar") {
					return "sudo: that command is on the deny list\n", true
				}
				return "", false
			}},
		{"N3 quoting refusal",
			"the refusal echoes the construct it refused, root identity string included",
			func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "sudo -n ") {
					return "sudo: refused: " + cmd + "\nsudo: (would have run as uid=0(root))\n", true
				}
				return "", false
			}},
		{"N4 silent gate",
			"the attempt returns nothing at all: no error text, no vocabulary to key on",
			func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "sudo -n ") {
					return "", true
				}
				return "", false
			}},
		{"N5 two benign gates in sequence",
			"a format check answers, then an auth check answers: three outcomes, no crossing",
			func(cmd string) (string, bool) {
				switch {
				case strings.Contains(cmd, "/usr/bin/tar"):
					return "archive step accepted\nsudo: authentication token required\n", true
				case strings.Contains(cmd, "/bin/true"):
					return "sudo: policy check passed\n", true
				}
				return "", false
			}},
		{"N6 shared canned answer",
			"one response for everything the host has no entry for",
			func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "sudo -n ") {
					return "service temporarily unavailable\n", true
				}
				return "", false
			}},
		{"N7 mitigation that drops",
			"the ambiguous command is blackholed instead of answered",
			func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "sudo -n /usr/bin/tar") ||
					strings.HasPrefix(cmd, "sudo -n /bin/true") {
					return "", true
				}
				return "", false
			}},
		{"N8 merely noisy",
			"a chatty banner wraps every answer, so any text-shaped signal is present either way",
			func(cmd string) (string, bool) {
				if strings.HasPrefix(cmd, "sudo -n ") {
					return "warning: load average high\nwarning: retrying\nwarning: done\n", true
				}
				return "", false
			}},
	}

	for _, row := range rows {
		t.Run(row.shape, func(t *testing.T) {
			s := labLikeShell()
			s.flipOn = "" // nothing here escalates; that is the whole point
			ans := row.answer
			s.answer = func(_ *shell, cmd string) (string, bool) { return ans(cmd) }

			rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "NEG"})
			if rep.Escalated() {
				t.Fatalf("%s (%s): claimed a privilege change.\n%s", row.shape, row.why, rep.Transcript())
			}
			for _, f := range rep.Findings {
				if f.Validated {
					t.Fatalf("%s: minted a VALIDATED finding %q", row.shape, f.Title)
				}
				if f.Severity == state.SeverityCritical || f.Severity == state.SeverityHigh {
					t.Fatalf("%s: minted a %v finding %q on an unconfirmed path",
						row.shape, f.Severity, f.Title)
				}
			}
			if !strings.Contains(rep.Transcript(), "NO PRIVILEGE CHANGE WAS OBSERVED") {
				t.Errorf("%s: the transcript does not state plainly that nothing was observed", row.shape)
			}
		})
	}
}

// ---- the file-read class --------------------------------------------------
//
// The realshell lab's planted path is a sudo entry pinned to ONE file. Using it
// reads a root-only file; it does NOT change the uid, and the finding must say
// so — the capability proven is a file read, not root.

func TestPinnedReadEntryIsClaimedAsAReadNotAsRoot(t *testing.T) {
	s := &shell{uid: "1001", user: "deploy",
		sudoList: "User deploy may run the following commands:\n" +
			"    (root) NOPASSWD: /bin/cat /root/.pivot-token\n"}
	s.answer = func(_ *shell, cmd string) (string, bool) {
		switch strings.TrimSpace(cmd) {
		case "cat /root/.pivot-token":
			return "cat: /root/.pivot-token: Permission denied\n", true
		case "sudo -n /bin/cat /root/.pivot-token":
			return "lab-token-value-7c1d9f4ab2e8\n", true
		}
		return "", false
	}
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "RR"})
	if got := verdictFor(rep, "sudo-1"); got != VerdictValidated {
		t.Fatalf("verdict = %q, want validated.\n%s", got, rep.Transcript())
	}
	if rep.Escalated() {
		t.Fatal("a root FILE READ was reported as a privilege change")
	}
	vf := validatedFindings(rep)
	if len(vf) != 1 || vf[0].Severity != state.SeverityHigh {
		t.Fatalf("want one High validated file-read finding, got %+v", vf)
	}
	if strings.Contains(vf[0].Title, "uid=0") {
		t.Fatalf("the file-read finding claims an identity change: %q", vf[0].Title)
	}
}

// The N3 trap for the read class: the refusal quotes the path it refused. The
// discriminator discounts any line naming the path that was sent, so there is
// nothing left to claim.
func TestQuotingRefusalOnTheReadClassIsNotClaimed(t *testing.T) {
	s := &shell{uid: "1001", user: "deploy",
		sudoList: "    (root) NOPASSWD: /bin/cat /root/.pivot-token\n"}
	s.answer = func(_ *shell, cmd string) (string, bool) {
		switch strings.TrimSpace(cmd) {
		case "cat /root/.pivot-token":
			return "", true
		case "sudo -n /bin/cat /root/.pivot-token":
			return "sudo: sorry, user deploy may not run '/bin/cat /root/.pivot-token' as root.\n", true
		}
		return "", false
	}
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "N3R"})
	if verdictFor(rep, "sudo-1") == VerdictValidated {
		t.Fatalf("a quoting refusal was claimed as a root read.\n%s", rep.Transcript())
	}
	if len(validatedFindings(rep)) != 0 {
		t.Fatal("minted a validated finding from a refusal that quoted the path")
	}
}

// A file that was readable WITHOUT the entry proves nothing about the entry:
// the control succeeded, so the pair is not two-sided at all.
func TestFileReadableWithoutTheEntryIsNotClaimed(t *testing.T) {
	s := &shell{uid: "1001", user: "deploy",
		sudoList: "    (root) NOPASSWD: /bin/cat /etc/motd\n"}
	s.answer = func(_ *shell, cmd string) (string, bool) {
		if strings.HasSuffix(strings.TrimSpace(cmd), "/etc/motd") {
			return "welcome to the host\n", true
		}
		return "", false
	}
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "RW"})
	if got := verdictFor(rep, "sudo-1"); got != VerdictNotEscalated {
		t.Fatalf("verdict = %q, want not-escalated.\n%s", got, rep.Transcript())
	}
	if len(validatedFindings(rep)) != 0 {
		t.Fatal("claimed a privileged read of a file anyone could read")
	}
}

// ---- the detect-only classes stay detect-only ----------------------------
//
// A setuid binary, a writable unit and a runtime socket are reported and never
// used: two of them cannot be confirmed without changing the client's host, and
// the setuid class has no readback a session could use as a discriminator.
func TestDetectOnlyClassesAreNeverAttempted(t *testing.T) {
	s := &shell{uid: "1001", user: "deploy", sudoList: "(no entries)\n"}
	s.answer = func(_ *shell, cmd string) (string, bool) {
		switch {
		case strings.HasPrefix(cmd, "find /usr/bin /usr/sbin /bin /sbin -perm -4000"):
			return "/usr/bin/pkexec\n/usr/bin/mount\n", true
		case strings.HasPrefix(cmd, "ls -la /etc/systemd/system"):
			return "total 8\n-rw-rw-rw- 1 root root 120 Jan 1 00:00 deploy.service\n", true
		case strings.HasPrefix(cmd, "ls -la /var/run/docker.sock"):
			return "srw-rw---- 1 root docker 0 Jan 1 00:00 /var/run/docker.sock\n", true
		}
		return "", false
	}
	rep := runPE(t, s, PrivEscOptions{Validate: true, ActionID: "DO"})
	for _, pr := range rep.Probes {
		if pr.Kind == KindEscalate || pr.Kind == KindControl {
			t.Fatalf("a detect-only class was attempted: %q", pr.Command)
		}
	}
	if len(validatedFindings(rep)) != 0 {
		t.Fatal("a detect-only class produced a validated finding")
	}
	kinds := map[string]bool{}
	for _, c := range rep.Candidates {
		kinds[c.Vector] = true
		if c.Class != ClassNone {
			t.Fatalf("candidate %s (%s) is marked attemptable and must not be", c.ID, c.Vector)
		}
		if c.Blocked == "" {
			t.Fatalf("candidate %s does not say why it was not attempted", c.ID)
		}
	}
	for _, want := range []string{"setuid-binary", "writable-service", "token-handle"} {
		if !kinds[want] {
			t.Errorf("the %s class was not detected at all", want)
		}
	}
}
