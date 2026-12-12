package postfoothold

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// ---- a shell simulator the tests drive ------------------------------------
//
// It is deliberately NOT a copy of the proving-ground lab: these tests exist to
// show the detector REFUSING shapes the lab does not contain. docs/PRECISION.md,
// corollary 2 — whoever writes the fix must not write the corpus that tests it —
// so the negative corpus is written from the N1-N8 shapes rather than from the
// behaviour this code happens to handle.

type shell struct {
	uid      string // the uid `id` reports while unprivileged
	user     string
	root     bool
	sudoList string
	// flipOn, when non-empty, makes the simulated host start reporting uid 0
	// once a command contains it. That is the ONLY way root is reached here.
	flipOn string
	// answer overrides everything when it returns handled=true.
	answer func(s *shell, cmd string) (string, bool)
	log    []string
}

func (s *shell) exec(_ context.Context, cmd string) (CmdOutput, error) {
	s.log = append(s.log, cmd)
	if s.answer != nil {
		if out, ok := s.answer(s, cmd); ok {
			return CmdOutput{Text: out}, nil
		}
	}
	c := strings.TrimSpace(strings.ReplaceAll(cmd, "2>/dev/null", ""))
	switch {
	case c == "id":
		if s.root {
			return CmdOutput{Text: "uid=0(root) gid=0(root) groups=0(root)\n"}, nil
		}
		return CmdOutput{Text: fmt.Sprintf("uid=%s(%s) gid=%s(%s) groups=%s(%s)\n",
			s.uid, s.user, s.uid, s.user, s.uid, s.user)}, nil
	case strings.HasPrefix(c, "sudo -n -l"):
		return CmdOutput{Text: s.sudoList}, nil
	}
	if s.flipOn != "" && strings.Contains(cmd, s.flipOn) {
		s.root = true
		return CmdOutput{Text: "archive step complete, 0 errors\n"}, nil
	}
	return CmdOutput{Text: "sh: 1: " + strings.Fields(c + " x")[0] + ": not found\n", ExitCode: 127}, nil
}

func runPE(t *testing.T, s *shell, o PrivEscOptions) *PrivEscReport {
	t.Helper()
	if o.Host == "" {
		o.Host = "127.0.0.1"
	}
	if o.Target == "" {
		o.Target = "http://127.0.0.1:8081"
	}
	rep, err := RunPrivEsc(context.Background(), s.exec, o)
	if err != nil {
		t.Fatalf("RunPrivEsc: %v", err)
	}
	return rep
}

func validatedFindings(rep *PrivEscReport) []state.Finding {
	var out []state.Finding
	for _, f := range rep.Findings {
		if f.Validated {
			out = append(out, f)
		}
	}
	return out
}

func verdictFor(rep *PrivEscReport, cand string) Verdict {
	for _, v := range rep.Validations {
		if v.Candidate == cand {
			return v.Verdict
		}
	}
	return ""
}

// the policy the segmented lab discloses on its edge host
const sudoTarPolicy = `Matching Defaults entries for svc-deploy on northwind-edge:
    env_reset, secure_path=/usr/local/sbin:/usr/bin

User svc-deploy may run the following commands on northwind-edge:
    (ALL) NOPASSWD: /usr/bin/tar
`

func labLikeShell() *shell {
	return &shell{uid: "1001", user: "svc-deploy", sudoList: sudoTarPolicy,
		flipOn: "checkpoint-action"}
}

// ---- the read-only guarantee ---------------------------------------------

// Every DETECTION probe must be read-only on the target. "Detect, do not
// escalate" rests entirely on this, so it is asserted over the whole declared
// list rather than spot-checked.
func TestEveryPrivEscDetectionProbeIsReadOnly(t *testing.T) {
	for _, p := range privescPlaybook {
		if !isReadOnlyProbe(p.Command) {
			t.Errorf("detection probe %s is not read-only: %q", p.ID, p.Command)
		}
	}
}

// The mutation half of the test above: a probe that writes, or a search given
// an action predicate, must be caught. A test that still passes with the
// capability deleted is the thing CLAUDE.md hunts for.
func TestReadOnlyPredicateCatchesAWritingProbe(t *testing.T) {
	for _, bad := range []string{
		"find /usr/bin -perm -4000 -exec sh -c id ;",
		"find / -delete",
		"ls -la /etc > /tmp/out",
		"getcap -r / | sh",
	} {
		if isReadOnlyProbe(bad) {
			t.Errorf("isReadOnlyProbe accepted a command that is not read-only: %q", bad)
		}
	}
}

// IsDeclaredEscalation is the gate on the half that is NOT read-only. It accepts
// a command only when it is byte-identical to something this playbook would
// have built from its own parts, so there is no shape to smuggle through it.
func TestIsDeclaredEscalationFailsClosed(t *testing.T) {
	good, ok := BuildExecVector("/usr/bin/tar")
	if !ok {
		t.Fatal("BuildExecVector refused /usr/bin/tar")
	}
	if !IsDeclaredEscalation(good) {
		t.Fatalf("the playbook's own vector was refused: %q", good)
	}
	if !strings.Contains(good, execPayload) {
		t.Fatalf("the vector's payload is not the declared identity readback: %q", good)
	}
	for _, bad := range []string{
		good + "; cat /etc/shadow",
		good + " && id",
		strings.Replace(good, "sudo -n", "sudo", 1),
		strings.Replace(good, execPayload, "/bin/sh", 1),
		"id",
		"",
	} {
		if IsDeclaredEscalation(bad) {
			t.Errorf("IsDeclaredEscalation accepted an undeclared command: %q", bad)
		}
	}
	if c, ok := BuildReadVector("/bin/cat", "/root/.pivot-token"); !ok || !IsDeclaredEscalation(c) {
		t.Fatalf("the read vector was refused: %q ok=%v", c, ok)
	}
	if _, ok := BuildReadVector("/bin/cat", "/root/../etc/shadow"); ok {
		t.Error("BuildReadVector accepted a traversal path")
	}
	if _, ok := BuildReadVector("/bin/sh", "/root/.pivot-token"); ok {
		t.Error("BuildReadVector accepted a binary that is not a reader")
	}
	if _, ok := BuildExecVector("/usr/bin/tar; id"); ok {
		t.Error("BuildExecVector accepted a binary with a shell separator in it")
	}
}
