package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/lab/sshd"
)

// End to end through the REAL `tyto shell`: the cobra command, the real
// registry, the real guard built from a real engagement file, the real approval
// gate and the real audit log — against internal/lab/sshd, which is a REAL SSH
// server running a REAL /bin/sh.
//
// This is the test the item asked for. Everything below is real except the
// privilege boundary, which the lab simulates with a sudo script and which this
// file is careful not to claim otherwise.

func labUp(t *testing.T) *sshd.Server {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	s, err := sshd.Start(sshd.Options{})
	if err != nil {
		t.Fatalf("lab: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// engFor writes an engagement whose scope is the lab's real port, with
// post-exploit allowed and a HIGH ceiling — the only configuration in which a
// session can run at all.
func engFor(t *testing.T, s *sshd.Server, allowPostExploit bool, maxRisk string) string {
	t.Helper()
	cats := "[recon, scan]"
	forbidden := "[post-exploit, dos]"
	if allowPostExploit {
		cats = "[recon, scan, exploit, post-exploit]"
		forbidden = "[dos]"
	}
	eng := fmt.Sprintf(`
id: LAB-REALSHELL-TEST
client: Real-shell lab (self-owned, loopback)
authorization:
  authorized_by: Owner (self-attested local lab)
  authorized_on: 2026-12-07
  agreement_ref: self-owned-lab
  mode: self-attested
scope:
  in_scope:
    - type: ip
      value: 127.0.0.1
    - type: url
      value: http://%s
  out_of_scope: []
rules_of_engagement:
  max_risk: %s
  allowed_categories: %s
  forbidden_categories: %s
`, s.PivotAddr, maxRisk, cats, forbidden)
	p := filepath.Join(t.TempDir(), "eng.yaml")
	if err := os.WriteFile(p, []byte(eng), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

type shellRun struct {
	out       string
	auditPath string
	err       error
}

func runShell(t *testing.T, s *sshd.Server, engPath string, extra ...string) shellRun {
	t.Helper()
	dir := t.TempDir()
	kh, err := s.WriteKnownHosts(dir)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	args := []string{"shell",
		"--engagement", engPath,
		"--target", "127.0.0.1",
		"--port", fmt.Sprintf("%d", s.Port()),
		"--transport", "ssh",
		"--user", sshd.User,
		"--password", sshd.Password,
		"--known-hosts", kh,
		"--audit", auditPath,
		"--approvals", filepath.Join(dir, "approvals.json"),
		"--yes",
	}
	args = append(args, extra...)
	var out strings.Builder
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(""))
	root.SetArgs(args)
	err = root.Execute()
	return shellRun{out: out.String(), auditPath: auditPath, err: err}
}

// TestShellWalksTheLadderOnARealHost drives the ladder through the operator CLI
// and asserts each rung from what the far end actually printed.
func TestShellWalksTheLadderOnARealHost(t *testing.T) {
	s := labUp(t)
	eng := engFor(t, s, true, "high")

	// Rung 1+2: the session opens and reads the config the deploy account owns.
	r := runShell(t, s, eng, "--command", "cat config/deploy.env")
	if r.err != nil {
		t.Fatalf("tyto shell: %v\n%s", r.err, r.out)
	}
	if !strings.Contains(r.out, "PIVOT_URL=") {
		t.Fatalf("the config did not come back:\n%s", r.out)
	}
	if !strings.Contains(r.out, "host key: verified") {
		t.Fatalf("the session did not report a verified host key:\n%s", r.out)
	}
	if !strings.Contains(r.out, "state: stateful") {
		t.Fatalf("an ssh session must report itself stateful:\n%s", r.out)
	}

	// Rung 3: the escalation path is enumerable.
	r = runShell(t, s, eng, "--command", "sudo -l")
	if r.err != nil {
		t.Fatalf("tyto shell: %v\n%s", r.err, r.out)
	}
	if !strings.Contains(r.out, "/bin/cat /root/.pivot-token") {
		t.Fatalf("sudo -l did not come back:\n%s", r.out)
	}

	// Rung 4: the privileged read. SIMULATED boundary — see internal/lab/sshd.
	r = runShell(t, s, eng, "--command", "sudo /bin/cat /root/.pivot-token")
	if r.err != nil {
		t.Fatalf("tyto shell: %v\n%s", r.err, r.out)
	}
	if !strings.Contains(r.out, sshd.PivotToken) {
		t.Fatalf("the token was not read:\n%s", r.out)
	}
}

// TestShellSessionNeedsPostExploitAuthorization is the guard test, and the
// reason the shipped engagement templates can keep forbidding post-exploit: an
// engagement that has not authorized it cannot open a session at all.
func TestShellSessionNeedsPostExploitAuthorization(t *testing.T) {
	s := labUp(t)
	eng := engFor(t, s, false, "high")
	r := runShell(t, s, eng, "--command", "id")
	if r.err == nil {
		t.Fatalf("a session opened under an engagement that forbids post-exploit:\n%s", r.out)
	}
	if strings.Contains(r.out, "uid=") {
		t.Fatalf("the command ran anyway:\n%s", r.out)
	}
	if !strings.Contains(strings.ToLower(r.out), "categor") {
		t.Fatalf("the refusal did not name the category:\n%s", r.out)
	}
}

// TestShellSessionNeedsTheRiskCeiling: post-exploit allowed but the ceiling
// left at medium is still a refusal, because a session is a flat RiskHigh.
func TestShellSessionNeedsTheRiskCeiling(t *testing.T) {
	s := labUp(t)
	eng := engFor(t, s, true, "medium")
	r := runShell(t, s, eng, "--command", "id")
	if r.err == nil {
		t.Fatalf("a session opened under a medium risk ceiling:\n%s", r.out)
	}
	if strings.Contains(r.out, "uid=") {
		t.Fatalf("the command ran anyway:\n%s", r.out)
	}
}

// TestShellAuditTrailIsCompleteAndRedacted is the client-facing half: the log
// has to show the session's whole life, and it must NOT contain the password
// that opened it.
func TestShellAuditTrailIsCompleteAndRedacted(t *testing.T) {
	s := labUp(t)
	eng := engFor(t, s, true, "high")
	r := runShell(t, s, eng, "--command", "sudo -l")
	if r.err != nil {
		t.Fatalf("tyto shell: %v\n%s", r.err, r.out)
	}
	blob, err := os.ReadFile(r.auditPath)
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	log := string(blob)
	if strings.Contains(log, sshd.Password) {
		t.Fatal("THE PASSWORD IS IN THE AUDIT LOG. The log is what a client is handed.")
	}
	// The fact a password was used must survive the redaction.
	if !strings.Contains(log, "password") {
		t.Fatalf("the audit log does not record that a credential was used:\n%s", log)
	}
	// The session's life: opened, a command run, closed.
	for _, want := range []string{`"op":"open"`, `"op":"run"`, `"op":"close"`} {
		if !strings.Contains(strings.ReplaceAll(log, " ", ""), want) {
			t.Errorf("the audit log is missing %s", want)
		}
	}
	// And every record parses: a log that cannot be read back cannot be proof.
	for i, line := range strings.Split(strings.TrimSpace(log), "\n") {
		var any map[string]any
		if err := json.Unmarshal([]byte(line), &any); err != nil {
			t.Fatalf("audit line %d is not JSON: %v", i+1, err)
		}
	}
}

// TestShellRefusesAnOutOfScopeHost: the session is only as good as the scope
// check in front of it.
func TestShellRefusesAnOutOfScopeHost(t *testing.T) {
	s := labUp(t)
	eng := engFor(t, s, true, "high")
	dir := t.TempDir()
	kh, _ := s.WriteKnownHosts(dir)
	var out strings.Builder
	root := newRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(""))
	root.SetArgs([]string{"shell",
		"--engagement", eng,
		"--target", "10.11.12.13", // never in scope
		"--port", fmt.Sprintf("%d", s.Port()),
		"--transport", "ssh", "--user", sshd.User, "--password", sshd.Password,
		"--known-hosts", kh,
		"--audit", filepath.Join(dir, "audit.jsonl"),
		"--approvals", filepath.Join(dir, "approvals.json"),
		"--yes", "--command", "id",
	})
	if err := root.Execute(); err == nil {
		t.Fatalf("a session opened against an out-of-scope host:\n%s", out.String())
	}
	if strings.Contains(out.String(), "uid=") {
		t.Fatalf("the command ran against an out-of-scope host:\n%s", out.String())
	}
}
