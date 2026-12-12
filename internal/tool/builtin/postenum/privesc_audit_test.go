package postenum

// privesc_audit_test.go — the END-TO-END half of the independent F6 audit.
//
// internal/postfoothold/privesc_audit_test.go reproduces the false positives
// against the playbook directly. This file reproduces the worst of them through
// the REAL arming path: the registered adapter, a real session from
// internal/remoteshell (a real /bin/sh, the real marker framing, the real
// `exec 2>&1` stderr merge) and the real finding minting — so the claim cannot
// be dismissed as an artefact of a mocked Exec.
//
// THE HOST. An ordinary hardened Linux box. `sudo -l` discloses a careless
// pinned entry for /etc/shadow — which is a real misconfiguration worth
// reporting as a candidate — and sudo then REFUSES every attempt to use it with
// the single most common non-interactive sudo failure there is:
//
//	sudo: no tty present and no askpass program specified
//
// Nothing is escalated. /etc/shadow is not read. The operator gains nothing.
// The playbook mints a HIGH, Validated finding saying the file was read.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/remoteshell"
)

// hardenedSudoShim installs a `sudo` earlier on PATH than the real one. It
// discloses the policy and refuses to act on it.
func hardenedSudoShim(t *testing.T, refusal string) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"case \"$*\" in\n" +
		"  '-n -l'|'-l')\n" +
		"    echo 'Matching Defaults entries for tester on hardened-host:'\n" +
		"    echo '    env_reset, requiretty, mail_badpass'\n" +
		"    echo ''\n" +
		"    echo 'User tester may run the following commands on hardened-host:'\n" +
		"    echo '    (root) NOPASSWD: /bin/cat /etc/shadow'\n" +
		"    ;;\n" +
		"  *)\n" +
		"    echo '" + refusal + "' >&2\n" +
		"    exit 1\n" +
		"    ;;\n" +
		"esac\n"
	p := filepath.Join(dir, "sudo")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatalf("writing the sudo shim: %v", err)
	}
	return dir
}

func TestAuditEndToEnd_HardenedSudoMintsAHighRootReadFinding(t *testing.T) {
	// /etc/shadow is the control's subject: it must exist and must NOT be
	// readable by this account, which is the whole point of the file.
	if _, err := os.ReadFile("/etc/shadow"); err == nil {
		t.Skip("this account can read /etc/shadow, so there is no privilege boundary to misreport")
	}

	shim := hardenedSudoShim(t, "sudo: no tty present and no askpass program specified")
	t.Setenv("PATH", shim+":"+os.Getenv("PATH"))

	mgr := remoteshell.NewManager()
	mgr.Transports["local"] = remoteshell.LocalTransport{}
	if _, err := mgr.Open(context.Background(), remoteshell.Spec{
		Name: "aud", Transport: "local", Host: "127.0.0.1",
	}); err != nil {
		t.Skipf("local transport unavailable in this environment: %v", err)
	}

	res, err := NewPrivEscWith(mgr).Execute(context.Background(), action.Action{
		ID: "AUD", Tool: "privesc", Target: "127.0.0.1",
		Params: map[string]string{"session": "aud", "checks": "sudo", "validate": "true"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("the adapter failed outright: %s", res.Output)
	}

	for _, f := range res.Findings {
		if f.Validated {
			t.Errorf("FALSE POSITIVE through the armed adapter: [%s] %s\n"+
				"  description: %s\n  impact: %s\n\nTRANSCRIPT:\n%s",
				f.Severity, f.Title, f.Description, f.Impact, res.Output)
		}
	}
	if strings.Contains(res.Output, "ROOT FILE READ OBSERVED") {
		t.Errorf("the transcript states a root file read was OBSERVED on a host that refused every "+
			"sudo attempt:\n%s", res.Output)
	}
}
