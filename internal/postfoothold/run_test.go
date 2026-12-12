package postfoothold

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/audit"
)

// fakeHost is a tiny in-memory stand-in for a foothold shell, modelled on the
// multihost lab's FakeShell: a map from command (normalised) to output. It
// lets the run logic be tested with no process, no network and no lab.
type fakeHost struct {
	replies map[string]string
	calls   []string
}

func (f *fakeHost) exec(_ context.Context, cmd string) (CmdOutput, error) {
	f.calls = append(f.calls, cmd)
	// Normalise the way the lab's shell does: collapse whitespace, drop a
	// trailing stderr redirection, and answer the first recognised fragment.
	c := strings.TrimSpace(cmd)
	if r, ok := f.replies[c]; ok {
		return CmdOutput{Text: r, ExitCode: 0}, nil
	}
	for k, v := range f.replies {
		if strings.Contains(c, k) {
			return CmdOutput{Text: v, ExitCode: 0}, nil
		}
	}
	return CmdOutput{Text: "sh: not found\n", ExitCode: 127}, nil
}

// This is the F4 done-when, proven at the unit level: a foothold on one host
// yields a NAMED lateral target on another, recorded as an asset and a finding
// and NOT as a crossed boundary.
func TestRunIdentifiesLateralTarget(t *testing.T) {
	h := &fakeHost{replies: map[string]string{
		"id":                       "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n",
		"whoami":                   "svc-deploy\n",
		"sudo -n -l":               "User svc-deploy may run the following commands:\n    (ALL) NOPASSWD: /usr/bin/tar\n",
		"uname -a":                 "Linux edge 5.15.0 #1 SMP x86_64 GNU/Linux\n",
		"cat /etc/passwd":          "root:x:0:0:root:/root:/bin/bash\nsvc-deploy:x:1001:1001::/opt/app:/bin/sh\nnobody:x:65534:65534::/:/usr/sbin/nologin\n",
		"pwd":                      "/opt/app\n",
		"ls -a /opt/app":           ".deploy.env\napp.py\nstatic\n",
		"cat /opt/app/.deploy.env": "APP_INTERNAL_URL=http://127.0.0.2:8082/\nDEPLOY_USER=svc-deploy\nPIVOT_TOKEN_FILE=/root/.pivot-token\nDB_PASSWORD=Rot4te-Me-2026\n",
	}}

	rep, err := Run(context.Background(), h.exec, Options{
		Host: "127.0.0.1", Target: "http://127.0.0.1:8081", Session: "edge",
		Tool: "postenum", ActionID: "A1", IsSecretName: audit.IsSecretName,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// The lateral target is host 2, identified from host 1.
	var found bool
	for _, n := range rep.Lateral {
		if n.Endpoint.Host == "127.0.0.2" && n.Endpoint.Port == 8082 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected 127.0.0.2:8082 identified as a lateral target; got %+v", rep.Lateral)
	}

	// It is an ASSET marked not-reached, never a crossed boundary.
	var asset bool
	for _, a := range rep.Assets {
		if a.Value == "127.0.0.2:8082" {
			asset = true
			if a.Attrs["reached"] != "no" {
				t.Errorf("a lateral target must be recorded as not reached, got reached=%q", a.Attrs["reached"])
			}
		}
	}
	if !asset {
		t.Error("the lateral target was not recorded as an asset")
	}

	// The lateral finding must say it was identified, not crossed.
	var latFinding bool
	for _, f := range rep.Findings {
		if strings.Contains(f.Title, "Lateral target identified") {
			latFinding = true
			if strings.Contains(strings.ToLower(f.Description), "crossed") &&
				!strings.Contains(strings.ToLower(f.Description), "did not") {
				t.Error("the lateral finding must not claim the boundary was crossed")
			}
		}
	}
	if !latFinding {
		t.Error("no lateral-target-identified finding was minted")
	}

	// The secret in .deploy.env goes to the credential store; its value never
	// appears in a finding's text.
	var hasCred bool
	for _, c := range rep.Credentials {
		if c.Secret == "Rot4te-Me-2026" {
			hasCred = true
		}
	}
	if !hasCred {
		t.Error("the password in the config file was not recorded as a credential")
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Evidence, "Rot4te-Me-2026") || strings.Contains(f.Description, "Rot4te-Me-2026") {
			t.Errorf("a secret value leaked into finding %q", f.Title)
		}
	}

	// The foothold identity and the disclosed (not used) sudo policy are both
	// reported.
	if rep.Identity == nil || rep.Identity.User != "svc-deploy" {
		t.Errorf("identity not parsed: %+v", rep.Identity)
	}
	if len(rep.SudoBinaries) == 0 {
		// sudo binaries are only in a finding; assert the finding exists.
		var sudoF bool
		for _, f := range rep.Findings {
			if strings.Contains(f.Title, "Sudo policy") {
				sudoF = true
			}
		}
		if !sudoF {
			t.Error("the disclosed sudo policy was not reported")
		}
	}
}

// The budget is a hard cap, not a suggestion: a host that offers more never
// makes the playbook run more.
func TestRunProbeBudgetIsEnforced(t *testing.T) {
	h := &fakeHost{replies: map[string]string{"id": "uid=0(root)\n"}}
	rep, err := Run(context.Background(), h.exec, Options{
		Host: "10.0.0.1", Target: "10.0.0.1", Session: "s", ActionID: "A2",
		Budget: Budget{MaxProbes: 2},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	ran := 0
	for _, p := range rep.Probes {
		if p.Ran() {
			ran++
		}
	}
	if ran > 2 {
		t.Fatalf("probe budget of 2 was exceeded: %d probes ran", ran)
	}
	if rep.StoppedBy == "" {
		t.Error("the run stopped at the budget but did not say which budget stopped it")
	}
	if len(h.calls) > 2 {
		t.Fatalf("budget exceeded: %d commands reached the host", len(h.calls))
	}
}

// A filename the host supplies that is not a plain filename must be DROPPED and
// recorded as dropped, never substituted into a command. This is the quarantine
// boundary: target output cannot steer what the playbook executes.
func TestRunRefusesUnsafeListingEntry(t *testing.T) {
	h := &fakeHost{replies: map[string]string{
		"id":            "uid=1001(app)\n",
		"pwd":           "/srv\n",
		"ls -a /srv":    ".env\nbad$(curl).env\nnormal.txt\n",
		"cat /srv/.env": "TOKEN=abc123xyz7890\n",
	}}
	rep, err := Run(context.Background(), h.exec, Options{
		Host: "10.0.0.2", Target: "10.0.0.2", Session: "s", ActionID: "A3",
		Phases: []Phase{PhaseCreds}, IsSecretName: audit.IsSecretName,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// The dangerous name was refused and recorded.
	var dropped bool
	for _, d := range rep.DroppedNames {
		if strings.Contains(d, "$(") {
			dropped = true
		}
	}
	if !dropped {
		t.Errorf("the unsafe filename was not recorded as dropped: %v", rep.DroppedNames)
	}
	// And no command the playbook ran contains the injection.
	for _, c := range h.calls {
		if strings.Contains(c, "$(curl") {
			t.Fatalf("an unsafe filename reached a command: %q", c)
		}
	}
	// The safe file WAS read.
	var readEnv bool
	for _, c := range h.calls {
		if c == "cat /srv/.env" {
			readEnv = true
		}
	}
	if !readEnv {
		t.Error("the safe .env file was not read")
	}
}

// "myself" is never a lateral target.
func TestRunExcludesSelfFromNeighbours(t *testing.T) {
	h := &fakeHost{replies: map[string]string{
		"id":             "uid=0(root)\n",
		"cat /etc/hosts": "127.0.0.1 localhost\n10.0.0.5 self\n10.0.0.9 peer\n",
	}}
	rep, err := Run(context.Background(), h.exec, Options{
		Host: "10.0.0.5", Target: "10.0.0.5", Session: "s", ActionID: "A4",
		Phases: []Phase{PhaseNeighbours}, ExtraSelfHosts: []string{"10.0.0.5"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, n := range rep.Lateral {
		if n.Endpoint.Host == "10.0.0.5" || n.Endpoint.Host == "127.0.0.1" {
			t.Errorf("self/loopback reported as a lateral target: %s", n.Endpoint.String())
		}
	}
	var peer bool
	for _, n := range rep.Lateral {
		if n.Endpoint.Host == "10.0.0.9" {
			peer = true
		}
	}
	if !peer {
		t.Error("the real peer 10.0.0.9 was not identified")
	}
}
