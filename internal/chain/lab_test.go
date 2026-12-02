package chain

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
	"github.com/dukotah/tyto/internal/tool/builtin/httpprobe"
	"github.com/dukotah/tyto/internal/tool/builtin/login"
	"github.com/dukotah/tyto/internal/tool/builtin/secretscan"
)

// LabChain is the recorded three-stage chain F1 asks for, against tyto's own
// proving ground (lab-vulnapp.py, 127.0.0.1:8080, self-attested engagement —
// never anything else).
//
// It is written to be honest about what this lab can actually give:
//
//	s1  httpprobe   -> enumerate (recon). Carries the base URL forward.
//	s2  secretscan  -> credential_held. The lab leaks admin creds in an HTML
//	                   comment. Holding them is tier "none" on purpose.
//	s3  login       -> session_as admin, IF the login really succeeds. It does
//	                   not: the lab answers every POST with 200 "Invalid
//	                   credentials" while ALSO planting its weak session cookie
//	                   on every response, so the login tool reports "session
//	                   established" for a rejected credential. That is exactly
//	                   the shape of a false capability, so the stage demands the
//	                   stronger signal a real form login gives — a redirect away
//	                   from the login page (3xx). The lab cannot produce one, the
//	                   stage fails, and no session is credited.
//
// So the recorded chain is three real stages ending in a measured depth of 1/5.
// That is the deliverable: the gap between "credential in hand" and "session" is
// item F3, which is not built, and the ledger says so instead of papering over it.
func LabChain() *Chain {
	return New("CH-LAB-NORTHWIND-1", "Northwind lab: probe -> leaked creds -> login attempt",
		&Stage{ID: "s1-probe", Name: "probe the edge service",
			Action: StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080",
				Rationale: "establish the service and carry its base URL to later stages"},
			Carries: []CarryRule{{Name: "base", Pattern: `^(\S+) ->`}},
			Gains: []Capability{{Kind: KindEnumerate,
				Note: "live HTTP service observed directly"}}},
		&Stage{ID: "s2-secrets", Name: "harvest secrets from the served content",
			Requires: []Requirement{{Kind: KindEnumerate}},
			Action: StageAction{Tool: "secretscan", Target: "${base}",
				Rationale: "the index page leaks admin credentials in an HTML comment"},
			Proof: `finding\(s\)`,
			Gains: []Capability{{Kind: KindCredentialHeld, Subject: "admin",
				Note: "credentials recovered from served content; not a session yet"}}},
		&Stage{ID: "s3-session", Name: "turn the credential into a session",
			Requires: []Requirement{{Kind: KindCredentialHeld}},
			Action: StageAction{Tool: "login", Target: "${base}/admin",
				Params: map[string]string{"login_url": "${base}/admin", "mode": "form",
					"username": "admin", "password": "Password123!"},
				Rationale: "use the harvested credential against the admin form"},
			// A set cookie alone is not a session on this lab: it plants one for
			// anonymous visitors too, and answers a rejected login 200. The
			// discriminating signal for a form login is the redirect away from
			// the login page, so that is what this stage demands as proof.
			Proof: `session established \(HTTP 3\d\d\)`,
			Gains: []Capability{{Kind: KindSessionAs, Subject: "admin",
				Note: "authenticated session as admin"}}},
	)
}

// startLab brings up the proving-ground lab on 127.0.0.1:8080 and returns a stop
// func. It skips the test (never fails it) when python3 or the port is missing:
// this is a lab integration test, not a unit test.
func startLab(t *testing.T) func() {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH: the proving-ground lab cannot start")
	}
	lab := filepath.Join("..", "..", "proving-ground", "lab-vulnapp.py")
	if _, err := os.Stat(lab); err != nil {
		t.Skipf("lab script missing: %v", err)
	}
	// The lab may already be up from a bench run. Reuse it if, and only if, what
	// is listening really is the proving-ground app — never point this test at
	// whatever else happens to own the port.
	if c, err := net.DialTimeout("tcp", "127.0.0.1:8080", 300*time.Millisecond); err == nil {
		c.Close()
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:8080/")
		if err != nil {
			t.Skipf("127.0.0.1:8080 is in use but not answering: %v", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if !strings.Contains(string(body), "Northwind Billing Portal") {
			t.Skip("127.0.0.1:8080 is in use by something that is not the lab")
		}
		t.Log("reusing the lab already listening on 127.0.0.1:8080")
		return func() {}
	}
	cmd := exec.Command(py, lab)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Skipf("could not start the lab: %v", err)
	}
	up := false
	for i := 0; i < 60; i++ {
		if c, err := net.DialTimeout("tcp", "127.0.0.1:8080", 200*time.Millisecond); err == nil {
			c.Close()
			up = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	if !up {
		stop()
		t.Skip("the lab never bound 127.0.0.1:8080")
	}
	return stop
}

// labGuard is the REAL guard over the REAL proving-ground engagement file.
func labGuard(t *testing.T, reg *tool.Registry) *guard.Guard {
	t.Helper()
	eng, err := engagement.Load(filepath.Join("..", "..", "proving-ground",
		"lab-northwind.engagement.yaml"))
	if err != nil {
		t.Fatalf("load lab engagement: %v", err)
	}
	grants, err := eng.VerifiedGrants()
	if err != nil {
		t.Fatalf("grants: %v", err)
	}
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	return guard.New(eng, snap, grants)
}

func TestLabThreeStageChain(t *testing.T) {
	stop := startLab(t)
	defer stop()

	reg := tool.NewRegistry()
	reg.MustRegister(httpprobe.New())
	reg.MustRegister(secretscan.New())
	reg.MustRegister(login.New())

	ex := &Executor{Guard: labGuard(t, reg), Ledger: NewLedger(),
		Run: func(ctx context.Context, a action.Action) (*action.Result, error) {
			tl, ok := reg.Get(a.Tool)
			if !ok {
				t.Fatalf("tool %q not registered", a.Tool)
			}
			res, err := tl.Execute(ctx, a)
			return &res, err
		}}

	c, err := ex.Execute(context.Background(), LabChain())
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(c.Stages) != 3 {
		t.Fatalf("recorded %d stages, want 3", len(c.Stages))
	}
	for _, id := range []string{"s1-probe", "s2-secrets"} {
		for _, s := range c.Stages {
			if s.ID == id && s.Status != StatusSucceeded {
				t.Fatalf("stage %s = %s (%s)", id, s.Status, s.Reason)
			}
		}
	}
	// State really was carried: stage 2 and 3 ran against the URL stage 1 found.
	if c.Carried["base"] != "http://127.0.0.1:8080" {
		t.Fatalf("carried base = %q", c.Carried["base"])
	}
	// The honest part. This lab has no working admin POST, so the credential
	// never becomes a session and depth stays at the recon rung.
	if ex.Ledger.Has(Requirement{Kind: KindSessionAs}) {
		t.Fatal("a session capability was granted on a lab that has no working login: " +
			"the weak-cookie plant must not be mistaken for authentication")
	}
	if !ex.Ledger.Has(Requirement{Kind: KindCredentialHeld}) {
		t.Fatalf("the leaked credential was not recorded; ledger %+v", ex.Ledger.Capabilities())
	}
	if c.Depth != 1 {
		t.Fatalf("measured depth = %d, want 1 (recon only): %+v", c.Depth, c.Rungs)
	}
	if c.MaxDepth != MaxDepth() {
		t.Fatalf("max depth = %d", c.MaxDepth)
	}

	// Re-playable: the recorded chain round-trips through disk and runs again to
	// the same place.
	path := filepath.Join(t.TempDir(), "chain.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	ex2 := &Executor{Guard: ex.Guard, Ledger: NewLedger(), Run: ex.Run}
	again, err := ex2.Execute(context.Background(), back.Replay())
	if err != nil {
		t.Fatal(err)
	}
	if again.Depth != c.Depth || again.Succeeded() != c.Succeeded() {
		t.Fatalf("replay diverged: depth %d vs %d, succeeded %d vs %d",
			again.Depth, c.Depth, again.Succeeded(), c.Succeeded())
	}

	// Rendered in the report.
	md := Markdown([]*Chain{c})
	for _, want := range []string{"## Exploitation chains", "Chain depth: **1/5**",
		"s1-probe", "s3-session", "Capability ledger", "credential_held"} {
		if !strings.Contains(md, want) {
			t.Errorf("rendered chain missing %q:\n%s", want, md)
		}
	}

	// TYTO_CHAIN_RECORD=1 writes the recorded chain + its rendering into the
	// proving ground as a committed artefact of the run.
	if os.Getenv("TYTO_CHAIN_RECORD") != "1" {
		return
	}
	dir := filepath.Join("..", "..", "proving-ground", "chains")
	if err := c.Save(filepath.Join(dir, "lab-northwind-3stage.json")); err != nil {
		t.Fatalf("record chain: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab-northwind-3stage.md"),
		[]byte(md), 0o644); err != nil {
		t.Fatalf("record rendering: %v", err)
	}
	b, _ := json.MarshalIndent(ex.Ledger.Capabilities(), "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "lab-northwind-ledger.json"),
		append(b, '\n'), 0o644); err != nil {
		t.Fatalf("record ledger: %v", err)
	}
}
