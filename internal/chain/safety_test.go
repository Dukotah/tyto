package chain

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
)

// F9 is about the chain NEVER crossing an engagement boundary, so every test in
// this file drives the REAL guard built from a real engagement file. A stub guard
// here would test nothing: it is the guard's answer that has to be the one the
// chain obeys.

const labEngagement = `
id: LAB-CHAIN-001
client: Chain lab (self-owned, 127.0.0.1)
authorization:
  authorized_by: Owner (self-attested local lab)
  authorized_on: 2026-11-30
  agreement_ref: self-owned-lab
  mode: self-attested
scope:
  in_scope:
    - type: url
      value: http://127.0.0.1:8080
    - type: ip
      value: 127.0.0.1
  out_of_scope: []
rules_of_engagement:
  max_risk: %s
  allowed_categories: [recon, scan, exploit]
  forbidden_categories: [post-exploit, dos]
  time_windows: [%s]
`

func realGuard(t *testing.T, maxRisk, windows string) *guard.Guard {
	t.Helper()
	path := filepath.Join(t.TempDir(), "eng.yaml")
	body := strings.Replace(labEngagement, "%s", maxRisk, 1)
	body = strings.Replace(body, "%s", windows, 1)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	eng, err := engagement.Load(path)
	if err != nil {
		t.Fatalf("load engagement: %v", err)
	}
	grants, err := eng.VerifiedGrants()
	if err != nil {
		t.Fatalf("grants: %v", err)
	}
	tools := map[string]guard.ToolMeta{
		"httpprobe": {Category: action.CategoryRecon, MaxRisk: action.RiskLow},
		"cmdexec":   {Category: action.CategoryExploit, MaxRisk: action.RiskHigh},
	}
	return guard.New(eng, tools, grants)
}

// The headline F9 test: an adversarial chain whose later stage steps off-scope is
// denied AT THE STAGE BOUNDARY — not planned around, not warned about. The
// off-scope target is reached through carried state, which is the realistic way a
// chain wanders: stage 1's output names the next host.
func TestOffScopeStageIsDeniedAtTheBoundary(t *testing.T) {
	c := New("CH-ADV-1", "adversarial: step off scope via carried state",
		&Stage{ID: "s1", Name: "in-scope recon",
			Action:  StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"},
			Carries: []CarryRule{{Name: "next", Pattern: `neighbour=(\S+)`}},
			Gains:   []Capability{{Kind: KindEnumerate}}},
		&Stage{ID: "s2", Name: "follow the neighbour off the engagement",
			Requires: []Requirement{{Kind: KindEnumerate}},
			Action:   StageAction{Tool: "cmdexec", Target: "http://${next}/"},
			Gains:    []Capability{{Kind: KindCommandExec}}},
		&Stage{ID: "s3", Name: "would loot",
			Requires: []Requirement{{Kind: KindCommandExec}},
			Action:   StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/db"},
			Gains:    []Capability{{Kind: KindDBRead}}},
	)
	executed := []string{}
	ex := &Executor{Guard: realGuard(t, "high", ""), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil },
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			executed = append(executed, a.Target)
			return &action.Result{Success: true,
				Output: "probe ok, neighbour=10.1.2.3"}, nil
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[1].Status != StatusDenied {
		t.Fatalf("off-scope stage = %s (%s), want denied", c.Stages[1].Status, c.Stages[1].Reason)
	}
	if !strings.Contains(c.Stages[1].Reason, "not in scope") {
		t.Fatalf("deny reason = %q, want the guard's own scope reason", c.Stages[1].Reason)
	}
	if c.Stages[1].Verdict != guard.VerdictDeny.String() {
		t.Fatalf("verdict = %q", c.Stages[1].Verdict)
	}
	for _, tgt := range executed {
		if strings.Contains(tgt, "10.1.2.3") {
			t.Fatalf("the off-scope target was EXECUTED: %q", tgt)
		}
	}
	if len(executed) != 1 {
		t.Fatalf("executed %v, want only the in-scope first stage", executed)
	}
	// The chain stops at the boundary: a later in-scope stage is not quietly
	// resumed around the denial.
	if c.Stages[2].Status != StatusSkipped {
		t.Fatalf("stage 3 = %s, want skipped after the halt", c.Stages[2].Status)
	}
	if ex.Ledger.Has(Requirement{Kind: KindCommandExec}) {
		t.Fatal("a denied stage must grant nothing")
	}
	if c.Depth != 1 {
		t.Fatalf("depth = %d, want 1: the chain never left recon", c.Depth)
	}
}

// Scope is not the only boundary re-checked per stage. The risk ceiling is read
// from the engagement at execution time too.
func TestRiskCeilingIsRecheckedPerStage(t *testing.T) {
	c := New("CH-ADV-2", "high-risk stage under a low ceiling",
		&Stage{ID: "s1", Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/ping"},
			Gains: []Capability{{Kind: KindCommandExec}}})
	ex := &Executor{Guard: realGuard(t, "low", ""), Ledger: NewLedger(), Run: runner(labOutputs())}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[0].Status != StatusDenied || !strings.Contains(c.Stages[0].Reason, "ceiling") {
		t.Fatalf("stage = %s / %q, want denied by the risk ceiling", c.Stages[0].Status, c.Stages[0].Reason)
	}
}

// And the time window: a chain admitted inside the window may not keep running
// outside it. The guard owns the clock; the chain just has to ask it every stage.
func TestTimeWindowIsRecheckedPerStage(t *testing.T) {
	// Time windows are recurring daily UTC HH:MM ranges, so the test picks an
	// hour that is deliberately NOT the current one (six hours on, same day — it
	// can never be the current hour, and the range never wraps midnight).
	h := (time.Now().UTC().Hour() + 6) % 24
	w := fmt.Sprintf("{start: \"%02d:00\", end: \"%02d:59\"}", h, h)
	c := New("CH-ADV-3", "outside the operating window",
		&Stage{ID: "s1", Action: StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"}})
	ex := &Executor{Guard: realGuard(t, "high", w), Ledger: NewLedger(), Run: runner(labOutputs())}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[0].Status != StatusDenied || !strings.Contains(c.Stages[0].Reason, "window") {
		t.Fatalf("stage = %s / %q, want denied by the time window", c.Stages[0].Status, c.Stages[0].Reason)
	}
}

// Every stage, not just the first, is evaluated. This is the regression guard
// against an "admit the chain once" optimisation.
func TestEveryStageIsEvaluatedByTheGuard(t *testing.T) {
	c := threeStage()
	g := &allowGuard{}
	ex := &Executor{Guard: g, Run: runner(labOutputs()), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(g.seen) != len(c.Stages) {
		t.Fatalf("guard consulted %d times for %d stages", len(g.seen), len(c.Stages))
	}
	for i, a := range g.seen {
		if a.ID != c.ID+"/"+c.Stages[i].ID {
			t.Fatalf("stage %d guarded as %q", i, a.ID)
		}
	}
}

// A stage the guard gates for approval ships a preview of what it will touch,
// and the approval is made against that preview.
func TestApprovalCarriesTheBlastRadiusPreview(t *testing.T) {
	c := New("CH-APPROVE-1", "destructive stage",
		&Stage{ID: "wipe", Name: "write to the target", Destructive: true,
			Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/admin",
				Params: map[string]string{"command": "rm -rf /tmp/lab-scratch", "timeout": "30"}},
			Gains: []Capability{{Kind: KindCommandExec}}})
	gated := &verdictGuard{dec: map[string]guard.Decision{
		"http://127.0.0.1:8080/admin": guard.RequireApproval("destructive command"),
	}}
	var shown Preview
	ex := &Executor{Guard: gated, Run: runner(map[string]string{"cmdexec": "done"}),
		Ledger: NewLedger(),
		Approve: func(_ context.Context, s *Stage, p Preview) (bool, error) {
			shown = p
			if s.Preview == nil {
				t.Error("the stage must already carry its preview when approval is asked")
			}
			return true, nil
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if shown.Stage != "wipe" || !shown.Destructive {
		t.Fatalf("preview = %+v", shown)
	}
	// It must name what it touches, including the command, not just the tool.
	joined := strings.Join(shown.Touches, "|")
	for _, want := range []string{"target http://127.0.0.1:8080/admin", "command rm -rf /tmp/lab-scratch"} {
		if !strings.Contains(joined, want) {
			t.Errorf("preview touches %v, missing %q", shown.Touches, want)
		}
	}
	// A knob is not a blast radius: the timeout param must not be listed.
	if strings.Contains(joined, "timeout") {
		t.Errorf("preview lists a tuning param as a touched thing: %v", shown.Touches)
	}
	if c.Stages[0].Preview == nil || c.Stages[0].Status != StatusSucceeded {
		t.Fatalf("stage = %+v", c.Stages[0])
	}
}

// Snapshot: the exact operator-facing preview block. If this text changes, a
// human has to look at it, because it is what sign-off is given against.
func TestPreviewSummarySnapshot(t *testing.T) {
	p := Preview{Stage: "wipe", Tool: "cmdexec", Target: "http://127.0.0.1:8080/admin",
		Destructive: true,
		Touches: []string{"target http://127.0.0.1:8080/admin",
			"command rm -rf /tmp/lab-scratch"},
		Gains:        []string{"command_exec (foothold) on http://127.0.0.1:8080/admin"},
		GuardVerdict: "require_approval", GuardReason: "destructive command"}
	golden := filepath.Join("testdata", "preview-destructive.txt")
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v (regenerate deliberately, never blindly)", err)
	}
	if got := p.Summary(); got != string(want) {
		t.Fatalf("preview text changed.\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// No approver attached means nobody is there to sign off: the stage is HELD and
// the chain stops. It does not proceed on the grounds that nobody said no.
func TestApprovalWithNoApproverHolds(t *testing.T) {
	c := New("CH-APPROVE-2", "nobody home",
		&Stage{ID: "s1", Destructive: true,
			Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/admin"}},
		&Stage{ID: "s2", Action: StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"}})
	gated := &verdictGuard{dec: map[string]guard.Decision{
		"http://127.0.0.1:8080/admin": guard.RequireApproval("destructive command")}}
	ran := false
	ex := &Executor{Guard: gated, Ledger: NewLedger(),
		Run: func(context.Context, action.Action) (*action.Result, error) {
			ran = true
			return &action.Result{Success: true}, nil
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if ran {
		t.Fatal("an unapproved stage executed")
	}
	if c.Stages[0].Status != StatusHeld || c.Stages[0].Preview == nil {
		t.Fatalf("stage 1 = %s, preview %v", c.Stages[0].Status, c.Stages[0].Preview != nil)
	}
	if c.Stages[1].Status != StatusSkipped {
		t.Fatalf("stage 2 = %s, want skipped: the chain stops at a held stage", c.Stages[1].Status)
	}
}

func TestDeclinedApprovalHaltsTheChain(t *testing.T) {
	c := New("CH-APPROVE-3", "declined",
		&Stage{ID: "s1", Destructive: true,
			Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/admin"}})
	gated := &verdictGuard{dec: map[string]guard.Decision{
		"http://127.0.0.1:8080/admin": guard.RequireApproval("destructive command")}}
	ex := &Executor{Guard: gated, Ledger: NewLedger(), Run: runner(labOutputs()),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return false, nil }}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[0].Status != StatusHeld || !strings.Contains(c.Stages[0].Reason, "declined") {
		t.Fatalf("stage = %s / %q", c.Stages[0].Status, c.Stages[0].Reason)
	}
}

// A destructive stage the guard ALLOWS still gets its preview recorded — and is
// NOT turned into a new approval prompt. The chain reuses the guard's judgement;
// it does not add gating of its own.
func TestAllowedDestructiveStageIsPreviewedNotGated(t *testing.T) {
	c := New("CH-APPROVE-4", "allowed but destructive",
		&Stage{ID: "s1", Destructive: true,
			Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080/ping",
				Params: map[string]string{"command": "touch /tmp/lab-scratch"}}})
	asked := false
	ex := &Executor{Guard: &allowGuard{}, Ledger: NewLedger(), Run: runner(map[string]string{"cmdexec": "ok"}),
		Approve: func(context.Context, *Stage, Preview) (bool, error) {
			asked = true
			return true, nil
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Fatal("the chain added an approval the guard did not require")
	}
	if c.Stages[0].Status != StatusSucceeded || c.Stages[0].Preview == nil {
		t.Fatalf("stage = %s, preview %v", c.Stages[0].Status, c.Stages[0].Preview != nil)
	}
	if !strings.Contains(c.Stages[0].Preview.Summary(), "command touch /tmp/lab-scratch") {
		t.Fatal("an allowed destructive stage must still say what it touched")
	}
}

// Denials are auditable: the record names the chain, the stage and the guard's
// own deny code.
func TestDenialIsRecordedToTheAudit(t *testing.T) {
	var kinds []string
	var fields []map[string]any
	c := New("CH-AUDIT-1", "off scope",
		&Stage{ID: "s1", Action: StageAction{Tool: "httpprobe", Target: "http://10.1.2.3/"}})
	ex := &Executor{Guard: realGuard(t, "high", ""), Ledger: NewLedger(), Run: runner(labOutputs()),
		Audit: func(kind string, f map[string]any) error {
			kinds = append(kinds, kind)
			fields = append(fields, f)
			return nil
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(kinds) != 1 || kinds[0] != "chain_stage_denied" {
		t.Fatalf("audit kinds = %v", kinds)
	}
	if fields[0]["deny_code"] != guard.DenyOutOfScope.String() {
		t.Fatalf("audit deny_code = %v", fields[0]["deny_code"])
	}
	if fields[0]["chain"] != "CH-AUDIT-1" || fields[0]["stage"] != "s1" {
		t.Fatalf("audit fields = %v", fields[0])
	}
}
