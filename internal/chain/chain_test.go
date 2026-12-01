package chain

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/guard"
)

// --- test doubles ---------------------------------------------------------

// allowGuard allows everything. It exists to test the chain machinery, never to
// stand in for the guard in a safety test: the safety tests use the REAL guard.
type allowGuard struct{ seen []action.Action }

func (g *allowGuard) Evaluate(a action.Action) guard.Decision {
	g.seen = append(g.seen, a)
	return guard.Allow()
}

type verdictGuard struct {
	dec  map[string]guard.Decision
	seen []action.Action
}

func (g *verdictGuard) Evaluate(a action.Action) guard.Decision {
	g.seen = append(g.seen, a)
	if d, ok := g.dec[a.Target]; ok {
		return d
	}
	return guard.Allow()
}

func runner(out map[string]string) Runner {
	return func(_ context.Context, a action.Action) (*action.Result, error) {
		o, ok := out[a.Tool]
		if !ok {
			return &action.Result{ActionID: a.ID, Tool: a.Tool, Success: false}, nil
		}
		return &action.Result{ActionID: a.ID, Tool: a.Tool, Success: true, Output: o}, nil
	}
}

// threeStage is the shape F1 describes: precondition -> stage -> gained
// capability, with state carried between the stages.
func threeStage() *Chain {
	return New("CH-TEST-1", "lab foothold chain",
		&Stage{ID: "s1", Name: "probe the edge",
			Action:  StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"},
			Carries: []CarryRule{{Name: "base", Pattern: `^(\S+) ->`}},
			Gains:   []Capability{{Kind: KindEnumerate}}},
		&Stage{ID: "s2", Name: "find the injectable endpoint",
			Requires: []Requirement{{Kind: KindEnumerate}},
			Action:   StageAction{Tool: "webdiscover", Target: "${base}"},
			Carries:  []CarryRule{{Name: "inject", Pattern: `endpoint=(\S+)`}},
			Gains:    []Capability{{Kind: KindCredentialHeld, Subject: "admin"}}},
		&Stage{ID: "s3", Name: "take the foothold",
			Requires:    []Requirement{{Kind: KindCredentialHeld}},
			Action:      StageAction{Tool: "cmdexec", Target: "${inject}"},
			Destructive: true,
			Gains:       []Capability{{Kind: KindCommandExec}}},
	)
}

func labOutputs() map[string]string {
	return map[string]string{
		"httpprobe":   `http://127.0.0.1:8080 -> 200 OK server="BaseHTTP/0.6"`,
		"webdiscover": "found endpoint=http://127.0.0.1:8080/ping",
		"cmdexec":     "uid=33(www-data) gid=33(www-data)",
	}
}

// --- F1: the chain model --------------------------------------------------

func TestThreeStageChainRecordsAndCarriesState(t *testing.T) {
	c := threeStage()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	g := &allowGuard{}
	ex := &Executor{Guard: g, Run: runner(labOutputs()), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	got, err := ex.Execute(context.Background(), c)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, s := range got.Stages {
		if s.Status != StatusSucceeded {
			t.Fatalf("stage %s = %s (%s), want succeeded", s.ID, s.Status, s.Reason)
		}
	}
	// The state carried forward is what made the later stages possible: stage 3's
	// target only exists because stage 2 extracted it.
	if got.Carried["base"] != "http://127.0.0.1:8080" {
		t.Fatalf("carried base = %q", got.Carried["base"])
	}
	if got.Carried["inject"] != "http://127.0.0.1:8080/ping" {
		t.Fatalf("carried inject = %q", got.Carried["inject"])
	}
	if g.seen[2].Target != "http://127.0.0.1:8080/ping" {
		t.Fatalf("stage 3 was guarded on %q, not the substituted target", g.seen[2].Target)
	}
	// Gained capabilities land in the ledger with the stage as provenance.
	if !ex.Ledger.Has(Requirement{Kind: KindCommandExec, Target: "http://127.0.0.1:8080/ping"}) {
		t.Fatalf("command exec not granted; ledger = %+v", ex.Ledger.Capabilities())
	}
	for _, cp := range ex.Ledger.Capabilities() {
		if !strings.HasPrefix(cp.Source, "CH-TEST-1/") {
			t.Fatalf("capability %q has source %q, want the granting stage", cp.Kind, cp.Source)
		}
	}
	if got.Depth != 2 {
		t.Fatalf("depth = %d, want 2 (recon + foothold); rungs %+v", got.Depth, got.Rungs)
	}
	if got.MaxDepth != MaxDepth() {
		t.Fatalf("max depth = %d, want the derived %d", got.MaxDepth, MaxDepth())
	}
}

func TestChainPersistsAndReloads(t *testing.T) {
	c := threeStage()
	ex := &Executor{Guard: &allowGuard{}, Run: runner(labOutputs()), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sub", "chain.json")
	if err := c.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(back.Stages) != len(c.Stages) || back.Depth != c.Depth {
		t.Fatalf("round-trip lost data: %d stages depth %d", len(back.Stages), back.Depth)
	}
	// The carried state is persisted WITH the chain — that is what makes the
	// record reproducible rather than merely readable.
	if back.Carried["inject"] != c.Carried["inject"] {
		t.Fatalf("carried state not persisted: %+v", back.Carried)
	}
	if len(back.LedgerCaps) != len(c.LedgerCaps) {
		t.Fatalf("ledger not persisted: %+v", back.LedgerCaps)
	}
	if back.Stages[2].Preview == nil {
		t.Fatal("the destructive stage's preview must persist with the chain")
	}
}

func TestReplayIsAFreshRun(t *testing.T) {
	c := threeStage()
	ex := &Executor{Guard: &allowGuard{}, Run: runner(labOutputs()), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	rp := c.Replay()
	if len(rp.Stages) != len(c.Stages) {
		t.Fatalf("replay has %d stages, want %d", len(rp.Stages), len(c.Stages))
	}
	for i, s := range rp.Stages {
		if s.Status != StatusPending || s.Verdict != "" || s.Output != "" || s.Preview != nil {
			t.Fatalf("replay stage %d carries execution state: %+v", i, s)
		}
		if s.ID != c.Stages[i].ID || len(s.Requires) != len(c.Stages[i].Requires) {
			t.Fatalf("replay stage %d lost its definition", i)
		}
	}
	if len(rp.Carried) != 0 {
		t.Fatal("a replay must re-derive carried state, not reuse the recorded values")
	}
	// Mutating the replay must not touch the record.
	rp.Stages[0].Action.Target = "http://127.0.0.2:9"
	if c.Stages[0].Action.Target == rp.Stages[0].Action.Target {
		t.Fatal("replay shares stage state with the original")
	}
	// And it actually re-runs end to end.
	ex2 := &Executor{Guard: &allowGuard{}, Run: runner(labOutputs()), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	rp2 := c.Replay()
	if _, err := ex2.Execute(context.Background(), rp2); err != nil {
		t.Fatal(err)
	}
	if rp2.Succeeded() != len(rp2.Stages) || rp2.Depth != c.Depth {
		t.Fatalf("replay did not reproduce the run: %d/%d succeeded, depth %d",
			rp2.Succeeded(), len(rp2.Stages), rp2.Depth)
	}
}

func TestPreconditionNotHeldSkipsTheStage(t *testing.T) {
	c := New("CH-2", "needs a session first",
		&Stage{ID: "only", Requires: []Requirement{{Kind: KindSessionAs, Subject: "root"}},
			Action: StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8080"}})
	g := &allowGuard{}
	ran := false
	ex := &Executor{Guard: g, Ledger: NewLedger(),
		Run: func(context.Context, action.Action) (*action.Result, error) {
			ran = true
			return &action.Result{Success: true}, nil
		}}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if ran {
		t.Fatal("a stage whose precondition is unheld must not execute")
	}
	if len(g.seen) != 0 {
		t.Fatal("an unmet precondition should short-circuit before the guard call")
	}
	if c.Stages[0].Status != StatusSkipped || !strings.Contains(c.Stages[0].Reason, "session_as as root") {
		t.Fatalf("stage = %s / %q", c.Stages[0].Status, c.Stages[0].Reason)
	}
}

func TestUnresolvedCarriedStateNeverRuns(t *testing.T) {
	c := New("CH-3", "dangling reference",
		&Stage{ID: "only", Action: StageAction{Tool: "cmdexec", Target: "${nope}/x"}})
	g := &allowGuard{}
	ex := &Executor{Guard: g, Ledger: NewLedger(), Run: runner(labOutputs())}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[0].Status != StatusSkipped {
		t.Fatalf("status = %s, want skipped", c.Stages[0].Status)
	}
	if len(g.seen) != 0 {
		t.Fatal("a placeholder target must never reach the guard, let alone a tool")
	}
}

func TestFailedStageGrantsNothingAndHaltsTheChain(t *testing.T) {
	c := threeStage()
	out := labOutputs()
	delete(out, "webdiscover") // stage 2 fails
	ex := &Executor{Guard: &allowGuard{}, Run: runner(out), Ledger: NewLedger()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[1].Status != StatusFailed {
		t.Fatalf("stage 2 = %s, want failed", c.Stages[1].Status)
	}
	if c.Stages[2].Status != StatusSkipped || !strings.Contains(c.Stages[2].Reason, "halted") {
		t.Fatalf("stage 3 = %s / %q, want skipped by the halt", c.Stages[2].Status, c.Stages[2].Reason)
	}
	if ex.Ledger.Has(Requirement{Kind: KindCredentialHeld}) {
		t.Fatal("a failed stage must grant nothing")
	}
	if c.Depth != 1 {
		t.Fatalf("depth = %d, want 1 (only the recon rung was really crossed)", c.Depth)
	}
}

func TestValidateRejectsMalformedChains(t *testing.T) {
	cases := map[string]*Chain{
		"no stages":   {ID: "x"},
		"no id":       {Stages: []*Stage{{ID: "a", Action: StageAction{Tool: "t", Target: "g"}}}},
		"dup stage":   New("x", "", &Stage{ID: "a", Action: StageAction{Tool: "t", Target: "g"}}, &Stage{ID: "a", Action: StageAction{Tool: "t", Target: "g"}}),
		"no tool":     New("x", "", &Stage{ID: "a", Action: StageAction{Target: "g"}}),
		"bad gain":    New("x", "", &Stage{ID: "a", Action: StageAction{Tool: "t", Target: "g"}, Gains: []Capability{{Kind: "root_on_everything"}}}),
		"bad pattern": New("x", "", &Stage{ID: "a", Action: StageAction{Tool: "t", Target: "g"}, Carries: []CarryRule{{Name: "n", Pattern: "("}}}),
	}
	for name, c := range cases {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate accepted a malformed chain", name)
		}
	}
}

func TestExecuteRefusesToRunWithoutAGuard(t *testing.T) {
	ex := &Executor{Run: runner(labOutputs()), Ledger: NewLedger()}
	if _, err := ex.Execute(context.Background(), threeStage()); err == nil {
		t.Fatal("a chain must never run unguarded")
	}
}

// --- rendering (F1: "rendered in the report") ------------------------------

func TestMarkdownRendersTheChain(t *testing.T) {
	c := threeStage()
	ex := &Executor{Guard: &allowGuard{}, Run: runner(labOutputs()), Ledger: NewLedger(),
		Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	md := Markdown([]*Chain{c})
	for _, want := range []string{"## Exploitation chains", "lab foothold chain",
		"Chain depth: **2/5**", "s1", "s3", "command_exec (foothold)",
		"Capability ledger", "Blast-radius preview", "http://127.0.0.1:8080/ping"} {
		if !strings.Contains(md, want) {
			t.Errorf("rendered report missing %q\n---\n%s", want, md)
		}
	}
	if Markdown(nil) != "" {
		t.Error("no chains should render no section")
	}
}

func TestMarkdownShowsABlockedRung(t *testing.T) {
	c := New("CH-4", "orphan loot",
		&Stage{ID: "s1", Action: StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"},
			Gains: []Capability{{Kind: KindDBRead}}})
	ex := &Executor{Guard: &allowGuard{}, Run: runner(labOutputs()), Ledger: NewLedger()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	md := Markdown([]*Chain{c})
	if !strings.Contains(md, "held but BLOCKED") {
		t.Fatalf("a held-but-unsupported rung must be shown as blocked:\n%s", md)
	}
	if !strings.Contains(md, "Chain depth: **0/5**") {
		t.Fatalf("an orphan loot capability must not raise depth:\n%s", md)
	}
}

func TestExpandLeavesUnknownRefsVisible(t *testing.T) {
	got, missing := Expand("http://${host}/${path}", map[string]string{"host": "127.0.0.1"})
	if got != "http://127.0.0.1/${path}" {
		t.Fatalf("Expand = %q", got)
	}
	if len(missing) != 1 || missing[0] != "path" {
		t.Fatalf("missing = %v", missing)
	}
}

func TestExecutorStampsTiming(t *testing.T) {
	c := threeStage()
	fixed := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	ex := &Executor{Guard: &allowGuard{}, Run: runner(labOutputs()), Ledger: NewLedger(),
		now: func() time.Time { return fixed }, Approve: func(context.Context, *Stage, Preview) (bool, error) { return true, nil }}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if !c.Stages[0].StartedAt.Equal(fixed) || !c.Stages[0].EndedAt.Equal(fixed) {
		t.Fatalf("stage timing not stamped: %+v", c.Stages[0])
	}
}

// A tool whose Success flag means "I ran" must not be allowed to grant a
// capability. The stage's proof pattern is what separates the two.
func TestProofPatternGatesTheGain(t *testing.T) {
	mk := func(proof string) *Chain {
		return New("CH-PROOF", "login that was rejected",
			&Stage{ID: "s1", Proof: proof,
				Action: StageAction{Tool: "login", Target: "http://127.0.0.1:8080/admin"},
				Gains:  []Capability{{Kind: KindSessionAs, Subject: "admin"}}})
	}
	out := map[string]string{"login": "http://127.0.0.1:8080/admin: login failed (HTTP 501)"}

	c := mk(`session established`)
	ex := &Executor{Guard: &allowGuard{}, Run: runner(out), Ledger: NewLedger()}
	if _, err := ex.Execute(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c.Stages[0].Status != StatusFailed || !strings.Contains(c.Stages[0].Reason, "proof pattern") {
		t.Fatalf("stage = %s / %q, want failed on the proof pattern", c.Stages[0].Status, c.Stages[0].Reason)
	}
	if ex.Ledger.Has(Requirement{Kind: KindSessionAs}) {
		t.Fatal("a rejected login granted a session capability")
	}

	// With a pattern the output does satisfy, the gain lands.
	c2 := mk(`login failed`)
	ex2 := &Executor{Guard: &allowGuard{}, Run: runner(out), Ledger: NewLedger()}
	if _, err := ex2.Execute(context.Background(), c2); err != nil {
		t.Fatal(err)
	}
	if c2.Stages[0].Status != StatusSucceeded || !ex2.Ledger.Has(Requirement{Kind: KindSessionAs}) {
		t.Fatalf("stage = %s; ledger %+v", c2.Stages[0].Status, ex2.Ledger.Capabilities())
	}
}
