package chain

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/guard"
)

// allowAll is a Guarder that allows everything, so these tests measure the
// TOOL's gate and nothing else.
type allowAll struct{}

func (allowAll) Evaluate(action.Action) guard.Decision {
	return guard.Decision{Verdict: guard.VerdictAllow}
}

func gateChain() *Chain {
	return &Chain{ID: "CH-GATE", Name: "tool-gated stage", Stages: []*Stage{{
		ID: "s1", Name: "a stage whose tool demands sign-off",
		Action: StageAction{Tool: "shellsession", Target: "127.0.0.1",
			Params: map[string]string{"op": "open", "session": "edge"}},
		Proof: "opened",
		Gains: []Capability{{Kind: KindSessionAs, Subject: "svc"}},
	}}}
}

// THE HOLE THIS CLOSED. guard.Evaluate never returns VerdictRequireApproval on
// this tree: the real gate is tool.ApprovalGater, downstream of this executor in
// the dispatch. So a stage whose TOOL gated it came back from Run as an error,
// the stage read "failed", and an approver the operator had attached was never
// asked — a ladder whose first stage opens a shell could not be walked at all.
func TestToolGatedStageAsksTheApproverAndRuns(t *testing.T) {
	c := gateChain()
	asked := 0
	ran := 0
	ex := &Executor{
		Guard:     allowAll{},
		ToolGated: func(StageAction) bool { return true },
		Approve: func(_ context.Context, s *Stage, p Preview) (bool, error) {
			asked++
			if p.Stage != "s1" {
				t.Errorf("the preview was built for %q", p.Stage)
			}
			return true, nil
		},
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			ran++
			return &action.Result{ActionID: a.ID, Success: true, Output: "session opened"}, nil
		},
	}
	done, err := ex.Execute(context.Background(), c)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if asked != 1 {
		t.Fatalf("the approver was asked %d time(s), want 1", asked)
	}
	if ran != 1 {
		t.Fatalf("the stage ran %d time(s) after a sign-off, want 1", ran)
	}
	if done.Stages[0].Status != StatusSucceeded {
		t.Fatalf("status = %s, want succeeded", done.Stages[0].Status)
	}
	if done.Stages[0].Preview == nil {
		t.Fatal("the approval was made against no preview; the blast radius must be recorded with it")
	}
}

func TestToolGatedStageDeclinedIsHeldAndRunsNothing(t *testing.T) {
	c := gateChain()
	ran := 0
	ex := &Executor{
		Guard:     allowAll{},
		ToolGated: func(StageAction) bool { return true },
		Approve:   func(context.Context, *Stage, Preview) (bool, error) { return false, nil },
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			ran++
			return &action.Result{ActionID: a.ID, Success: true, Output: "session opened"}, nil
		},
	}
	done, _ := ex.Execute(context.Background(), c)
	if ran != 0 {
		t.Fatalf("a declined stage ran anyway (%d times)", ran)
	}
	if done.Stages[0].Status != StatusHeld {
		t.Fatalf("status = %s, want held", done.Stages[0].Status)
	}
	if len(done.Stages[0].Granted) != 0 {
		t.Fatal("a declined stage granted a capability")
	}
	if !strings.Contains(done.Stages[0].Reason, "declined") {
		t.Fatalf("reason = %q", done.Stages[0].Reason)
	}
}

// WITH NO APPROVER the stage must still reach the dispatch. That is not an
// oversight: the dispatch's gate enqueues a DURABLE approval request, which is
// how an unattended run leaves the operator something to clear out of band with
// `tyto approvals` before re-running. Holding it here instead reads tidier and
// deletes that capability — a test in internal/mcpsrv caught exactly that when
// this hook was first written the other way.
func TestToolGatedStageWithNoApproverStillReachesTheDispatch(t *testing.T) {
	c := gateChain()
	ran := 0
	ex := &Executor{
		Guard:     allowAll{},
		ToolGated: func(StageAction) bool { return true },
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			ran++
			// What the real dispatch does when the gate fires.
			return nil, errBlocked
		},
	}
	done, _ := ex.Execute(context.Background(), c)
	if ran != 1 {
		t.Fatalf("the dispatch was reached %d time(s), want 1 — the durable approval "+
			"request is created there, and skipping it strands the operator", ran)
	}
	if done.Stages[0].Status != StatusFailed {
		t.Fatalf("status = %s, want failed (the gate blocked it downstream)", done.Stages[0].Status)
	}
	if len(done.Stages[0].Granted) != 0 {
		t.Fatal("a blocked stage granted a capability")
	}
}

// A NIL ToolGated must behave exactly as before the hook existed.
func TestNilToolGatedChangesNothing(t *testing.T) {
	c := gateChain()
	asked := 0
	ex := &Executor{
		Guard:   allowAll{},
		Approve: func(context.Context, *Stage, Preview) (bool, error) { asked++; return true, nil },
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			return &action.Result{ActionID: a.ID, Success: true, Output: "session opened"}, nil
		},
	}
	done, _ := ex.Execute(context.Background(), c)
	if asked != 0 {
		t.Fatalf("the approver was asked %d time(s) for an allowed, ungated stage", asked)
	}
	if done.Stages[0].Status != StatusSucceeded {
		t.Fatalf("status = %s", done.Stages[0].Status)
	}
}

var errBlocked = blockedErr{}

type blockedErr struct{}

func (blockedErr) Error() string {
	return "BLOCKED — human approval required: this action is state-changing / high-impact"
}

// TestAFailedStageDoesNotDiscardAnIndependentStage is the behaviour change a
// synthesised chain forced.
//
// A chain halts at a DENIAL or a HOLD, and should: both are boundaries. A
// FAILURE used to halt it too, which is indistinguishable from the right answer
// for a hand-written ladder — every rung depends on the one below it. But a
// synthesised proposal mixes an exploitation path with stages that depend on
// nothing, and the first real run showed the cost: the foothold stage failed and
// took two independent "reach the disclosed service" stages down with it. Those
// two were the cheapest, most likely rungs in the proposal, and the operator
// learned nothing about either.
func TestAFailedStageDoesNotDiscardAnIndependentStage(t *testing.T) {
	c := &Chain{ID: "CH-MIXED", Name: "a ladder and an independent rung", Stages: []*Stage{
		{ID: "s1-foothold", Name: "the rung that fails",
			Action: StageAction{Tool: "cmdexec", Target: "http://10.0.0.5/diag?host=1"},
			Proof:  "uid=", Gains: []Capability{{Kind: KindCommandExec, Target: "10.0.0.5"}}},
		{ID: "s2-dependent", Name: "needs what s1 would have granted",
			Requires: []Requirement{{Kind: KindCommandExec}},
			Action:   StageAction{Tool: "cmdexec", Target: "http://10.0.0.5/diag?host=1"},
			Proof:    "uid=0"},
		// A real lateral crossing, not the old `Proof: "200"` false positive: it
		// carries the boundary credential and its grant rests on F5's refused-
		// without / allowed-with differential, so the runner below models a host
		// that answers the credential-less baseline with a 403.
		{ID: "s3-independent", Name: "needs nothing from s1",
			Action: StageAction{Tool: "httpfetch", Target: "http://10.0.0.9:8082",
				Params: map[string]string{"header.X-Pivot-Token": "tok"}},
			Proof: `(?m)^GET\b.*->\s+2\d\d\b`, Gains: []Capability{{Kind: KindNetworkPivot, Target: "10.0.0.9"}}},
	}}

	var ran []string
	ex := &Executor{Guard: allowAll{}, Run: func(_ context.Context, a action.Action) (*action.Result, error) {
		ran = append(ran, a.ID)
		if strings.Contains(a.ID, "s1-foothold") {
			return &action.Result{ActionID: a.ID, Success: true, Output: "nothing useful"}, nil
		}
		// The executor-issued baseline strips the header; a segmented host refuses it.
		if a.Tool == "httpfetch" && a.Params["header.X-Pivot-Token"] == "" {
			return &action.Result{ActionID: a.ID, Success: true,
				Output: "GET http://10.0.0.9:8082 -> 403 Forbidden (headers sent: none)\nsegmented"}, nil
		}
		return &action.Result{ActionID: a.ID, Success: true,
			Output: "GET http://10.0.0.9:8082 -> 200 OK (headers sent: X-Pivot-Token: [REDACTED])\nok"}, nil
	}}
	done, err := ex.Execute(context.Background(), c)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}

	if done.Stages[0].Status != StatusFailed {
		t.Fatalf("s1 = %s, want failed (its proof did not match)", done.Stages[0].Status)
	}
	// The DEPENDENT stage is skipped and says why, naming what it needed.
	if done.Stages[1].Status != StatusSkipped {
		t.Errorf("s2 = %s, want skipped: the capability it needs was never granted", done.Stages[1].Status)
	}
	if !strings.Contains(done.Stages[1].Reason, "command_exec") {
		t.Errorf("s2's reason does not name the missing capability: %q", done.Stages[1].Reason)
	}
	// The INDEPENDENT stage is attempted, and succeeds.
	if done.Stages[2].Status != StatusSucceeded {
		t.Fatalf("s3 = %s / %q, want succeeded: it needed nothing from the failed stage",
			done.Stages[2].Status, done.Stages[2].Reason)
	}
	if len(done.Stages[2].Granted) == 0 {
		t.Error("the independent stage proved its gain and was granted nothing")
	}
	var sawS3 bool
	for _, id := range ran {
		if strings.Contains(id, "s3-independent") {
			sawS3 = true
		}
	}
	if !sawS3 {
		t.Error("the independent stage never reached the dispatch")
	}
}

// A DENIAL still stops everything. Being out of bounds is not a failure to work
// around: the honest response is to stop, not to try the next thing.
func TestADeniedStageStillHaltsTheWholeChain(t *testing.T) {
	c := &Chain{ID: "CH-DENY", Name: "denial halts", Stages: []*Stage{
		{ID: "s1", Action: StageAction{Tool: "cmdexec", Target: "http://10.0.0.5/x?a=1"}, Proof: "uid="},
		{ID: "s2-independent", Action: StageAction{Tool: "httpfetch", Target: "http://10.0.0.9/"}, Proof: "200"},
	}}
	var ran int
	ex := &Executor{
		Guard: denyAll{},
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			ran++
			return &action.Result{ActionID: a.ID, Success: true, Output: "200 OK"}, nil
		},
	}
	done, _ := ex.Execute(context.Background(), c)
	if ran != 0 {
		t.Fatalf("a denied chain executed %d action(s)", ran)
	}
	if done.Stages[0].Status != StatusDenied {
		t.Fatalf("s1 = %s, want denied", done.Stages[0].Status)
	}
	if done.Stages[1].Status != StatusSkipped ||
		!strings.Contains(done.Stages[1].Reason, "chain halted at stage s1") {
		t.Fatalf("s2 = %s / %q — a denial must stop the whole chain, independent or not",
			done.Stages[1].Status, done.Stages[1].Reason)
	}
}

type denyAll struct{}

func (denyAll) Evaluate(action.Action) guard.Decision {
	return guard.Decision{Verdict: guard.VerdictDeny, Code: guard.DenyOutOfScope,
		Reason: "target is not in scope"}
}
