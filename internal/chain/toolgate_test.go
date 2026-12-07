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
