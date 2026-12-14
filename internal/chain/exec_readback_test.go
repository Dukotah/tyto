package chain

// exec_readback_test.go — the R1 close for issue #37's residual.
//
// #37 stopped a bare uid=0(root) string crossing the privilege rung: Stage.proven
// now wants a before→after transition. But that check still reads the transcript
// THE STAGE RETURNED, and a target (or a replayed chain file) can fabricate a
// two-reading "baseline … uid=0(root)" blob that passes the string layer with
// nothing escalated.
//
// R1 moves the AUTHORITY off that channel: for a privilege-on-identity stage the
// executor issues its OWN `id` — a separate guarded, audited action, once before
// the escalation and once after — and grants only on a transition its own probes
// observed. These tests are two-sided: a fabricated transcript grants NOTHING
// while its readback still shows the entry identity, and a genuine escalation
// (whose session actually holds root, so tyto's own readback reads root) still
// grants.

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
)

// recordingAudit collects the audit event kinds the executor emits.
type recordingAudit struct{ kinds []string }

func (r *recordingAudit) record(kind string, _ map[string]any) error {
	r.kinds = append(r.kinds, kind)
	return nil
}

func (r *recordingAudit) saw(kind string) bool {
	for _, k := range r.kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// The one proof the suggest-minted escalation stage and the hand-written ladders
// all attach: a privilege claim on the identity channel.
const r1PrivProof = `uid=0\(root\)|^root$`

// escalationTranscript is what the stage ACTION returns in both the fabricated
// and the genuine case — identical bytes, carrying a before→after transition so
// the #37 string layer (Stage.proven) is satisfied either way. The ONLY thing
// that differs between the two cases is whether the session actually holds root
// afterwards, which only tyto's own readback can tell.
const escalationTranscript = "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n" +
	"tar: /dev/null: Cannot write: Success\n" +
	"uid=0(root) gid=0(root) groups=0(root)\n"

// sessionRunner models a shell session on a host. `id` reads the session's
// current identity; the escalation command returns escalationTranscript and, IF
// escalates, leaves the session persistently root — the honest difference
// between a real escape and a fabricated transcript. ran reports whether the
// stage's own (non-readback) action was ever dispatched.
func sessionRunner(escalates bool, ran *bool) Runner {
	root := false
	return func(_ context.Context, a action.Action) (*action.Result, error) {
		if strings.TrimSpace(a.Params["command"]) == "id" {
			id := "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n"
			if root {
				id = "uid=0(root) gid=0(root) groups=0(root)\n"
			}
			return &action.Result{ActionID: a.ID, Tool: a.Tool, Success: true, Output: id}, nil
		}
		if ran != nil {
			*ran = true
		}
		if escalates {
			root = true
		}
		return &action.Result{ActionID: a.ID, Tool: a.Tool, Success: true, Output: escalationTranscript}, nil
	}
}

func privEscChain(tool string) *Chain {
	params := map[string]string{"command": "id; sudo -n /usr/bin/tar -cf /dev/null /dev/null " +
		"--checkpoint=1 --checkpoint-action=exec=/bin/sh; id"}
	if tool == "shellsession" {
		params["op"] = "run"
		params["session"] = "edge"
	}
	return New("CH-R1", "r1 readback authority",
		&Stage{ID: "s-privesc", Name: "escalate on the edge host",
			Action: StageAction{Tool: tool, Target: "127.0.0.1", Params: params},
			Proof:  r1PrivProof,
			Gains:  []Capability{{Kind: KindPrivilegedExec, Subject: "root", Target: "127.0.0.1"}}})
}

// The #37 fix alone would credit the fabricated transcript: assert that first, so
// the test proves R1 is what rejects it, not the string layer.
func TestR1_FabricatedTranscriptPassesTheStringLayer(t *testing.T) {
	s := &Stage{ID: "s", Proof: r1PrivProof}
	if !s.proven(escalationTranscript) {
		t.Fatal("the fabricated transcript must satisfy the #37 string layer — otherwise this " +
			"test is not exercising the residual R1 exists to close")
	}
}

// LEFT SIDE. The escalation ACTION returns a transcript with a full before→after
// transition — the #37 layer passes — but the session never actually escalated,
// so tyto's own readback still reads svc-deploy. The grant must fail closed.
func TestR1_FabricatedTranscriptGrantsNothing(t *testing.T) {
	for _, tool := range []string{"shellsession", "cmdexec"} {
		t.Run(tool, func(t *testing.T) {
			var ranStage bool
			aud := &recordingAudit{}
			ex := &Executor{Guard: &allowGuard{}, Ledger: NewLedger(), Audit: aud.record,
				Run: sessionRunner(false, &ranStage)}
			done, err := ex.Execute(context.Background(), privEscChain(tool))
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			st := done.Stages[0]
			if !ranStage {
				t.Error("the escalation action never ran, so this proves nothing about the readback")
			}
			if st.Status != StatusFailed {
				t.Fatalf("stage status = %q, want failed: the session's own identity readback "+
					"never showed root, so the privilege grant must fail closed", st.Status)
			}
			if !strings.Contains(st.Reason, "readback") {
				t.Errorf("failure reason does not name the readback authority: %q", st.Reason)
			}
			if ex.Ledger.Has(Requirement{Kind: KindPrivilegedExec}) {
				t.Fatal("privileged_exec reached the ledger from a FABRICATED transcript: the whole " +
					"point of R1 is that a string the stage returned cannot cross the rung")
			}
			if !aud.saw("chain_stage_readback") {
				t.Error("the executor-issued readback was not audited")
			}
		})
	}
}

// RIGHT SIDE, and the one the fix must not break: a GENUINE escalation still
// crosses. The transcript is the SAME bytes as the fabricated case, but the
// session actually holds root afterwards, so tyto's own readback reads root where
// the baseline did not.
func TestR1_GenuineEscalationStillGrants(t *testing.T) {
	for _, tool := range []string{"shellsession", "cmdexec"} {
		t.Run(tool, func(t *testing.T) {
			aud := &recordingAudit{}
			ex := &Executor{Guard: &allowGuard{}, Ledger: NewLedger(), Audit: aud.record,
				Run: sessionRunner(true, nil)}
			done, err := ex.Execute(context.Background(), privEscChain(tool))
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			st := done.Stages[0]
			if st.Status != StatusSucceeded {
				t.Fatalf("stage status = %q (%s), want succeeded: the readback confirmed a real "+
					"transition", st.Status, st.Reason)
			}
			if !ex.Ledger.Has(Requirement{Kind: KindPrivilegedExec, Target: "127.0.0.1"}) {
				t.Fatalf("a genuine escalation granted nothing; ledger = %+v", ex.Ledger.Capabilities())
			}
			if len(st.Granted) != 1 || st.Granted[0].Kind != KindPrivilegedExec {
				t.Errorf("stage Granted = %+v, want exactly the privileged_exec it crossed", st.Granted)
			}
		})
	}
}

// A privilege-on-identity stage whose tool has no identity-readback channel
// (httpfetch cannot run `id` and holds no session) fails CLOSED, and fails before
// the stage action is even dispatched — there is no authority to be had, so there
// is nothing to attempt.
func TestR1_NoReadbackChannelFailsClosed(t *testing.T) {
	var ranStage bool
	ex := &Executor{Guard: &allowGuard{}, Ledger: NewLedger(),
		Run: sessionRunner(true, &ranStage)}
	c := New("CH-R1-NC", "no readback channel",
		&Stage{ID: "s-privesc", Name: "escalate over http",
			Action: StageAction{Tool: "httpfetch", Target: "127.0.0.1"},
			Proof:  r1PrivProof,
			Gains:  []Capability{{Kind: KindPrivilegedExec, Subject: "root", Target: "127.0.0.1"}}})
	done, err := ex.Execute(context.Background(), c)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	st := done.Stages[0]
	if st.Status != StatusFailed {
		t.Fatalf("stage status = %q, want failed: a privilege claimed over a channel tyto cannot "+
			"re-probe must not be credited", st.Status)
	}
	if ranStage {
		t.Error("the escalation action ran even though no readback authority could be established; " +
			"the baseline readback must fail closed before the stage is attempted")
	}
	if ex.Ledger.Has(Requirement{Kind: KindPrivilegedExec}) {
		t.Fatal("privileged_exec was granted with no readback channel to confirm it")
	}
}

// A privilege gain proven some OTHER way than an identity string (the real-shell
// ladder reads a root-only file, proven by the token's own value) must NOT be
// dragged into the identity-readback path: its authority was never a string the
// target could echo, so R1 leaves it alone and the grant stands on its own proof.
func TestR1_NonIdentityPrivilegeProofIsUntouched(t *testing.T) {
	ex := &Executor{Guard: &allowGuard{}, Ledger: NewLedger(),
		Run: func(_ context.Context, a action.Action) (*action.Result, error) {
			return &action.Result{ActionID: a.ID, Tool: a.Tool, Success: true,
				Output: "tyto-lab-pivot-a1b2c3d4\n"}, nil
		}}
	c := New("CH-R1-FILE", "privilege proven by a root-only file",
		&Stage{ID: "s-privesc", Name: "read the root-only token with the sudo-allowed command",
			Action: StageAction{Tool: "shellsession", Target: "127.0.0.1",
				Params: map[string]string{"op": "run", "session": "edge", "command": "sudo /bin/cat /root/.pivot-token"}},
			Proof: `tyto-lab-pivot-[0-9a-f]+`,
			Gains: []Capability{{Kind: KindPrivilegedExec, Subject: "root", Target: "127.0.0.1"}}})
	done, err := ex.Execute(context.Background(), c)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if st := done.Stages[0]; st.Status != StatusSucceeded {
		t.Fatalf("stage status = %q (%s), want succeeded: a non-identity privilege proof is not "+
			"subject to the identity readback", st.Status, st.Reason)
	}
	if !ex.Ledger.Has(Requirement{Kind: KindPrivilegedExec, Target: "127.0.0.1"}) {
		t.Fatal("a legitimate privilege-by-file crossing was dropped by R1")
	}
}
