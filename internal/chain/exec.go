package chain

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/guard"
)

// Guarder is the subset of *guard.Guard a chain needs. The chain holds an
// interface rather than the concrete type for one reason only: so tests can
// drive it. The production wiring passes the real *guard.Guard, and NOTHING in
// this package decides scope, risk, category or time for itself — every one of
// those questions is answered by calling Evaluate.
type Guarder interface {
	Evaluate(action.Action) guard.Decision
}

// Runner executes an admitted action. It is the engine/MCP execute path, injected
// so this package never touches an adapter.
type Runner func(ctx context.Context, a action.Action) (*action.Result, error)

// Approver asks the human. It receives the stage and the blast-radius preview so
// the sign-off is made against what the stage will actually touch, not against a
// tool name. A nil Approver means nobody is there to ask: the stage is HELD.
type Approver func(ctx context.Context, s *Stage, p Preview) (bool, error)

// Recorder is the audit log's Record, injected so a chain run is auditable
// without this package importing the audit writer.
type Recorder func(kind string, fields map[string]any) error

// Preview is the blast-radius preview: what a stage will touch, stated before
// anyone is asked to approve it. It is attached to the stage, so it is persisted
// with the chain and rendered in the report — the approval and the thing approved
// stay together.
type Preview struct {
	Stage  string            `json:"stage"`
	Tool   string            `json:"tool"`
	Target string            `json:"target"`
	Params map[string]string `json:"params,omitempty"`
	// Touches is the concrete list of things the stage acts on, resolved AFTER
	// carried-state substitution — the target, plus any param that names a path,
	// host, table, command or file.
	Touches []string `json:"touches"`
	// Destructive mirrors the stage's declaration.
	Destructive bool `json:"destructive"`
	// Gains names the capabilities the stage is claiming it will obtain.
	Gains []string `json:"gains,omitempty"`
	// GuardVerdict is the guard's ruling at the moment the preview was built.
	GuardVerdict string    `json:"guard_verdict"`
	GuardReason  string    `json:"guard_reason,omitempty"`
	BuiltAt      time.Time `json:"built_at"`
}

// Summary renders the preview as the operator-facing block shown at approval time.
func (p Preview) Summary() string {
	var b strings.Builder
	kind := "non-destructive"
	if p.Destructive {
		kind = "DESTRUCTIVE"
	}
	fmt.Fprintf(&b, "blast radius for stage %s (%s, %s)\n", p.Stage, p.Tool, kind)
	fmt.Fprintf(&b, "  target:  %s\n", p.Target)
	for _, t := range p.Touches {
		fmt.Fprintf(&b, "  touches: %s\n", t)
	}
	if len(p.Gains) > 0 {
		fmt.Fprintf(&b, "  gains:   %s\n", strings.Join(p.Gains, ", "))
	}
	fmt.Fprintf(&b, "  guard:   %s", p.GuardVerdict)
	if p.GuardReason != "" {
		fmt.Fprintf(&b, " — %s", p.GuardReason)
	}
	b.WriteString("\n")
	return b.String()
}

// paramTouches are the param names that name something a stage acts ON, as
// opposed to a knob that tunes how it acts. Listed here so the preview is
// deterministic and reviewable.
var paramTouches = []string{"command", "cmd", "path", "file", "dir", "url",
	"host", "table", "database", "db", "query", "payload", "script", "user", "username"}

// buildPreview resolves what a stage will touch. It takes the already-expanded
// action, so the preview shows the real values a replay would use.
func buildPreview(s *Stage, a StageAction, dec guard.Decision) Preview {
	p := Preview{Stage: s.ID, Tool: a.Tool, Target: a.Target, Params: a.Params,
		Destructive: s.Destructive, GuardVerdict: dec.Verdict.String(),
		GuardReason: dec.Reason, BuiltAt: time.Now().UTC()}
	p.Touches = append(p.Touches, "target "+a.Target)
	keys := make([]string, 0, len(a.Params))
	for k := range a.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, want := range paramTouches {
			if strings.EqualFold(k, want) {
				p.Touches = append(p.Touches, k+" "+a.Params[k])
				break
			}
		}
	}
	for _, g := range s.Gains {
		t, _ := TierOf(g.Kind)
		g2 := string(g.Kind) + " (" + t.String() + ")"
		if g.Target != "" {
			g2 += " on " + g.Target
		}
		p.Gains = append(p.Gains, g2)
	}
	return p
}

// Executor runs a chain stage by stage. The safety invariants (F9) live here:
//
//   - Every stage is evaluated by the GUARD at the moment it would execute, with
//     its carried-state substitutions already applied. A chain admitted an hour
//     ago is not admitted now: scope, risk ceiling, categories and the time
//     window are all re-answered by guard.Evaluate on every single stage. A
//     target that only appears after substitution therefore cannot smuggle a
//     stage past a check made at plan time.
//   - A denial STOPS the chain at that stage boundary. The remaining stages are
//     recorded as skipped, never attempted.
//   - A stage whose preconditions are not in the capability ledger is skipped.
//     Preconditions are capabilities, not vuln names (F2).
//   - Every stage gated for approval ships a Preview of what it will touch, and
//     the preview is persisted with the stage.
//
// What the executor deliberately does NOT do is invent a new gate. A destructive
// stage that the guard ALLOWS still gets its preview built, recorded and rendered
// — but the executor does not convert an allow into an approval prompt. Deciding
// what needs human sign-off is the guard's job and stays there.
type Executor struct {
	Guard   Guarder
	Run     Runner
	Approve Approver
	Ledger  *Ledger
	Audit   Recorder
	// ToolGated reports whether the TOOL a stage names forces operator approval
	// for these params, independently of the guard's verdict. It exists because
	// of a plumbing hole this file had: on this tree guard.Evaluate never
	// returns VerdictRequireApproval — the real gate is tool.ApprovalGater,
	// downstream of this executor in the dispatch. So a stage the tool gated
	// came back from Run as an error, the stage read "failed", and the
	// approver the operator had attached was never asked. A five-stage ladder
	// whose first stage opens a shell could not be walked at all.
	//
	// Wiring it is the driver's job (it holds the registry); this package still
	// invents no gate of its own. A nil ToolGated reproduces the old behaviour
	// exactly, and a stage whose tool gates it but with no Approve attached is
	// HELD with its preview — never run.
	ToolGated func(a StageAction) bool
	// OutputExcerpt caps the per-stage output kept on the chain record (0 = 2048).
	OutputExcerpt int
	now           func() time.Time
}

// Execute runs the chain, recording every stage's outcome on the chain itself,
// and returns the chain with the final ledger, depth and rungs attached.
func (e *Executor) Execute(ctx context.Context, c *Chain) (*Chain, error) {
	if err := c.Validate(); err != nil {
		return c, err
	}
	if e.Guard == nil {
		return c, fmt.Errorf("chain: no guard — a chain may not run unguarded")
	}
	if e.Ledger == nil {
		e.Ledger = NewLedger()
	}
	if c.Carried == nil {
		c.Carried = map[string]string{}
	}
	now := e.now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	excerpt := e.OutputExcerpt
	if excerpt <= 0 {
		excerpt = 2048
	}

	// halted is set by a DENIAL or a HOLD: both are boundaries, and a chain does
	// not resume around a boundary. A FAILURE is different — see failedStages.
	halted := ""
	// failedStages records the stages that RAN and did not succeed. A stage that
	// needs what one of them would have granted is skipped; a stage that needs
	// nothing from them is attempted.
	//
	// WHY THIS IS NOT THE SAME AS HALTING. For a hand-written ladder the two are
	// indistinguishable: every rung depends on the one below it, so the first
	// failure ends the chain either way. A SYNTHESISED chain is not a single
	// ladder — it mixes an exploitation path with stages that depend on nothing
	// — and the first real run of synthesis showed the cost: the foothold stage
	// failed and took two independent "reach the disclosed service" stages with
	// it, neither of which needed it. Those two were the cheapest, most likely
	// rungs in the proposal, and the operator learned nothing about them.
	//
	// A denial still halts everything, deliberately: a denial means the chain
	// asked for something out of bounds, and the honest response to being out of
	// bounds is to stop, not to try the next thing.
	failedStages := map[string]bool{}
	deadKinds := map[Kind]bool{}
	for _, s := range c.Stages {
		if halted != "" {
			s.Status = StatusSkipped
			s.Reason = "chain halted at stage " + halted
			continue
		}
		// A stage whose prerequisite stage failed cannot be attempted: the thing
		// it needs was never granted. The word "halted" is kept in the reason
		// because that is what it is, locally — the ladder it sits on stopped.
		if dead := dependsOnFailure(s, deadKinds); dead != "" {
			s.Status = StatusSkipped
			s.Reason = "halted below a failed stage: this stage needs " + dead +
				", which a stage that ran did not grant"
			s.EndedAt = now()
			e.record("chain_stage", c, s, nil)
			continue
		}
		s.StartedAt = now()

		// 1. Preconditions, as CAPABILITIES held by this run.
		if missing := e.Ledger.Missing(s.Requires); len(missing) > 0 {
			names := make([]string, 0, len(missing))
			for _, m := range missing {
				names = append(names, m.String())
			}
			s.Status, s.Reason, s.EndedAt = StatusSkipped,
				"precondition not held: "+strings.Join(names, "; "), now()
			e.record("chain_stage", c, s, nil)
			continue
		}

		// 2. Resolve the action against the state the chain carries.
		ra, missingRefs := s.resolve(c.Carried)
		if len(missingRefs) > 0 {
			s.Status, s.Reason, s.EndedAt = StatusSkipped,
				"unresolved carried state: "+strings.Join(missingRefs, ", "), now()
			e.record("chain_stage", c, s, nil)
			continue
		}

		// 3. THE GUARD, at execution time, on the resolved action.
		act := action.Action{ID: c.ID + "/" + s.ID, Tool: ra.Tool, Target: ra.Target,
			Params: ra.Params, Rationale: ra.Rationale}
		dec := e.Guard.Evaluate(act)
		s.Verdict = dec.Verdict.String()
		prev := buildPreview(s, ra, dec)

		switch dec.Verdict {
		case guard.VerdictDeny:
			s.Status, s.Reason, s.EndedAt = StatusDenied, dec.Reason, now()
			if s.Destructive {
				s.Preview = &prev // the operator still sees what was stopped
			}
			halted = s.ID
			e.record("chain_stage_denied", c, s, map[string]any{
				"deny_code": dec.Code.String(), "guard_reason": dec.Reason})
			continue
		case guard.VerdictRequireApproval:
			s.Preview = &prev
			if e.Approve == nil {
				s.Status, s.Reason, s.EndedAt = StatusHeld,
					"approval required and no approver is attached: "+dec.Reason, now()
				halted = s.ID
				e.record("chain_stage_held", c, s, map[string]any{"preview": prev.Touches})
				continue
			}
			ok, err := e.Approve(ctx, s, prev)
			if err != nil {
				s.Status, s.Reason, s.EndedAt = StatusHeld, "approval error: "+err.Error(), now()
				return c, err
			}
			if !ok {
				s.Status, s.Reason, s.EndedAt = StatusHeld, "approval declined", now()
				halted = s.ID
				e.record("chain_stage_held", c, s, map[string]any{"preview": prev.Touches})
				continue
			}
			e.record("chain_stage_approved", c, s, map[string]any{"preview": prev.Touches})
		default: // allow
			if s.Destructive {
				// Recorded, not gated: the guard already ruled, and the chain does
				// not add a second gate on top of it (see the Executor doc).
				s.Preview = &prev
			}
			// The TOOL's own gate. This is not a second gate the chain invented:
			// it is the gate the dispatch is about to apply anyway, asked here so
			// the human is asked with the stage and its blast radius in front of
			// them, and so the sign-off reaches the dispatch instead of coming
			// back as an opaque failure.
			//
			// With NO approver attached this deliberately does nothing and the
			// stage goes on to the dispatch, where the gate blocks it and
			// ENQUEUES a durable approval request. That path matters: it is how
			// an unattended run leaves the operator something to clear out of
			// band with `tyto approvals` before re-running. Holding the stage
			// here instead would have been tidier to read and would have
			// deleted that capability — a test caught exactly that.
			if e.ToolGated != nil && e.Approve != nil && e.ToolGated(ra) {
				s.Preview = &prev
				ok, err := e.Approve(ctx, s, prev)
				if err != nil {
					s.Status, s.Reason, s.EndedAt = StatusHeld, "approval error: "+err.Error(), now()
					return c, err
				}
				if !ok {
					s.Status, s.Reason, s.EndedAt = StatusHeld, "approval declined", now()
					halted = s.ID
					e.record("chain_stage_held", c, s, map[string]any{"preview": prev.Touches})
					continue
				}
				e.record("chain_stage_approved", c, s, map[string]any{"preview": prev.Touches})
			}
		}

		// 4. Execute.
		if e.Run == nil {
			s.Status, s.Reason, s.EndedAt = StatusFailed, "no runner attached", now()
			halted = s.ID
			e.record("chain_stage", c, s, nil)
			continue
		}
		res, err := e.Run(ctx, act)
		s.EndedAt = now()
		if err != nil {
			s.Status, s.Reason = StatusFailed, err.Error()
			markFailed(s, failedStages, deadKinds)
			e.record("chain_stage", c, s, nil)
			continue
		}
		out := ""
		if res != nil {
			out = res.Output
			// Recorded before the proof check, and kept even when the stage then
			// fails: what the adapter contributed here is what decides whether the
			// grant needs a finding of its own, and a stage whose tool reported
			// something while the stage was credited with nothing is exactly the
			// discrepancy an operator has to be able to see.
			//
			// The identities come from the STATE's own Identities(), not from a
			// local notion of sameness: this record only means anything if it
			// agrees with the keys AddFinding indexes on, and a second copy of
			// that rule here would drift from the corpus the report builds.
			for _, f := range res.Findings {
				s.AdapterFindings = append(s.AdapterFindings,
					AdapterFinding{Title: f.Title, Identities: f.Identities()})
			}
		}
		if len(out) > excerpt {
			out = out[:excerpt]
		}
		s.Output = out
		if res == nil || !res.Success {
			s.Status, s.Reason = StatusFailed, "stage action did not succeed"
			markFailed(s, failedStages, deadKinds)
			e.record("chain_stage", c, s, nil)
			continue
		}
		if !s.proven(res.Output) {
			// The tool ran and reported success, but the stage's own proof of the
			// capability it claims is absent. Nothing is granted.
			s.Status, s.Reason = StatusFailed,
				"stage ran but its proof pattern did not match the output: no capability granted"
			markFailed(s, failedStages, deadKinds)
			e.record("chain_stage", c, s, nil)
			continue
		}

		// 5. Success: carry state forward, then grant the declared capabilities.
		s.Status = StatusSucceeded
		if got := s.extract(res.Output); got != nil {
			s.Carried = got
			for k, v := range got {
				c.Carried[k] = v
			}
		}
		for _, g := range s.Gains {
			gc := g
			gc.Source = c.ID + "/" + s.ID
			if gc.Target == "" {
				gc.Target = ra.Target
			} else if t, _ := Expand(gc.Target, c.Carried); t != "" {
				gc.Target = t
			}
			gc.GainedAt = s.EndedAt
			t, _ := TierOf(gc.Kind)
			gc.Tier = t.String()
			if e.Ledger.Grant(gc) {
				// Recorded ONLY for a capability the ledger accepted, and recorded
				// HERE so that the grant and the stage's capability finding read one
				// fact rather than two conditions that could drift (see finding.go).
				// A gain the ledger refused as a repeat is not a second crossing and
				// must not mint a second finding.
				s.Granted = append(s.Granted, gc)
			}
		}
		e.record("chain_stage", c, s, nil)
	}

	c.LedgerCaps = e.Ledger.Capabilities()
	c.Depth, c.MaxDepth, c.Rungs = e.Ledger.Depth()
	return c, nil
}

func (e *Executor) record(kind string, c *Chain, s *Stage, extra map[string]any) {
	if e.Audit == nil {
		return
	}
	f := map[string]any{"chain": c.ID, "stage": s.ID, "tool": s.Action.Tool,
		"target": s.Action.Target, "status": string(s.Status),
		"verdict": s.Verdict, "reason": s.Reason}
	for k, v := range extra {
		f[k] = v
	}
	_ = e.Audit(kind, f)
}

// markFailed records a stage that ran and did not succeed, and the capability
// kinds it was going to grant and now never will.
func markFailed(s *Stage, failed map[string]bool, dead map[Kind]bool) {
	failed[s.ID] = true
	for _, g := range s.Gains {
		dead[g.Kind] = true
	}
}

// dependsOnFailure reports the requirement that a failed stage was supposed to
// satisfy, or "" when this stage needs nothing from anything that failed.
//
// It is deliberately coarse — by capability KIND, not by stage id. A stage that
// needs command_exec does not care which stage would have granted it, and if
// one path to it failed while another is still ahead in the chain, the
// precondition check in front of every stage is what decides: the ledger is
// consulted at execution time, so a capability granted later still unlocks a
// later stage. This only skips a stage whose requirement NOTHING that already
// ran produced.
func dependsOnFailure(s *Stage, dead map[Kind]bool) string {
	if len(dead) == 0 {
		return ""
	}
	for _, r := range s.Requires {
		if dead[r.Kind] {
			return r.String()
		}
	}
	return ""
}
