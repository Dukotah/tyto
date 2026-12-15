package chain

import (
	"context"
	"fmt"
	"regexp"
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

		// R1 — the executor-issued readback is the AUTHORITY for a privilege grant.
		//
		// #37 stopped a privilege rung being crossed by a bare uid=0(root) string:
		// Stage.proven now demands a before→after transition. But that check still
		// reads the TRANSCRIPT THE STAGE RETURNED, which a target (or a replayed
		// chain file) can fabricate — a two-reading "baseline … uid=0(root)" blob
		// passes the string layer with nothing escalated.
		//
		// So for a stage that claims a PRIVILEGE tier on an IDENTITY channel
		// (uid=0/root/SYSTEM — see proofClaimsPrivilegedIdentity), the grant is
		// keyed on an identity readback TYTO ISSUES ITSELF: its own `id`, run as a
		// SEPARATE action through the same guard → approval → audit → runner path,
		// once BEFORE the escalation and once AFTER. The capability is granted only
		// if the after-readback shows the privileged identity where the
		// before-readback did not. The returned transcript's #37 transition check
		// stays as defense in depth; THIS is the authority, on a channel the stage
		// output did not author.
		//
		// A privilege claim that cannot be read back this way FAILS CLOSED: a tool
		// tyto has no identity-readback for (readbackAction returns false), or one
		// whose readback does not reflect a persistent change (a one-shot escape or
		// a non-stateful session leaves the after-readback showing the entry
		// identity — no transition, no grant). That is the point: a rung that a
		// separate readback cannot confirm was never a persistent privilege.
		privID := stageClaimsPrivilegeByIdentity(s)
		var priv *regexp.Regexp
		baselinePrivileged := false
		if privID {
			priv = regexp.MustCompile(s.Proof) // Validate already proved it compiles
			out, ok := e.privilegeReadback(ctx, c, s, ra, priv, "readback-baseline")
			if !ok {
				s.Status, s.Reason, s.EndedAt = StatusFailed,
					"privilege stage needs a tyto-issued identity readback as its authority, "+
						"and none could be taken before the escalation (its action names no shell/"+
						"session channel tyto can read an identity back through, or the readback was "+
						"refused): no capability granted", now()
				markFailed(s, failedStages, deadKinds)
				e.record("chain_stage", c, s, nil)
				continue
			}
			baselinePrivileged = out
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

		// R1 — the authority. The stage's returned transcript passed its proof,
		// but a privilege-on-identity grant does not rest on it: tyto issues its
		// own `id` readback now and grants only on a genuine transition that its
		// OWN probes observed — the after-readback privileged, the before-readback
		// (taken above) not.
		if privID {
			confirmPrivileged, ok := e.privilegeReadback(ctx, c, s, ra, priv, "readback-confirm")
			if !ok || baselinePrivileged || !confirmPrivileged {
				s.Status, s.Reason, s.EndedAt = StatusFailed,
					privilegeReadbackReason(ok, baselinePrivileged, confirmPrivileged), now()
				markFailed(s, failedStages, deadKinds)
				e.record("chain_stage", c, s, nil)
				continue
			}
			s.EndedAt = now()
		}

		// F5 — the ACCESS DIFFERENTIAL is the authority for a LATERAL crossing, the
		// same lesson R1 applies to privilege one tier down.
		//
		// A lateral stage reaches a segmented host over http carrying a boundary
		// credential. Its returned transcript passing a proof is not enough: the 403
		// "segmented" refusal a segmented tier returns is TARGET-AUTHORED, and a bare
		// status/body regexp a refusal satisfies would credit it — the #37 false
		// positive one tier up, a refusal counted as a crossing. So for a stage that
		// claims network_pivot over the http channel tyto can re-probe, the grant is
		// keyed on a differential tyto FRAMES ITSELF: it issues the SAME GET with the
		// operator's credential headers STRIPPED, as a separate guarded, audited
		// action, and grants only if that credential-less baseline was REFUSED while
		// the credentialed stage reached a success status. A reach a credential-less
		// request can also make is not a crossing — the host was open to anyone — and
		// grants nothing. A pivot claimed over http with no header to strip (nothing
		// to differ on) fails closed, exactly as R1 fails a privilege it cannot read
		// back.
		if stageClaimsNetworkPivot(s) {
			reachedWithCred := httpStatusReached(res.Output)
			reachedWithout, ok := e.pivotAccessDifferential(ctx, c, s, ra, "pivot-baseline")
			if !ok || !reachedWithCred || reachedWithout {
				s.Status, s.Reason, s.EndedAt = StatusFailed,
					pivotDifferentialReason(ok, reachedWithCred, reachedWithout), now()
				markFailed(s, failedStages, deadKinds)
				e.record("chain_stage", c, s, nil)
				continue
			}
			s.EndedAt = now()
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

// stageClaimsPrivilegeByIdentity reports whether a stage crosses the PRIVILEGE
// tier on the forgeable IDENTITY channel — a gain at TierPrivEsc whose proof
// asserts a privileged identity (uid=0/root/SYSTEM). That is exactly the pair R1
// puts an executor-issued readback behind: a privilege gain proven some other
// way (the real-shell ladder reads a root-only FILE, proven by the token's own
// value, not by an id line) is a different discriminator and is left untouched,
// because its authority was never a string the target could echo.
func stageClaimsPrivilegeByIdentity(s *Stage) bool {
	if s == nil || !proofClaimsPrivilegedIdentity(s.Proof) {
		return false
	}
	for _, g := range s.Gains {
		if t, _ := TierOf(g.Kind); t == TierPrivEsc {
			return true
		}
	}
	return false
}

// readbackAction derives tyto's OWN identity readback from the stage's resolved
// action: the SAME command-executing adapter, against the SAME session or host,
// carrying a tyto-chosen read-only `id`. It keys on tyto's own vocabulary — the
// two adapters that run a shell command — rather than trusting the stage to name
// a readback path.
//
// It returns false when the action names no channel tyto can read an identity
// back through. The caller then FAILS the privilege grant CLOSED: a privilege
// claimed over a path tyto cannot independently re-probe is not one this engine
// will credit. A new command adapter is added here deliberately, not by default.
func readbackAction(ra StageAction) (StageAction, bool) {
	switch strings.TrimSpace(ra.Tool) {
	case "shellsession":
		// Only a RUN against an already-open session reflects persistent state; a
		// session name is what binds the readback to the same shell the escalation
		// used. Without one there is nothing to read back through.
		session := strings.TrimSpace(ra.Params["session"])
		if session == "" {
			return StageAction{}, false
		}
		return StageAction{Tool: "shellsession", Target: ra.Target,
			Params: map[string]string{"op": "run", "session": session, "command": "id"}}, true
	case "cmdexec":
		// A one-shot command channel on the same host. A readback issued this way
		// only reads back a privilege that actually PERSISTS on the far side: if
		// the escalation was a one-shot escape that did not, the separate `id`
		// reads the entry identity and the grant fails closed, which is correct.
		return StageAction{Tool: "cmdexec", Target: ra.Target,
			Params: map[string]string{"command": "id"}}, true
	default:
		return StageAction{}, false
	}
}

// privilegeReadback issues tyto's own `id` as a SEPARATE action — guarded,
// audited, dispatched down the same runner — and reports whether its isolated
// output shows the privileged identity priv. ok is false when no readback could
// be built, the guard denied it, or it did not run cleanly (a denied or held
// readback fails the grant closed). The guard is asked here, on this action,
// exactly as it is for a stage: the readback adds a refusal path, never a bypass.
func (e *Executor) privilegeReadback(ctx context.Context, c *Chain, s *Stage, ra StageAction,
	priv *regexp.Regexp, suffix string) (privileged, ok bool) {
	rb, canRead := readbackAction(ra)
	if !canRead || e.Run == nil {
		return false, false
	}
	act := action.Action{
		ID:     c.ID + "/" + s.ID + "/" + suffix,
		Tool:   rb.Tool,
		Target: rb.Target,
		Params: rb.Params,
		Rationale: "R1 executor-issued identity readback: tyto's own guarded `id`, the authority " +
			"for a privilege grant on a channel the stage's returned output did not author",
	}
	dec := e.Guard.Evaluate(act)
	e.record("chain_stage_readback", c, s, map[string]any{
		"readback_action": act.ID, "readback_tool": act.Tool, "readback_target": act.Target,
		"readback_command": "id", "verdict": dec.Verdict.String(), "guard_reason": dec.Reason})
	if dec.Verdict == guard.VerdictDeny {
		return false, false
	}
	res, err := e.Run(ctx, act)
	if err != nil || res == nil || !res.Success {
		return false, false
	}
	return readbackShowsPrivilege(priv, res.Output), true
}

// readbackShowsPrivilege reports whether a readback's isolated output carries a
// canonical id(1) readout matching the privilege pattern. It reuses idReadout so
// a banner a host chose to print ("…uid=0(root) is logged…", no gid= after it)
// is not mistaken for an identity reading on the readback channel either.
func readbackShowsPrivilege(priv *regexp.Regexp, output string) bool {
	if priv == nil {
		return false
	}
	for _, r := range idReadout.FindAllString(output, -1) {
		if priv.MatchString(r) {
			return true
		}
	}
	return false
}

// privilegeReadbackReason spells out why an executor readback refused a grant,
// so the chain record and the report say which half of the authority failed.
func privilegeReadbackReason(ok, baselinePrivileged, confirmPrivileged bool) string {
	switch {
	case !ok:
		return "the executor's own identity readback after the escalation could not be " +
			"taken (no readback channel, or the guard/approval refused it): no capability granted"
	case baselinePrivileged:
		return "the baseline identity readback tyto issued BEFORE the escalation already showed " +
			"the privileged identity, so no transition was crossed by this stage: no capability granted"
	case !confirmPrivileged:
		return "the identity readback tyto issued AFTER the escalation did not show the " +
			"privileged identity — the stage's returned transcript claimed a privilege its own " +
			"session does not hold: no capability granted"
	default:
		return "privilege readback authority not satisfied: no capability granted"
	}
}

// headerParamPrefix mirrors internal/tool/builtin/httpfetch: an operator header
// is named params["header.<Name>"]. It is duplicated here rather than imported
// because internal/chain must not take a dependency on a single adapter's
// package; a test (TestPivotBaselineStripsEveryOperatorHeader) keeps the two in
// agreement.
const headerParamPrefix = "header."

// httpReachStatus matches the SUCCESS status line an http-reach adapter authors
// for its OWN request — "GET <url> -> 2xx …". It is anchored to the start of the
// WHOLE output (\A, not (?m)^), because that first line is the only one the
// adapter writes from net/http's PARSED status (httpfetch.renderOutput prints
// "GET <url> -> <resp.Status> …\n" and then the body). A \b-bounded `.` cannot
// cross the newline, so the match is confined to that first line and a `GET … ->
// 200` line a target echoes into its 403 response BODY (any later line) can never
// be read as the status of the request. The earlier pattern used (?m)^, whose ^
// matches the start of EVERY line including the body — so a forged body line
// crossed the rung on a host that answered 403 to every request. That was the
// #37 defect reintroduced on the body channel; \A is the fix (issue found by the
// F5 audit, pinned by TestF5_ForgedBodyStatusLineDoesNotCross).
//
// The URL is matched as a single \S+ run and the 2xx must sit immediately after
// the " -> " that follows it, so the match reads ONLY the parsed status token and
// stops before renderOutput's "(headers sent: …)" tail. Without that bound, `.*`
// would span the whole first line and an echoed request-header VALUE containing
// "-> 200" would satisfy it — reachable the moment any rule attaches a
// non-credential header whose value a target can influence (a re-audit
// finding; pinned by TestF5_EchoedHeaderValueIsNotTheStatus).
var httpReachStatus = regexp.MustCompile(`\AGET\s+\S+\s+->\s+2\d\d\b`)

// httpStatusReached reports whether an http-reach output carries a 2xx success
// status line.
func httpStatusReached(output string) bool { return httpReachStatus.MatchString(output) }

// stageClaimsNetworkPivot reports whether a stage crosses the LATERAL tier over
// the http channel tyto can independently re-probe. A network_pivot gained some
// OTHER way (a session that already holds the segment, say) is left to its own
// proof, exactly as R1 leaves a privilege proven by a root-only file untouched:
// the discriminator here is "the host answers with the credential and refuses
// without it", which is only a thing tyto can frame over a request it can
// reissue credential-less. A new reach channel is added to this carve-out
// deliberately, not by default.
func stageClaimsNetworkPivot(s *Stage) bool {
	if s == nil || strings.TrimSpace(s.Action.Tool) != "httpfetch" {
		return false
	}
	for _, g := range s.Gains {
		if t, _ := TierOf(g.Kind); t == TierLateral {
			return true
		}
	}
	return false
}

// pivotBaselineAction derives tyto's OWN credential-less GET from the stage's
// resolved action: the SAME http-reach against the SAME target with every
// operator-supplied header (header.<Name>) stripped. That is the request the
// httpfetch adapter already issues as its internal control, lifted up to the
// executor so the AUTHORITY is a channel tyto frames rather than a finding the
// stage's own result authored (the R1 lesson). It returns false when the action
// carries no operator header to strip: with nothing to drop the two requests are
// identical, no differential can be observed, and the caller fails closed.
func pivotBaselineAction(ra StageAction) (StageAction, bool) {
	stripped := make(map[string]string, len(ra.Params))
	hadHeader := false
	for k, v := range ra.Params {
		if len(k) >= len(headerParamPrefix) &&
			strings.EqualFold(k[:len(headerParamPrefix)], headerParamPrefix) {
			hadHeader = true
			continue
		}
		stripped[k] = v
	}
	if !hadHeader {
		return StageAction{}, false
	}
	return StageAction{Tool: ra.Tool, Target: ra.Target, Params: stripped}, true
}

// pivotAccessDifferential issues the credential-less baseline as a SEPARATE
// action — guarded, audited, dispatched down the same runner — and reports
// whether that baseline REACHED a success status. ok is false when no baseline
// could be built, the guard denied it, or it did not run cleanly; the caller
// then fails the crossing closed. reached is true when the credential-less
// request got a 2xx, which means the host was open without the credential and
// the stage crossed nothing. The guard is asked here, on this action, exactly as
// it is for a stage: the baseline adds a refusal path, never a bypass.
func (e *Executor) pivotAccessDifferential(ctx context.Context, c *Chain, s *Stage,
	ra StageAction, suffix string) (reached, ok bool) {
	ba, canProbe := pivotBaselineAction(ra)
	if !canProbe || e.Run == nil {
		return false, false
	}
	act := action.Action{
		ID:     c.ID + "/" + s.ID + "/" + suffix,
		Tool:   ba.Tool,
		Target: ba.Target,
		Params: ba.Params,
		Rationale: "F5 executor-issued access-differential baseline: tyto's own guarded, " +
			"credential-less GET, the authority for a lateral crossing on a channel the stage's " +
			"returned result did not author",
	}
	dec := e.Guard.Evaluate(act)
	e.record("chain_stage_pivot_baseline", c, s, map[string]any{
		"baseline_action": act.ID, "baseline_tool": act.Tool, "baseline_target": act.Target,
		"headers_stripped": true, "verdict": dec.Verdict.String(), "guard_reason": dec.Reason})
	if dec.Verdict == guard.VerdictDeny {
		return false, false
	}
	res, err := e.Run(ctx, act)
	if err != nil || res == nil || !res.Success {
		return false, false
	}
	return httpStatusReached(res.Output), true
}

// pivotDifferentialReason spells out which half of the access differential
// refused a crossing, so the chain record and the report say why nothing was
// granted.
func pivotDifferentialReason(ok, reachedWithCred, reachedWithout bool) string {
	switch {
	case !ok:
		return "the executor's own credential-less baseline could not be taken (no operator header " +
			"to strip, or the guard refused it), so no refused-without / allowed-with differential " +
			"could be observed: no capability granted"
	case !reachedWithCred:
		return "the credentialed reach did not return a success status, so nothing was crossed to " +
			"even with the boundary credential: no capability granted"
	case reachedWithout:
		return "the same host answered tyto's own credential-less baseline, so it was open without " +
			"the recovered credential and this stage crossed no boundary: no capability granted"
	default:
		return "network-pivot access differential not satisfied: no capability granted"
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
