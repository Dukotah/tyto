// Package engine runs the orchestration loop that ties tyto together:
// plan -> guard -> execute -> record -> repeat. It owns dry-run behaviour and is
// the only place actions flow from the planner, through the guard, to tools.
package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/core"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/hunt"
	"github.com/dukotah/tyto/internal/pace"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/session"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// defaultMaxCycles is the iteration cap used when Options.MaxCycles <= 0. The
// loop still terminates early on the no-progress contract or an empty plan, so a
// generous default lets a productive run keep discovering without re-tuning.
const defaultMaxCycles = 10

// Event is a structured progress event emitted during a run, for live UIs
// (the web console subscribes to these). Emitting is opt-in via Options.OnEvent;
// CLI runs leave it nil and pay nothing.
type Event struct {
	Kind     string    `json:"kind"` // cycle|planning|action|decision|result|finding|done|error|log|approval_required|budget
	Action   string    `json:"action,omitempty"`
	Cycle    int       `json:"cycle,omitempty"`
	Tool     string    `json:"tool,omitempty"`
	Target   string    `json:"target,omitempty"`
	Verdict  string    `json:"verdict,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Title    string    `json:"title,omitempty"`
	Message  string    `json:"message,omitempty"`
	Time     time.Time `json:"time"`
}

// Options tune one engine run.
type Options struct {
	// DryRun plans and guards but never executes tools.
	DryRun bool
	// MaxCycles caps plan/act iterations. <= 0 means the default (10); the loop
	// still terminates early on an empty plan or the no-progress contract.
	MaxCycles int
	// NoProgressCycleLimit halts the loop after this many consecutive cycles that
	// discover nothing new and run no novel action. <= 0 means the default (3).
	NoProgressCycleLimit int
	// MaxTokens is an approximate per-run budget on planner token spend (prompt +
	// response, estimated — the engine never sees the model's true token usage).
	// When the running estimate reaches it, the run stops cleanly with a budget
	// terminal reason instead of starting another planning turn. <= 0 means
	// unlimited, so existing runs are unaffected.
	MaxTokens int
	// EstimateTokens makes the token estimator swappable (e.g. a real tokenizer).
	// nil means the built-in chars/4 approximation. Only consulted when MaxTokens
	// > 0, so it costs nothing on an unbudgeted run.
	EstimateTokens func(string) int
	// PriorActionKeys are canonical keys of actions completed in an earlier run
	// (from a resumed snapshot); they are pre-seeded as "seen" so resume doesn't
	// re-execute them.
	PriorActionKeys []string
	// OnEvent, if set, receives a structured Event at each step of the loop (for
	// live monitoring). It is called synchronously on the run goroutine, so it
	// must not block; the web console hands off to a buffered channel.
	OnEvent func(Event)
	// RequireApproval enables human-in-the-loop gating: high-impact actions
	// (exploit/identity category or RiskHigh tools) pause for explicit operator
	// approval instead of auto-running within scope.
	RequireApproval bool
	// Approver decides a high-impact action when RequireApproval is on. It may
	// block (e.g. awaiting a click in the web console). nil + RequireApproval =
	// fail closed (deny). The error return propagates (e.g. ctx cancelled).
	Approver func(ctx context.Context, a action.Action) (bool, error)
	// HuntMode replaces the LLM planner with the deterministic, NO-LLM breadth-
	// first payable-class sweep (internal/hunt) — the overnight bug-bounty engine
	// that covers a whole wildcard scope on CPU without the per-cycle model tax.
	// The Scope Guard still gates every emitted action.
	HuntMode bool
	// HuntMaxHosts bounds the hunt sweep's host fan-out (<= 0 = hunt's default).
	HuntMaxHosts int
	// Evidence, when non-nil, is the HTTP archive this run records into. The
	// engine does not itself make HTTP requests: it tags each executing action's
	// context with an evidence.Capture, and the recording transport installed on
	// the process (evidence.Install) attributes every exchange the action's tool
	// issues to that action. After the action commits, the captured exchange IDs
	// are bound to each finding the action produced, so a finding's proof is the
	// literal traffic behind it.
	//
	// nil means no archiving and no tagging — the run behaves exactly as before.
	Evidence evidence.Store
	// Sessions, when non-nil, is the engagement's named authenticated-session
	// manager (item E6). Before an action runs, the engine asks it for a LIVE
	// session covering the target's host: a session whose liveness probe fails
	// is re-authenticated, and if it cannot be renewed the action's result is
	// ANNOTATED as unauthenticated so a clean-but-empty answer is not read as a
	// clean bill of health.
	//
	// It gates nothing. A dead session never stops an action — the action runs
	// and is scope-checked exactly as before. nil means no session management,
	// and the run behaves exactly as before.
	Sessions *session.Manager
	// Pace is the SHARED rate authority this run paces against (item D7). When
	// several consumers in one process touch the same client — the engine, a
	// retest pass, later a fan-out of sub-runs — they must all draw from ONE
	// ceiling, so the caller resolves it once (pace.For(engagement.ID, …)) and
	// hands the same instance to each. nil means the engine builds a private
	// authority from the engagement's RoE, which is exactly today's behaviour
	// for a single-consumer run.
	Pace *pace.Authority
	// Envelope is the run's accounted budget (item B7): cycles, actions,
	// requests, model calls, tokens and wall-clock in ONE ledger, with one
	// question (Exhausted) asked at the top of every cycle. When it is nil the
	// engine builds one from MaxCycles/MaxTokens, so a run always has a ledger
	// to report even when the caller asked for no ceilings. An exhausted
	// envelope ends the run with a typed reason and a partial report; it never
	// denies an action.
	Envelope *run.Envelope
}

// Engine coordinates one engagement.
type Engine struct {
	eng     *engagement.Engagement
	guard   *guard.Guard
	planner *planner.Planner
	tools   *tool.Registry
	state   *state.State
	audit   *audit.Log
	// core is the typed event-log append path (internal/core). Every world-model
	// mutation goes through it, so the audit log is the engagement's source of
	// truth and the in-memory state is a projection of it rather than a second,
	// separately-maintained truth. It writes into the SAME log and the SAME hash
	// chain as e.audit — there is no second file.
	core *core.Core
	out  io.Writer
	opts Options
	// seen holds the canonical keys of actions already handled this run so
	// duplicates are skipped deterministically (part of the termination contract).
	seen     map[string]bool
	throttle *throttle
	// sessions maps a host to an established session cookie (from the login tool),
	// injected into later actions against that host so they run authenticated.
	sessions map[string]string
	// scratch is the planner's short-term memory (already-done + denied actions),
	// fed back each cycle so the model stops re-proposing finished or out-of-bounds work.
	scratch *planner.Scratchpad
	// env is the run's accounted budget + usage ledger (B7).
	env *run.Envelope
	// terminal is the run's typed ending. It is set on EVERY exit path —
	// including the error ones, before the error is returned — so a caller can
	// always ask how the run ended, and a wrap-up pass can always write a
	// report that says so.
	terminal run.Terminal
}

// New wires an engine. The caller owns the state and audit log (so it can render
// a report and close the log afterwards).
func New(
	eng *engagement.Engagement,
	g *guard.Guard,
	p *planner.Planner,
	tools *tool.Registry,
	st *state.State,
	a *audit.Log,
	out io.Writer,
	opts Options,
) *Engine {
	e := &Engine{eng: eng, guard: g, planner: p, tools: tools, state: st, audit: a, out: out, opts: opts, seen: make(map[string]bool), throttle: paceThrottle(eng, opts), sessions: make(map[string]string), scratch: planner.NewScratchpad()}
	// Adopt the caller's audit log as the typed event log. core.New returns nil
	// for a nil log, and a nil *core.Core writes straight to state, so a caller
	// that runs without an audit log behaves exactly as it did before.
	e.core = core.New(a, core.Options{Actor: "engine", Engagement: eng.ID})
	e.env = opts.Envelope
	if e.env == nil {
		// No caller-supplied envelope: account the ceilings this run was given
		// through Options so the ledger is complete either way.
		e.env = run.NewEnvelope(run.Budget{MaxCycles: opts.MaxCycles, MaxTokens: opts.MaxTokens})
	}
	for _, k := range opts.PriorActionKeys {
		e.seen[k] = true
	}
	return e
}

// paceThrottle wires the run's throttle onto the rate authority: the caller's
// shared one when it supplied it, otherwise a private authority built from this
// engagement's RoE.
func paceThrottle(eng *engagement.Engagement, opts Options) *throttle {
	if opts.Pace != nil {
		return newThrottleWith(opts.Pace)
	}
	return newThrottleWith(pace.New(pace.FromRoE(eng.RoE)))
}

// Terminal returns the run's typed ending (item B7). Before Run it is the zero
// Terminal; afterwards — including after Run returned an error — it names one of
// the six endings in the closed taxonomy.
func (e *Engine) Terminal() run.Terminal { return e.terminal }

// Usage returns the run's accounted usage ledger, for the report footer and for
// an operator asking what the run cost.
func (e *Engine) Usage() run.Ledger { return e.env.Usage() }

// Envelope returns the run's budget envelope, so a caller that did not supply
// one can still query the ceilings in force.
func (e *Engine) Envelope() *run.Envelope { return e.env }

// CompletedActionKeys returns the canonical keys of every action handled this
// run (deduped, sorted) for persisting to a resumable snapshot.
func (e *Engine) CompletedActionKeys() []string {
	keys := make([]string, 0, len(e.seen))
	for k := range e.seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Sessions returns a copy of the host→session-cookie map established during the
// run (keyed by bare, port-stripped host). The report finalize path uses it to
// re-prove findings with the SAME authentication the scan had, so an
// authenticated-only finding isn't wrongly refuted on an unauthenticated
// re-fetch. Returns a copy so callers can't mutate engine state.
func (e *Engine) Sessions() map[string]string {
	out := make(map[string]string, len(e.sessions))
	for h, c := range e.sessions {
		out[h] = c
	}
	return out
}

// highImpact reports whether an action warrants human approval: an exploit/
// identity/post-exploit/dos tool, or any RiskHigh tool.
func highImpact(t tool.Tool) bool {
	if t.MaxRisk() >= action.RiskHigh {
		return true
	}
	switch t.Category() {
	case action.CategoryExploit, action.CategoryIdentity, action.CategoryPostExploit, action.CategoryDoS:
		return true
	}
	return false
}

// engagementHost extracts the bare host from a target (URL or host[:port]) so
// sessions can be keyed by host across actions.
func engagementHost(target string) string {
	t := target
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h
	}
	return t
}

// emit sends a structured progress event if a listener is attached (no-op for
// CLI runs). Time is stamped here.
func (e *Engine) emit(ev Event) {
	if e.opts.OnEvent != nil {
		ev.Time = time.Now().UTC()
		e.opts.OnEvent(ev)
	}
}

// rec writes an audit entry and fails closed: if the load-bearing audit trail
// can't be written, the run must stop rather than continue unrecorded.
func (e *Engine) rec(kind string, data map[string]any) error {
	if err := e.audit.Record(kind, data); err != nil {
		fmt.Fprintf(e.out, "  AUDIT WRITE FAILED — halting (the audit trail is load-bearing): %v\n", err)
		return err
	}
	return nil
}

// Run executes the plan/act loop until cycles are exhausted, the planner
// proposes nothing, or the context is cancelled.
func (e *Engine) Run(ctx context.Context) error {
	if err := e.rec("info", map[string]any{
		"event": "engagement_start", "id": e.eng.ID, "client": e.eng.Client, "dry_run": e.opts.DryRun,
	}); err != nil {
		return err
	}

	// Seed the asset graph from the authorized scope so the deterministic
	// methodology has a full frontier from cycle 1 (instead of an empty state that
	// forces the model to free-form and usually skip the deep checks).
	if seeded := seedAssets(e.eng.Scope.InScope); len(seeded) > 0 {
		n := 0
		for i := range seeded {
			a := seeded[i]
			// Through core: the scope seed is an observation like any other, and
			// a replay that did not include it would rebuild a different frontier.
			isNew, err := e.core.ObserveAsset(e.state, a)
			if err != nil {
				return err
			}
			if isNew {
				n++
			}
		}
		if n > 0 {
			fmt.Fprintf(e.out, "seeded %d asset(s) from scope to prime the methodology\n", n)
			e.emit(Event{Kind: "log", Message: fmt.Sprintf("seeded %d asset(s) from scope", n)})
			if err := e.rec("info", map[string]any{"event": "scope_seeded", "assets": n}); err != nil {
				return err
			}
		}
	}

	cycles := e.opts.MaxCycles
	if cycles <= 0 {
		cycles = defaultMaxCycles
	}
	noProgressLimit := e.opts.NoProgressCycleLimit
	if noProgressLimit <= 0 {
		noProgressLimit = 3
	}

	// Per-run budget (B7). Defaults keep today's behaviour: an unbounded class is
	// unlimited, and the cycle ceiling is the resolved MaxCycles cap. Only the
	// token estimator is wired here; it is consulted solely when a token ceiling
	// is set, so an unbudgeted run never pays to rebuild the prompt.
	estimate := e.opts.EstimateTokens
	if estimate == nil {
		estimate = estimateTokens
	}
	e.env.EnsureCycleCeiling(cycles)
	if n, ok := e.env.Budget().Limit(run.ClassCycles); ok && int(n) < cycles {
		cycles = int(n) // the envelope's explicit ceiling narrows the loop
	}
	tokenCeiling, tokenBudgeted := e.env.Budget().Limit(run.ClassTokens)
	_ = tokenCeiling

	// terminalReason records why the loop stopped (for the final "done" event and,
	// for the budget cases, a dedicated audit record). "" after the loop means it
	// ran to the cycle ceiling — i.e. the cycle budget was the stopping condition.
	terminalReason := ""
	noProgress := 0
	for c := 1; c <= cycles; c++ {
		if err := ctx.Err(); err != nil {
			// The operator (or the operating-window deadline) stopped the run.
			// Type the ending before returning so a wrap-up pass can still write
			// a report that says what happened.
			e.terminal = run.Terminal{Reason: run.ReasonBlockedOnOperator, Detail: ctx.Err().Error()}
			return err
		}

		// Budget gate (checked first, before any planning): ONE question covers
		// every accounted class — cycles, actions, requests, model calls, tokens
		// and wall-clock — so a seventh class needs no new check here. A run that
		// has spent a ceiling stops cleanly rather than opening another planning
		// turn. Unbounded classes are skipped, so an unbudgeted run never enters
		// this branch.
		if class, spent := e.env.Exhausted(); spent {
			term := e.env.Terminal(class)
			e.terminal = term
			fmt.Fprintf(e.out, "%s; halting.\n", term.Detail)
			if err := e.rec("budget_exhausted", map[string]any{
				"kind": string(class), "cycle": c, "detail": term.Detail,
				"used": e.env.Usage().Used(class),
			}); err != nil {
				return err
			}
			terminalReason = budgetReason(class)
			e.emit(Event{Kind: "budget", Cycle: c, Reason: terminalReason, Message: term.Detail})
			break
		}
		e.env.SpendCycle()

		fmt.Fprintf(e.out, "\n── cycle %d/%d ──\n", c, cycles)
		e.emit(Event{Kind: "cycle", Cycle: c})

		var actions []action.Action
		var err error
		if e.opts.HuntMode {
			// Deterministic, NO-LLM sweep: hunt picks the next payable-class actions
			// from the asset graph. e.seen is the done-set (canonical keys already
			// dispatched), so the sweep advances and self-terminates (returns nil)
			// when exhausted. Synthetic cap-notes are surfaced, not executed.
			e.emit(Event{Kind: "planning", Cycle: c, Message: "sweeping (deterministic, no model)…"})
			planned := hunt.Plan(e.state, e.eng.Scope, e.seen, hunt.Options{MaxHosts: e.opts.HuntMaxHosts})
			for _, a := range planned {
				if hunt.IsNote(a) {
					fmt.Fprintf(e.out, "  NOTE  %s\n", a.Rationale)
					e.emit(Event{Kind: "log", Message: a.Rationale})
					e.seen[a.CanonicalKey()] = true // don't re-surface the note
					continue
				}
				actions = append(actions, a)
			}
		} else {
			// Signal that the planner (local model) is now thinking. On a slow CPU model
			// this call can take a while; without this the live feed looks frozen between
			// a cycle marker and the first action. The UI renders it as a "thinking" state.
			e.emit(Event{Kind: "planning", Cycle: c, Message: "deciding the next actions…"})
			// Account the prompt's approximate token cost before the call, only when a
			// token ceiling is set (rebuilding the prompt the planner also builds costs
			// a little, so an unbudgeted run skips it entirely).
			if tokenBudgeted {
				e.env.SpendTokens(estimate(planner.SystemPrompt()) +
					estimate(planner.UserPrompt(e.eng, e.state, e.tools.Names(), e.scratch)))
			}
			e.env.SpendModelCall()
			actions, err = e.planner.Plan(ctx, e.eng, e.state, e.tools.Names(), e.scratch)
			if err == nil && tokenBudgeted {
				e.env.SpendTokens(estimate(responseCost(actions)))
			}
		}
		if err != nil {
			e.emit(Event{Kind: "error", Cycle: c, Message: fmt.Sprintf("planner error: %v", err)})
			e.terminal = run.Terminal{Reason: run.ReasonError, Detail: fmt.Sprintf("planner error in cycle %d: %v", c, err)}
			return fmt.Errorf("cycle %d: %w", c, err)
		}
		// Deterministic methodology follow-up: run the full web battery on every
		// service and test the parameters of every discovered endpoint. The planner
		// may not propose these and hunt omits injection, so the engine closes the
		// coverage gap itself. Guard + dedup still apply to each appended action.
		actions = append(actions, e.serviceBatteryActions()...)
		actions = append(actions, e.endpointInjectionActions()...)
		if len(actions) == 0 {
			fmt.Fprintln(e.out, "planner proposed no further actions; stopping.")
			e.emit(Event{Kind: "log", Message: "planner proposed no further actions; stopping"})
			terminalReason = reasonPlannerDone
			e.terminal = run.Terminal{Reason: run.ReasonGoalsMet, Detail: reasonPlannerDone}
			break
		}

		stats, err := e.runCycle(ctx, actions)
		if err != nil {
			if e.terminal.Reason == "" {
				reason := run.ReasonError
				detail := err.Error()
				if ctx.Err() != nil {
					reason, detail = run.ReasonBlockedOnOperator, ctx.Err().Error()
				}
				e.terminal = run.Terminal{Reason: reason, Detail: detail}
			}
			return err
		}
		e.env.SpendActions(stats.admitted)
		e.env.SetRequests(int(e.throttle.granted()))

		// A cycle in which the guard allowed NOTHING is a wall, not slow
		// progress: waiting out the no-progress limit would spend cycles and
		// model calls re-proposing work that cannot run. Type the ending by what
		// actually blocked it — a refusal (the engagement's boundary was reached)
		// or an undecided approval (a person owes a decision). Neither is a new
		// check: both counts come from decisions the guard already made.
		if stats.allowed == 0 && (stats.denied > 0 || stats.held > 0) {
			if stats.held > 0 {
				e.terminal = run.Terminal{Reason: run.ReasonBlockedOnApproval,
					Detail: fmt.Sprintf("cycle %d: %d action(s) awaiting an approval decision, none allowed", c, stats.held)}
				terminalReason = reasonApprovalWall
			} else {
				e.terminal = run.Terminal{Reason: run.ReasonGuardWall,
					Detail: fmt.Sprintf("cycle %d: every proposed action was out of scope (%d denied)", c, stats.denied)}
				terminalReason = reasonGuardWall
			}
			fmt.Fprintf(e.out, "%s; halting.\n", e.terminal.Detail)
			if err := e.rec("blocked_halt", map[string]any{
				"cycle": c, "reason": string(e.terminal.Reason),
				"denied": stats.denied, "held": stats.held,
			}); err != nil {
				return err
			}
			e.emit(Event{Kind: "budget", Cycle: c, Reason: terminalReason, Message: e.terminal.Detail})
			break
		}

		// Deterministic termination: a cycle that discovers nothing new and runs
		// no novel action counts as no-progress; halt after the limit so the loop
		// can't spin forever on duplicate or blocked proposals.
		if stats.progress {
			noProgress = 0
			continue
		}
		noProgress++
		if noProgress >= noProgressLimit {
			fmt.Fprintf(e.out, "no progress for %d cycle(s); halting.\n", noProgress)
			if err := e.rec("no_progress_halt", map[string]any{"cycle": c, "limit": noProgressLimit}); err != nil {
				return err
			}
			terminalReason = reasonNoProgress
			e.terminal = run.Terminal{Reason: run.ReasonGoalsMet,
				Detail: fmt.Sprintf("no progress for %d cycle(s): nothing further to pursue", noProgress)}
			break
		}
	}

	// No break fired ⇒ the loop ran to its cycle ceiling: the cycle budget was the
	// stopping condition. Record it the same way as the token budget so the audit
	// trail always carries a terminal reason.
	if terminalReason == "" {
		terminalReason = reasonCycleBudget
		e.terminal = run.Terminal{Reason: run.ReasonBudget, BudgetClass: run.ClassCycles,
			Detail: fmt.Sprintf("cycle budget exhausted (%d of %d)", e.env.Usage().Cycles, cycles)}
		fmt.Fprintf(e.out, "cycle budget exhausted (%d cycle(s)); halting.\n", cycles)
		if err := e.rec("budget_exhausted", map[string]any{"kind": "cycles", "limit": cycles}); err != nil {
			return err
		}
		e.emit(Event{Kind: "budget", Reason: reasonCycleBudget, Message: fmt.Sprintf("cycle budget exhausted (%d cycle(s))", cycles)})
	}

	if err := e.rec("info", map[string]any{
		"event": "engagement_end", "id": e.eng.ID, "terminal_reason": terminalReason,
		"ending": string(e.terminal.Reason), "budget_class": string(e.terminal.BudgetClass),
		"usage": e.env.Usage(),
	}); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "\naudit head: %s\n", e.audit.Head())
	e.emit(Event{Kind: "done", Reason: terminalReason, Message: "audit head " + e.audit.Head()})
	return nil
}

// cycleStats is one cycle's decision tally, returned by runCycle so the loop can
// type its ending (item B7). The counts are not new checks: every one of them is
// a decision the guard or the approval gate already made, counted instead of
// discarded.
type cycleStats struct {
	progress bool // the no-progress termination contract, unchanged
	allowed  int  // guard allowed (includes dry-run), minus any the operator did not clear
	admitted int  // actually dispatched to EXECUTE
	denied   int  // guard refused
	held     int  // awaiting an approval decision nobody made
}

// admitted carries an action that survived the serial ADMIT phase (deduped,
// guard-allowed, approved, params injected) into the concurrent EXECUTE phase and
// then the serial COMMIT phase. The slot index preserves planner order across the
// concurrent fan-out so COMMIT applies results back in the original sequence.
type admitted struct {
	a    action.Action
	tool tool.Tool
	res  action.Result // filled by EXECUTE
	err  error         // execution error (non-cancellation), surfaced in COMMIT
	// cap collects the evidence IDs of HTTP exchanges this action's tool issued
	// (filled by EXECUTE, read in COMMIT). nil when Options.Evidence is nil.
	cap *evidence.Capture
}

// runCycle drives one plan/act cycle through three phases:
//
//	ADMIT   (serial, planner order) — dedup, guard.Evaluate, decision audit, and
//	          approval gating. All decision-side audit records and the e.seen
//	          dedup happen here, in planner order, exactly as before.
//	EXECUTE (concurrent) — admitted actions run via errgroup, each gated by the
//	          throttle semaphore (so MaxConcurrent still caps in-flight work). Only
//	          per-slot fields are touched, so no shared state races.
//	COMMIT  (serial, planner order) — results fold into state/sessions/scratch and
//	          the result-side audit, in the original planner order.
//
// It returns whether the cycle made progress, preserving the no-progress
// termination contract exactly (a cycle is progress iff any committed action ran
// a novel action successfully or discovered a new asset/finding/credential).
func (e *Engine) runCycle(ctx context.Context, actions []action.Action) (cycleStats, error) {
	var stats cycleStats
	// ── ADMIT (serial, planner order) ───────────────────────────────────────────
	admit := make([]*admitted, 0, len(actions))
	for _, a := range actions {
		ad, err := e.admit(ctx, a, &stats)
		if err != nil {
			return stats, err
		}
		if ad != nil {
			admit = append(admit, ad)
		}
	}
	stats.admitted = len(admit)

	// ── EXECUTE (concurrent, throttle-gated) ────────────────────────────────────
	// Each admitted action writes only its own slot (res/err); nothing shared is
	// mutated here, so the fan-out is race-free. The throttle's semaphore enforces
	// the RoE MaxConcurrent cap across all in-flight executions.
	if len(admit) > 0 {
		g, gctx := errgroup.WithContext(ctx)
		for _, ad := range admit {
			ad := ad
			g.Go(func() error {
				release, err := e.throttle.acquire(gctx, ad.a.Target)
				if err != nil {
					return err // context cancelled / deadline during pacing
				}
				defer release()
				// Tag the action's context so every HTTP exchange its tool
				// issues is archived and attributed to this action. No tool has
				// to know: the recording transport reads the tag off the
				// context it was already given.
				actx := gctx
				if e.opts.Evidence != nil {
					var c *evidence.Capture
					actx, c = evidence.TagContext(gctx, ad.a.Tool, ad.a.ID)
					ad.cap = c
				}
				res, err := ad.tool.Execute(actx, ad.a)
				ad.res = res
				ad.err = err
				if err != nil && gctx.Err() != nil {
					return gctx.Err() // cancellation aborts the whole cycle
				}
				return nil
			})
		}
		if err := g.Wait(); err != nil {
			return stats, err
		}
	}

	// ── COMMIT (serial, planner order) ──────────────────────────────────────────
	for _, ad := range admit {
		progressed, err := e.commit(ad)
		if err != nil {
			return stats, err
		}
		if progressed {
			stats.progress = true
		}
	}
	return stats, nil
}

// admit runs one action through dedup + the guard + approval gating, all SERIAL
// and in planner order. It returns a non-nil *admitted only for actions that must
// proceed to concurrent execution; nil means the action was skipped/denied/held/
// dry-run here (the decision audit and scratchpad were already recorded). The
// error return is reserved for audit-write failures and a cancelled approver.
func (e *Engine) admit(ctx context.Context, a action.Action, stats *cycleStats) (*admitted, error) {
	// Deduplicate first (cheapest check): an action we've already handled this run
	// never re-executes, and counts as no progress. Dedup precedes the guard, so a
	// previously-denied action also won't be retried.
	key := a.CanonicalKey()
	if e.seen[key] {
		fmt.Fprintf(e.out, "  SKIP  %-12s %-22s — duplicate of an earlier action\n", a.Tool, a.Target)
		return nil, e.rec("duplicate_action_skipped", map[string]any{
			"action": a.ID, "tool": a.Tool, "target": a.Target, "key": key,
		})
	}
	e.seen[key] = true
	e.emit(Event{Kind: "action", Tool: a.Tool, Target: a.Target, Message: a.Rationale})

	dec := e.guard.Evaluate(a)
	// a.Category / a.Risk are the model's SELF-DECLARED values, recorded for
	// audit only; the guard gates on authoritative tool metadata.
	if err := e.rec("decision", map[string]any{
		"action": a.ID, "tool": a.Tool, "declared_category": a.Category,
		"target": a.Target, "declared_risk": a.Risk.String(),
		"verdict": dec.Verdict.String(), "allowed": dec.IsAllowed(), "reason": dec.Reason,
	}); err != nil {
		return nil, err
	}
	e.emit(Event{Kind: "decision", Tool: a.Tool, Target: a.Target, Verdict: dec.Verdict.String(), Reason: dec.Reason})

	switch dec.Verdict {
	case guard.VerdictDeny:
		fmt.Fprintf(e.out, "  DENY  %-12s %-22s — %s\n", a.Tool, a.Target, dec.Reason)
		e.scratch.Record(planner.Attempt{Tool: a.Tool, Target: a.Target, Verdict: "deny", Reason: dec.Reason})
		stats.denied++
		e.env.RecordDenial()
		return nil, nil
	case guard.VerdictRequireApproval:
		// Human-approval UX lands in a later phase; until then, fail safe by not
		// executing and recording that approval was required.
		fmt.Fprintf(e.out, "  HOLD  %-12s %-22s — needs approval: %s\n", a.Tool, a.Target, dec.Reason)
		e.scratch.Record(planner.Attempt{Tool: a.Tool, Target: a.Target, Verdict: "require_approval", Reason: dec.Reason})
		stats.held++
		return nil, e.rec("approval_required", map[string]any{
			"action": a.ID, "tool": a.Tool, "target": a.Target, "reason": dec.Reason,
		})
	}
	// VerdictAllow falls through.
	stats.allowed++

	if e.opts.DryRun {
		fmt.Fprintf(e.out, "  ALLOW %-12s %-22s [dry-run] %s\n", a.Tool, a.Target, a.Rationale)
		return nil, nil
	}

	t, ok := e.tools.Get(a.Tool)
	if !ok {
		fmt.Fprintf(e.out, "  SKIP  %-12s %-22s — no such tool registered\n", a.Tool, a.Target)
		return nil, e.rec("result", map[string]any{"action": a.ID, "skipped": "unknown tool"})
	}

	// Human-in-the-loop: a high-impact action (exploit/identity tool or RiskHigh)
	// pauses for explicit operator approval when RequireApproval is on. In addition,
	// a tool may FORCE approval for a specific action via ApprovalGater (the kali
	// arsenal tool does this for any non-read-only command) — so arbitrary commands
	// always wait for an operator click regardless of the global setting. Approval
	// is serial (it may block on an operator) and mutates the audit, so it stays in
	// ADMIT, before the concurrent execute phase.
	forceApproval := false
	if g, ok := t.(tool.ApprovalGater); ok {
		forceApproval = g.NeedsApproval(a.Params)
	}
	needApproval := forceApproval || (e.opts.RequireApproval && highImpact(t))
	// Per-engagement always-allow (D5): an action shape a human already signed off
	// in the engagement file skips the PROMPT, not a single check.
	// guard.AlwaysAllowed re-runs the whole guard and returns false on any deny
	// (hard-deny included) or above the entry's declared ceiling, and the entry's
	// provenance is recorded as the approver, so the audit trail still names the
	// human behind the run.
	if needApproval {
		if entry, ok := e.guard.AlwaysAllowed(a); ok {
			if rerr := e.audit.RecordApproval(audit.Approval{
				Approver: entry.By, ActionID: a.ID,
				GuardReason: fmt.Sprintf("always-allow: %s", entry.Provenance()), Approved: true,
			}); rerr != nil {
				return nil, rerr
			}
			fmt.Fprintf(e.out, "  OK    %-12s %-22s — always-allow (%s)\n", a.Tool, a.Target, entry.Provenance())
			needApproval = false
		}
	}
	if needApproval {
		approved := false
		var aerr error
		if e.opts.Approver != nil {
			fmt.Fprintf(e.out, "  WAIT  %-12s %-22s — awaiting approval\n", a.Tool, a.Target)
			approved, aerr = e.opts.Approver(ctx, a)
			if aerr != nil {
				return nil, aerr
			}
		}
		if rerr := e.audit.RecordApproval(audit.Approval{
			Approver: "operator", ActionID: a.ID,
			GuardReason: fmt.Sprintf("high-impact %s/%s", t.Category(), t.MaxRisk()), Approved: approved,
		}); rerr != nil {
			return nil, rerr
		}
		if !approved {
			// An action a person has not cleared — whether they declined or no
			// approver was wired at all — is work awaiting a decision, not work
			// the guard refused. Counting it separately is what lets a run that
			// got nowhere say "blocked on approval" instead of "no progress".
			stats.allowed--
			stats.held++
			fmt.Fprintf(e.out, "  DENY  %-12s %-22s — operator declined\n", a.Tool, a.Target)
			e.emit(Event{Kind: "decision", Action: a.ID, Tool: a.Tool, Target: a.Target, Verdict: "denied", Reason: "operator declined"})
			return nil, nil
		}
		fmt.Fprintf(e.out, "  OK    %-12s %-22s — operator approved\n", a.Tool, a.Target)
	}

	// Params are redacted by NAME before they are recorded: an action carrying
	// a password, a private key or a recovered token must be auditable without
	// the log becoming the place the credential leaks (see audit/secrets.go).
	if err := e.rec("action", map[string]any{
		"action": a.ID, "tool": a.Tool, "target": a.Target,
		"params": audit.RedactParams(a.Params),
	}); err != nil {
		return nil, err
	}

	// Inject any established session for this target's host so the tool runs
	// authenticated (tools that support it attach a.Cookie to their requests).
	// Sessions are read here in ADMIT (serial) and written back in COMMIT (serial),
	// so the e.sessions map is never touched from a concurrent goroutine.
	if c := e.sessions[engagementHost(a.Target)]; c != "" {
		a.Cookie = c
	}

	// A managed named session (item E6) is consulted when the login tool has not
	// already established one for this host: it is probed, renewed if it died,
	// and reported dead if it cannot be renewed. A tool-established session wins
	// — it was proven by an actual login this run.
	if e.opts.Sessions != nil {
		sess, st, found, serr := e.opts.Sessions.EnsureForHost(ctx, engagementHost(a.Target))
		if found {
			if sess != nil && a.Cookie == "" && sess.Cookie != "" {
				a.Cookie = sess.Cookie
			}
			switch {
			case serr != nil:
				// LOUD, but not a denial: the action still runs. Its result is
				// annotated in COMMIT so the report cannot read "nothing found"
				// as "nothing there".
				fmt.Fprintf(e.out, "  WARN  %-12s %-22s — session %q is DEAD: %s\n", a.Tool, a.Target, st.Name, st.Reason)
				e.emit(Event{Kind: "session_dead", Tool: a.Tool, Target: a.Target, Reason: st.Reason, Message: st.Name})
				if err := e.rec("session_dead", map[string]any{
					"action": a.ID, "session": st.Name, "host": st.Host, "reason": st.Reason,
				}); err != nil {
					return nil, err
				}
			case st.State == session.StateRenewed:
				fmt.Fprintf(e.out, "  OK    %-12s %-22s — session %q re-authenticated\n", a.Tool, a.Target, st.Name)
				if err := e.rec("session_renewed", map[string]any{
					"action": a.ID, "session": st.Name, "host": st.Host, "renewals": st.Renewals,
				}); err != nil {
					return nil, err
				}
			}
		}
	}

	// For the login tool, fill credentials from a matching provisioned credential
	// when the planner didn't supply them.
	if a.Tool == "login" {
		if pc, ok := e.eng.ProvisionedFor(a.Target); ok {
			merged := map[string]string{"username": pc.Username, "password": pc.Secret}
			if pc.LoginURL != "" {
				merged["login_url"] = pc.LoginURL
			}
			if pc.Mode != "" {
				merged["mode"] = pc.Mode
			}
			for k, v := range a.Params { // planner-supplied params win
				merged[k] = v
			}
			a.Params = merged
		}
	}

	// The AD/identity adapters authenticate to the directory with provisioned
	// domain credentials (Kerberoasting needs an authenticated bind; LDAP enum
	// gets far more with one). Inject a matching provisioned credential as
	// username/password when the planner didn't supply them.
	if a.Tool == "ldapenum" || a.Tool == "kerberoast" {
		if pc, ok := e.eng.ProvisionedFor(a.Target); ok {
			merged := map[string]string{"username": pc.Username, "password": pc.Secret}
			for k, v := range a.Params { // planner-supplied params win
				merged[k] = v
			}
			a.Params = merged
		}
	}

	return &admitted{a: a, tool: t}, nil
}

// commit folds one executed action's result back into shared state, in the
// SERIAL COMMIT phase and in original planner order: state mutations, session
// capture, the scratchpad note, and the result-side audit all happen here so
// their ordering is deterministic regardless of how EXECUTE interleaved. It
// reports whether the action made progress (novel success, or a new asset/
// finding/credential) for the no-progress termination contract.
func (e *Engine) commit(ad *admitted) (bool, error) {
	a, res := ad.a, ad.res
	// Feed the result to the noise governor so the per-target rate adapts to trouble
	// (429/503, connection resets). Done here in the serial COMMIT phase so the
	// governor's per-target state is never touched from a concurrent goroutine.
	e.throttle.observe(a.Target, res.Output, resultError(res, ad.err))
	// Record that this executed action touched its target asset, so the frontier's
	// coverage view (Covered / UncoveredDirections) reflects actions, not just
	// findings. Direction is left empty — asset-level coverage; per-direction
	// classification follows once the planner tags actions with a technique.
	if _, err := e.core.ObserveCoverage(e.state, state.CoverageAnchor{AssetRef: a.Target, Kind: state.CoverageAction, Ref: a.Tool, Tool: a.Tool}); err != nil {
		return false, err
	}
	if ad.err != nil {
		fmt.Fprintf(e.out, "  ERROR %-12s %-22s — %v\n", a.Tool, a.Target, ad.err)
	}
	// Bind this action's captured exchanges to every finding it produced, so a
	// finding's proof is the literal traffic behind it rather than a prose
	// Evidence string. Done for duplicates too: the same finding reached a second
	// way deserves both proofs, and Associate dedups evidence IDs. A finding with
	// no bound exchange is flagged unproven downstream (internal/report).
	var exchangeIDs []string
	if e.opts.Evidence != nil && ad.cap != nil {
		exchangeIDs = ad.cap.IDs()
	}
	// A tool that never speaks HTTP (a port scan, a TLS handshake, a DNS lookup,
	// a shell command) has no exchange to bind, and its findings used to arrive
	// with nothing behind them. Its proof is the command and what it printed, so
	// record that as a transcript artefact and cite it. Done BEFORE AddFinding,
	// because the evidence contract reads the binding at insertion.
	if e.opts.Evidence != nil && len(exchangeIDs) == 0 && len(res.Findings) > 0 {
		ids := make([]string, 0, len(res.Findings))
		for _, f := range res.Findings {
			ids = append(ids, f.ID)
		}
		evidence.BindTranscriptProof(e.opts.Evidence, a.Tool, a.Target, a.ID, res.Output, ids)
	}
	newFinding := false
	for _, f := range res.Findings {
		if len(exchangeIDs) > 0 {
			e.opts.Evidence.Associate(f.ID, exchangeIDs...)
		}
		isNew, err := e.core.ObserveFinding(e.state, f)
		if err != nil {
			return false, err
		}
		if isNew {
			newFinding = true
			e.emit(Event{Kind: "finding", Severity: f.Severity.String(), Title: f.Title, Target: f.Target, Tool: f.Tool})
		}
	}
	newAsset := false
	for i := range res.Assets {
		isNew, err := e.core.ObserveAsset(e.state, res.Assets[i])
		if err != nil {
			return false, err
		}
		if isNew {
			newAsset = true
		}
	}
	newCred := false
	for _, c := range res.Credentials {
		// core appends the recovery REDACTED — never the plaintext secret — and
		// then folds the full credential into the in-memory state the operator's
		// report reads. See core.CredentialEvent.
		isNew, err := e.core.ObserveCredential(e.state, c)
		if err != nil {
			return false, err
		}
		if isNew {
			newCred = true
		}
	}
	// A DEMONSTRATED session (item F3). Folded into state as a typed fact,
	// because that is what the capability ledger grants a session capability
	// from — never a finding's title. Audited by HANDLE: the record says which
	// credential opened which door, and the credential itself is not in it.
	for _, p := range res.ProvenSessions {
		if !e.state.AddProvenSession(p) {
			continue
		}
		if err := e.rec("session_proven", map[string]any{
			"action": a.ID, "tool": res.Tool, "subject": p.Username, "target": p.Target,
			"surface": p.Surface, "protected": p.Protected, "cred_handle": p.CredHandle,
			"discriminator": p.Discriminator,
		}); err != nil {
			return false, err
		}
	}
	// Capture an established session so later actions against the host inherit it.
	if res.Session != nil && res.Session.Cookie != "" {
		// Key by bare host (port-stripped) so later actions on any port of the same
		// host inherit the session — matches the lookup in the inject step above.
		e.sessions[engagementHost(res.Session.Host)] = res.Session.Cookie
		if err := e.rec("session_established", map[string]any{"host": res.Session.Host, "action": a.ID}); err != nil {
			return false, err
		}
	}
	// Item E6: an action that ran under a session the manager found DEAD had an
	// unauthenticated view of the target, so its output says so. Without this a
	// clean, empty result from an expired session is indistinguishable from a
	// healthy application — the exact silent degradation E6 exists to end. This
	// annotates; it never changes the verdict or blocks anything.
	if e.opts.Sessions != nil {
		if st, dead := e.opts.Sessions.DeadFor(engagementHost(a.Target)); dead {
			res.Output = session.Annotate(res.Output, st)
			ad.res.Output = res.Output
		}
	}
	if err := e.rec("result", map[string]any{
		"action": a.ID, "success": res.Success, "output": res.Output,
		"findings": len(res.Findings), "assets": len(res.Assets),
		// How many HTTP exchanges this action archived and bound to its
		// findings — the audit trail now records the proof count, not just the
		// claim count.
		"exchanges": len(exchangeIDs),
	}); err != nil {
		return false, err
	}
	if res.Output != "" {
		fmt.Fprintf(e.out, "  DONE  %-12s %-22s — %s\n", a.Tool, a.Target, res.Output)
	}
	e.emit(Event{Kind: "result", Tool: a.Tool, Target: a.Target, Message: res.Output})
	// Remember this ran (with a short outcome) so the planner won't re-propose it.
	e.scratch.Record(planner.Attempt{Tool: a.Tool, Target: a.Target, Verdict: "allow", Outcome: outcomeSummary(res, newFinding)})
	// Progress = a novel action that ran successfully, or any new asset/finding/cred.
	return res.Success || newFinding || newAsset || newCred, nil
}

// resultError merges a tool's reported error (res.Err) with any execution error
// into one string, so the noise governor can scan both for trouble signals (a
// connection reset can surface either place).
func resultError(res action.Result, execErr error) string {
	s := res.Err
	if execErr != nil {
		if s != "" {
			s += " "
		}
		s += execErr.Error()
	}
	return s
}

// outcomeSummary is a short human note of what an action produced, for the
// planner's scratchpad ("3 finding(s)", "no new findings", "error").
func outcomeSummary(res action.Result, newFinding bool) string {
	if res.Err != "" && len(res.Findings) == 0 {
		return "error/no result"
	}
	if len(res.Findings) > 0 {
		if newFinding {
			return fmt.Sprintf("%d finding(s)", len(res.Findings))
		}
		return "findings (already known)"
	}
	return "no findings"
}
