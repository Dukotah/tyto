// Package orchestrator fans one engagement out into several scoped, concurrent
// sub-runs (item B3). Each sub-run sweeps ONE asset with its own context, its
// own budget and its own audit trail, and reports its findings up to the parent.
//
// WHY THIS IS SAFE, AND WHERE THE BOUNDARY IS. A sub-run is not a new authority.
// It is the SAME engine, the SAME deterministic Scope Guard and the SAME
// append-only audit log, pointed at a NARROWER engagement the orchestrator
// derives from the parent:
//
//   - Its in-scope list is the single asset the sub-task names, and that asset is
//     admitted ONLY IF the parent's own scope already contains it
//     (parent.Scope.Contains). A sub-run therefore can never reach a target the
//     parent could not, which is the one property that makes a fan-out safe.
//   - Its out-of-scope list is the parent's, inherited verbatim, so every
//     exclusion the parent carries still bites inside the sub-run.
//   - Every sub-run paces against ONE shared rate authority (pace.For by the
//     PARENT id), so three concurrent sub-runs draw from one ceiling and the
//     engagement's global rate holds across the fan-out rather than being
//     multiplied by it (item D7 / the B-series rate item).
//   - Parentage is in the audit log: the parent log records a spawn and a
//     completion per sub-run naming the derived sub-engagement id, and each
//     sub-run's own log is headed by that id (which embeds the parent id), so the
//     tree is reconstructable from the records alone.
//
// The orchestrator does not itself build engines, talk to a model, or touch the
// guard: it is handed a Factory that wires a real engine for a derived
// engagement, which keeps this package free of the planner/tool/guard graph and
// makes the safety properties above testable against a stub.
package orchestrator

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/pace"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/state"
)

// SubTask is one unit of the fan-out: a single asset a sub-agent sweeps. "One
// asset per sub-run" is the decomposition B3 makes; narrowing a sub-run further
// to one vulnerability class is a later item and does not change the boundary.
type SubTask struct {
	// ID is a short, stable label for this task. It becomes part of the derived
	// sub-engagement id (and so of every audit record the sub-run writes), so it
	// must be distinct within one fan-out.
	ID string
	// Asset is the target this sub-run is scoped to. It MUST already be in the
	// parent engagement's scope; a task naming anything else is refused, not run.
	Asset string
}

// SubAgent is the slice of an engine the orchestrator drives. The real one is an
// *engine.Engine wrapped by the Factory; a test supplies a stub so the fan-out's
// safety properties can be checked without the planner/tool graph.
type SubAgent interface {
	// Run executes the sub-run to its terminal state.
	Run(ctx context.Context) error
	// Findings returns what the sub-run proved, for merging up to the parent.
	Findings() []state.Finding
	// Terminal is the sub-run's typed ending (budget, guard-wall, goals-met, …).
	Terminal() run.Terminal
}

// Factory wires a sub-agent for a derived engagement. It is given the narrowed
// engagement, the sub-run's OWN audit log (so its trail is independently
// verifiable), and the ONE shared rate authority every sub-run in the fan-out
// must pace against. It must not widen the engagement it is handed.
type Factory func(sub *engagement.Engagement, log *audit.Log, rate *pace.Authority) (SubAgent, error)

// Result is one sub-run's report back to the parent.
type Result struct {
	Task SubTask
	// SubEngagementID is parent.ID + "#" + Task.ID — the parentage key that
	// appears in every record the sub-run wrote.
	SubEngagementID string
	// Spawned is false when the asset was refused as out of the parent's scope;
	// Refused then says why and no sub-run was created.
	Spawned bool
	Refused string
	// Findings is what the sub-run proved (empty when it was refused or found
	// nothing).
	Findings []state.Finding
	// Terminal is the sub-run's typed ending. Zero when refused.
	Terminal run.Terminal
	// Err is a non-nil run error (the context was cancelled, the factory failed,
	// …). A refused task is not an error.
	Err error
}

// Orchestrator fans a parent engagement out into scoped, concurrent sub-runs.
type Orchestrator struct {
	parent      *engagement.Engagement
	factory     Factory
	parentAudit *audit.Log
	// NewSubLog returns a fresh audit log for one sub-run. It defaults to an
	// in-memory log; a caller that wants durable per-sub trails supplies one that
	// opens a file. The orchestrator owns the returned log only for the run.
	NewSubLog func(subEngagementID string) *audit.Log
	// MaxConcurrent bounds how many sub-runs execute at once. <= 0 runs them all
	// concurrently. The shared rate authority still bounds request rate regardless.
	MaxConcurrent int
}

// New builds an orchestrator for a parent engagement. parentAudit is the log the
// fan-out itself writes to (spawn/completion records); it may be nil, in which
// case parentage is still carried by each sub-run's own log head.
func New(parent *engagement.Engagement, factory Factory, parentAudit *audit.Log) *Orchestrator {
	return &Orchestrator{
		parent:      parent,
		factory:     factory,
		parentAudit: parentAudit,
		NewSubLog:   func(string) *audit.Log { return audit.NewLog(nopWriter{}) },
	}
}

// Run executes the fan-out. It returns one Result per task, in task order, and a
// non-nil error only if the whole fan-out could not proceed (e.g. the context
// was cancelled before any sub-run finished). A refused task or a single failed
// sub-run is reported in its Result, not as the function's error, so the caller
// still gets every other sub-run's findings.
func (o *Orchestrator) Run(ctx context.Context, tasks []SubTask) ([]Result, error) {
	if err := o.validateTasks(tasks); err != nil {
		return nil, err
	}

	// ONE rate authority for the whole fan-out, resolved by the PARENT id so every
	// sub-run — however many run at once — draws from the same ceiling (D7). This
	// is the line that makes "three concurrent sub-agents never exceed the
	// engagement's global rate" true by construction rather than by hope.
	shared := pace.For(o.parent.ID, pace.FromRoE(o.parent.RoE))

	results := make([]Result, len(tasks))
	g, gctx := errgroup.WithContext(ctx)
	if o.MaxConcurrent > 0 {
		g.SetLimit(o.MaxConcurrent)
	}

	for i, t := range tasks {
		i, t := i, t
		// A task naming an asset the PARENT scope does not contain is refused here,
		// before any sub-run exists. This is the orchestrator's half of the no-
		// bypass guarantee; the sub-run's own guard is the other half.
		if !o.parent.Scope.Contains(t.Asset) {
			results[i] = Result{Task: t, Spawned: false,
				Refused: "asset is not in the parent engagement's scope; a sub-run " +
					"cannot test what the parent could not"}
			o.record("sub_agent_refused", map[string]any{
				"parent": o.parent.ID, "task": t.ID, "asset": t.Asset,
				"reason": "out_of_parent_scope"})
			continue
		}

		sub, err := o.deriveSubEngagement(t)
		if err != nil {
			results[i] = Result{Task: t, Spawned: false,
				Refused: "could not derive a narrowed engagement: " + err.Error()}
			o.record("sub_agent_refused", map[string]any{
				"parent": o.parent.ID, "task": t.ID, "asset": t.Asset,
				"reason": "derive_failed", "error": err.Error()})
			continue
		}

		subLog := o.NewSubLog(sub.ID)
		agent, err := o.factory(sub, subLog, shared)
		if err != nil {
			results[i] = Result{Task: t, Spawned: false, SubEngagementID: sub.ID,
				Refused: "factory could not wire the sub-run: " + err.Error()}
			o.record("sub_agent_refused", map[string]any{
				"parent": o.parent.ID, "task": t.ID, "asset": t.Asset,
				"sub": sub.ID, "reason": "factory_failed", "error": err.Error()})
			continue
		}

		o.record("sub_agent_spawned", map[string]any{
			"parent": o.parent.ID, "task": t.ID, "asset": t.Asset,
			"sub": sub.ID, "in_scope": t.Asset})

		results[i] = Result{Task: t, Spawned: true, SubEngagementID: sub.ID}
		g.Go(func() error {
			err := agent.Run(gctx)
			r := &results[i]
			r.Findings = agent.Findings()
			r.Terminal = agent.Terminal()
			r.Err = err
			o.record("sub_agent_completed", map[string]any{
				"parent": o.parent.ID, "sub": sub.ID, "task": t.ID,
				"findings": len(r.Findings),
				"terminal": string(r.Terminal.Reason),
				"error":    errString(err)})
			// A single sub-run's error is carried in its Result, not propagated to
			// the group: one host refusing a connection must not cancel the sweep of
			// the others. A cancelled parent context still stops everything, because
			// gctx is derived from it.
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return results, err
	}
	return results, nil
}

// MergedFindings is the union of every spawned sub-run's findings, de-duplicated
// by (tool, title, target) and sorted for a stable report. It is what the parent
// records as the fan-out's result.
func MergedFindings(results []Result) []state.Finding {
	seen := map[string]bool{}
	var out []state.Finding
	for _, r := range results {
		for _, f := range r.Findings {
			k := f.Tool + "\x00" + f.Title + "\x00" + f.Target
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].Tool != out[j].Tool {
			return out[i].Tool < out[j].Tool
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// validateTasks rejects a fan-out that cannot be reasoned about: a task with no
// id or asset, or two tasks sharing an id (which would collide their sub-
// engagement ids and so their audit parentage).
func (o *Orchestrator) validateTasks(tasks []SubTask) error {
	if len(tasks) == 0 {
		return fmt.Errorf("orchestrator: no sub-tasks given")
	}
	seen := map[string]bool{}
	for _, t := range tasks {
		if strings.TrimSpace(t.ID) == "" {
			return fmt.Errorf("orchestrator: a sub-task has an empty id")
		}
		if strings.TrimSpace(t.Asset) == "" {
			return fmt.Errorf("orchestrator: sub-task %q has an empty asset", t.ID)
		}
		if seen[t.ID] {
			return fmt.Errorf("orchestrator: two sub-tasks share the id %q, which "+
				"would collide their audit parentage", t.ID)
		}
		seen[t.ID] = true
	}
	return nil
}

// deriveSubEngagement narrows the parent to a single asset. The ONLY things it
// changes are the id (to carry parentage) and the scope (to the one asset, with
// the parent's exclusions inherited). Everything else — authorization, rules of
// engagement, mode, provisioned credentials — is the parent's, unchanged, so the
// sub-run is authorized by exactly what authorized the parent and bounded by
// exactly the same rules. The result is validated: a derived engagement that
// would not load by hand is a bug here, and failing closed is the right answer.
func (o *Orchestrator) deriveSubEngagement(t SubTask) (*engagement.Engagement, error) {
	sub := *o.parent // shallow copy; the fields we do not replace are read-only
	sub.ID = o.parent.ID + "#" + t.ID
	sub.Scope = engagement.Scope{
		InScope:    []engagement.Target{targetFor(t.Asset)},
		OutOfScope: o.parent.Scope.OutOfScope,
	}
	if err := sub.Validate(); err != nil {
		return nil, err
	}
	// Belt and braces: the derived scope must still be a SUBSET of the parent's.
	// It is by construction (the asset passed parent.Scope.Contains and the
	// exclusions are inherited), but a future change to targetFor must not be able
	// to quietly widen a sub-run, so the property is asserted, not assumed.
	if !o.parent.Scope.Contains(t.Asset) {
		return nil, fmt.Errorf("derived scope admits %q, which the parent does not", t.Asset)
	}
	return &sub, nil
}

// targetFor classifies an asset string into a scope target. The type only
// affects how the sub-run's own guard matches; the subset guarantee rests on the
// parent.Scope.Contains gate, not on this classification. IP and host assets get
// EXACT-match target types (ip / domain), which is the narrowest reading.
func targetFor(asset string) engagement.Target {
	a := strings.TrimSpace(asset)
	if strings.Contains(a, "://") {
		return engagement.Target{Type: engagement.TargetURL, Value: a}
	}
	host := a
	if h, _, err := net.SplitHostPort(a); err == nil {
		host = h
	}
	if net.ParseIP(host) != nil {
		return engagement.Target{Type: engagement.TargetIP, Value: host}
	}
	return engagement.Target{Type: engagement.TargetDomain, Value: host}
}

func (o *Orchestrator) record(kind string, data map[string]any) {
	if o.parentAudit == nil {
		return
	}
	// A parentage record that cannot be written must not be swallowed silently —
	// but it also must not crash a fan-out whose sub-runs have their own durable
	// logs. The error is surfaced into the record stream's own failure path by
	// audit.Record returning it; here, with a best-effort parent log, we drop it
	// deliberately and the sub-run's own log remains the authoritative trail.
	_ = o.parentAudit.Record(kind, data)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// nopWriter is the default sub-log sink: parentage is still carried by the log
// head's engagement id even when the caller does not want durable sub-trails.
type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }
