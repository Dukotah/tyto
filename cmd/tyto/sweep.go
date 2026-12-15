package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/engine"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/orchestrator"
	"github.com/dukotah/tyto/internal/pace"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/state"
)

// sweepOptions holds the bound flags for `tyto sweep`.
type sweepOptions struct {
	engPath       string
	assets        []string
	maxConcurrent int
	cycles        int
	huntMaxHosts  int
	auditPath     string
	noArchive     bool
}

func newSweepCmd() *cobra.Command {
	o := &sweepOptions{}
	cmd := &cobra.Command{
		Use:   "sweep",
		Short: "Fan an engagement out into scoped, concurrent sub-runs (one per asset)",
		Long: "Sweep several in-scope assets at once, each by its OWN sub-run (item B3).\n\n" +
			"A sub-run is not a new authority. It is the same engine, the same Scope\n" +
			"Guard and the same append-only audit log, pointed at a NARROWER engagement\n" +
			"the orchestrator derives from this one: its in-scope list is the single\n" +
			"asset you named, admitted ONLY IF this engagement's scope already contains\n" +
			"it, and its out-of-scope exclusions are inherited. A sub-run can therefore\n" +
			"never reach a target this engagement could not.\n\n" +
			"Every sub-run paces against ONE shared rate authority, so N of them at once\n" +
			"draw from one ceiling rather than N. Each sub-run uses the deterministic,\n" +
			"no-model hunt sweep — a single binary, no model per sub-run — and reports\n" +
			"its findings up. Parentage is in the audit log: a spawn and a completion\n" +
			"per sub-run, each naming the derived sub-engagement id.\n\n" +
			"Assets are given explicitly with --asset (repeatable). Decomposing a run's\n" +
			"own discovered assets into sub-tasks automatically is a later step; naming\n" +
			"them keeps the fan-out something you can read before you run it.",
		Args: cobra.NoArgs,
		RunE: o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.engPath, "engagement", "", "engagement file (required)")
	f.StringArrayVar(&o.assets, "asset", nil, "an in-scope asset to sweep in its own sub-run (repeatable, required)")
	f.IntVar(&o.maxConcurrent, "max-concurrent", 0, "cap how many sub-runs execute at once (0 = all; the shared rate authority still bounds request rate)")
	f.IntVar(&o.cycles, "cycles", 0, "per sub-run plan/act cap (0 = engine default)")
	f.IntVar(&o.huntMaxHosts, "hunt-max-hosts", 0, "bound each sub-run's hunt host fan-out (0 = hunt default)")
	f.StringVar(&o.auditPath, "audit", "", "parent audit log path for the fan-out's parentage records (default: <engagement-id>.sweep.audit.jsonl)")
	f.BoolVar(&o.noArchive, "no-archive", false, "do not archive HTTP exchanges (findings then enter the report as advisory)")
	return cmd
}

func (o *sweepOptions) run(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	if o.engPath == "" {
		return fmt.Errorf("--engagement is required")
	}
	if len(o.assets) == 0 {
		return fmt.Errorf("--asset is required (name at least one in-scope asset to sweep)")
	}

	eng, err := engagement.Load(o.engPath)
	if err != nil {
		return err
	}
	grants, err := eng.VerifiedGrants()
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}

	// The parent audit log carries the fan-out's parentage. Each sub-run gets its
	// OWN durable log beside it, so a sub-run's full trail is independently
	// verifiable rather than interleaved with its siblings' in one chain.
	ap := o.auditPath
	if ap == "" {
		ap = eng.ID + ".sweep.audit.jsonl"
	}
	parentLog, closeParent, err := audit.Open(ap)
	if err != nil {
		return fmt.Errorf("open parent audit log: %w", err)
	}
	defer func() { _ = closeParent() }()
	if err := parentLog.Record("sweep_head", map[string]any{
		"engagement": eng.ID, "assets": o.assets,
		"authorized_by": eng.Authorization.AuthorizedBy,
		"agreement_ref": eng.Authorization.AgreementRef,
	}); err != nil {
		return fmt.Errorf("write sweep head: %w", err)
	}

	// One shared HTTP archive for the whole fan-out: the recording transport
	// attributes each exchange to the action that issued it, so concurrent
	// sub-runs record into one store without stepping on each other (MemStore is
	// mutex-guarded). Installed once here, never per sub-run — only one transport
	// can be the process default.
	var archive *evidence.MemStore
	if !o.noArchive {
		archive = evidence.NewMemStore()
		restore, already := evidence.Install(archive)
		if already {
			fmt.Fprintln(out, "warning: an HTTP archive is already installed; this sweep will not record")
			archive = nil
		} else {
			defer restore()
		}
	}

	auditDir := filepath.Dir(ap)
	var (
		mu       sync.Mutex
		closers  []func() error
		subAudit []string
	)
	newSubLog := func(subID string) *audit.Log {
		// A sub-engagement id is "<parent>#<task>"; '#' is awkward in a filename, so
		// the per-sub log is <parent>-<task>.audit.jsonl beside the parent log.
		name := strings.ReplaceAll(subID, "#", "-") + ".audit.jsonl"
		path := filepath.Join(auditDir, name)
		l, closer, lerr := audit.Open(path)
		if lerr != nil {
			// Fall back to an in-memory log rather than failing the sweep; the
			// parent log still records this sub-run's parentage.
			fmt.Fprintf(out, "warning: could not open sub-run audit %s: %v (its trail is in-memory)\n", path, lerr)
			return audit.NewLog(io.Discard)
		}
		mu.Lock()
		closers = append(closers, closer)
		subAudit = append(subAudit, path)
		mu.Unlock()
		return l
	}
	defer func() {
		for _, c := range closers {
			_ = c()
		}
	}()

	factory := func(sub *engagement.Engagement, log *audit.Log, rate *pace.Authority) (orchestrator.SubAgent, error) {
		// A fresh registry per sub-run: adapters are shared-nothing this way, so
		// concurrent sub-runs cannot race on a tool that happens to hold state.
		reg := defaultRegistry()
		st := state.New()
		g := guard.New(sub, toolSnapshot(reg), grants)
		eg := engine.New(sub, g, planner.New(llm.NewDemoMock()), reg, st, log, io.Discard,
			engine.Options{
				HuntMode:     true,
				HuntMaxHosts: o.huntMaxHosts,
				MaxCycles:    o.cycles,
				// THE SHARED CEILING. Every sub-run is handed the same authority the
				// orchestrator resolved by the parent id, so the fan-out paces as one
				// engagement, not N.
				Pace:     rate,
				Evidence: archiveStore(archive),
			})
		return &engineAgent{eng: eg, st: st}, nil
	}

	orch := orchestrator.New(eng, factory, parentLog)
	orch.NewSubLog = newSubLog
	orch.MaxConcurrent = o.maxConcurrent

	tasks := make([]orchestrator.SubTask, 0, len(o.assets))
	for i, a := range o.assets {
		tasks = append(tasks, orchestrator.SubTask{ID: taskID(i, a), Asset: a})
	}

	fmt.Fprintf(out, "tyto sweep — engagement %s (%s)\n", eng.ID, eng.Client)
	fmt.Fprintf(out, "%d asset(s), hunt sub-runs, shared rate authority, parent audit=%s\n\n",
		len(tasks), ap)

	results, err := orch.Run(cmd.Context(), tasks)
	if err != nil {
		return fmt.Errorf("sweep: %w", err)
	}

	spawned, refused := 0, 0
	for _, r := range results {
		if r.Spawned {
			spawned++
			status := string(r.Terminal.Reason)
			if r.Err != nil {
				status = "error: " + r.Err.Error()
			}
			fmt.Fprintf(out, "  [spawned] %-24s %-18s %2d finding(s)  ended=%s\n",
				r.Task.Asset, r.SubEngagementID, len(r.Findings), status)
		} else {
			refused++
			fmt.Fprintf(out, "  [refused] %-24s %s\n", r.Task.Asset, r.Refused)
		}
	}

	merged := orchestrator.MergedFindings(results)
	if err := parentLog.Record("sweep_completed", map[string]any{
		"engagement": eng.ID, "spawned": spawned, "refused": refused,
		"merged_findings": len(merged),
	}); err != nil {
		return fmt.Errorf("write sweep completion: %w", err)
	}

	fmt.Fprintf(out, "\n%d sub-run(s) spawned, %d refused; %d finding(s) merged up (deduped).\n",
		spawned, refused, len(merged))
	if len(subAudit) > 0 {
		fmt.Fprintf(out, "per-sub-run audit trails: %s\n", strings.Join(subAudit, ", "))
	}
	return nil
}

// engineAgent adapts an *engine.Engine to the orchestrator.SubAgent interface:
// the engine runs, and the state the sub-run wrote is where its findings and
// ending are read from (the engine deliberately does not own the state).
type engineAgent struct {
	eng *engine.Engine
	st  *state.State
}

func (a *engineAgent) Run(ctx context.Context) error { return a.eng.Run(ctx) }
func (a *engineAgent) Findings() []state.Finding     { return a.st.Findings() }
func (a *engineAgent) Terminal() run.Terminal        { return a.eng.Terminal() }

// taskID gives each asset a short, stable, unique sub-task id. The index keeps
// it unique even if two assets share a sanitized form.
func taskID(i int, asset string) string {
	s := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		default:
			return '-'
		}
	}, asset)
	s = strings.Trim(s, "-")
	if s == "" {
		s = "asset"
	}
	return fmt.Sprintf("%d-%s", i+1, s)
}
