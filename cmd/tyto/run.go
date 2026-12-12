package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/engine"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/pace"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/report"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/session"
	"github.com/dukotah/tyto/internal/sqlstore"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/store"
	"github.com/dukotah/tyto/internal/sysinfo"
	"github.com/dukotah/tyto/internal/tool/adapter"
	"github.com/dukotah/tyto/internal/tool/builtin/authmatrix"
	"github.com/dukotah/tyto/internal/validate"
	"github.com/dukotah/tyto/pkg/version"
)

// runOptions holds the bound flags for the run command.
type runOptions struct {
	engPath     string
	dryRun      bool
	plannerKind string
	model       string
	ollamaURL   string
	llmBaseURL  string
	cycles      int
	maxTokens   int
	// The rest of the one accounted budget envelope (B7). Zero = unbounded for
	// that class, so adding them changes nothing for an existing invocation.
	maxActions    int
	maxModelCalls int
	maxWallClock  time.Duration
	// runSession is where the durable Run session (B1) is written. It is always
	// written, on every exit path, so an interrupted run is resumable and can
	// still be reported on.
	runSession   string
	auditPath    string
	noReport     bool
	reportFormat string
	reportOut    string
	// observedOnly filters the md/json report to facts a tool directly
	// observed (item C6). Off by default: an inferred finding is still a
	// finding and belongs in the deliverable, labelled.
	observedOnly bool
	// qualityGate scores every finding and holds the sub-threshold ones out of
	// the md/json report, into a withheld section. ON by default since the
	// evidence contract landed: the reason it had to stay off was that adapters
	// manufactured evidence-less claims, so the gate punished the report for a
	// defect upstream of it. With "nothing to test" reported as a status instead
	// of a finding, and with non-HTTP tools recording their transcript as proof,
	// a sub-threshold finding is now a real proof gap and withholding it from
	// the client's section is the correct default. `--quality-gate=false`
	// restores the old behaviour.
	qualityGate      bool
	qualityThreshold int
	resume           bool
	statePath        string
	db               string
	// hunt runs the deterministic NO-LLM breadth-first payable-class sweep
	// (engine HuntMode) instead of the model planner — the overnight bounty engine.
	hunt         bool
	huntMaxHosts int
	// Bounty-mode budget (REDESIGN §7). These are only read when the engagement
	// carries `mode: bounty`; the program profile supplies the per-host RPS and
	// concurrency ceilings, these cap the run's total size.
	maxRequests    int64
	deadman        time.Duration
	checkpointPath string
	digestOut      string
	// exec selects where shell-out tools run: ""=host (auto-detects Kali WSL on
	// Windows), "wsl:<distro>"=a WSL distro. Mirrors `tyto serve --exec`.
	exec string
	// harOut writes the run's HTTP archive to this path as HAR 1.2. Empty = the
	// archive still records (and still backs the report's inline proof), it is
	// just not exported as a file.
	harOut string
	// noArchive turns HTTP archiving off entirely.
	noArchive bool
	// sessionsPath loads named authenticated sessions (item E6): each is probed
	// for liveness, renewed when it has expired, and any action that ran under a
	// session that could not be renewed has its result annotated as
	// unauthenticated. It gates nothing.
	sessionsPath string
}

func newRunCmd() *cobra.Command {
	o := &runOptions{}
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run an engagement (plan -> guard -> execute loop)",
		Args:  cobra.NoArgs,
		RunE:  o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.engPath, "engagement", "", "path to engagement YAML (required)")
	f.BoolVar(&o.dryRun, "dry-run", false, "plan and guard only; never execute tools")
	f.StringVar(&o.plannerKind, "planner", "", "planner backend: ollama|openai|scripted|mock (default: ollama, or mock with --dry-run)")
	f.StringVar(&o.model, "model", "", "model name (ollama: auto-detected from RAM; openai: required, e.g. gpt-4o-mini)")
	f.StringVar(&o.ollamaURL, "ollama-url", "http://localhost:11434", "ollama base URL")
	f.StringVar(&o.llmBaseURL, "llm-base-url", "", "OpenAI-compatible API base URL for --planner openai (default https://api.openai.com/v1; e.g. http://localhost:1234/v1 for LM Studio/vLLM). API key read from TYTO_LLM_API_KEY or OPENAI_API_KEY.")
	f.IntVar(&o.cycles, "cycles", 3, "max plan/act cycles (loop halts early on no progress)")
	f.IntVar(&o.maxTokens, "max-tokens", 0, "approximate planner token budget for the whole run (prompt+response, estimated); 0 = unlimited. Run stops cleanly when reached.")
	f.IntVar(&o.maxActions, "max-actions", 0, "cap on actions admitted for execution across the run; 0 = unlimited. Run ends with a typed budget reason and a partial report.")
	f.IntVar(&o.maxModelCalls, "max-model-calls", 0, "cap on planner turns that reach a model; 0 = unlimited")
	f.DurationVar(&o.maxWallClock, "max-time", 0, "wall-clock budget for the whole run (e.g. 45m); 0 = unlimited. Also bounds in-flight tool execution, so the ceiling cannot be outlived.")
	f.StringVar(&o.runSession, "run-session", "", "path for the durable run session (default: <engagement-id>.run.json)")
	f.StringVar(&o.auditPath, "audit", "", "audit log path (default: <engagement-id>.audit.jsonl)")
	f.BoolVar(&o.noReport, "no-report", false, "skip printing the report at the end")
	f.StringVar(&o.reportFormat, "report-format", "md", "report format: md|submission|json|sarif|html")
	f.StringVar(&o.reportOut, "report-out", "", "write the report to this file (default: stdout)")
	f.BoolVar(&o.qualityGate, "quality-gate", true, "score every finding (evidence, repro, impact, CVSS) and hold sub-threshold findings out of the client section of the report, listing them in a withheld section; --quality-gate=false reports everything together")
	f.IntVar(&o.qualityThreshold, "quality-threshold", report.DefaultThreshold, "quality score (0-100) a finding must reach to appear in a --quality-gate report")
	f.BoolVar(&o.observedOnly, "observed-only", false, "report only findings a tool directly OBSERVED; inferred/unattributed findings move to the withheld section (item C6)")
	f.BoolVar(&o.resume, "resume", false, "resume from a saved state snapshot (skips completed actions)")
	f.StringVar(&o.statePath, "state", "", "state snapshot path (default: <engagement-id>.state.json)")
	f.StringVar(&o.db, "db", "", "persist/resume via a SQLite engagement DB at this path (instead of the JSON snapshot)")
	f.StringVar(&o.exec, "exec", "", `where shell-out tools run: ""=host (auto-detects Kali WSL on Windows), "wsl:<distro>"`)
	f.StringVar(&o.harOut, "har-out", "", "write the run's full HTTP exchange archive to this path as HAR 1.2 (importable into Burp/DevTools)")
	f.StringVar(&o.sessionsPath, "sessions", "", "named authenticated sessions with liveness detection and re-auth (see docs/PROXY.md); a dead session annotates results instead of blocking them")
	f.BoolVar(&o.noArchive, "no-archive", false, "do not archive HTTP exchanges (disables inline request/response proof in the report)")
	o.addBountyBudgetFlags(f)
	return cmd
}

func (o *runOptions) run(cmd *cobra.Command, _ []string) error {
	if o.engPath == "" {
		return fmt.Errorf("--engagement is required")
	}
	out := cmd.OutOrStdout()

	eng, err := engagement.Load(o.engPath)
	if err != nil {
		return err
	}

	// Route shell-out tools (subfinder/nmap/nuclei/…) to an execution backend so
	// the sweep can actually enumerate. Explicit --exec/$TYTO_EXEC wins; otherwise
	// auto-detect a Kali WSL distro on Windows — same behavior as `tyto serve`, so
	// `tyto hunt`/`run` aren't silently host-only (where subfinder doesn't exist).
	spec := strings.TrimSpace(o.exec)
	if spec == "" {
		spec = strings.TrimSpace(os.Getenv("TYTO_EXEC"))
	}
	if spec == "" && runtime.GOOS == "windows" {
		if d := detectKaliWSL(); d != "" {
			spec = "wsl:" + d
		}
	}
	if err := adapter.Configure(spec); err != nil {
		return fmt.Errorf("exec backend: %w", err)
	}
	if spec != "" {
		fmt.Fprintf(out, "tool execution backend: %s\n", spec)
	}

	// Hunt mode is deterministic and never calls the model, so default the report
	// to the bounty gate and avoid requiring a live Ollama planner.
	if o.hunt && o.reportFormat == "md" {
		o.reportFormat = "bounty"
	}
	kind := o.plannerKind
	if kind == "" {
		if o.dryRun || o.hunt {
			kind = "mock"
		} else {
			kind = "ollama"
		}
	}
	var client llm.Client
	switch kind {
	case "mock":
		client = llm.NewDemoMock()
	case "scripted":
		var targets []string
		for _, tgt := range eng.Scope.InScope {
			targets = append(targets, tgt.Value)
		}
		client = llm.NewScriptedMock(targets)
	case "ollama":
		m := o.model
		if m == "" {
			ram, derr := sysinfo.TotalRAMBytes()
			choice := llm.DefaultModel(ram, derr == nil)
			m = choice.Model
			fmt.Fprintf(out, "model: %s\n", choice)
		}
		client = llm.NewOllama(o.ollamaURL, m)
	case "openai":
		if o.model == "" {
			return fmt.Errorf("--planner openai requires --model (e.g. gpt-4o-mini, or the model name your server exposes)")
		}
		apiKey := os.Getenv("TYTO_LLM_API_KEY")
		if apiKey == "" {
			apiKey = os.Getenv("OPENAI_API_KEY")
		}
		client = llm.NewOpenAI(o.llmBaseURL, o.model, apiKey)
		fmt.Fprintf(out, "model: %s (OpenAI-compatible)\n", o.model)
	default:
		return fmt.Errorf("unknown planner backend %q (want ollama|openai|scripted|mock)", kind)
	}

	ap := o.auditPath
	if ap == "" {
		ap = eng.ID + ".audit.jsonl"
	}
	alog, closeAudit, err := audit.Open(ap)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = closeAudit() }()

	// Verify any client authorization grants up front and fail closed on a bad one
	// (a forged/tampered grant must abort, not silently fall back to no-auth).
	grants, err := eng.VerifiedGrants()
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}

	// Named sessions (item E6). Loaded and probed BEFORE the loop starts, so a
	// credential that is already dead is reported at minute zero instead of
	// being inferred from an empty report an hour later.
	var sessions *session.Manager
	if o.sessionsPath != "" {
		sessions, err = session.Load(o.sessionsPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "sessions (%d loaded from %s):\n", sessions.Len(), o.sessionsPath)
		for _, st := range sessions.CheckAll(cmd.Context()) {
			fmt.Fprintf(out, "  %s\n", st)
		}
	}

	st := state.New()
	reg := defaultRegistry()

	// Item F3 needs the run's own credentials: the credential-reuse engine
	// resolves a credential HANDLE out of the quarantined store rather than
	// taking a secret as a parameter, so it has to be given the state the run
	// is filling. Without this it runs and reports that it had nothing to try.
	wireCredReuse(reg, st)

	// Item G3 needs identities, not just a cookie: give the authorization-matrix
	// tool the named-session manager so a replay can run as a SECOND identity.
	// Without this it still runs and reports the coverage gap honestly instead
	// of returning a clean-looking empty result.
	if sessions != nil {
		if t, ok := reg.Get("authmatrix"); ok {
			if am, ok := t.(*authmatrix.Tool); ok {
				am.SetSessions(sessions)
			}
		}
	}

	// HTTP archive: record every exchange the run's tools issue, so each finding
	// can cite the literal request/response that proves it and the whole run can
	// be exported as HAR. Install() makes the recording transport the process
	// default and records ONLY requests tagged with an action (see
	// internal/evidence/install.go) — planner/model traffic is never archived.
	// This sits strictly downstream of the Scope Guard: nothing here decides
	// whether an action may run.
	var archive *evidence.MemStore
	if !o.noArchive {
		archive = evidence.NewMemStore()
		restore, already := evidence.Install(archive)
		if already {
			fmt.Fprintln(out, "warning: an HTTP archive is already installed; this run will not record")
			archive = nil
		} else {
			defer restore()
		}
	}
	// The evidence contract (internal/state/proofcontract.go): with an archive
	// recording, a finding that claims direct observation must have the exchange
	// or artefact that proves it bound to it, or it enters the state as advisory
	// — whatever the adapter asserted. With --no-archive there is nothing to ask,
	// so the contract stays inert rather than downgrading every finding in a run
	// the operator deliberately asked not to record.
	if archive != nil {
		st.SetProofOracle(func(f state.Finding) bool { return evidence.HasProof(archive, f.ID) })
	}

	// Bounty mode (REDESIGN §7): in a bug-bounty engagement the program's
	// published policy IS the authorization record, so its rules are installed as
	// ENFORCEMENT before the first request can leave — identifying headers at the
	// transport (so the traffic is attributable), a budget governor with a deadman
	// (so an unattended run cannot outlive its cap), and an arsenal filtered to
	// the proof-only ceiling (so it cannot go past a minimum demonstration).
	// Installed after the evidence recorder on purpose: the marker is the outer
	// layer, so the archive records the request exactly as the target saw it.
	// ctf mode announces itself. An operator should never be unsure which rules
	// their run is under, and the one mode that pre-clears approvals is the one
	// where that matters most.
	if n := eng.CTFNotice(); n != "" {
		fmt.Fprintf(out, "\n%s\n\n", n)
	}
	var bm *bountyMode
	if eng.BountyMode() {
		mode, closeBounty, err := startBountyMode(eng,
			bountyCaps(*eng.Program, o.maxWallClock, o.maxRequests, o.deadman),
			o.checkpointPath, out)
		if err != nil {
			return err
		}
		defer closeBounty()
		bm = mode
		filtered, denied, err := bountyRegistry(reg, mode.Gate)
		if err != nil {
			return err
		}
		reg = filtered
		reportBountyArsenal(out, len(reg.Names()), denied)
	}

	// Resume: replay a prior snapshot so the run continues where it left off.
	statePath := o.statePath
	if statePath == "" {
		statePath = eng.ID + ".state.json"
	}
	var priorActions []string
	if o.resume {
		if o.db != "" {
			dbs, err := sqlstore.Open(o.db)
			if err != nil {
				return fmt.Errorf("resume: open db: %w", err)
			}
			priorActions, err = dbs.Into(eng.ID, st)
			_ = dbs.Close()
			if err != nil {
				return fmt.Errorf("resume: load db: %w", err)
			}
			fmt.Fprintf(out, "resumed from %s: %d asset(s), %d finding(s), %d completed action(s)\n",
				o.db, len(st.Assets()), len(st.Findings()), len(priorActions))
		} else {
			snap, err := store.Load(statePath)
			if err != nil {
				return fmt.Errorf("resume: %w", err)
			}
			snap.Into(st)
			priorActions = snap.CompletedActions
			fmt.Fprintf(out, "resumed from %s: %d asset(s), %d finding(s), %d completed action(s)\n",
				statePath, len(snap.Assets), len(snap.Findings), len(priorActions))
		}
	}

	// The bounty checkpoint is a resume source too: hunt skips any action whose
	// canonical key is already done, so feeding the checkpoint's keys back is the
	// whole of resume for an unattended leg.
	if bm != nil && len(bm.Prior.DoneKeys) > 0 {
		priorActions = append(priorActions, bm.Prior.DoneKeys...)
	}

	// ── the run session (B1) + its accounted budget envelope (B7) ──────────────
	// One envelope holds every ceiling the operator asked for; one ledger
	// accounts what the run actually spent; one typed reason records how it
	// ended. The session carries all three plus the state snapshot, so an
	// interrupted run is both resumable and reportable.
	sessPath := o.runSession
	if sessPath == "" {
		// Default beside the state snapshot, not in the working directory: a
		// caller that already said where this engagement's files go (the
		// benchmark does) should not find a session file dropped somewhere else.
		sessPath = filepath.Join(filepath.Dir(statePath), run.DefaultPath(eng.ID))
	}
	budget := run.Budget{
		MaxCycles:     o.cycles,
		MaxActions:    o.maxActions,
		MaxModelCalls: o.maxModelCalls,
		MaxTokens:     o.maxTokens,
		MaxWallClock:  o.maxWallClock,
	}
	var sess *run.Session
	if o.resume {
		if loaded, lerr := run.Load(sessPath); lerr == nil {
			// Read the previous ending before Resume clears it: the run is live
			// again, but the operator still wants to know why it stopped.
			previous := loaded.Terminal
			if rerr := loaded.Resume(eng); rerr != nil {
				return fmt.Errorf("resume: %w", rerr)
			}
			// The session's own snapshot is the better source: it was written on
			// the same exit path that recorded the terminal reason.
			if keys := loaded.Restore(st); len(keys) > 0 {
				priorActions = keys
			}
			loaded.Budget = budget
			sess = loaded
			fmt.Fprintf(out, "resumed run session %s (resume #%d): %d asset(s), %d finding(s), %d completed action(s); previous ending: %s\n",
				sess.ID, sess.Resumes, len(st.Assets()), len(st.Findings()), len(priorActions), previous)
		}
	}
	if sess == nil {
		sess, err = run.NewSession(eng, budget)
		if err != nil {
			return err
		}
	}
	envelope := run.NewEnvelope(budget)

	// Bind the signed scope hash + verified-grant count into the audit chain so any
	// post-hoc scope widening is detectable against the trail.
	if err := alog.Record("authorization", map[string]any{
		"scope_hash": eng.ScopeHash(), "verified_grants": len(grants),
		"client_key": eng.Authorization.ClientPublicKeyB64,
		"mode":       authMode(eng), "authorized_by": eng.Authorization.AuthorizedBy,
		"agreement_ref": eng.Authorization.AgreementRef,
		// The engagement PROFILE, in the audit head. ctf mode pre-clears
		// approvals inside scope, so which profile a run was made under is the
		// first thing a reader of the log needs — and the one fact a later
		// reader cannot reconstruct from the actions alone.
		"profile": engagementProfile(eng), "contest": contestEvent(eng),
	}); err != nil {
		return fmt.Errorf("write audit head: %w", err)
	}

	eg := engine.New(
		eng,
		guard.New(eng, toolSnapshot(reg), grants),
		planner.New(client),
		reg,
		st,
		alog,
		out,
		engine.Options{DryRun: o.dryRun, MaxCycles: o.cycles, MaxTokens: o.maxTokens, PriorActionKeys: priorActions,
			HuntMode: o.hunt, HuntMaxHosts: o.huntMaxHosts, Evidence: archiveStore(archive),
			Sessions: sessions,
			// One rate authority for the whole engagement (D7): resolved here, by
			// ID, so every in-process consumer that paces against this client
			// draws from the same ceiling instead of enforcing a private copy.
			Pace: pace.For(eng.ID, pace.FromRoE(eng.RoE)), Envelope: envelope},
	)

	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt)
	defer stop()

	// A wall-clock budget is also a context deadline, so the ceiling bounds
	// in-flight tool execution too. Without this, one long-running adapter could
	// outlive the budget and the "never a hang" contract would hold only between
	// cycles.
	if o.maxWallClock > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.maxWallClock)
		defer cancel()
	}

	// The bounty budget is also a context: the governor cancels the run when a cap
	// or the deadman fires, so an in-flight adapter dies with the budget instead
	// of outliving it.
	if bm != nil {
		var stopGov func()
		ctx, stopGov = bm.Gov.Begin(ctx)
		defer stopGov()
	}

	// Hard-stop the run when the permitted operating window closes (in addition to
	// SIGINT). No windows configured ⇒ no time-based deadline.
	if deadline, ok := eng.RoE.Deadline(time.Now().UTC()); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
		fmt.Fprintf(out, "operating window closes at %s — run will stop then\n", deadline.Format("15:04 MST"))
	}

	fmt.Fprintf(out, "tyto %s — engagement %s (%s)\n", version.Version, eng.ID, eng.Client)
	fmt.Fprintf(out, "planner=%s  dry-run=%v  audit=%s\n", client.Name(), o.dryRun, ap)

	runErr := eg.Run(ctx)

	// Record the ending BEFORE anything can fail: a run that was interrupted,
	// errored or hit a ceiling must still leave a resumable, reportable session
	// behind. The typed reason comes from the engine, which sets it on every
	// exit path including the error ones.
	sess.Usage = eg.Usage()
	sess.Capture(st, eg.CompletedActionKeys(), eg.Terminal())
	if err := run.Save(sessPath, sess); err != nil {
		fmt.Fprintf(out, "warning: could not write the run session: %v\n", err)
	} else {
		fmt.Fprintf(out, "run session %s written to %s\n", sess.ID, sessPath)
	}
	fmt.Fprintf(out, "ended: %s\n", sess.Terminal)

	// An unattended run's deliverable is the digest plus the checkpoint, and both
	// are written here — before any error path can return — so a run stopped by
	// its own budget still leaves an account of what it did and where to resume.
	if bm != nil {
		finishBounty(bm, st, eg.CompletedActionKeys(), o.checkpointPath, o.digestOut, out)
	}

	// An operator stop (SIGINT, or the operating window closing) is a legitimate
	// ending, not a failure: it must still produce a deliverable. Anything else
	// still surfaces, but only AFTER the wrap-up pass has written the report, so
	// a failed run is never also a lost run.
	operatorStopped := errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded)
	if runErr != nil && !operatorStopped {
		if _, werr := o.wrapUp(eng, st, sess, archiveStore(archive), out); werr != nil {
			fmt.Fprintf(out, "warning: wrap-up failed: %v\n", werr)
		}
		return runErr
	}
	if operatorStopped {
		fmt.Fprintln(out, "the run was stopped before it finished; writing a partial report with everything gathered so far.")
	}

	// Persist progress so the engagement can be resumed later (SQLite if --db,
	// else a JSON snapshot).
	if o.db != "" {
		if dbs, err := sqlstore.Open(o.db); err != nil {
			fmt.Fprintf(out, "warning: could not open db %s: %v\n", o.db, err)
		} else {
			if err := dbs.SaveState(eng.ID, st, eg.CompletedActionKeys()); err != nil {
				fmt.Fprintf(out, "warning: could not save to db: %v\n", err)
			} else {
				fmt.Fprintf(out, "state saved to %s\n", o.db)
			}
			_ = dbs.Close()
		}
	} else if err := store.Save(statePath, store.Capture(st, eg.CompletedActionKeys())); err != nil {
		fmt.Fprintf(out, "warning: could not save state snapshot: %v\n", err)
	}

	// Export the archive before the report, so a run that fails to render still
	// leaves the traffic on disk.
	if archive != nil {
		fmt.Fprintf(out, "http archive: %d exchange(s) across %d host(s)\n", archive.Len(), len(archive.Hosts()))
		if o.harOut != "" {
			if err := writeHAR(o.harOut, archive); err != nil {
				fmt.Fprintf(out, "warning: could not write HAR: %v\n", err)
			} else {
				fmt.Fprintf(out, "har written to %s (validated HAR 1.2)\n", o.harOut)
			}
		}
	}

	if o.noReport {
		return nil
	}
	// The wrap-up pass (B8) owns the human-readable report: it dedups, fills
	// unbound evidence, re-judges each claim against the evidence contract,
	// scores every finding, gates it when the gate is on, and banners a partial
	// run. The other formats keep their own renderers.
	//
	// The gate used to take its own path around this pass, which is how it came
	// to withhold findings whose proof the fill would have bound a step later.
	// It runs inside the pass now, so md always goes through here.
	if o.reportFormat == "md" || o.reportFormat == "markdown" {
		_, err := o.wrapUp(eng, st, sess, archiveStore(archive), out)
		return err
	}
	return emitReport(o, eng, st, sess, eg.Sessions(), archiveStore(archive), out)
}

// wrapUp runs the mandatory termination pass and writes its report. It is called
// on every exit path, including an interrupted or failed one, so a run that
// stopped early still leaves a defensible deliverable behind.
func (o *runOptions) wrapUp(eng *engagement.Engagement, st *state.State, sess *run.Session, ev evidence.Store, out io.Writer) (run.WrapUpResult, error) {
	res, err := run.WrapUp(run.WrapUpInput{
		Engagement: eng, State: st, Evidence: ev, Session: sess, Threshold: o.qualityThreshold,
		Gate: o.qualityGate,
	})
	if err != nil {
		return res, err
	}
	if o.reportOut != "" {
		if werr := os.WriteFile(o.reportOut, []byte(res.Markdown), 0o644); werr != nil {
			return res, fmt.Errorf("write report: %w", werr)
		}
		fmt.Fprintf(out, "report written to %s", o.reportOut)
		if res.Partial {
			fmt.Fprint(out, " (PARTIAL — the run did not complete)")
		}
		fmt.Fprintln(out)
		return res, nil
	}
	fmt.Fprintln(out)
	_, werr := io.WriteString(out, res.Markdown+"\n")
	return res, werr
}

// emitReport renders the chosen format and writes it to stdout or a file. The
// sessions map (host→cookie, from the just-finished run) is threaded into the
// submission report's adversarial re-proof so it re-fetches authenticated.
func emitReport(o *runOptions, eng *engagement.Engagement, st *state.State, sess *run.Session, sessions map[string]string, ev evidence.Store, out io.Writer) error {
	var data []byte
	// Bind the evidence this run captured but never associated, and re-judge
	// each claim against the evidence contract, BEFORE anything is rendered.
	// The markdown path gets this from the wrap-up pass; every other format
	// renders outside it, and with the gate on by default an unfilled report
	// would withhold findings over a missing association rather than a missing
	// observation.
	run.FillEvidence(st, ev)
	// The quality gate (H2) operates on the built Report, so md and json share
	// one gated object: a withheld finding is withheld in both, and the two
	// formats cannot disagree about what the client was handed.
	// One report body for both md and json: the quality gate (H2) and the
	// observed-only filter (C6) are applied in that order to the SAME built
	// Report, so the two formats cannot disagree about what the reader was
	// handed. Both are off by default.
	body := func() report.Report {
		r := report.BuildWithEvidence(eng, st, ev)
		if o.qualityGate {
			r = report.BuildClient(r, report.ClientOptions{
				Threshold: o.qualityThreshold,
				Enrich:    true,
			})
		}
		if o.observedOnly {
			r = report.FilterObserved(r)
		}
		return r
	}
	switch o.reportFormat {
	case "md", "markdown":
		if o.qualityGate || o.observedOnly {
			data = []byte(report.RenderReport(body()))
			break
		}
		data = []byte(report.RenderWithEvidence(eng, st, ev))
	case "submission":
		// Adversarially re-prove findings before they enter the submission body
		// (refute-by-default); set-aside findings are retained as flagged noise.
		vctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		fetch := validate.NewHTTPFetcher()
		fetch.Cookies = sessions // re-prove authenticated, per host, with the run's sessions
		data = []byte(report.RenderSubmissionValidated(vctx, eng, st, fetch))
	case "bounty":
		// Payability-tiered bounty gate: payable classes (takeover/.git/secret/CVE)
		// surface as actionable candidates; validation promotes any it can re-prove.
		vctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		fetch := validate.NewHTTPFetcher()
		fetch.Cookies = sessions
		data = []byte(report.RenderBountyValidated(vctx, eng, st, fetch))
	case "json":
		if o.qualityGate || o.observedOnly {
			b, err := json.MarshalIndent(body(), "", "  ")
			if err != nil {
				return err
			}
			data = b
			break
		}
		b, err := report.RenderJSONWithEvidence(eng, st, ev)
		if err != nil {
			return err
		}
		data = b
	case "sarif":
		b, err := report.RenderSARIF(eng, st)
		if err != nil {
			return err
		}
		data = b
	case "html":
		b, err := report.RenderHTML(eng, st)
		if err != nil {
			return err
		}
		data = b
	default:
		return fmt.Errorf("unknown report format %q (want md|submission|json|sarif|html)", o.reportFormat)
	}

	// Footer: how the run ended, what it spent, and how much of each stated
	// objective it got through (B2/B7). Appended to the human-readable formats
	// only — the machine formats have their own schemas and a prose footer would
	// corrupt them.
	if sess != nil && (o.reportFormat == "md" || o.reportFormat == "markdown" || o.reportFormat == "submission" || o.reportFormat == "bounty") {
		data = append(data, []byte("\n"+run.RenderSummary(sess))...)
	}

	if o.reportOut == "" {
		fmt.Fprintln(out)
		_, err := out.Write(append(data, '\n'))
		return err
	}
	if err := os.WriteFile(o.reportOut, data, 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	fmt.Fprintf(out, "report written to %s\n", o.reportOut)
	return nil
}

// archiveStore adapts the concrete archive to the evidence.Store interface the
// engine and report take, mapping a nil archive to a nil interface (a typed nil
// in an interface is not nil, and both consumers branch on nil).
func archiveStore(a *evidence.MemStore) evidence.Store {
	if a == nil {
		return nil
	}
	return a
}

// writeHAR exports the archive as HAR 1.2 and validates the bytes before they
// land on disk, so "exports valid HAR" is checked on every export rather than
// asserted once in a test.
func writeHAR(path string, a evidence.Archive) error {
	b, err := evidence.ExportHAR(a, version.Version)
	if err != nil {
		return err
	}
	if err := evidence.ValidateHAR(b); err != nil {
		return fmt.Errorf("refusing to write an invalid HAR: %w", err)
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// engagementProfile names the engagement profile for the audit head.
func engagementProfile(eng *engagement.Engagement) string {
	switch {
	case eng == nil:
		return "pentest"
	case eng.CTFMode():
		return "ctf"
	case eng.BountyMode():
		return "bounty"
	default:
		return "pentest"
	}
}

// contestEvent is the competition name in ctf mode, empty otherwise.
func contestEvent(eng *engagement.Engagement) string {
	if eng == nil || !eng.CTFMode() || eng.Contest == nil {
		return ""
	}
	return eng.Contest.Event
}
