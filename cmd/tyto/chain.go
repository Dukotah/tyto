package main

// `tyto chain` — the operator's door to internal/chain.
//
// The stage engine was finished and untouchable: no subcommand, no MCP tool, no
// caller outside its own tests. This file is one of the two doors that fixed
// that, and it is deliberately thin. The driver itself lives in
// internal/mcpsrv/chain.go, because that is where the single-action dispatch
// already lives — the guard call, the durable approval queue, the audit writes,
// the evidence tagging and the state fold. Running a chain from here means
// building the same session `tyto mcp` serves and handing it the chain; it does
// not mean a second execution path, and a stage cannot reach an adapter by a
// route the guard does not cover.
//
// `chain show` and `chain list` execute nothing at all.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/mcpsrv"
	"github.com/dukotah/tyto/internal/report"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/adapter"
)

func newChainCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "chain",
		Short: "Run and read multi-stage exploitation chains",
		Long: "A chain is a declared ladder: each stage names the capabilities it requires,\n" +
			"the action it runs, the regexp that proves the action worked, the state it\n" +
			"carries forward, and the capabilities it grants if it succeeds.\n\n" +
			"Every stage is re-checked by the Scope Guard at the moment it would run, with\n" +
			"its carried-state substitutions already applied — so a target that only\n" +
			"appears after substitution cannot smuggle a stage past a plan-time check. A\n" +
			"denied stage stops the chain. A stage whose preconditions are not held is\n" +
			"skipped. A stage that runs but whose proof pattern does not match grants\n" +
			"nothing, because a tool's success flag means the tool ran, not that the step\n" +
			"worked.",
	}
	cmd.AddCommand(newChainRunCmd(), newChainSuggestCmd(), newChainShowCmd(), newChainListCmd())
	return cmd
}

// ---- chain run ------------------------------------------------------------

type chainRunOptions struct {
	engPath    string
	chainPath  string
	statePath  string
	reportOut  string
	auditPath  string
	queuePath  string
	exec       string
	approve    bool
	noArchive  bool
	reportJSON bool
}

func newChainRunCmd() *cobra.Command {
	o := &chainRunOptions{}
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Execute a chain through the guard, the approval gate and the audit log",
		Long: "Execute a chain file stage by stage against the loaded engagement.\n\n" +
			"Stages are dispatched through exactly the path a single `tyto_execute` takes:\n" +
			"the Scope Guard rules on every stage, a gated stage goes to the durable\n" +
			"approval queue, every decision and result is written to the tamper-evident\n" +
			"audit log, and every HTTP exchange is archived so a finding cites the traffic\n" +
			"that proves it.\n\n" +
			"A stage the guard gates is HELD unless --approve relays a human sign-off.\n" +
			"Without it the stage does not run, nothing is granted, and the blast-radius\n" +
			"preview of what was stopped is printed and persisted with the chain.",
		Args: cobra.NoArgs,
		RunE: o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.engPath, "engagement", "", "path to engagement YAML (required) — defines the scope and rules the guard enforces")
	f.StringVar(&o.chainPath, "chain", "", "path to the chain JSON file to run (required)")
	f.StringVar(&o.statePath, "state", "", "write the finished chain here, with its carried state, ledger and depth (default: <chain-id>.chain.json). This file is what `tyto chain show` reads back and what a replay runs from.")
	f.StringVar(&o.reportOut, "report-out", "", "write the engagement report, including the chain and its capability ledger, to this file (default: stdout)")
	f.StringVar(&o.auditPath, "audit", "", "audit log path (default: <engagement-id>.chain.audit.jsonl)")
	f.StringVar(&o.queuePath, "approvals", "", "durable approval queue (default: <engagement-id>.approvals.json) — clear a gate out-of-band with `tyto approvals`")
	f.StringVar(&o.exec, "exec", "", `where shell-out tools run: ""=host (auto-detects Kali WSL on Windows), "wsl:<distro>"`)
	f.BoolVar(&o.approve, "approve", false, "relay a human sign-off for the stages the guard gates: you are prompted per stage with its blast-radius preview, and a stage you decline is HELD")
	f.BoolVar(&o.noArchive, "no-archive", false, "do not archive HTTP exchanges (the report can then prove nothing)")
	f.BoolVar(&o.reportJSON, "json", false, "render the report as JSON instead of markdown — the same structure the proving-ground scorer reads chain depth from")
	return cmd
}

func (o *chainRunOptions) run(cmd *cobra.Command, _ []string) error {
	if o.engPath == "" {
		return fmt.Errorf("--engagement is required")
	}
	if o.chainPath == "" {
		return fmt.Errorf("--chain is required (a chain JSON file; `tyto chain list` finds them)")
	}
	out := cmd.OutOrStdout()

	// Load and validate the chain BEFORE anything is wired up. A chain naming an
	// unregistered tool, an unknown capability kind or an uncompilable proof
	// pattern is refused here, with nothing having run — not discovered three
	// stages in, after two stages have already touched the target.
	c, err := chain.Load(o.chainPath)
	if err != nil {
		return err
	}

	eng, err := engagement.Load(o.engPath)
	if err != nil {
		return err
	}

	// Same exec-backend resolution as `tyto run` and `tyto serve`, so a chain
	// whose stage shells out is not silently host-only.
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

	// Verify authorization up front and fail closed: a forged or tampered grant
	// must abort the run, not silently degrade it to no-auth.
	grants, err := eng.VerifiedGrants()
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}

	ap := o.auditPath
	if ap == "" {
		ap = eng.ID + ".chain.audit.jsonl"
	}
	alog, closeAudit, err := audit.Open(ap)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = closeAudit() }()
	if err := alog.Record("authorization", map[string]any{
		"scope_hash": eng.ScopeHash(), "verified_grants": len(grants),
		"mode": "chain", "chain": c.ID, "chain_file": o.chainPath,
		"self_attested": eng.Authorization.SelfAttested(),
	}); err != nil {
		return fmt.Errorf("write audit head: %w", err)
	}

	qp := strings.TrimSpace(o.queuePath)
	if qp == "" {
		qp = eng.ID + ".approvals.json"
	}
	queue, err := approval.Open(qp)
	if err != nil {
		return err
	}

	reg := defaultRegistry()
	g := guard.New(eng, toolSnapshot(reg), grants).WithClassifier(defaultClassifier())
	srv := mcpsrv.New(eng, reg, g, alog).WithApprovals(queue)
	// Item F3: a credreuse stage names a credential by handle and resolves the
	// secret from the session's own store (see wireCredReuse).
	wireCredReuse(reg, srv.State())

	// The HTTP archive. Install() records only requests tagged with an action,
	// which the dispatch does, so nothing off the tool path can enter a
	// client-facing archive.
	var store *evidence.MemStore
	if !o.noArchive {
		store = evidence.NewMemStore()
		restore, already := evidence.Install(store)
		if already {
			fmt.Fprintln(out, "warning: an HTTP archive is already installed; this chain will not record, and its report cannot prove a finding")
			store = nil
		} else {
			defer restore()
			srv.SetEvidence(store)
		}
	}

	fmt.Fprintf(out, "chain %s (%s) — engagement %s (%s)\n", c.ID, c.Name, eng.ID, eng.Client)
	fmt.Fprintf(out, "%d stage(s)  audit=%s  approvals=%s\n", len(c.Stages), ap, qp)
	if !o.approve {
		fmt.Fprintln(out, "no approver attached: a stage the guard gates will be HELD, not run. Pass --approve to be prompted.")
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	done, runErr := srv.RunChain(ctx, c, o.approver(cmd))

	// The finished chain is persisted, and the report written, on EVERY exit
	// path including the error one. A chain that was denied or held mid-way is
	// exactly what the operator has to be able to read afterwards, and a chain
	// that ran and left no record is a chain that cannot be defended.
	if done != nil {
		sp := o.statePath
		if sp == "" {
			sp = done.ID + ".chain.json"
		}
		if err := done.Save(sp); err != nil {
			fmt.Fprintf(out, "warning: could not write the finished chain: %v\n", err)
		} else {
			fmt.Fprintf(out, "chain written to %s\n", sp)
		}
		fmt.Fprintln(out)
		fmt.Fprintln(out, chain.Markdown([]*chain.Chain{done}))
	}
	if werr := o.writeReport(eng, srv, store, out); werr != nil {
		fmt.Fprintf(out, "warning: could not render the report: %v\n", werr)
	}
	return runErr
}

// approver prompts the operator per gated stage, showing the blast-radius
// preview the stage will touch — so the sign-off is made against what the stage
// actually does, not against a tool name. Without --approve it returns nil,
// which the executor reads as "nobody is there to ask" and HOLDS the stage.
//
// Anything other than an explicit yes is a decline, EOF included: a chain run
// from a script with no terminal must hold its gated stages rather than inherit
// an approval from the absence of an answer.
func (o *chainRunOptions) approver(cmd *cobra.Command) chain.Approver {
	if !o.approve {
		return nil
	}
	out := cmd.OutOrStdout()
	in := bufio.NewReader(cmd.InOrStdin())
	return func(_ context.Context, s *chain.Stage, p chain.Preview) (bool, error) {
		fmt.Fprintf(out, "\n%s", p.Summary())
		fmt.Fprintf(out, "approve stage %s (%s)? [y/N] ", s.ID, s.Name)
		line, err := in.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			fmt.Fprintln(out, "no answer — holding the stage.")
			return false, nil
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true, nil
		default:
			return false, nil
		}
	}
}

// writeReport renders the engagement report with the chain and its capability
// ledger attached. AttachChains is what carries the measured depth into the
// report: rendering without it reports depth 0 on a run that really crossed
// stages, which is the number the proving-ground scorer reads.
func (o *chainRunOptions) writeReport(eng *engagement.Engagement, srv *mcpsrv.Server, store *evidence.MemStore, out io.Writer) error {
	var ev evidence.Store
	if store != nil {
		ev = store
	}
	r := report.BuildWithEvidence(eng, srv.State(), ev)
	r.AttachChains(srv.Chains())

	var data []byte
	if o.reportJSON {
		// Marshalled from the SAME built Report the markdown renders, which is
		// what makes the two formats unable to disagree about what the reader
		// was handed — and what the scorer relies on.
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		data = b
	} else {
		data = []byte(report.RenderReport(r))
	}
	if o.reportOut == "" {
		if !o.reportJSON {
			// The chain rendering above already told the operator what happened;
			// dumping the whole report under it on a terminal buries it. Ask for
			// it with --report-out, or --json for the machine-readable form.
			return nil
		}
		_, err := out.Write(append(data, '\n'))
		return err
	}
	if err := os.WriteFile(o.reportOut, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	fmt.Fprintf(out, "report written to %s\n", o.reportOut)
	return nil
}

// ---- chain show / chain list (read-only) ----------------------------------

func newChainShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <chain.json>",
		Short: "Render a chain without running it",
		Long: "Print the stage ladder: each stage's preconditions, action, guard verdict,\n" +
			"outcome and gained capability, the blast-radius preview of anything that was\n" +
			"gated, the state carried between stages, the capability ledger and the\n" +
			"measured depth.\n\n" +
			"Read-only. It executes nothing, contacts nothing, and changes no verdict —\n" +
			"this is how you read a chain file before you decide to run it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := chain.Load(args[0])
			if err != nil {
				return err
			}
			md := chain.Markdown([]*chain.Chain{c})
			if strings.TrimSpace(md) == "" {
				return fmt.Errorf("chain %s rendered empty", args[0])
			}
			fmt.Fprint(cmd.OutOrStdout(), md)
			return nil
		},
	}
}

func newChainListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list [dir]",
		Short: "List the chain files in a directory",
		Long: "Summarize every chain JSON file in a directory: its id, name, stage count and\n" +
			"the tools it dispatches. Defaults to proving-ground/chains when that exists,\n" +
			"otherwise the working directory.\n\n" +
			"A file that parses as a chain and then fails validation is listed WITH its\n" +
			"error rather than omitted: a chain you wrote and cannot see is worse than one\n" +
			"you can see is broken.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := ""
			if len(args) == 1 {
				dir = args[0]
			} else {
				dir = "."
				if fi, err := os.Stat(filepath.Join("proving-ground", "chains")); err == nil && fi.IsDir() {
					dir = filepath.Join("proving-ground", "chains")
				}
			}
			ls, err := chain.Discover(dir)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(ls) == 0 {
				fmt.Fprintf(out, "no chain files in %s\n", dir)
				return nil
			}
			fmt.Fprintf(out, "%d chain(s) in %s\n\n", len(ls), dir)
			for _, l := range ls {
				if l.Err != "" {
					fmt.Fprintf(out, "  %-44s BROKEN — %s\n", l.Path, l.Err)
					continue
				}
				fmt.Fprintf(out, "  %-44s %s\n", l.Path, l.ID)
				fmt.Fprintf(out, "  %-44s %d stage(s): %s\n", "", l.Stages, strings.Join(l.Tools, " -> "))
				if l.Name != "" {
					fmt.Fprintf(out, "  %-44s %s\n", "", l.Name)
				}
			}
			fmt.Fprintf(out, "\nRead one with `tyto chain show <file>`; run one with\n"+
				"`tyto chain run --engagement <f> --chain <file>`.\n")
			return nil
		},
	}
}

// ---- chain suggest --------------------------------------------------------

type chainSuggestOptions struct {
	statePath string
	ranChains []string
	out       string
	id        string
	name      string
	max       int
	runNow    bool
}

func newChainSuggestCmd() *cobra.Command {
	o := &chainSuggestOptions{}
	cmd := &cobra.Command{
		Use:   "suggest",
		Short: "Derive a chain from what a run already observed, instead of writing one by hand",
		Long: "Read a run's session file and propose the next rungs worth attempting: a typed\n" +
			"chain with preconditions, proof patterns and declared gains, built from the\n" +
			"assets that run discovered and the findings its adapters reported.\n\n" +
			"WHY THIS EXISTS. Driven by a hand-written chain file the engine crosses five\n" +
			"capability tiers. Running unattended the same arsenal stops at foothold — not\n" +
			"because the executor is weak, but because nothing turned \"what this run saw\"\n" +
			"into \"the next four rungs\". This is that step.\n\n" +
			"IT PROPOSES, IT DOES NOT CLAIM. Nothing here grants a capability or writes a\n" +
			"finding. A suggested stage is a hypothesis, and a wrong one is cheap: the Scope\n" +
			"Guard rules on every stage when it would run, a gated stage still waits for a\n" +
			"human, and a stage whose output does not match its proof pattern grants\n" +
			"nothing. Read it, edit it, then run it.\n\n" +
			"Synthesis cannot widen scope: every target it names is an asset the run already\n" +
			"held, and the guard would refuse anything else anyway.",
		Args: cobra.NoArgs,
		RunE: o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.statePath, "state", "", "the run's session file (what `tyto run --state` wrote) (required)")
	f.StringArrayVar(&o.ranChains, "chain", nil,
		"a chain file ALREADY RUN (repeatable): its proven capabilities and capability findings are folded in, "+
			"so a second pass proposes the rung above what the first one actually crossed instead of re-proposing it")
	f.StringVar(&o.out, "out", "", "write the proposed chain JSON here (default: stdout)")
	f.StringVar(&o.id, "id", "", "chain id for the proposal (default: CH-SUGGESTED)")
	f.StringVar(&o.name, "name", "", "short description of what the proposal is trying to prove")
	f.IntVar(&o.max, "max-stages", 0, "cap the proposal (default 12): a proposal nobody reads is a proposal nobody runs")
	f.BoolVar(&o.runNow, "print-run-command", false, "also print the `tyto chain run` invocation for the written file")
	return cmd
}

func (o *chainSuggestOptions) run(cmd *cobra.Command, _ []string) error {
	if o.statePath == "" {
		return fmt.Errorf("--state is required (the session file a run wrote with --state)")
	}
	out := cmd.OutOrStdout()

	sess, err := run.Load(o.statePath)
	if err != nil {
		return fmt.Errorf("read session: %w", err)
	}

	// The snapshot is restored into a live state, which is what both the ledger
	// and synthesis read — the same path the MCP server takes, so a proposal
	// made here and one made in-session cannot disagree.
	st := state.New()
	sess.Snapshot.Into(st)
	led := chain.LedgerFromState(st)

	// Fold in what chains that ALREADY RAN proved. This is what makes synthesis
	// a loop rather than a one-shot: run the proposal, hand the finished chain
	// back, and the next proposal starts from the rung the last one reached.
	for _, p := range o.ranChains {
		ran, err := chain.Load(p)
		if err != nil {
			return fmt.Errorf("read ran chain %s: %w", p, err)
		}
		for _, cp := range ran.LedgerCaps {
			led.Grant(cp)
		}
		for _, fd := range ran.CapabilityFindings() {
			st.AddFinding(fd)
		}
		for _, sg := range ran.Stages {
			for _, af := range sg.AdapterFindings {
				// The adapter's own findings are what the exploitation rules key
				// on, and the chain record keeps their titles. Target comes from
				// the stage, which is where the adapter was pointed.
				st.AddFinding(state.Finding{Title: af.Title, Tool: sg.Action.Tool,
					Target: sg.Action.Target, Validated: sg.Status == chain.StatusSucceeded})
			}
		}
	}

	// Only propose tools this build actually armed: the chain runner refuses a
	// chain naming an unknown tool as a whole, so one unarmed stage would
	// discard the rest of the proposal with it.
	armed := map[string]bool{}
	for _, t := range defaultRegistry().All() {
		armed[t.Name()] = true
	}
	proposal := chain.Suggest(chain.Facts{
		Assets:   st.Assets(),
		Findings: st.Findings(),
		Held:     led,
		Armed:    armed,
	}, chain.SuggestOptions{ID: o.id, Name: o.name, MaxStages: o.max})

	blob, err := json.MarshalIndent(proposal, "", "  ")
	if err != nil {
		return err
	}
	if len(proposal.Stages) == 0 {
		fmt.Fprintf(out, "nothing to propose from %s: %d asset(s), %d finding(s), and no "+
			"exploitable class among them that this arsenal has an adapter for.\n"+
			"That is an honest answer — a proposal with no path behind it would be a stage "+
			"that always fails.\n", o.statePath, len(sess.Snapshot.Assets), len(sess.Snapshot.Findings))
		return nil
	}

	fmt.Fprintf(out, "proposed %d stage(s) from %s (%d asset(s), %d finding(s)):\n\n",
		len(proposal.Stages), o.statePath, len(sess.Snapshot.Assets), len(sess.Snapshot.Findings))
	for _, s := range proposal.Stages {
		reqs := "—"
		if len(s.Requires) > 0 {
			names := make([]string, 0, len(s.Requires))
			for _, r := range s.Requires {
				names = append(names, r.String())
			}
			reqs = strings.Join(names, "; ")
		}
		gains := "—"
		if len(s.Gains) > 0 {
			names := make([]string, 0, len(s.Gains))
			for _, g := range s.Gains {
				t, _ := chain.TierOf(g.Kind)
				names = append(names, fmt.Sprintf("%s (%s)", g.Kind, t))
			}
			gains = strings.Join(names, ", ")
		}
		fmt.Fprintf(out, "  %-22s %-12s %s\n", s.ID, s.Action.Tool, s.Name)
		fmt.Fprintf(out, "  %-22s requires %s\n", "", reqs)
		fmt.Fprintf(out, "  %-22s gains    %s\n", "", gains)
		fmt.Fprintf(out, "  %-22s proof    /%s/\n\n", "", s.Proof)
	}

	if o.out == "" {
		fmt.Fprintln(out, string(blob))
		fmt.Fprintln(out, "\nreview it, then run it with `tyto chain run --chain <file> --approve`.")
		return nil
	}
	if err := os.WriteFile(o.out, append(blob, '\n'), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", o.out, err)
	}
	fmt.Fprintf(out, "written to %s — read it before you run it.\n", o.out)
	if o.runNow {
		fmt.Fprintf(out, "\n  tyto chain run --engagement <eng.yaml> --chain %s --approve\n", o.out)
	}
	return nil
}
