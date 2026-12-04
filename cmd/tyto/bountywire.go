package main

import (
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/spf13/pflag"

	"github.com/dukotah/tyto/internal/bounty"
	"github.com/dukotah/tyto/internal/bountygate"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/governor"
	"github.com/dukotah/tyto/internal/marker"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// Bounty mode wiring, kept in one file so the run path's own file carries a
// three-line call instead of a second policy engine.
//
// The order the layers are installed in is load-bearing. http.DefaultTransport
// is wrapped three times and the outermost layer runs first:
//
//	governor  (outermost) — a request over budget never happens at all
//	marker                — every request that happens is attributable
//	evidence  (innermost) — the archive therefore records the marker as the
//	                        target saw it
//
// run.go installs the evidence recorder, then calls this.

// bountyMode is the live bounty-mode wiring for one run.
type bountyMode struct {
	Eng       *engagement.Engagement
	Gate      bountygate.Gate
	Gov       *governor.Governor
	Prior     governor.Checkpoint
	StartedAt time.Time

	marker   string
	restores []func()
}

// addBountyBudgetFlags registers the unattended-run budget flags. They are
// inert unless the engagement carries `mode: bounty`, so adding them changes
// nothing for a client pentest invocation.
func (o *runOptions) addBountyBudgetFlags(f *pflag.FlagSet) {
	f.Int64Var(&o.maxRequests, "max-requests", 0, "bounty mode: hard cap on total outbound requests (0 = none)")
	f.DurationVar(&o.deadman, "deadman", 0, "bounty mode: stop the run if no request completes for this long (0 = no deadman; set it for any unattended run)")
	f.StringVar(&o.checkpointPath, "checkpoint", "", "bounty mode: checkpoint file to resume from and write back to (budget spend carries across legs)")
	f.StringVar(&o.digestOut, "digest-out", "", "bounty mode: write the run digest here (default: print it)")
}

// bountyCaps derives the budget from the program profile plus the operator's own
// caps. The program's published ceilings are the floor of what is enforced: an
// operator flag may only make a run SMALLER, never bigger than the program said.
func bountyCaps(p engagement.Program, wall time.Duration, maxRequests int64, deadman time.Duration) governor.Caps {
	c := governor.Caps{
		Wall:          wall,
		MaxRequests:   maxRequests,
		MaxRPSPerHost: p.MaxRPS,
		MaxConcurrent: p.MaxConcurrent,
		Deadman:       deadman,
	}
	return c
}

// startBountyMode validates the program profile against the intended run,
// installs the marker and the governor, and returns the live mode. The returned
// close func restores both transports.
//
// It refuses rather than degrades in three cases, all of them cases where
// continuing is how an account gets banned:
//   - the program prohibits automated scanning and the run is unattended
//   - the profile declares no identifying header (so traffic would be
//     unattributable)
//   - a budget is already installed (two ceilings means neither is the ceiling)
func startBountyMode(eng *engagement.Engagement, caps governor.Caps, checkpointPath string, out io.Writer) (*bountyMode, func(), error) {
	gate, ok := bountygate.For(eng)
	if !ok {
		return nil, func() {}, fmt.Errorf("bounty mode: engagement %s is not a bounty engagement", eng.ID)
	}
	prog := eng.Program

	if err := gate.StartUnattended(); err != nil {
		return nil, func() {}, err
	}

	prior := governor.Checkpoint{}
	if checkpointPath != "" {
		c, found, err := governor.LoadCheckpoint(checkpointPath)
		if err != nil {
			return nil, func() {}, err
		}
		if found {
			prior = c
			remaining, ok := prior.Remaining(caps)
			if !ok {
				return nil, func() {}, fmt.Errorf("bounty mode: the budget for %s is already spent (%d request(s), %s elapsed across prior legs)",
					eng.ID, prior.Requests, prior.Elapsed.Round(time.Second))
			}
			caps = remaining
			fmt.Fprintf(out, "resuming: %d action(s) already done, %d request(s) and %s already spent\n",
				len(prior.DoneKeys), prior.Requests, prior.Elapsed.Round(time.Second))
		}
	}

	bm := &bountyMode{Eng: eng, Gate: gate, Prior: prior, StartedAt: time.Now().UTC()}

	headers := prog.Headers()
	restoreMarker, err := marker.Install(headers)
	if err != nil {
		return nil, func() {}, fmt.Errorf("bounty mode: %w", err)
	}
	bm.restores = append(bm.restores, restoreMarker)
	bm.marker = marker.Describe(headers)

	gov, err := governor.New(caps, nil)
	if err != nil {
		bm.close()
		return nil, func() {}, err
	}
	restoreGov, err := governor.Install(gov)
	if err != nil {
		bm.close()
		return nil, func() {}, fmt.Errorf("bounty mode: %w", err)
	}
	bm.restores = append(bm.restores, restoreGov)
	bm.Gov = gov

	fmt.Fprintf(out, "bounty mode: %s\n", prog.Summary())
	fmt.Fprintf(out, "bounty mode: every request carries %s\n", bm.marker)
	fmt.Fprintf(out, "bounty mode: budget %s\n", caps.Summary())
	return bm, bm.close, nil
}

func (b *bountyMode) close() {
	// Restore in reverse install order so the transport stack unwinds cleanly.
	for i := len(b.restores) - 1; i >= 0; i-- {
		if b.restores[i] != nil {
			b.restores[i]()
		}
	}
	b.restores = nil
}

// Marker is the identifying header set every request carried.
func (b *bountyMode) Marker() string { return b.marker }

// bountyRegistry returns a registry holding only the tools the program and the
// proof-only ceiling permit. Enforcement by CONSTRUCTION: a tool that must not
// run in bounty mode is never registered, so there is no path by which a planner
// (local or Claude over MCP) can name it — an unknown tool already fails closed
// in the Scope Guard.
func bountyRegistry(reg *tool.Registry, gate bountygate.Gate) (*tool.Registry, map[string]string, error) {
	if reg == nil {
		return nil, nil, fmt.Errorf("bounty mode: no registry")
	}
	out := tool.NewRegistry()
	denied := map[string]string{}
	for _, t := range reg.All() {
		d := gate.Tool(t.Name(), t.Category(), t.MaxRisk())
		if !d.Allowed {
			denied[t.Name()] = d.Reason
			continue
		}
		if err := out.Register(t); err != nil {
			return nil, nil, fmt.Errorf("bounty mode: re-register %s: %w", t.Name(), err)
		}
	}
	return out, denied, nil
}

// reportBountyArsenal prints what bounty mode removed, in sorted order. An
// unattended run must say out loud which capability it gave up, otherwise a
// missing finding looks like a clean target.
func reportBountyArsenal(out io.Writer, allowed int, denied map[string]string) {
	names := make([]string, 0, len(denied))
	for n := range denied {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintf(out, "bounty mode: %d tool(s) available, %d withheld by the program profile and the proof-only ceiling\n", allowed, len(denied))
	// The full list is in the audit log; the console gets the head of it, because
	// 50 lines of withheld adapters buries the three lines above that matter.
	const show = 10
	for i, n := range names {
		if i == show {
			fmt.Fprintf(out, "  ... and %d more withheld\n", len(names)-show)
			break
		}
		fmt.Fprintf(out, "  - %s: %s\n", n, denied[n])
	}
}

// finishBounty is the end of an unattended run: write the checkpoint so the next
// leg resumes, then write the digest. Both are written on EVERY exit path,
// including a run that was hard-stopped by a cap — an unattended run that leaves
// nothing behind is a run that did not happen.
func finishBounty(bm *bountyMode, st *state.State, doneKeys []string, checkpointPath, digestPath string, out io.Writer) {
	if bm == nil || bm.Gov == nil {
		return
	}
	cp := bm.Gov.Checkpoint(bm.Eng.ID, doneKeys, bm.Prior)
	if checkpointPath != "" {
		if err := governor.WriteCheckpoint(checkpointPath, cp); err != nil {
			fmt.Fprintf(out, "warning: could not write the bounty checkpoint: %v\n", err)
		} else {
			fmt.Fprintf(out, "bounty checkpoint written to %s (%d action(s) done, %d request(s) spent)\n",
				checkpointPath, len(cp.DoneKeys), cp.Requests)
		}
	}

	gate := bounty.Build(st.Findings(), nil)
	findings := map[string]int{
		"validated":         len(gate.Validated),
		"candidate":         len(gate.Candidate),
		"withheld as noise": len(gate.Noise),
	}

	var unfinished []string
	if reason, stopped := bm.Gov.Stopped(); stopped {
		unfinished = append(unfinished, fmt.Sprintf("the sweep was cut short (%s); remaining work is whatever the deterministic sweep re-plans from the checkpoint", reason))
	}
	if n := len(st.UntestedAssets()); n > 0 {
		unfinished = append(unfinished, fmt.Sprintf("%d discovered asset(s) were never tested", n))
	}

	d := bm.bountyDigest(bm.StartedAt, findings, unfinished, checkpointPath)
	if digestPath == "" {
		fmt.Fprintln(out)
		fmt.Fprint(out, d.Markdown())
		return
	}
	if err := governor.WriteDigest(digestPath, d); err != nil {
		fmt.Fprintf(out, "warning: could not write the run digest: %v\n", err)
		return
	}
	fmt.Fprintf(out, "run digest written to %s\n", digestPath)
}

// bountyDigest assembles the Saturday-morning digest for a finished or stopped
// run.
func (b *bountyMode) bountyDigest(startedAt time.Time, findings map[string]int, unfinished []string, checkpointPath string) governor.Digest {
	reason, _ := b.Gov.Stopped()
	prog := ""
	if b.Eng.Program != nil {
		prog = b.Eng.Program.Summary()
	}
	hosts := b.Gov.Hosts()
	for h, n := range b.Prior.Hosts {
		hosts[h] += n
	}
	return governor.Digest{
		EngagementID:   b.Eng.ID,
		Program:        prog,
		Mode:           "bounty",
		StartedAt:      startedAt,
		Elapsed:        b.Prior.Elapsed + b.Gov.Elapsed(),
		Caps:           b.Gov.Caps(),
		Requests:       b.Prior.Requests + b.Gov.Requests(),
		Hosts:          hosts,
		StoppedBecause: reason,
		Findings:       findings,
		Unfinished:     unfinished,
		Marker:         b.marker,
		CheckpointPath: checkpointPath,
	}
}
