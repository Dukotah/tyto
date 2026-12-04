package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/core"
)

// newReplayCmd builds `tyto replay`: rebuild an engagement's world model from
// its event log alone.
//
// This is the operator-facing half of phase 1. The claim "the event log is the
// source of truth" is only worth anything if you can act on it, and acting on it
// means: hand me the log, with no engine, no process and no network, and I will
// tell you what the engagement knew. It is read-only and it verifies the chain
// before it believes a word of the log.
//
// Chain verification is `tyto audit verify` — one chain, one verifier, and core
// does not get a weaker one of its own.
func newReplayCmd() *cobra.Command {
	var skipVerify bool
	cmd := &cobra.Command{
		Use:   "replay <audit.jsonl>",
		Short: "Rebuild an engagement's world model from its event log",
		Long: "Project a hash-chained event log back into the engagement's world model —\n" +
			"assets, findings, recovered-credential handles, coverage anchors and the\n" +
			"normalized asset graph — and print it in a canonical, sorted form.\n\n" +
			"The chain is verified first: a log that cannot prove its own integrity is\n" +
			"not replayed. Pass --no-verify to project a known-broken log anyway (for\n" +
			"forensics on the part that survived).\n\n" +
			"Recovered secrets are NOT in the log by design, so a replayed credential\n" +
			"carries its descriptors and a SHA-256 handle, never the plaintext.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := args[0]
			out := cmd.OutOrStdout()
			if !skipVerify {
				res, err := core.VerifyFile(path)
				if err != nil {
					return err
				}
				if !res.OK() {
					return fmt.Errorf("%w: %d problem(s) in %s — rerun with --no-verify to project it anyway", core.ErrBrokenChain, len(res.Problems), path)
				}
			}
			st, events, err := core.ReplayFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "replayed %d event(s) from %s\n\n", len(events), path)
			fmt.Fprint(out, core.Snapshot(st))
			fmt.Fprintf(out, "\nassets %d · findings %d · credentials %d · coverage %d · nodes %d · edges %d\n",
				len(st.Assets()), len(st.Findings()), len(st.Credentials()),
				len(st.Coverage()), len(st.Graph()), len(st.Edges()))
			if len(events) == 0 {
				fmt.Fprintf(out, "\nno core events in this log: it predates internal/core, or the run recorded nothing.\n")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&skipVerify, "no-verify", false, "project the log even if its hash chain is broken")
	return cmd
}
