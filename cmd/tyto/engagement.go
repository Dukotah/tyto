package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/bountygate"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/marker"
)

func newEngagementCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "engagement",
		Short: "Work with engagement files",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "validate <file>",
		Short: "Validate an engagement file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			eng, err := engagement.Load(args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "OK: %s for %s — %d objective(s), %d in-scope, %d out-of-scope, max_risk=%s\n",
				eng.ID, eng.Client, len(eng.Objectives),
				len(eng.Scope.InScope), len(eng.Scope.OutOfScope), eng.RoE.MaxRisk)
			// In bounty mode the program profile IS the authorization record, so
			// validate must show what was pinned and what will be enforced — a
			// malformed profile has already failed above, before any run.
			if eng.BountyMode() {
				fmt.Fprintf(cmd.OutOrStdout(), "bounty mode: %s\n", eng.Program.Summary())
				if gate, ok := bountygate.For(eng); ok {
					if err := gate.StartUnattended(); err != nil {
						fmt.Fprintf(cmd.OutOrStdout(), "note: %v\n", err)
					}
					fmt.Fprintf(cmd.OutOrStdout(), "every request will carry %s\n", marker.Describe(eng.Program.Headers()))
				}
			}
			return nil
		},
	})
	return cmd
}
