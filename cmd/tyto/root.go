package main

import (
	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/pkg/version"
)

// newRootCmd builds the tyto command tree.
func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "tyto",
		Short: "AI-orchestrated authorized penetration testing",
		Long: banner() +
			"\ntyto is an operator, not a scanner. A model reads the engagement,\n" +
			"decides what to do next, runs it, and re-plans on what came back.\n" +
			"Offline-capable, every action evidenced, every run replayable.",
		Version:       version.Version,
		SilenceUsage:  true, // don't dump usage on a runtime error
		SilenceErrors: false,
	}
	root.SetVersionTemplate("tyto {{.Version}}\n")
	root.AddCommand(
		newDoctorCmd(),
		newRunCmd(),
		newHuntCmd(),
		newChainCmd(),
		newSweepCmd(),
		newShellCmd(),
		newLabCmd(),
		newBlueCmd(),
		newEngagementCmd(),
		newAuditCmd(),
		newReplayCmd(),
		newAuthorizeCmd(),
		newToolsCmd(),
		newMethodologyCmd(),
		newFeedsCmd(),
		newServeCmd(),
		newProxyCmd(),
		newMcpCmd(),
		newApprovalsCmd(),
		newWatchCmd(),
		newVersionCmd(),
	)
	return root
}
