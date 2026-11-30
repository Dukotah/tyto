package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/audit"
)

// newAuditCmd builds `tyto audit` (H8): read the audit trail back and prove it.
//
// Writing the chain was only half the accountability story. This is the half a
// client can act on — and it is read-only: it verifies and copies, and it never
// writes to the log it is checking.
func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Verify and export the tamper-evident audit log",
		Long: "Read an engagement's audit log back and prove the hash chain is unbroken,\n" +
			"or say exactly which record broke it. `export` writes a bundle the client\n" +
			"can verify themselves with any SHA-256 implementation.",
	}
	cmd.AddCommand(newAuditVerifyCmd(), newAuditExportCmd())
	return cmd
}

func newAuditVerifyCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "verify <audit.jsonl>",
		Short: "Prove the audit chain is unbroken, or localise the record that broke it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := audit.VerifyFile(args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				b, err := json.MarshalIndent(res, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "%s\n", b)
			} else {
				printVerifyResult(out, args[0], res)
			}
			if !res.OK() {
				// A damaged accountability record must not exit 0: a CI job or a
				// handover script has to be able to stop on it.
				return fmt.Errorf("%w: %d problem(s) in %s", audit.ErrBrokenChain, len(res.Problems), args[0])
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit the verdict as JSON")
	return cmd
}

func newAuditExportCmd() *cobra.Command {
	var outDir string
	cmd := &cobra.Command{
		Use:   "export <audit.jsonl>",
		Short: "Write a client-verifiable bundle (log + algorithm + verdict)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if outDir == "" {
				return fmt.Errorf("--out is required: the directory to write the bundle into")
			}
			res, err := audit.ExportVerificationBundle(args[0], outDir)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "bundle written to %s\n", outDir)
			fmt.Fprintf(out, "  audit.jsonl  the log, byte for byte\n")
			fmt.Fprintf(out, "  VERIFY.md    how to recompute the chain without trusting tyto\n")
			fmt.Fprintf(out, "  verify.json  tyto's verdict at export time\n\n")
			printVerifyResult(out, args[0], res)
			if !res.OK() {
				// Still exported — the client is entitled to the damaged log — but
				// the exit code says it did not verify.
				return fmt.Errorf("%w: exported, but %d problem(s) found", audit.ErrBrokenChain, len(res.Problems))
			}
			fmt.Fprintf(out, "\nRecord the head hash above out of band at handover: it pins every\n"+
				"record before it, which is what a later rewrite of the whole file cannot fake.\n")
			return nil
		},
	}
	cmd.Flags().StringVar(&outDir, "out", "", "directory to write the verification bundle into")
	return cmd
}

// printVerifyResult renders the human-facing verdict. A broken chain leads with
// the affected records, because that is the only part an operator can act on.
func printVerifyResult(out io.Writer, path string, res audit.Result) {
	fmt.Fprintf(out, "%s\n", path)
	fmt.Fprintf(out, "  %s\n", res.Summary())
	if len(res.Kinds) > 0 {
		fmt.Fprintf(out, "  records by kind:")
		for _, k := range res.SortedKinds() {
			fmt.Fprintf(out, " %s=%d", k, res.Kinds[k])
		}
		fmt.Fprintln(out)
	}
	if res.OK() {
		return
	}
	fmt.Fprintf(out, "\n  %d problem(s), each bound to the record it is in:\n", len(res.Problems))
	for _, p := range res.Problems {
		fmt.Fprintf(out, "  - %s\n", p.String())
	}
}
