package main

// `tyto mcp` — thin Cobra shim over internal/mcpsrv, which holds the whole MCP
// server (stdio JSON-RPC 2.0, the scope-guarded tool surface, the approval gate
// and the audit writes). This file only parses flags and injects the process's
// armed registry, risk classifier and guard tool snapshot; the safety invariants
// live in internal/mcpsrv and internal/guard.

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/mcpsrv"
)

type mcpOptions struct {
	engPath    string
	exec       string
	auditPath  string
	queuePath  string
	reportPath string
}

func newMcpCmd() *cobra.Command {
	o := &mcpOptions{}
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve the tyto arsenal to an MCP client (Claude Code/Opus as the operator)",
		Long: "Expose tyto's scope-guarded tool arsenal over the Model Context Protocol\n" +
			"(stdio). An external agent (e.g. Claude Code driven by Opus) becomes the\n" +
			"operator and drives a full engagement, while every tool call is routed\n" +
			"through the same Scope Guard, approval gate, and audit log as the engine.",
		Args: cobra.NoArgs,
		RunE: o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.engPath, "engagement", "", "path to engagement YAML (required) — defines scope + rules the guard enforces")
	f.StringVar(&o.exec, "exec", "", `where shell-out tools run: ""=host (auto-detects Kali WSL on Windows), "wsl:<distro>"`)
	f.StringVar(&o.auditPath, "audit", "", "audit log path (default: <engagement-id>.mcp.audit.jsonl)")
	f.StringVar(&o.queuePath, "approvals", "", "durable approval queue + operator question channel (default: <engagement-id>.approvals.json) — clear it out-of-band with `tyto approvals`")
	f.StringVar(&o.reportPath, "report-out", "", "also WRITE the structured JSON report here every time the driver renders one — the agent-driven equivalent of `tyto run --report-out`, so a session's result survives the session")
	return cmd
}

func (o *mcpOptions) run(cmd *cobra.Command, _ []string) error {
	if o.engPath == "" {
		return fmt.Errorf("--engagement is required")
	}
	return mcpsrv.Run(cmd.Context(), mcpsrv.Options{
		EngagementPath: o.engPath,
		Exec:           o.exec,
		AuditPath:      o.auditPath,
		ApprovalPath:   o.queuePath,
		ReportPath:     o.reportPath,
		Registry:       defaultRegistry(),
		// Item F3: hand the credential-reuse engine the session's state once it
		// exists, so it can resolve a credential handle out of the run's own
		// quarantined store instead of being passed a secret.
		WireState:     wireCredReuse,
		Classifier:    defaultClassifier(),
		Snapshot:      toolSnapshot,
		DetectKaliWSL: detectKaliWSL,
	})
}
