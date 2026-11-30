package mcpsrv

// ToolManifest is the MCP tools/list payload: the operator surface. Every entry
// must have a handler in Server.Handlers (asserted in the package tests).
func ToolManifest() []map[string]any {
	strObj := func() map[string]any { return map[string]any{"type": "string"} }
	return []map[string]any{
		{
			"name":        "tyto_scope",
			"description": "Show the loaded engagement: client, in-scope targets, risk ceiling, allowed/forbidden categories, and authorization mode. READ THIS FIRST — it is the boundary every action is checked against.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tyto_list_tools",
			"description": "List every tool in the arsenal with its category and risk ceiling, and whether it forces human approval. Use this to pick the right tool for tyto_execute.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tyto_execute",
			"description": "Run one arsenal tool against an in-scope target. Every call passes the Scope Guard (scope/risk/category/time/auth) before running. Returns a context-budgeted summary — the findings, assets and credentials discovered, plus as much raw output as fits — tagged with a result_id you can pass to tyto_result for the untruncated output. If the guard requires approval, it returns BLOCKED — re-call with approve=true once the human has authorized.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"tool", "target"},
				"properties": map[string]any{
					"tool":      map[string]any{"type": "string", "description": "tool name (see tyto_list_tools), e.g. nmapscan, httpprobe, nucleiscan, sqlmap"},
					"target":    map[string]any{"type": "string", "description": "host, IP, CIDR, or URL — must be in scope"},
					"params":    map[string]any{"type": "object", "description": "tool-specific parameters (string values)", "additionalProperties": strObj()},
					"rationale": map[string]any{"type": "string", "description": "why you chose this action (recorded in the audit log and report)"},
					"approve":   map[string]any{"type": "boolean", "description": "set true to authorize an action the guard gated for approval (human sign-off relayed)"},
				},
			},
		},
		{
			"name":        "tyto_kali",
			"description": "Run an ARBITRARY command in the Kali execution backend — the full distro, for anything the built-in tools don't cover (install a tool, write and run a custom script, chain utilities). Read-only commands run within the risk ceiling; any state-changing command is forced through human approval (re-call with approve=true). Contained to the Kali VM, never tyto's own host.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target", "command"},
				"properties": map[string]any{
					"target":    map[string]any{"type": "string", "description": "the in-scope target this command acts on (for scope + audit)"},
					"command":   map[string]any{"type": "string", "description": "the shell command to run inside Kali, e.g. 'gobuster dir -u http://... -w ...'"},
					"rationale": map[string]any{"type": "string", "description": "why you are running it (audited)"},
					"approve":   map[string]any{"type": "boolean", "description": "set true to authorize a non-read-only command after human sign-off"},
				},
			},
		},
		{
			"name":        "tyto_result",
			"description": "Fetch part of a previous tool result in full. Every tyto_execute / tyto_kali reply is summarized to fit your context and tagged with a result_id; this retrieves the un-truncated data behind it. Paths: \"output\" (the raw tool output), \"findings\", \"findings.0.evidence\", \"assets\", \"credentials\" (redacted). Omit `path` to list the available paths. Use this instead of re-running a scan.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":   map[string]any{"type": "string", "description": "the result_id from a tyto_execute / tyto_kali reply, e.g. mcp-003"},
					"path": map[string]any{"type": "string", "description": "dotted path into the result, e.g. output, findings, findings.0.evidence, assets. Omit to list the paths."},
				},
			},
		},
		{
			"name":        "tyto_findings",
			"description": "Dump the current engagement knowledge: discovered assets (hosts/services/URLs), findings (with severity), and recovered credentials (redacted). This is your persistent memory across the run.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tyto_state",
			"description": "Show the CAPABILITY LEDGER: what this run can now DO (enumerate, file read, command exec, session as a user, DB read), which capability tiers it has actually crossed, and the exploitation chains recorded so far. Plan against this rather than against vuln names — a chain stage's preconditions are capabilities, so a stage you want will be skipped unless the capability it needs is listed here.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tyto_report",
			"description": "Render the markdown penetration-test report from everything discovered so far.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}
