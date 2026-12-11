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
			"description": "The arsenal INDEX: how many tools are armed in each guard category and the risk ceiling of each category. Call with {category} to get the tool names inside one category. To pick a tool for a task, prefer tyto_find_tools{intent} — it searches the whole arsenal and returns the few that fit.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{},
				"properties": map[string]any{
					"category": map[string]any{"type": "string", "description": "optional guard category (e.g. recon, scan, exploit, identity) — returns the tool names in it. Omit for the index."},
				},
			},
		},
		{
			"name":        "tyto_find_tools",
			"description": "Find the right arsenal tools for what you are trying to do, instead of reading the whole inventory. Describe the intent in your own words (\"test for sql injection in a login form\", \"enumerate smb shares\", \"check tls cipher strength\") and get back the best-matching tools, each with its guard category, risk ceiling, methodology phase and why it exists. Deterministic in-process search over tool names, categories and tyto's methodology catalog — no network call. An empty result means the arsenal does not cover it: use tyto_kali.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"intent"},
				"properties": map[string]any{
					"intent": map[string]any{"type": "string", "description": "what you want to accomplish, in plain words"},
					"limit":  map[string]any{"type": "integer", "description": "how many tools to return (default 8, max 20)"},
				},
			},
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
			"name":        "tyto_ask_operator",
			"description": "Ask the human operator a question instead of guessing. Use it whenever the next step depends on something you do not actually know: a credential to try, whether a host or path is in scope, or a go/no-go on an intrusive step. The question is recorded durably and the run BLOCKS on it — you get WAITING until the operator answers (they may answer from their own terminal, even after you restart), then the same call returns the answer. Never invent a credential, a target or a go-ahead that you could have asked for. Asking is not an action: it touches no target and passes through no gate.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{},
				"properties": map[string]any{
					"question": map[string]any{"type": "string", "description": "what you need to know, as one specific question. Re-sending the same text polls it rather than asking twice."},
					"kind":     map[string]any{"type": "string", "description": "credential | scope | go_no_go | other — what sort of answer you need"},
					"context":  map[string]any{"type": "string", "description": "what you were doing and why the answer is needed (recorded with the question)"},
					"id":       map[string]any{"type": "string", "description": "poll a question you already asked, e.g. ask-7c21f9a0b3d1 — omit 'question' when polling"},
				},
			},
		},
		{
			"name":        "tyto_pending",
			"description": "List every gated action that is waiting on a human decision, each with the exact request, why the guard gated it, its blast radius, and who has or has not cleared it. Approvals are DURABLE: a gate you hit before a disconnect is still here, and an approval the operator gave out-of-band (from the CLI) shows up as cleared. Call this instead of guessing whether you were approved, and instead of asking the operator the same question twice.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tyto_approve",
			"description": "Record the operator's decision on one queued request from tyto_pending. This is the same relayed human sign-off as approve=true on tyto_execute — only call it when the human has actually said yes (or no). It runs nothing: re-attempt the action afterwards and it executes once, after the Scope Guard is re-checked. A refusal is recorded too, so you are told no instead of re-asking. It cannot clear a denial, and the operator can equally clear it with `tyto approvals approve <id>`.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":      map[string]any{"type": "string", "description": "the approval id from tyto_pending or from a BLOCKED reply, e.g. apr-1f3c9a0b2d44"},
					"approve": map[string]any{"type": "boolean", "description": "true (default) to authorize, false to record the operator's refusal"},
					"by":      map[string]any{"type": "string", "description": "who signed off, if the operator named themselves (recorded as a relayed claim, not as proof)"},
					"note":    map[string]any{"type": "string", "description": "why they decided that (recorded with the decision)"},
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
			"name":        "tyto_state",
			"description": "Re-orient in one call: the whole run state as compact JSON — the engagement boundary, the typed asset graph grouped by kind, the per-service technique frontier split into tested vs still-open directions, the coverage rollup, the findings, and the ranked next actions from tyto's methodology. Call this after a context compaction instead of replaying the transcript. Read-only: it changes no verdict and is not an action.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{},
				"properties": map[string]any{
					"scope": map[string]any{"type": "string", "description": "all (default) | graph | frontier | coverage | findings | next. For what the run can now DO (the capability ledger chain preconditions are written in), call tyto_capabilities."},
				},
			},
		},
		{
			"name":        "tyto_findings",
			"description": "Dump the current engagement knowledge: discovered assets (hosts/services/URLs), findings (with severity), and recovered credentials (redacted). This is your persistent memory across the run.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "tyto_capabilities",
			"description": "Show the CAPABILITY LEDGER: what this run can now DO (enumerate, file read, command exec, session as a user, DB read), which capability tiers it has actually crossed, and the exploitation chains recorded so far. Plan against this rather than against vuln names — a chain stage's preconditions are capabilities, so a stage you want will be skipped unless the capability it needs is listed here.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name": "tyto_chain_run",
			"description": "Run a multi-stage EXPLOITATION CHAIN: a declared ladder of stages, each with the capabilities it requires, the action it runs, the regexp that proves it worked, the state it carries forward, and the capabilities it grants. " +
				"Use this instead of a sequence of tyto_execute calls when the stages depend on each other — a chain carries a token, a credential or a host from one stage into the next by ${name} substitution, so the value a later stage uses is the value an earlier stage actually produced rather than one you retyped. " +
				"Every stage is re-checked by the Scope Guard at the moment it would run, with its substitutions already applied, so a target that only appears after substitution cannot smuggle a stage past a check. A denied stage STOPS the chain; a stage whose preconditions are not held is skipped; a stage that runs but whose proof regexp does not match grants NOTHING. " +
				"The result is the stage ladder, the capability ledger, and the measured chain depth, all of which reach tyto_report and tyto_capabilities.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{},
				"properties": map[string]any{
					"chain": map[string]any{"type": "string", "description": "path to a chain JSON file (see proving-ground/chains/). Omit if you are passing `stages`."},
					"stages": map[string]any{"type": "string", "description": "the chain composed inline, as a JSON array of stage objects: [{\"id\":\"s1\",\"name\":\"...\",\"action\":{\"tool\":\"httpprobe\",\"target\":\"http://127.0.0.1:8080\",\"params\":{},\"rationale\":\"...\"},\"requires\":[{\"kind\":\"enumerate\"}],\"proof\":\"regexp the output must match\",\"carries\":[{\"name\":\"token\",\"pattern\":\"token=(\\\\S+)\"}],\"gains\":[{\"kind\":\"command_exec\"}]}]. " +
						"Capability kinds come from tyto_capabilities. A stage's target and params may reference carried state as ${name}."},
					"id":        map[string]any{"type": "string", "description": "chain id for the ledger and the audit trail (default: auto-assigned)"},
					"name":      map[string]any{"type": "string", "description": "short human description of what the chain is trying to prove"},
					"approve":   map[string]any{"type": "boolean", "description": "set true to authorize the stages the guard gates for approval (human sign-off relayed). Without it such a stage is HELD with its blast-radius preview and nothing is granted."},
					"rationale": map[string]any{"type": "string", "description": "why you are running this chain (audited)"},
				},
			},
		},
		{
			"name":        "tyto_chain_show",
			"description": "Read a chain WITHOUT running it: the stage ladder with each stage's preconditions, guard verdict, outcome and gained capability, the blast-radius preview of anything gated, the state carried between stages, and the measured depth. Pass {chain} to read a chain file before you run it; omit it to see every chain run in this session. Read-only.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{},
				"properties": map[string]any{
					"chain": map[string]any{"type": "string", "description": "path to a chain JSON file. Omit for this session's chains."},
				},
			},
		},
		{
			"name": "tyto_flags",
			"description": "CTF MODE ONLY: the flag-shaped strings this session has collected out of everything the arsenal captured, each with the tool, target and action that produced it, plus the surrounding text it was cut from. " +
				"These are CANDIDATES, not confirmed captures: the flag format is public, so a challenge's own instructions, a planted decoy, or your own payload coming back all match it — a candidate marked as an echo is text this run SENT, and submitting one of those to a scoreboard is the classic mistake. " +
				"Nothing is submitted for you: a scoreboard is event-specific and a wrong submission can cost points. " +
				"On a non-CTF engagement this says so rather than returning an empty list, because a flag is not a thing a client engagement produces. Read-only.",
			"inputSchema": map[string]any{
				"type": "object", "required": []string{}, "properties": map[string]any{},
			},
		},
		{
			"name": "tyto_chain_suggest",
			"description": "PROPOSE the next exploitation chain from what this session has already observed — the assets discovered, the findings the adapters reported, the credentials recovered, and the capabilities the ledger holds. " +
				"Returns a ready-to-run stage array you can hand straight to tyto_chain_run. " +
				"Use it before composing stages by hand: it wires each stage's preconditions to the rung below it, attaches the proof pattern that decides whether a capability is granted, carries the values one stage produces into the next, orders grants before the stages that need them, and skips any capability the run already holds. " +
				"It cannot widen scope — every target it names is an asset this run already saw — and it claims nothing: the guard still rules on every stage at execution time, a gated stage still waits for a human, and a stage whose output does not match its proof grants nothing. " +
				"Run the proposal, then call this again: the second pass starts from the rung the first one actually crossed. Read-only; it executes nothing.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{},
				"properties": map[string]any{
					"max_stages": map[string]any{"type": "integer",
						"description": "cap the proposal (default 12)"},
				},
			},
		},
		{
			"name": "tyto_report",
			"description": "Render the penetration-test report from everything discovered so far. " +
				"format=md (default) for the human report; format=json for the same structured " +
				"report `tyto run --report-format json` writes, which is what the proving-ground " +
				"scorer reads.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"format": map[string]any{
						"type":        "string",
						"enum":        []string{"md", "json"},
						"description": "md (default) or json",
					},
				},
			},
		},
	}
}
