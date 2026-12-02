# MCP server — drive tyto with an external agent (Claude Code / Opus)

`tyto mcp` exposes the arsenal over the **Model Context Protocol** (stdio
JSON-RPC 2.0) so an external agent becomes the operator: it plans, adapts, and
chains tools natively, while tyto stays the **body**. Every tool call is routed
through the **same deterministic Scope Guard, approval gate, and audit log** the
autonomous engine uses — so "full access" never means "bypass scope." The guard
is the law; the agent cannot override it.

This is the supervised way to put a frontier model in the operator's seat
instead of the local planner, when offline operation isn't required.

---

## Why

The built-in planner is bounded by whatever **local** model you can run. The MCP
server replaces that brain with the agent on the other end of the protocol
(e.g. Claude Code driven by Opus), without weakening any safety invariant:

- unknown tool → **DENY** (fail closed)
- out-of-scope target → **DENY**
- risk / category / time / authorization over the ceiling → **DENY**
- a `RequireApproval` verdict, or a tool's `ApprovalGater` (the `kali`
  arbitrary-command tool for any non-read-only command) → **BLOCKED** until a
  human authorizes, relayed as `approve: true`; the guard re-checks scope/risk
  on the approved run
- every decision, action and result is written to the tamper-evident audit log

## Run it

```bash
tyto mcp --engagement path/to/engagement.yaml [--exec <backend>] [--audit <path>] \
         [--approvals <path>] [--report-out <path>]
```

- `--engagement` (required) — the engagement YAML. Its scope and rules of
  engagement are what the guard enforces for the whole session.
- `--exec` — where shell-out tools run: empty = host (auto-detects a Kali WSL
  distro on Windows), or `wsl:<distro>`. Same resolution as `tyto run`.
- `--audit` — audit log path (default `<engagement-id>.mcp.audit.jsonl`).
- `--approvals` — durable approval queue and operator question channel
  (default `<engagement-id>.approvals.json`). Persisting it is what lets you
  clear a gate from another terminal while the driver is blocked on it.
- `--report-out` — also WRITE the structured JSON report to this file every time
  the driver renders one (`tyto_report` with `format=json`). Without it an
  agent-driven session's result exists only in the driver's own context: the
  model reads it, acts on it, and it is gone when the process exits. With it the
  result is a file — which is what anything that has to CHECK the run needs, from
  the range scorer to a report pipeline to you. Written atomically, so reading it
  mid-session cannot catch half a document.

stdout carries **only** protocol frames; all human/log output goes to stderr, so
the channel is never corrupted.

## Wire it into Claude Code

```bash
claude mcp add tyto -- /path/to/tyto mcp --engagement /path/to/engagement.yaml
```

Then restart the session; the `tyto_*` tools load and the agent can drive an
engagement. Point it at a different engagement by removing and re-adding with a
new `--engagement`.

> Build note (WSL): `go` may only be on the Windows side. Cross-compile a Linux
> binary (`GOOS=linux GOARCH=amd64`) and run it from the native filesystem — a
> binary on a `/mnt/c` DrvFs mount fails to exec. See [WSL-KALI.md](WSL-KALI.md).

## The seven tools

| Tool | Purpose |
|---|---|
| `tyto_scope` | Show the engagement: client, in-scope targets, risk ceiling, allowed/forbidden categories, authorization mode. Read first — it's the boundary every action is checked against. |
| `tyto_list_tools` | List the arsenal with each tool's category + risk ceiling, and whether it forces human approval. |
| `tyto_execute` | Run one registered tool against an in-scope target. Passes the guard, then returns a context-budgeted summary of output + findings + assets + credentials, tagged with a `result_id`. Gated actions return `BLOCKED` until re-called with `approve: true`. |
| `tyto_kali` | Run an **arbitrary** command in the Kali backend — the full distro, for anything the built-in tools don't cover. Read-only commands run within the ceiling; any state-changing command is forced through human approval. Contained to the Kali VM, never tyto's own host. |
| `tyto_findings` | Dump accumulated assets, findings (with severity) and recovered credentials (redacted). The agent's persistent memory across the run. |
| `tyto_report` | Render the report from everything discovered so far. `format=md` (default) is the human report; `format=json` is the same structure `tyto run --report-format json` writes, which is what the range scorer reads (`proving-ground/score.py`). |
| `tyto_result` | Fetch part of a previous result in full, by `result_id` + dotted `path` (`output`, `findings`, `findings.0.evidence`, `assets`, `credentials`). The drill-down behind the per-call budget below. |

### `tyto_execute` arguments

```json
{ "tool": "nmapscan", "target": "10.0.0.5", "params": {"ports": "1-1000"},
  "rationale": "service enumeration", "approve": false }
```

`tool` and `target` are required. `params` is a string→string map of
tool-specific options. `rationale` is recorded in the audit log and report.
`approve: true` authorizes an action the guard gated for approval (human
sign-off relayed). Risk and category are taken from the **authoritative** tool
metadata; the agent's self-declared values never gate.

### Result budget (context economy)

A single nuclei or gobuster run can emit megabytes. When a frontier model is the
operator, its **context window** is the scarce resource, so every adapter result
passes through a summarizer with a hard per-call byte ceiling
(`TYTO_MCP_RESULT_BYTES`, default **8192**; floor 1024). The reply keeps the
structured part — status, counts, findings, assets — and gets whatever raw output
fits, then points at the rest.

Nothing is discarded. The complete output is written to the audit log (the
evidence of record) exactly as before, and the last 64 results stay drillable for
the session:

```json
{ "id": "mcp-003", "path": "output" }        → the full, untruncated blob
{ "id": "mcp-003", "path": "findings.0.evidence" }
{ "id": "mcp-003" }                          → list the available paths
```

Measured: a 1,048,576-byte tool output becomes an 8,180-byte reply (0.78% of
raw), and `tyto_result {id, path:"output"}` returns all 1,048,576 bytes.

`tyto_result` is a read-only fetch of data a guard-approved action already
produced, so it adds no new action and changes no verdict. Credentials and
session cookies are redacted on the way out, as in the summary.

### Denials carry a machine-readable remediation

A denial is final — `approve: true` relays human sign-off for a `RequireApproval`
verdict and has **never** overridden a deny. What used to be missing was a
structured answer to "so what do I do now?", which is why a refused call tended to
be followed by a blind retry. Every one of the 9 `guard.DenyCode` values now
appends a `remediation` object to the denial reply:

```
DENIED by Scope Guard [out_of_scope]: target "evil.example.com" is not in scope
...
remediation (machine-readable):
{
  "deny_code": "out_of_scope",
  "change": "target",
  "fix": "Re-call with `target` set to one of allowed_targets, or a host or path under one of them. Widening the scope needs the operator and fresh written authorization.",
  "approve_clears": false,
  "driver_retryable": true,
  "operator_action_required": false,
  "allowed_targets": ["http://127.0.0.1:8080", "127.0.0.1"]
}
```

| Field | Meaning |
|---|---|
| `change` | the one input to change: `target`, `tool`, `wait`, or an `engagement.*` path when only the operator can act |
| `fix` | the imperative one-liner |
| `approve_clears` | whether `approve: true` would clear it — **false for all 9 codes** |
| `driver_retryable` | whether the agent can fix it itself and re-call |
| `operator_action_required` | whether clearing it needs a human to amend (and re-authorize) the engagement |
| `allowed_targets` / `allowed_tools` / `allowed_categories` / `forbidden_categories` / `risk_ceiling` / `attempted_risk` / `time_windows_utc` | the substitutions, derived from the live engagement + registry |

This is friction reduction, **not** an enforcement change. The remediation is
computed read-only *after* the guard has decided, from the same engagement the
guard enforces, and alters no verdict: the same actions are denied, the agent is
just told what to do about it. Offered substitutes are filtered through the same
scope, ceiling and category rules, so following the advice cannot produce a second
denial.

### Human kill-switch

Two independent gates stand between the agent and a dangerous action:

1. **tyto's guard** — deterministic scope/risk/category/time/authorization,
   fails closed, cannot be argued with.
2. **The host's tool-permission prompt** — Claude Code asks the human before the
   agent may call `tyto_kali` (and any other tool the human gates), which is how
   a human sign-off reaches an approval-gated action.

## Execution path (identical to the engine)

Each `tyto_execute` / `tyto_kali` call walks the same order as the engine's
admit → execute → commit:

```
resolve tool  →  guard.Evaluate  →  [approval gate]  →  tool.Execute
                      │                   │                  │
                   fail closed       BLOCKED unless      fold findings/assets/
                   on DENY           approve:true        creds into state
                      └─────────────── audit.Record every step ──────────────┘
```

## Example session

```
tyto_scope                              → read the boundary
tyto_list_tools                         → see the arsenal
tyto_execute {dnsenum, example.com}     → recon, folds assets into state
tyto_execute {httpprobe, http://…}      → fingerprint
tyto_execute {nucleiscan, http://…}     → scan
tyto_kali {target, "nmap -sV …"}        → arbitrary tool (approval-gated)
tyto_findings                           → review accumulated knowledge
tyto_report                             → client-style markdown report
```

## Safety & scope

The MCP server changes **who** plans, not **what is permitted**. It refuses to
act against any target not explicitly in-scope for the loaded engagement, exactly
like the rest of tyto. See [ETHICS.md](ETHICS.md). Authorized testing only.
