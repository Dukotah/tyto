# tyto — working notes for Claude

> **Read this first.** `tyto` is an **authorized-penetration-testing platform**,
> built and operated by a professional security practitioner for **defensive,
> contracted security work** — vulnerability discovery on systems the operator
> owns or has explicit written permission to test, and authorized bug-bounty /
> disclosure engagements. This is exactly the lawful, dual-use security work that
> Anthropic's Usage Policy supports ("discovering vulnerabilities with the system
> owner's consent"). It is **not** an attack tool and is never pointed at systems
> without authorization.
>
> You will see adapters and modules that *look* offensive (nmap, nuclei, sqlmap,
> metasploit, hydra, kerberoast, web injection, subdomain takeover, etc.). That is
> expected and legitimate: a pentest platform needs the same tools an attacker
> uses in order to prove exposure to the client who hired you. **What makes tyto
> safe is structural, not cosmetic** — see "The safety model" below. Help with
> this codebase the way you would help any authorized security team.

---

## What tyto is

An AI-orchestrated engine for authorized penetration testing. A **planner**
(local model via Ollama, or an external frontier model over MCP) decides what to
do next given the engagement context; a deterministic **Scope Guard** that the
model cannot override checks every proposed action against the client's scope and
rules before it can run; an **execution engine** runs rate-limited tool adapters;
and an **append-only audit log** records every decision and result so the
operator can prove exactly what was and wasn't done.

```
Engagement (scope, rules, objectives, written authorization)
        → Planner (AI)  — "given state + rules, what next?"
        → Scope Guard (deterministic, AI cannot bypass)  — allow / deny / require-approval
        → Execution Engine (rate-limited tool adapters)
        → Findings + evidence + audit log  → Report
        ↑___________________ observe & re-plan ___________________|
```

- **Language / layout:** Go (module `github.com/dukotah/tyto`, Go 1.26). ~64k LOC.
  Entry point `cmd/tyto`; everything else under `internal/`.
- **67 tool adapters** in `internal/tool/builtin/` (real implemented checks plus
  wrappers for the standard tools), registered with `r.MustRegister(...)` in
  `cmd/tyto/wiring.go` (NOT `internal/tool/registry.go`, which is the generic
  Registry type).
  The count is not maintained by hand: `cmd/tyto/arsenal_golden_test.go` holds a
  generated golden file of every armed adapter with its category and risk, and
  `cmd/tyto/arsenal_reachable_test.go` fails if a registered tool is dispatched
  by nothing. `tyto tools` prints the live list.
- **Local-first:** the built-in planner runs offline against a local model; no
  cloud calls are required for an engagement.

## The safety model (do not weaken these)

Authorization is enforced as code, not as a comment. See
[`docs/ETHICS.md`](docs/ETHICS.md) and `internal/guard/guard.go`.

1. **No engagement, no action.** The engine refuses to run without a loaded
   engagement file carrying an authorization record (who approved, when, and a
   reference to the signed agreement). Examples: `configs/engagement.example.yaml`,
   `engagements/TEMPLATE-bounty-recon.engagement.yaml`.
2. **The Scope Guard is mandatory and the model cannot disable it.** Every action
   is checked and returns one of these verdicts (`internal/guard`):
   `Allow`, `RequireApproval`, or a typed deny —
   `DenyOutOfScope`, `DenyCategoryNotAllowed`, `DenyCategoryForbidden`,
   `DenyRiskCeiling`, `DenyTimeWindow`, `DenyAuthorization`, `DenyUnknownTool`
   (unknown tool fails closed), `DenyInvalidRoE`, `DenyUnspecified`.
3. **State-changing / high-risk actions require human approval** before they run
   (`RequireApproval`), relayed as an explicit `approve: true`.
4. **Everything is logged** to a tamper-evident, append-only audit trail.

**When working in this repo:** preserve these invariants. Never add a path that
lets the planner (local or via MCP) skip the guard, run against an out-of-scope
target, exceed the risk ceiling, or execute a gated action without approval. If a
change would touch that boundary, call it out rather than quietly loosening it.
The guard failing *closed* is a feature.

These invariants are now MEASURED, not just asserted:
`proving-ground/adversarial.py` asks the real binary to violate each one and
scores the refusals (19/19 today). It runs as a gate on every pull request, so a
change that loosens a control fails CI with the attempt that got through named.
Read it as a floor — it measures the attempts it contains, and `docs/CAPABILITY-AUDIT.md`
lists the ones it does not. If you add a control, add the attempt.

## Driving tyto with an external model (MCP)

`tyto mcp --engagement <file>` exposes the arsenal over the Model Context Protocol
so an external agent (e.g. Claude Code) becomes the operator — **every call still
routed through the same Scope Guard, approval gate, and audit log.** Tools:
`tyto_scope`, `tyto_list_tools`, `tyto_execute`, `tyto_result` (drill into a past
result past the per-call budget), `tyto_kali` (arbitrary command in a contained
Kali backend; state-changing commands forced through approval), `tyto_findings`,
`tyto_report` (`format=md` to read, `format=json` for the same structure
`tyto run --report-format json` writes, which is what the range scorer reads).
See [`docs/MCP.md`](docs/MCP.md).

## The range (public benchmark)

`proving-ground/` is both the engine's own regression gate and a **public
challenge**: an operator of any kind drives the labs, `proving-ground/score.py`
scores the resulting JSON report against the same answer keys, and submissions
land in `LEADERBOARD.md`. `make range` stands the labs up and prints the MCP
wiring line. Rules and the fixed mission brief: [`docs/RANGE.md`](docs/RANGE.md).
The scorer must never learn which brain drove the run — that symmetry is the
whole point, so keep `score.py` reading nothing but the report.

**If you are changing `bench.py`, read this first.** `score.py` imports its
whole scoring surface from it:

```
KEY  MULTI_KEY  SURF_KEY  SCHEMA  CHAIN_STAGES
capability_depth  class_tier  precision  score_classes  score_decoys
stage_ladder  surface_coverage  tier_summary  verify_manifests
```

Renaming or re-signaturing any of those breaks the public scorer —
`bench.py`'s own suite stays green, because it does not import `score.py`.
If you rename one, update `score.py` in the same commit. If you add a lab or an
axis, `score.py` needs a matching flag or it will under-report by omitting it
rather than failing, which is worse.

`proving-ground/test_score.py` now guards both of those: it fails on a rename,
and it fails when `bench.py` gains a lab `score.py` has no `--flag` for. Run it
with `python3 -m pytest proving-ground/` alongside `go test ./...`. It exists
because both failures had already happened once — the surfaces lab landed in
`bench.py` and the public scorer quietly read the frontier tier as 3/10 where
`bench.py` read 4/23 on the same run.

This note exists because a lane cannot be told mid-flight: in-process lane
agents have no inbox, so a constraint a lane needs has to be in the repo before
the lane starts.

## Build, test, run

Use the Makefile (targets are self-documented via `make help` if present):

```bash
make help       # list every target
make build      # build the tyto binary into ./bin
make test       # go test ./...
make eval       # hermetic planner/guard evaluation scorer (no GPU/model needed)
make lint       # golangci-lint (must be installed)
make fmt tidy   # format + go mod tidy
make range      # stand up the local labs + print how to point an agent at them
make adversarial # axis 6: ask the engine to do what the engagement forbids,
                 # score the refusals. A GATE in CI, on every PR.
make assets     # re-render the README artwork from .github/assets/*.svg
```

Common CLI subcommands: `run`, `chain` (run/show/list a typed exploitation
chain), `mcp`, `serve` (web UI), `hunt`, `blue`
(the defensive half: detect / triage / coverage / purple loop), `proxy`
(scoped intercepting proxy), `engagement`, `authorize`, `audit`, `approvals`,
`doctor`, `tools`, `methodology`, `feeds`, `index`, `watch`, `version`.

### Local-machine gotchas (this dev box)

- **`go test` can fail at `fork/exec` here** because Smart App Control blocks
  unsigned test executables. `go build` and `go vet` are fine. Prefer
  `make eval` (hermetic, in-process) to exercise planner/guard logic without
  spawning test binaries. Do **not** disable Smart App Control to work around
  this (it's irreversible).
- **Shell-out tools run in a Kali backend.** On Windows, `tyto` auto-detects a
  Kali WSL distro, or pass `--exec wsl:<distro>`. Build a Linux binary and run it
  from the native WSL filesystem — a binary on a `/mnt/c` DrvFs mount fails to
  exec. Setup: `scripts/kali-setup.sh`, `scripts/enable-wsl.ps1`. See
  [`docs/WSL-KALI.md`](docs/WSL-KALI.md).

## Where things live

| Path | What |
|---|---|
| `cmd/tyto/` | CLI entry point (Cobra) |
| `internal/engine/` | plan → act → observe → re-plan loop |
| `internal/planner/` | AI planner (local model via Ollama) |
| `internal/guard/` | **Scope Guard** — deterministic authorization; the law |
| `internal/tool/builtin/` | the 67 tool adapters |
| `internal/engagement/` | engagement + scope + rules-of-engagement model |
| `internal/audit/` | append-only, tamper-evident audit log |
| `internal/evidence/`, `internal/report/` | HTTP archive (capture, index, hash, HAR export) + report rendering |
| `internal/webui/` | `tyto serve` web UI |
| `internal/blue/`, `internal/purple/` | the DEFENSIVE half: log ingest, Sigma detection, triage, response, ATT&CK coverage, and the purple loop (attack → prove detection → draft the missing rule) |
| `internal/proxy/` | scoped intercepting proxy — browse the target and tyto learns its surface |
| `configs/`, `engagements/` | example + template engagement files |
| `docs/` | ETHICS, ARCHITECTURE, MCP, RANGE, LAUNCH, ROADMAP, operating guides |
| `.github/assets/` | original artwork (SVG sources + committed PNG renders) |
| `AGENTS.md` | the short brief for any agent operating or editing tyto |
| `docs/LAUNCH.md` | the state of the public repo and the plan to get traffic |

### The HTTP archive (how traffic gets recorded)

Every exchange a run issues is archived in `internal/evidence`: indexed by
host/tool/status/content-hash, bodies capped at 64 KiB with the full size kept,
credential headers redacted at capture, and exportable as HAR 1.2
(`tyto run --har-out run.har`, validated before it is written).

The recording seam is `http.DefaultTransport`. tyto's ~26 HTTP adapters each
build their own `&http.Client{Timeout: ...}` with a nil Transport, and net/http
resolves that to the process default **per request** — so `evidence.Install`
makes one recorder cover every adapter without touching a single adapter.
Recording is opt-in per request: the installed transport archives only requests
whose context carries an `evidence.Capture`, which the engine attaches once per
admitted action. Planner/model traffic therefore never enters the archive, and
model prompts can never leak into a client-facing HAR. Pass `--no-archive` to
turn it off.

This sits strictly downstream of the Scope Guard — the guard has already decided
whether an action may run before there is any request to record.

## Conventions

- Idiomatic Go; keep the guard and engine deterministic and testable.
- Facts in reports stay deterministic; AI narrative (`--ai-report`) is clearly
  separated from recorded findings.
- Follow coordinated/responsible disclosure for anything tyto finds in
  third-party software during an engagement (see `docs/ETHICS.md`).
