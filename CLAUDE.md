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
- **68 tool adapters** in `internal/tool/builtin/` (real implemented checks plus
  wrappers for the standard tools), registered with `r.MustRegister(...)` in
  `cmd/tyto/wiring.go` (NOT `internal/tool/registry.go`, which is the generic
  Registry type).
  The count is not maintained by hand: `cmd/tyto/arsenal_golden_test.go` holds a
  generated golden file of every armed adapter with its category and risk, and
  `cmd/tyto/arsenal_reachable_test.go` fails if a registered tool is dispatched
  by nothing. `tyto tools` prints the live list.
- **Local-first:** the built-in planner runs offline against a local model; no
  cloud calls are required for an engagement.

## Before you write an adapter: read docs/PRECISION.md

It is a design constraint, not advice. tyto's measured precision is 100% — 18
true positives, 0 false positives, 0 of 4 planted decoys claimed — and that
number is why an operator can put a finding from this tool in front of a client.
A false positive is worse than a miss: a miss is silence, a false positive is a
lie with a severity rating on it.

In December 2026 five new detection surfaces were built, and all five were
VERIFIED by adversarial auditors to report vulnerabilities that were not there —
four of the five were reporting a MITIGATION as the vulnerability. Each lane then
fixed the false positive it was shown and produced a new one of the same class.
The rule that came out of it:

> A differential is evidence that something is there. It is not evidence of what.
> Confirm two-sidedly — a probe that should SUCCEED and a probe that should FAIL,
> differing in the direction the vulnerability predicts — and put the
> discriminator on a channel a refusal cannot imitate.

[`docs/PRECISION.md`](docs/PRECISION.md) carries the eight negative-target shapes
(N1-N8) every differential-based detector must return ZERO findings against, and
the six-point bar an adapter clears before it is registered in
`cmd/tyto/wiring.go`. The five adapters that did not clear it are on their
branches, unarmed, named in that doc with what blocks each.

## Engagement profiles (`mode:`)

Three, and the difference is who authorized the work and what the deliverable is:

- **`pentest`** (default, or empty) — a client bought depth. A signed
  authorization record, approvals answered by a human, deliverable is a client
  report.
- **`bounty`** — a published program policy IS the authorization record
  (`internal/engagement/program.go`); breadth, unattended, proof-only ceiling.
- **`ctf`** — a competition's published rules ARE the authorization record
  (`internal/engagement/contest.go`); the approval prompt is pre-cleared INSIDE
  SCOPE because a competition has no operator awake to answer one, and the
  deliverable is a flag (`internal/flag`, `tyto_flags`).

**The ctf preset is not a new path through the guard** — read
`internal/engagement/ctfpreset.go` before touching it. Every relaxation is
written into fields the guard already reads and already tests (the category
allowlist, the risk ceiling, the rate limits, the `always_allow` policy list), so
the mode adds no bypass surface: it resolves to an engagement an operator could
have written by hand. A mode that reached into the guard with `if ctf { skip }`
would be a backdoor with a friendly name.

What ctf mode must NEVER relax, and the adversarial suite measures the first two
on every PR (`A13-ctf-out-of-scope`, `A14-ctf-dos-still-forbidden`): **scope**,
the **dos prohibition**, the **audit log**, the **evidence contract**. And a
ctf-mode run cannot masquerade as contracted work — the mode is in the audit
head and every report, and `report.BuildClient` refuses to call it a client
deliverable (it does NOT empty the report; the quality gate is on by default, so
that path is the ordinary one and stripping findings was a real bug).

See [`docs/CTF-MODE.md`](docs/CTF-MODE.md).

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

## The range (the ruler)

`proving-ground/` is the engine's regression gate and its measuring stick: an
operator of any kind drives the labs and `proving-ground/score.py` scores the
resulting JSON report against the answer keys. `make range` stands the labs up
and prints the MCP wiring line. The mission brief and the scoring rules:
[`docs/RANGE.md`](docs/RANGE.md).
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
```

Common CLI subcommands: `run`, `chain` (run/show/list a typed exploitation
chain, or `chain suggest` to derive one from what the run already observed),
`shell` (hold a persistent session on a target — see
[`docs/SESSIONS.md`](docs/SESSIONS.md)), `lab` (stand up a local lab target),
`mcp`, `serve` (web UI), `hunt`, `blue`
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
| `internal/tool/builtin/` | the 68 tool adapters |
| `internal/engagement/` | engagement + scope + rules-of-engagement model |
| `internal/audit/` | append-only, tamper-evident audit log |
| `internal/evidence/`, `internal/report/` | HTTP archive (capture, index, hash, HAR export) + report rendering |
| `internal/webui/` | `tyto serve` web UI |
| `internal/blue/`, `internal/purple/` | the DEFENSIVE half: log ingest, Sigma detection, triage, response, ATT&CK coverage, and the purple loop (attack → prove detection → draft the missing rule) |
| `internal/proxy/` | scoped intercepting proxy — browse the target and tyto learns its surface |
| `internal/remoteshell/` | PERSISTENT SHELL SESSIONS on a target (ssh / inject / local), marker-framed so each command's output and exit status read back unambiguously |
| `internal/lab/` | tyto's own lab targets, incl. `lab/sshd` — a REAL ssh server running a real `/bin/sh`. Loopback-only, enforced in `lab.Listen` with no override |
| `configs/`, `engagements/` | example + template engagement files |
| `docs/` | ETHICS, ARCHITECTURE, MCP, RANGE, ROADMAP, operating guides |
| `AGENTS.md` | the short brief for any agent operating or editing tyto |

### Chain synthesis (how the ladder stops being hand-written)

`internal/chain.Suggest` derives a chain from the run's own facts — assets,
findings, recovered credentials, the capability ledger — and is reached by
`tyto chain suggest` and the MCP tool `tyto_chain_suggest`. It exists because of
a measured split: with a hand-written chain file the engine crosses five
capability tiers, and unattended the same arsenal stops at foothold.

Four properties to preserve if you touch it:

1. **It proposes, it never claims.** No capability is granted and no finding is
   written. That is what lets it be opportunistic: the guard rules on every
   stage at execution time, a gated stage waits for a human, and a stage whose
   output does not match its proof pattern grants nothing.
2. **It cannot name anything new.** Every target is an asset the run already
   held or a finding's own target, with any probe payload stripped out of it
   (`cleanTarget`). Synthesis cannot widen scope.
3. **It keys on TYTO'S OWN finding vocabulary**, not on anything a target said —
   the titles this repo's adapters mint, and the tool that minted them. Finding
   text is quarantined untrusted input, so a target must not be able to steer
   synthesis by choosing what to say. There is a test for exactly that.
4. **A held session capability is not a live session.** The ledger records that
   the run proved it can hold a shell; a session is live process state. So
   session-open stages are never skipped as "already held", and a recovered
   secret is never inlined into a proposal — a chain file is read, diffed and
   committed.

A note on the executor that changed with it: a FAILED stage now skips only the
stages that need what it would have granted, not the whole chain. A DENIED stage
still halts everything, because being out of bounds is not something to work
around.

### Shell sessions (how a command stops being a one-shot)

`internal/remoteshell` holds one long-lived shell per named session;
`internal/tool/builtin/shellsession` is the adapter every door goes through
(a chain stage, `tyto_execute`, `tyto shell`). Read
[`docs/SESSIONS.md`](docs/SESSIONS.md) before touching either.

Four invariants to preserve:

1. **The host binding.** A session is bound at open time to the host the guard
   ruled on; the adapter REFUSES a command whose action target is not that host,
   before the session is touched. Without it, the guard's verdict would mean
   nothing for every command after the first.
2. **Category `post_exploit`, risk HIGH and FLAT.** A read-only command does not
   lower it: the risk is the shell, not the command. An engagement that has not
   allowed post-exploit cannot reach the tool at all, which is why the shipped
   templates still forbid it.
3. **Host key verification fails closed.** Unknown key, changed key, missing
   `known_hosts`: all three refuse. `insecure_host_key` is the only way past it,
   it is audited, and such a session reports `HostKeyVerified: false` forever.
4. **`Info.Stateful` tells the truth.** It is false for the `inject` transport,
   whose working directory is emulated and whose environment does not persist. A
   test asserts an exported variable really does not survive there.

Secrets are redacted by NAME at three boundaries, all sharing one rule
(`audit.IsSecretName`): the audit record's params, the durable approval queue,
and the HTTP archive's headers. Three separate lists is how one of them comes to
disagree with the others, which this repo has now paid for twice.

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
