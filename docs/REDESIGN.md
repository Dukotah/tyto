# tyto v2 — the redesign

**Written:** 2026-12-02 · **Status:** proposal, nothing built ·
**Supersedes:** [`ARMADA-100.md`](ARMADA-100.md) as the thing we work from.

ARMADA-100 asked *"what is ARTEX-class and tyto is not?"* and answered with 100
items of platform surface. That was the wrong question, because most of that
surface is multi-tenant plumbing we will never use. This doc asks the only
question that matters now:

> **Claude is the operator. What does Claude need from tyto that it does not have,
> in order to finish a pentest it currently cannot finish?**

The answer is not more adapters, a UI, or Postgres. It is five things, and tyto
has none of them.

---

## 0. What tyto is for, now

A **private** arsenal and world model for an authorized pentest driven by Claude
Code — one operator (me), one box, Claude Opus in the lead seat with subagents
fanned out under it. Public-facing posture is dropped: no leaderboard, no site,
no marketing README, no multi-tenancy, no notification channels, no "platform."

The range stays, because it is the only ruler we have, and the whole redesign is
judged by one number.

### The north-star metric

The frontier lab is a five-stage chain across three hosts:
`recon → foothold → priv-esc → lateral → loot`.

**Today any operator — our planner, or Claude over MCP — reaches `recon` and
stops: 1 of 5.** Measured 2026-12-03 from a clean checkout and written down in
[`BASELINE.md`](BASELINE.md), which is the reproducible version of this claim.
(An earlier draft of this doc said "foothold". The engine does prove one
foothold-*class* finding, but tyto's own capability ledger grants recon only,
and the ledger is the metric this plan is judged by.) Every phase below has to
move that number or it does not ship.
Nothing else (LOC, adapter count, docs, UI) is evidence of progress.

---

## 1. Why it stops at foothold — the five gaps

This is the whole diagnosis. The planner is not the bottleneck. **The tool cannot
express the second half of a pentest.**

### Gap 1 — No sessions. Every call is one-shot.

`tyto_execute` and `tyto_kali` run a command and return its output. There is no
shell that stays open, no HTTP session that keeps its cookies, no authenticated
context that survives a call. But priv-esc, lateral movement and looting *are*
stateful: you land a shell, you look around, you escalate in that shell, you
reuse the identity you just stole.

A one-shot tool call can win a foothold. It can never do what comes after.
**This alone caps us at 1/5 and no amount of planner quality changes it.**

### Gap 2 — No reach. One host is all we can touch.

Lateral movement means routing through the host you already own: a SOCKS proxy
out of the foothold, a port-forward, a tunnel. We have no pivot concept at all
(`grep -ri socks` returns nothing in `internal/tool`). The internal tier of our
own lab is, by construction, unreachable — not "hard", unreachable.

### Gap 3 — Loot is not carried forward.

`internal/state/credential.go` records credentials, but nothing *uses* them. The
chain is mostly "take the thing you found on host A to host B". Creds, tokens,
cookies, keys and hashes need to be first-class, typed, queryable and
re-presentable to any later action, automatically.

### Gap 4 — Claude gets a transcript, not a world model.

Tool output comes back as text against a per-call budget. The model's picture of
the engagement therefore lives in its context window, and is lost or compacted
away. What it needs is to **ask questions of the engagement**: what is
unexplored, what is reachable, what did we not try on this service, what proves
finding X, what blocks stage 4. That is a query surface over shared state, and it
is also what makes context compaction harmless.

### Gap 5 — Subagents cannot share one engagement.

State is an in-process `sync.RWMutex` map. Two `tyto mcp` processes are two
different worlds. So "Opus leads, four subagents sweep in parallel" — the thing
my harness is already good at — is impossible today: they would each build a
private, divergent picture and write conflicting audit logs.

**Design consequence, and the core bet of v2:** do not build an agent runtime
inside tyto the way ARTEX did (107 files of workers, sessions, blackboard,
compaction). I already have an agent runtime — Claude Code. tyto's job is to be
the **shared, concurrent, auditable world model and arsenal** that runtime
drives. That is a smaller, better-factored product than ARTEX, and it is
strictly more capable in the only configuration I actually run.

---

## 2. The shape of v2

Five layers, one direction of dependency, no cycles.

```
  surfaces      mcp (primary)   cli   read-only watch/TUI
                      |          |          |
                      v          v          v
  orchestration   leases · budgets · claims · agent identity
                      |
                      v
  capability      tools (manifest + evidence contract)   sessions   pivots
                      |
                      v
  policy          in-scope? · authorized? · kill switch        (thin, pure)
                      |
                      v
  core            event log (append-only, hash-chained)
                        -> world model (projection: assets, services,
                           findings, loot, coverage, chain stages)
```

### Core: the event log is the only writer

tyto already has an append-only hash-chained audit log. v2 promotes it from a
*record of what happened* to **the single source of truth**: every action,
result, finding, credential and decision is an event; the world model is a
projection rebuilt from events; the audit log stops being a parallel artifact to
keep in sync. One append path, one `fsync`, one truth.

This is the piece that makes everything else fall out cheaply:
- **concurrency** — N agents append; the projection merges deterministically.
- **replay** — rebuild any engagement's state at any point, for free.
- **report integrity** — the report is a projection too, so "the report can only
  say what the log can prove" stops being a convention and becomes a type.
- **compaction safety** — the model's context is a cache, not the state.

Storage behind one port: file-backed by default, SQLite for anything that wants
indexes. Postgres never (it is ARTEX's multi-tenant requirement, not ours).

### Capability: sessions are a peer of tools, not a tool

Three kinds, each long-lived, named, and recorded:
- **shell session** — a process channel into a target (reverse shell, SSH, Kali
  exec backend) that stays open across calls, with a transcript.
- **http session** — cookie jar + auth state + base URL; every adapter can run
  "inside" it, which is how authenticated testing becomes possible at all.
- **pivot** — a route (SOCKS/port-forward) registered as a *named network path*,
  so any later tool call can say "reach it through foothold-1" without knowing how.

Tools get a **manifest** (declared inputs, what it touches, what evidence it must
produce) and run out-of-process against a session or a pivot. A tool that returns
no evidence returns an *advisory* finding, never a validated one — enforced at the
boundary. (This kills the 30-of-31 "I had nothing to test" noise findings for
free, and lets the quality gate finally default to on.)

### Policy: small, and at the edge

Two hard rules, nothing else:
1. **No engagement with an authorization record, no action.**
2. **Target must resolve into the loaded scope** (with the existing
   out-of-scope carve-outs).

Plus a kill switch, and an approval prompt for a short list of genuinely
destructive verbs. **Deleted:** the category matrix, the four-level risk ceiling,
the nine typed deny codes and the remediation table that explains them to the
model. They were built as the product's identity; in practice they are either
turned up to "allow" so the job can finish, or they block the job. Scope +
authorization + log is the real compliance boundary, and it is the one a court
or a client would care about.

Risk does not disappear — it becomes an **annotation on the event** (so the log
and report can say "this action was destructive-class"), not a gate that has to
be negotiated mid-engagement.

### Orchestration: leases, not workers

The lead agent claims a subtree of the world model (`host:app-host`,
`service:8082/http`); claims are events, so they are visible, expiring and
conflict-free. A per-agent budget (requests/sec, wall clock, spend) is enforced
here. No planner, no worker pool, no blackboard — Claude Code supplies all of
that already.

### Surfaces: MCP is the product

- **`tyto mcp`** — primary and first-class. Grows from 6 tools to the set the
  gaps above imply: `tyto_query` (ask the world model), `tyto_session_*`,
  `tyto_pivot_*`, `tyto_loot`, `tyto_claim`.
- **`tyto` CLI** — engagement lifecycle, the deterministic sweep (today's `hunt`),
  report, replay, verify-log. Not an autonomous mode.
- **`tyto watch`** — read-only live view for me, over the projection.

---

## 3. What gets deleted

Deleting is most of the design work. Current tree, counted 2026-12-03:
**43 packages** under `internal/`, 27 docs, **~61k LOC** of non-test Go, **66 tool
adapters**. (An earlier draft of this doc undercounted all four: it was written
against a checkout 84 commits stale, before the wave-6 surface lanes, the
blue/purple half and the intercepting proxy landed on `main`. The thesis survived
the recount; the inventory did not.)

| Cut | Why |
| --- | --- |
| `internal/planner` + `internal/eval` | The local Ollama planner is the weak path that shaped the whole architecture. Claude is the planner. |
| `internal/engine` (as an autonomous loop) | Becomes a thin executor; the loop lives in the agent runtime. |
| `internal/webui`, `internal/consoleapi`, `cmd/tyto/serve.go` (64 KB), `site/`, `server.json` | A console for nobody. Replaced by read-only `watch`. Revisit only if I miss it. |
| `LEADERBOARD.md`, `site/index.html`, the public-challenge framing | Public posture is dropped. **Correction:** `internal/bounty` is *kept and promoted* — see §7. What dies is the public bounty *posture*, not the bounty capability. |
| `internal/pgstore`, `internal/migrate` | Postgres is ARTEX's multi-tenancy requirement, not mine. |
| Guard taxonomy (`internal/guard` risk/category/deny-code surface) | See Policy above. Keep ~100 lines of it. |
| `docs/` 23 → 6 | ETHICS, ARCHITECTURE, MCP, RANGE, OPERATING, REDESIGN. The 5 roadmap/armada/loop-state docs and `CAPABILITY-AUDIT` collapse into this one. |
| README marketing surface | Already started: ASCII banner in, generated artwork and vanity badges out. |

| Keep, unchanged, because it is the good part | |
| --- | --- |
| `internal/tool/builtin/*` — 66 adapters | The arsenal. Re-wrapped in manifests, not rewritten. |
| `internal/blue`, `internal/purple` | The defensive half (ATT&CK coverage, Sigma-style detection, the purple loop). ARTEX has no equivalent; it is a differentiator, and it is already merged on `main`. |
| `internal/proxy` | A scoped intercepting proxy with its own CA and a surface-learning path. See the phase 7 note: the traffic plane is *mostly already here*. |
| `internal/evidence` | Request/response capture bound to findings; the proof layer. |
| `internal/audit` | Becomes the core event log. |
| `internal/state` graph | Becomes the projection. |
| `proving-ground/` | The ruler. Ported first, never broken. |
| `internal/hunt`, `internal/triage`, `internal/bounty` | The bounty lane (§7). Deterministic breadth sweep + signal triage + payable-class value gate. |
| `internal/report`, `internal/cvss`, `internal/triage` | Deliverable quality is already ahead of ARTEX. |

---

## 4. Phases — strangler, on `main`, range-gated

Each phase ends with the range run by Claude over MCP, and states the chain depth
it achieved. A phase that does not move the number, or that regresses 15/15 on the
regression lab, does not merge.

| # | Phase | Ships | Target |
| --- | --- | --- | --- |
| 0 | **Pin the ruler** | Range runs from a clean checkout (fix the untracked-engagement-fixture trap); baseline chain depth recorded honestly. | 1/5 baseline, reproducible |
| 1 | **Core** | Event log promoted to source of truth; world model as projection; storage port; replay + verify. Old engine writes through it. | 1/5 held, nothing regressed |
| 1b | **Bounty profile** (§7) | Program profile as the authorization record; identifying-header injection; budget governor + deadman + digest; submission artifacts. Independent of phases 2-3. | first unattended weekend run |
| 2 | **Sessions** | Shell + HTTP sessions, long-lived, recorded; adapters can run inside one. `tyto_session_*`. | **3/5** — priv-esc reachable |
| 3 | **Reach + loot** | Pivots as named routes; loot store first-class and auto-presented. `tyto_pivot_*`, `tyto_loot`. | **5/5** — chain closed |
| 4 | **The world model as an interface** | `tyto_query`; tool results return deltas, not transcripts; evidence contract enforced; quality gate on by default. | 5/5 with less context burned |
| 5 | **Fan-out** | Claims/leases, agent identity, budgets; one engagement, many Claude subagents. | 5/5, measurably faster |
| 6 | **Deletions + docs** | Everything in §3 removed; docs collapsed; policy shrunk. | smaller tree, same number |
| 7 | **Traffic plane** (cheaper than it looks) | `internal/proxy` already exists on `main`: a scoped intercepting proxy with its own CA that learns the target's surface as you browse. So this phase is **wiring, not building** — route the proxy's exchanges into the event log, then add replay/mutate from captured traffic. The ARTEX gap doc called this a from-scratch port; it is not. | new finding classes |
| 8 | **Skill packs** (optional) | Methodology as Claude-readable `SKILL.md` packs instead of Go — `internal/methodology` becomes files my subagents load. | better operator, zero Go |

Phases 2 and 3 are the whole point for client work. Phases 0-1 exist so they are
safe, 4-6 are cleanup, 7-8 are upside. **Phase 1b is the cheapest real output in
the whole plan** — it needs core and the governor, nothing else, and it turns
leftover weekend usage into submissions.

---

## 5. Rules carried over unchanged

- Authorized targets only. Capability work runs against `proving-ground/` on
  127.0.0.1, self-attested.
- No mass/indiscriminate targeting, no EDR/detection evasion built to defeat a
  defender, no destructive or supply-chain payloads. ARTEX ships an
  `edr-bypass-re` skill pack; we still do not port it.
- ARTEX is AGPL-3.0 and tyto is Apache-2.0: **clean-room only** — read its docs
  and behaviour, never copy its code.
- Every phase that increases autonomy keeps scope + authorization + log intact.
  The thinner policy is still enforced in code, not in a comment.

---

## 6. Open questions for me

1. **Shell delivery.** Sessions need something to attach to. Our own listener, or
   lean on Metasploit's session layer for reverse shells and wrap it? Wrapping is
   faster and uglier; our own is a week and composes with pivots properly.
2. ~~Does `tyto run` survive as a non-interactive deterministic sweep?~~
   **Answered by §7: yes.** `hunt` is the breadth engine the bounty lane runs on,
   and it is the thing that makes a weekend run affordable. It stays.
3. **How much of `internal/oob`** (out-of-band collaborator) is load-bearing for
   real findings vs. built because ARTEX had one?

---

## 7. Two modes, one build — pentest and bug bounty

**Yes, the same build does both, and the bounty lane is the cheaper half.** They
are the same engagement abstraction: scope, an authorization record, an arsenal,
a world model, an event log, evidence-bound findings. What differs is thin enough
to be a *profile* on the engagement, not a second product.

Half of it already exists on `main` and ARMADA-100 never noticed: `internal/hunt`
(deterministic no-LLM breadth sweep over a wildcard, pure function, resumable,
precision-over-recall), `internal/bounty` (payable-class value gate that withholds
missing-header/version-banner noise), `internal/triage`, and
`engagements/TEMPLATE-bounty-recon.engagement.yaml`. Wildcard scope works today —
a `domain` scope entry already matches every subdomain under it
(`internal/engagement/scope.go:63`).

### What actually differs

| | client pentest | bug bounty |
| --- | --- | --- |
| Scope | enumerated assets in a signed SOW | published program wildcard + the program's exclusion list |
| Authorization | client-signed grant | self-attested + **policy URL and a snapshot hash of the policy as it read the day of the run** |
| Rules | mine and the client's | **the program's**, and they are not negotiable |
| Posture | depth-first, attended, small surface | breadth-first, unattended, hundreds of hosts |
| Success | coverage + a client report | payable classes only — noise has *negative* value (reputation, account bans) |
| Ceiling | the full chain, exploitation authorized | **minimum proof, then stop** |
| Output | client report | per-finding submission draft + dedup check |
| Economics | tokens are noise against the engagement fee | tokens *are* the budget |

### What the bounty profile needs that v2 doesn't have yet

1. **The program profile is the authorization record.** A `mode: bounty`
   engagement carries the policy URL, a hash of the policy text as captured, and
   the program's rules as *enforced fields*: `max_rps`, `max_concurrent`,
   `required_headers`, `forbidden_classes`, and
   `automated_scanning: allowed | restricted | prohibited`. **This is where the
   policy layer earns its keep** — not as a category matrix I negotiate with
   mid-run, but as program-rule compliance I cannot accidentally break at 3am.
   `prohibited` means the unattended lane refuses to start and only passive
   classes are available. `restricted` means hunt's light classes only.
2. **Identifying-header injection at the transport.** One hook in the evidence
   transport (the same seam `evidence.Install` already owns), so every single
   request in a bounty engagement carries the program's required marker
   (`X-Bug-Bounty: <handle>`). Non-optional in bounty mode: it is what makes the
   traffic attributable to me instead of indistinguishable from an attack.
3. **A budget governor and a deadman.** Wall clock, total request count, per-host
   RPS, and a token/spend ceiling, with checkpoint-and-resume (free, from the
   event log) and a hard stop that writes a digest. This is the whole
   "leftover usage on a Friday" requirement: start it, cap it, read the digest.
4. **A triage gate between the cheap sweep and the model.** `hunt` does breadth
   with zero model calls; only signals over a threshold wake a Claude subagent to
   go deep on one host. That ordering is what makes an unattended weekend
   affordable — the model is the scarce resource, not the scanner.
5. **Dedup and submission artifacts.** A submission needs a repro (the captured
   exchange already is one), a severity, a check against my own prior
   submissions, and a program-shaped writeup. Keep `internal/bounty`'s render
   gate: an unpaid missing-header report costs reputation, so withholding noise
   is a *feature* of the output path.
6. **Proof, not exploitation.** Bounty mode stops at the minimum demonstration:
   no data pull beyond a single proving record, no persistence, no lateral
   movement, no chaining into the internal tier. Pentest mode allows the chain
   because a client bought it. Same engine, different ceiling — and this is the
   one place a hard ceiling is genuinely worth keeping rather than deleting.

### Honest risks

- **Most wide programs restrict or ban automated scanning.** Running unattended
  on one of those risks an account ban, not a bounty. Hence rule 1: the profile
  encodes the program's stance and the build enforces it, per program.
- **Unattended + production third-party + exploitation is the combination that
  causes real damage.** Phase 1b therefore ships the governor and the
  proof-only ceiling *before* it ships autonomy, and the unattended lane never
  gets sessions or pivots (phases 2-3) — those stay attended, client-work only.
- Scope enforcement gets *stricter* here, not looser. An out-of-scope touch in a
  client engagement is embarrassing; in a bounty program it is a ban.

### What this means for sequencing

The bounty lane needs **core (phase 1) plus the governor — and nothing from
phases 2, 3 or 7.** It can land immediately after core, which makes it the first
thing in this plan that produces real output. The pentest chain (sessions,
pivots, loot) is the bigger build and the slower payoff.
