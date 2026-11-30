# LOOP-STATE — tyto capability loop

The loop's PICKUP-HERE. **Read this first every iteration; write it last.** It is how
iterations compound instead of re-deriving. The ranked backlog lives in
[`CAPABILITY-AUDIT.md`](CAPABILITY-AUDIT.md); this file is the live position.

---

> **2026-11-30 — next backlog is [`ARMADA-100.md`](ARMADA-100.md).** The Northwind
> ruler is maxed, so "15/15" is no longer progress. ARMADA-100 holds the measured
> tyto-vs-ARTEX gap, the rules an armada must not break (incl. the AGPL clean-room
> rule), and 100 ranked items across 11 parallel-safe lanes. Lane I (measurement)
> runs first; P5/P6 below are carried forward there as I2 and I4.

## Loop doctrine (binding — this is what "a good iteration" means)

1. **Measure or it didn't happen.** A commit must move a benchmark number
   (`proving-ground/bench.py` → `scorecard.json`) OR be measurement/infra that enables
   one (new lab vuln + answer-key class, autonomy tier, etc.). No unmeasured "progress."
2. **Gates before commit.** `go build ./...`, `go vet ./...`, the test suite, and the
   benchmark must all pass. On red: fix or revert. Never commit broken.
3. **One task per iteration.** Take the single highest-value unblocked item from the
   backlog. Smallest task that moves a real number wins. Don't batch.
4. **Lab-only.** Benchmark/exploit work runs ONLY against tyto's own local lab targets
   (self-attested, 127.0.0.1). Never a real or external host. The Scope Guard enforces
   it; don't try to route around it.
5. **Branch, never main.** Commit to `feat/loop-capability`. No auto-merge to main, no
   deploy, no push beyond the feature branch.
6. **Honesty.** If the number didn't move, say so and revert. If a change only *looks*
   right, prove it with the benchmark before claiming it.
7. **Stop and wait for the human if:** blocked needing a decision / credentials / a real
   target, OR 3 iterations pass with no score movement, OR the target score is reached.

**Target score (v1):** coverage **≥ 13/15** and validated **≥ 13/15** on the Northwind
lab, then grow the lab (P6) and raise the bar. Industry-leading is a moving target; the
scorecard is how we chase it honestly.

---

## Current scorecard  (driver: scripted · runner: native)

_Source: `proving-ground/scorecard.json`, regenerated 2026-11-30 on
`armada/wave12-integration` (commit of record: the wave-12 integration merge).
Gate: **PASS**, exit 0, 0 regressions._

| Metric | Value |
| --- | --- |
| **coverage** | **15 / 15 (100%)** — lab solved |
| **validated** | **15 / 15 (100%)** |
| **chain_depth_stages** | **1 / 5** (segmented multi-host lab, item I4 — replaces the coarse 3/3 proxy) |
| **frontier tier** | 1 / 5 found, 1 / 5 proven · **1 / 3 lab hosts reached** |
| **exchanges archived** | **501** (E1) · 40 of 70 validated findings cite one (E3) |
| **evidence artefacts** | **433** content-addressed, 157,991 bytes · **40 / 40 manifests VERIFIED** (H1) |
| **finding quality** | mean **46 / 100**, bar 60 · **31 withheld**, min shipped **70** (H2) |
| raw findings | 136 raw (102 unmatched to a class) |
| autonomous recall (ollama) | **unmeasured** — no local model in this env |

- **Found (15):** all planted classes — reflected-xss · sql-injection · open-redirect ·
  exposed-env · exposed-git · exposed-backup · secrets-in-js · missing-sec-headers ·
  weak-cookie · stale-banner · robots-disclosure · permissive-cors · dangerous-methods ·
  graphql-introspection · admin-creds-comment
- **Missed:** none

> **LOOP PAUSED 2026-11-21 — v1 target exceeded (13/15 → 15/15).** The Northwind lab is
> fully solved on the scripted (arsenal-ceiling) path. Further gains can't be measured
> without new dimensions, which need owner decisions: **P5** (stand up the ollama
> autonomy tier) and/or **P6** (a second, multi-host lab for real chain-depth). Both
> are below.

### Environment notes (this machine)
- **Runner = WSL.** Smart App Control blocks freshly-built unsigned `.exe`s
  (WinError 4551), so the benchmark cross-compiles a Linux ELF and runs lab + tyto
  in WSL. `bench.py` does this automatically (`--runner auto`).
- **Tests** run the same way: `GOOS=linux go test -c -o .bench/<pkg>.test ./pkg`
  then execute the ELF in WSL. Native `go test` is SAC-blocked; WSL has no `go`.
- Baseline before P1 (same WSL runner): **8/15**. P1 added exactly +3.

---

## Backlog position (full detail in CAPABILITY-AUDIT.md)

| # | Task | Moves | Status |
| --- | --- | --- | --- |
| **P1** | Chain discovered params → injection tools | +3 (sqli, xss, redirect) | `[x]` **DONE** (8→11) |
| **P2** | Invoke full web battery (cors/methods/graphql/cookie/apidocs) | +3 | `[x]` **DONE** (11→14) |
| **P3** | secretscan reads credential pairs (HTML comments) | +1 (admin creds) | `[x]` **DONE** (14→15) |
| P4 | Reliable `/backup/` detection (+ kill the flake) | — | `[x]` fixed by WSL runner |
| **P5** | Stand up autonomy tier (ollama) of the benchmark | unlocks axis 5 | `[ ]` **needs owner** |
| **P6** | Second multi-host lab for real chain-depth | fixes axis 3 | `[x]` **done — item I4** |

**NEXT TASK (needs an owner decision — loop paused):**
- **P5** — measure autonomous planning, not just the arsenal ceiling. Needs a local
  model: install Ollama + pull a model, then `bench.py --planner ollama`. Decision:
  which model / is Ollama available on the loop's machine?
- **P6 — DONE as item I4.** `lab-multihost.py` (3 hosts, pivot-token boundary) +
  `answer-key-multihost.json` (5 stage-tagged classes) + a dependency-aware
  `chain_depth_stages` metric. Measured **1/5**; the coarse proxy is deleted.
  Historic note on why it was needed:
- **P6** — the single-host web lab caps `chain_depth` at a coarse 3/3 and can't measure
  recon→foothold→priv-esc→lateral→loot. Needs a second lab host (and an auth/pivot step)
  designed in. Decision: approve building a bigger lab, and its shape.

---

## Iteration log (newest first)

_Template per entry: date · task · score before→after · committed? · notes._

- **2026-11-30 · WAVE 12 INTEGRATION (8 lanes)** · branch `armada/wave12-integration`
  off `feat/loop-capability` (7068e19) · **not pushed, main untouched, owner review
  pending**. Merged in order: `lane-I1`, `lane-c`, `lane-a`, `lane-d`, `lane-e`,
  `lane-h`, `lane-j`, `lane-lab`. **11 items landed:** A1, A4, A5, C1, C2, D5, E1, E3,
  H1, H2, I1, I4, J3.
  **Gates on the integrated tree:** `go build ./...` clean · `go vet ./...` clean ·
  `go test ./...` **86 packages ok, 0 failures** (incl. `cmd/tyto`) · `make eval`
  TestHermeticDemoSuite PASS · `proving-ground/test_bench.py` **41 tests OK** ·
  benchmark **GATE PASS, exit 0, 0 regressions**. gofmt clean on every file the wave
  touched. `go test` ran natively in WSL — the Smart App Control fork/exec failure did
  not reproduce this session.
  **Three merge conflicts, all resolved keeping BOTH lanes' intent, none needing an
  owner decision:** (1) `cmd/tyto/mcp.go` — A1 had moved the MCP body to
  `internal/mcpsrv` while D5 patched the old approval gate in place; D5's always-allow
  block was ported into `internal/mcpsrv/exec.go` at the same point in the admit order.
  (2+3) `proving-ground/bench.py` — lanes E, H and lab all branched before I1's
  scorecard-v2 restructure; I1's tiers/axes/gate structure is kept and E3's proof gate,
  H1's evidence plane and I4's stage/host keys were ported into it, so one scorecard now
  carries all four lanes' numbers.
  **One integration defect found and fixed that no single lane could see:** D5 added a
  10th `guard.DenyCode` (`hard_denied`) *after* A5 froze its remediation table at 9, and
  A5's totality test asserted a hardcoded `9` — so the new code silently fell to the
  generic default arm, whose advice ("call tyto_scope, pick an in-scope target") is
  actively wrong for a floor nothing can clear. `hard_denied` now has its own
  remediation, and the test derives totality from the guard instead of a literal, so the
  next appended code fails the test instead of passing blind.
  **Guard verdict: no lane weakened enforcement.** `internal/audit` has a zero-line
  diff. `internal/guard/guard.go` is +62/-7 and strictly additive: a new `DenyHardDenied`
  verdict as step 0 of `Evaluate`, a behaviour-identical `effectiveRisk()` extraction,
  and `AlwaysAllowed()` which re-runs the whole guard and returns false on any deny.
  Nothing was softened, no override parameter exists, and no `approve: true` path was
  widened.

- **2026-11-30 · I4 multi-host lab + real chain depth** · chain depth **3/3 (coarse,
  single-host proxy) → 1/5 (measured)** · frontier **0/0 → 1/5** · committed on
  `armada/lane-lab` (merged on top of `armada/lane-I1`). Three new things:
  `proving-ground/lab-multihost.py` (northwind-edge 127.0.0.1:8081 dmz, northwind-app
  127.0.0.2:8082 and northwind-db 127.0.0.3:8083 internal, with an application-layer
  pivot-token boundary the internal pair refuses every request without);
  `answer-key-multihost.json` (5 frontier classes tagged recon → foothold → priv-esc →
  lateral → loot, plus the real dependency map); and `chain_depth_stages` in `bench.py`,
  which counts a stage only when it is **proven** and its prerequisites are proven too.
  The old coarse `chain_depth` function, its gate metric and its stale floor of 3 are
  **deleted/pruned**. 40 unit tests (was 22).
  **Honest reading: the number went DOWN and that is the deliverable.** 3/3 was a
  single-host proxy that credited "one validated critical" as full exploitation depth.
  The measured 1/5 is the engine proving the `/diag?host=` command-injection foothold
  (`uid=1001(svc-deploy)`) and stopping: it never read the topology disclosure on
  `/status`, never escalated the planted `sudo NOPASSWD /usr/bin/tar` misconfig, and
  reached **1 of 3** lab hosts. Lateral movement (F5) is deliberately not built in this
  pass, so the lab is a ruler ahead of the engine, which is the right way round.
  Two false credits were caught and fixed before committing: a bare in-scope IP in a
  match string credited `recon` off a `No JWT found` finding and off the boundary's own
  403 body. A test now rejects generic match strings.

- **2026-11-30 · I1 scorecard v2 (retire the solved ruler)** · 15/15 → **regression 15/15
  (frozen) + frontier 0/0** · committed on `armada/lane-I1`. `proving-ground/bench.py`
  now scores per tier (regression = frozen Northwind, must hold; frontier = the only
  progress number), per axis (all six, with an explicit reason on each unmeasured one),
  per driver, timestamped. New `baseline.json` records floors that only ever rise;
  `trend.jsonl` is the append-only history; a lost frozen class or a metric below its
  floor now exits **1** instead of printing 100%. 22 unit tests in
  `proving-ground/test_bench.py` cover the scoring + gate logic. **Honest reading: this
  moved no capability number and was not supposed to — it made the old 15/15 stop
  counting as progress.** Frontier stays 0/0 until I4–I7 plant classes.

- **2026-11-21 · P3 credential pairs** · 14/15 → **15/15** (+1: admin-creds-comment) · committed
  `7a4f63e`. secretscan now detects keyword-gated `user:pass` pairs (HTML comments). **Lab
  solved; loop paused — v1 target exceeded, next steps (P5/P6) need owner decisions.**
- **2026-11-21 · P2 web battery** · 11/15 → **14/15** (+3: permissive-cors, dangerous-methods,
  graphql-introspection) · committed `5923f0d`. `internal/engine/followup.go` now dispatches
  corscheck/httpmethods/graphqlcheck/cookieaudit/apidocs against `service` assets.
- **2026-11-21 · P1 chain params→injection** · WSL 8/15 → **11/15** (+3: reflected-xss,
  sql-injection, open-redirect) · committed. `internal/engine/followup.go` deterministically
  dispatches injection tools (webinject/ssti/sqliexploit/redircheck) against discovered
  `endpoint` assets, planner-independent (hunt omits injection; a fixed planner targets
  only the base host). Also reworked `bench.py` to the WSL runner (SAC workaround) — this
  is why the baseline is now quoted as WSL 8/15, not the earlier native 7/15. Next: P2.
  ⚠️ Found a separate pre-existing bug (NOT in this branch): `internal/blue/coverage/
  coverage.go` on `feat/tyto-blue` is swallowed by the `coverage.*` .gitignore rule and was
  never committed → the pushed blue branch won't build. File backed up to scratchpad;
  needs a gitignore fix + commit on `feat/tyto-blue`. Flagged to owner.
- **2026-11-21 · scaffolding** · n/a → coverage 7/15 (native) · harness + audit + loop
  state built; structured guard `DenyCode` + actionable MCP denial feedback committed as
  the base (`cff93a3`), scaffolding (`426f72f`), both on `feat/loop-capability` off main.
