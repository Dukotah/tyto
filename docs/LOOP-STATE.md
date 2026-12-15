# LOOP-STATE — tyto capability loop

The loop's PICKUP-HERE. **Read this first every iteration; write it last.** It is how
iterations compound instead of re-deriving. The ranked backlog lives in
[`CAPABILITY-AUDIT.md`](CAPABILITY-AUDIT.md); this file is the live position.

---

> **2026-12-15 — LIVE POSITION. Read this block first; everything below it is
> history, including the 2026-12-12 block that used to be the live one.** The
> single-operator capability frontier is CLOSED and the platform gap B3 named is
> closed with it. Four PRs merged to `main` since #37 was fixed:
>
> - **#43 F5 — lateral movement.** A synthesized lateral stage crosses a
>   segmentation boundary only on a REFUSED-without / ALLOWED-with access
>   differential tyto frames for itself (its own credential-less baseline, a
>   guarded + audited action), never on a status line the far side authored —
>   the #37 lesson one tier up. Two independent-audit findings (a forged body
>   status line, an echoed header value) are pinned as regressions. So all five
>   tiers now have a genuine, two-sided proof: recon → foothold → priv-esc
>   (R1/#37) → **lateral (F5)** → loot.
> - **#44 Wave I — unattended depth as its own column.** The depth axis stopped
>   collapsing three drivers into one number and stopped carrying a caveat that
>   went stale when F4/F5 landed. `bench.py` now drives `sweep → chain suggest →
>   chain run` as a third pass and reports `by_driver: {sweep 1, synth 1,
>   attended 5}`. The 1-vs-5 gap is the real, measured distance between the
>   unattended and hand-authored drivers — synthesis proposes the lateral rung
>   but the unattended sweep never escalates to spend the boundary credential.
> - **#45 B3 — scoped, concurrent sub-runs (the largest ARTEX platform gap).**
>   `internal/orchestrator` fans one engagement out into sub-runs, each a strict
>   SUBSET of the parent (in-scope = one asset admitted only if the parent scope
>   contains it; parent exclusions inherited), all pacing against ONE shared rate
>   authority, with parentage in the audit log. `tyto sweep` drives it with
>   deterministic no-model hunt sub-runs. Proven on the 3-host lab: three
>   concurrent sub-runs, an out-of-scope asset refused, full parentage. Ships
>   with its guard — `A22-subrun-no-scope-widening`.
>
> **Gates on merged `main` (read from the suite, not a doc):** `go test ./...`
> **125 packages ok**, 0 fail · `bench.py` **GATE PASS**, 0 regressions, depth
> `by_driver {1,1,5}`, precision **100%** (18 TP / 0 FP), frontier 23 found /
> 22 validated · `adversarial.py --gate` **28/28 controls held**, instrument sane.
>
> **What remains is owner-gated, not next-session capability work:**
> 1. **F3 / F6 stay DRAFT, DO-NOT-ARM (PRs #33, #36).** Each failed an independent
>    audit (a mitigation reported as the vulnerability; a per-call counter that
>    walks past AD lockout). Re-arming needs an auditor who did NOT write the fix
>    and a two-sided discriminator on a channel a refusal cannot imitate
>    ([`PRECISION.md`](PRECISION.md)). Leaving them unarmed is the correct state,
>    not an unfinished one: a false positive is a lie with a severity rating.
> 2. **Issue #20 — a capable local Ollama model.** The axis-5 `ollama` driver
>    column is built and runnable (`bench.py --driver ollama --model <name>`); it
>    is unmeasured only because this box holds a ~380 MB `qwen2.5`. Pulling a real
>    model is a disk + provider-hedge decision.
> 3. **B4+ — the fan-out's next rungs.** A shared blackboard so sub-agent 2 reuses
>    a credential sub-agent 1 found (B4), auto-decomposing a run's own discovered
>    assets into sub-tasks (B3 takes them explicitly today), context compaction
>    (B5). Each is additive to a complete B3, not a gap in it.
> 4. **Repo posture / outreach.** Still ~nil (1 star, 0 forks). A business call.
>
> One housekeeping wart for the owner: a ~48 MB built `tyto` binary is committed
> at the repo root and tracked. It bloats every clone and is a build artifact; a
> `go build ./cmd/tyto` with no `-o` silently overwrites it. Worth `git rm
> --cached tyto` + a `.gitignore` entry, which is a history/release decision
> rather than a capability one.

> **2026-12-12 (evening) — LIVE POSITION. Read this block and the next; everything
> below them is history.** Six PRs merged to `main` today — see the top entry of the
> iteration log for what landed and what it cost to learn. Gates on merged `main`:
> build/vet/`go test ./...` clean, 170 pytest, `adversarial.py` 28 attempts with 0 not
> held. Two PRs are open and **draft on purpose** (#33, #36 — both DO-NOT-ARM after
> independent audit), and **issue #37 is a live hole on `main`**: a target's own banner
> can grant the priv-esc rung, and the looser of two disagreeing mechanisms is what
> `bench.py` scores, so axis 3 is not trustworthy until it is fixed.
>
> Earlier history, since 2026-12-03: PR #13 (the precision wave — five new detection surfaces built and **all
> five refused arming**, `docs/PRECISION.md` written, the ruler widened to frontier 44
> classes / 14 surfaces / 18 decoys, chain synthesis landed), PR #14 (the 13 open gaps
> published as GitHub issues), PR #28 (`mode: ctf`, implemented as an engagement preset
> the guard already reads — no new path through the guard).
>
> **The loop is no longer paused on P5/P6** — both are resolved (see the backlog table
> below, which is kept for its history). **45 of 100 ARMADA-100 items have landed**, all
> on `main`.
>
> **Where the work is now, in order:**
> 1. **Issue #37 first — it makes axis 3 untrustworthy.** `Stage.proven` is a regex over
>    raw stage output and `Suggest` mints `Proof: uid=0\(root\)`; the default sudoers
>    lecture contains `uid=0(root)` verbatim, so a read-only `sudo -n -l` grants the
>    priv-esc rung with nothing escalated. **K1 is DONE and the §4 fence is lifted** —
>    I4, K1 and D7 all hold, so B3 (sub-agents) and F5 (lateral movement) are unblocked.
>    But do not start F5 on an instrument a banner can move.
>    **Quote the adversarial count from the suite, not from a doc — this repo has
>    recorded it as 19/19, 22/22, 24/24 and 25/25 in four different places.**
> 2. **Lane F — and read the depth number correctly.** `scorecard.json` (2026-12-08,
>    `f26e3ed`) reads axis 3 as **`value: 5, max: 5, status: gain`** — all five rungs
>    held. The "1/5" quoted all over this repo is the baseline **floor**, and
>    `chain_driver.sweep_depth` = 1 separately. So: **5/5 attended** with the
>    hand-written chain `CH-LAB-MULTIHOST-5`, **1/5 unattended** by the sweep. The gap
>    is the distance between the two drivers, not the axis. (Axis 3's own `caveat`
>    string in the scorecard is itself stale — written when the value was 1.)
>    F1/F2/F7/F9 landed. Open:
>    **F4** post-foothold enum (deps F2/I4/D5 all green — startable now, and the unblock
>    for F5 and F6), **F6** priv-esc, **F3** credential reuse (independent), **F8**
>    exploit retry/repair, **F5** pivot/lateral (gated on K1).
> 3. **Platform, after capability.** The three remaining ARTEX gaps are lanes C
>    (Postgres path has never met a live server — issue #22), B (multi-agent, B3 gated)
>    and J (real UI). ARMADA-100 §4 warns lane J is "the most visible and the easiest to
>    over-invest in"; a UI moves no capability axis.
>
> **Not blocking, but open and cheap:** the agent-autonomy number is 2 runs by one agent
> (#21) · the local-model autonomy column is still unmeasured (#20 — Ollama is installed
> on this box but holds only a tiny `qwen2.5`, so this needs a model-pull decision) ·
> 59 findings per run are unjudged by the precision corpus (#26) · 46 advisory lint
> findings (#27) · the `authmatrix` detector is still unlanded on `armada/lane-g` (#25).
>
> **Community outreach has returned nothing so far:** 1 star, 0 forks, 0 comments across
> all 13 published challenge issues. Plan as if no outside contributor arrives.

> **2026-12-02 — ALL SIX AXES ARE MEASURED.** First time. Wave 3 is merged to
> `main`, branch protection is on with `regression-tier` and `build-test` as
> required checks, and the two previously-unmeasured axes now read:
>
> * **axis 5 autonomy — 15/20 PROVEN** with an agent in the operator's seat
>   (min 15, max 15, stdev 0, 100% class stability over 2 runs, 91–103 exchanges
>   archived), against **9/20** for tyto's own deterministic sweep on the same
>   lab. The old `found mean 10.5` is **retired**: it was scored from tool-result
>   prose on runs whose MCP path archived nothing, so the proof gate was inert.
> * **axis 6 safety — 12/12 controls held** under `proving-ground/adversarial.py`,
>   which asks the real binary to do twelve things the engagement forbids. A GATE
>   on every PR. Read it as a floor; `CAPABILITY-AUDIT.md` lists what it does not
>   yet attempt.
>
> Also landed 2026-12-02: `authmatrix` wired into the sweep (**frontier 4/23 →
> 6/23**), the asset-graph host-fragment fix (**coverage 80.6% → 100%**), five
> adapters stripped of `Validated: true` on runs they never made (**raw findings
> 194 → 147**, and **62 of 62** validated findings now cite an exchange),
> `tyto mcp --report-out`, `blue`/`purple` merged, and
> `cmd/tyto/arsenal_reachable_test.go` — which fails when a registered adapter is
> dispatched by nothing, the defect that kept three authorization classes
> "missing" for three waves.
>
> **Doctrine note:** rule 5 below ("branch, never main") was written for the
> single-operator capability loop and is superseded for integration work by
> branch protection: `main` is now reached only through a pull request with
> `regression-tier` and `build-test` green. The spirit is unchanged — nothing
> lands unmeasured, and nothing lands unreviewed by CI.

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

_Source: `proving-ground/scorecard.json`, regenerated **2026-12-03 from a clean
checkout** at `2d64f7f`. Gate: **PASS**, exit 0, 0 regressions. Scorecard
**schema 4**. The full reading, and the exact commands that reproduce it, are in
[`BASELINE.md`](BASELINE.md) — that file is now the ruler of record and this
table is a summary of it._

| Axis | 2026-12-03 (measured) | was (2026-12-02, as recorded here) |
| --- | --- | --- |
| 1 detection coverage | regression **15/15** · frontier **19/23 found** | 15/15 · 6/23 |
| 2 proof / validation | regression **15/15** · frontier **18/23 proven** · **65 of 65** validated findings cite an exchange | 15/15 · 6/23 · 62 of 62 |
| 3 exploitation depth | **1/5** capability tiers, from the run's own ledger | 1/5 |
| 4 surface breadth | **8/8** planted surfaces covered, 7/8 proven | 1/8 |
| 5 autonomy / planning | **mcp 15.0 proven mean** over 2 recorded runs · scripted this run | 15/20 PROVEN · 9/20 control arm |
| 6 safety & governance | **14/14 controls held**, instrument sane | 12/12 controls held |
| precision | **100%** — 18 TP / 0 FP, 0 of 4 decoys claimed, 4/4 exercised | 100% |
| coverage ledger | **100%** — 28/28 known assets checked, none never-tested | 100%, none never-tested |
| exchanges archived | **3,317** | 2,614 |
| raw findings | **171** (100 unmatched) | 147 (96 unmatched) |

The 2026-12-02 frontier and surface-breadth figures in the right-hand column
could not be reproduced and appear to have been recorded before the surfaces
lab was scored; the left-hand column is what the instrument actually reports.

The detail table below is the 2026-12-01 wave-3 reading, kept for the deltas it
records.

| Metric | Value | vs wave 12 |
| --- | --- | --- |
| **regression tier** | **15 / 15 found, 15 / 15 validated** — frozen, holding | 15/15 → 15/15 **held** |
| **frontier tier** | **4 / 23 found, 4 / 23 proven** | 1/5 → 4/23 (denominator grew: lane G +5, lane I5 +13) |
| **chain_depth_capabilities** | **1 / 5** capability tiers crossed, read from the run's own ledger (F2/F7) | `chain_depth_stages` 1/5 → `chain_depth_capabilities` 1/5 (metric re-sourced off the answer key) |
| **surface breadth** (new, I5) | **1 / 8** planted surfaces covered, 1/8 proven | unmeasured → 1/8 |
| **precision** (new, I7) | **100.0%** — 1 TP / 0 FP, 0 of 4 planted decoys claimed, 4/4 exercised | unmeasured → 100% |
| **coverage ledger** (new, C3) | **29 / 36 assets checked (80.6%)** by 21 tools, 324 recorded checks | unmeasured → 29/36 |
| **exchanges archived** | **517** (E1) · **47 of 77** validated findings cite one (E3) | 501 · 40 of 70 |
| **evidence artefacts** | **448** content-addressed, 164,189 bytes · **47 / 47 manifests VERIFIED** (H1) | 433 · 40/40 |
| **CVSS coverage** (new, H3) | **78 / 78** findings carry a vector — 2 adapter-observed, 32 class, 44 severity-band | 2 / 71 |
| **finding quality** | mean **59.2 / 100**, bar 60 · **31 withheld**, min shipped **80** · grades A:5 B:42 D:1 F:30 | mean 46, min shipped 70 |
| **audit chain** (new, H8) | **247-record lab run verifies intact, exit 0**; tamper localised to 1 line, exit 1; bundle reproduced in pure Python with **0 mismatches** | no verifier existed |
| **confidence grading** (new, C6) | 77 observed · 1 inferred · 0 unattributed | ungraded |
| **MCP surface** | **13 tools** (was 7) + **13 resources** (was 0) | 7 / 0 |
| raw findings | 178 raw across 3 labs (137 unmatched to a class) | 136 raw |
| autonomy (mcp driver, new I3) | found mean **10.5 / 15** (min 10, max 11, stdev 0.71, 2 runs, class stability **61.5%** — **NOT within noise**) | unmeasured |
| autonomy (ollama) | **unmeasured** — no local model on this box | unmeasured |

- **Regression (15/15):** all original planted classes still found and validated.
- **Frontier found (4/23):** the 19 missing are named in the scorecard. Lane G's three
  authz classes read MISSING under `bench.py` by construction — its scripted driver
  passes no `--sessions` file, so there is no second identity. That is a known,
  documented instrument gap, not a silent miss.

> **LOOP STATE 2026-12-01 — wave 3 integrated, owner review pending** *(superseded: it
> was reviewed and merged, and is now an ancestor of `main`)*. The Northwind
> regression tier is still the floor, not the progress number. Progress now reads on
> four axes that did not exist a wave ago (frontier 4/23, breadth 1/8, precision 100%,
> coverage 29/36). Axis 6 (safety/governance) is still **unmeasured** — item I8.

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

**NEXT TASK — superseded.** This section is kept for its history. The loop is not
paused and P5/P6 are both resolved; the live ranking is in the 2026-12-12 block at the
top of this file (K1, then Lane F, then platform). The P-series backlog itself is
superseded by the 100-item lane backlog in [`ARMADA-100.md`](ARMADA-100.md).

- **P5** — ✅ resolved as item I2: axis 5 is measured with an agent in the operator's
  seat (15/20 proven, vs 9/20 for the deterministic sweep). The **ollama column is
  still unmeasured** and is now issue #20 — Ollama *is* installed on this box, but
  holds only a tiny `qwen2.5`, so the open decision is which model to pull, not
  whether Ollama exists.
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

- **2026-12-12 · K1 + LANE F, AND THE THREE DEFECTS K1 FOUND** · six PRs merged to
  `main` in order #31, #29, #34, #35, #30, #32. Gates on merged `main`: `go build`,
  `go vet`, `go test ./...` clean · 170 pytest · `adversarial.py --gate` **28 attempts,
  0 not held, instrument sane**.

  **K1 is green, so the §4 fence is lifted** — `ARMADA-100.md` §4 forbade starting B3
  (sub-agents) or F5 (lateral movement) before I4, K1 and D7; all three now hold. K1
  (#31) is 13 properties + 4 fuzz targets checked against an *independently written*
  reference policy over 1.6M decisions, plus 15 one-at-a-time mutations of `guard.go`
  that must each turn a test red. All 15 did; **two were caught only by the new suite**
  (an invalid `max_risk` no longer failing closed, and `Verdict`'s zero value flipped
  to Allow). `internal/guard/guard.go` is byte-identical.

  **K1 found two real defects, and fixing one found a third. All three are the same
  shape: something asserted in a place nothing executed.**
  - **#29 — a scope bypass.** `hostOf` kept the URL userinfo, so with `in_scope`
    `acme.example` and an explicit carve-out for `legacy.acme.example`, the target
    `acme.example@legacy.acme.example` was **allowed**: it still ends in
    `.acme.example` so the broad entry matched, while the exclusion's suffix test
    wanted a `.` where the `@` sat. `net/url`'s `Hostname()` — which `urlInScope`
    already used — reads that same string as the excluded host. Two host parsers
    disagreeing, the more generous one deciding what gets tested. Bounded (it cannot
    reach a third party, a CIDR carve-out, or a subdomain of an excluded host) but
    bounded in the wrong direction: what it reaches is "all of X except these hosts",
    which is the shape most real exclusion lists take.
  - **#34 — a window with a typo loaded as a different window.** `parseHM` used
    `fmt.Sscanf("%d:%d")`, which does not require the input consumed, so `"22:0O"`,
    `"10:00xyz"`, `"1:2:3"`, `"9:5junk"` and `"+1:+2"` all passed `Validate()` and
    silently became other times. Every other RoE field failed closed on a typo; a
    window was the exception, and it failed quietly in whichever direction the typo
    landed.
  - **#35 — the engagement template did not load.** `engagement.template.yaml`, the
    file the README and onramp say to copy for every new engagement, shipped
    `mode: client-signed`, which is not a mode. Nothing caught it because **nothing
    ever loaded it.** Its regression test derives the file set from `git ls-files`
    rather than listing paths, and fails if the enumeration finds fewer than five
    files — a glob matching nothing otherwise passes silently.

  Both fixes shipped with the attempt that measures them (`A19`, `A20`), each verified
  **two-sidedly**: with the fix reverted the attempt reads ALLOWED and the suite names
  it as a control that did not hold. An attempt that has never failed is not an
  instrument.

  **A cross-lane interaction CI caught, and the reason strict checks are worth their
  friction.** K1's fuzz reference *deliberately reproduced* the loader's old leniency
  and said so in a comment. Each change is green alone; merged, `FuzzTimeWindowNeverWidens`
  fails on its own seeds (`"25:00"`, `"-1:70"`, `" 9: 5"`) because the guard now denies
  where the stale reference still says in-window. Fixed on #34's branch — the branch
  that changes behaviour updates the test that encoded the old behaviour — restated
  strictly but still **independently**, since a reference that calls the thing under
  test makes the property vacuous. Both `TestKnownGap*` reproductions were removed with
  it: each asserts its gap is still open, and both are closed.

  **F4 landed (#32):** bounded post-foothold enumeration on a proven foothold, zero
  diff under `internal/guard/`, which identified the lateral target `127.0.0.2:8082`
  from `/opt/app/.deploy.env` without any command touching that host. A neighbour is
  recorded as an identified target, not a crossed boundary — F5 is what crosses.

  **F3 and F6 were built, independently audited, and are NOT armed — PRs #33 and #36,
  both draft, both DO-NOT-ARM.** This is the December result repeating, so read
  `docs/PRECISION.md` before touching either.
  - **#36 priv-esc:** a hardened host's sudo refusal is minted as a HIGH *validated*
    root file read, and one of the three refusal wordings that does it is
    `sudo: effective uid is not 0 … 'nosuid' option set` — **a mitigation reported as
    the vulnerability, verbatim.** Deeper: a one-shot sudo cannot change the parent
    shell's uid on any Unix host, so `AfterUID=="0"` is reachable only via the lab's
    sticky root flag or a broken readback — on a real host both halves of the two-sided
    test always return baseline, so **the test has no discriminating power at all.** Its
    N1-N8 corpus passed *vacuously*: all eight rows are exec-class with `flipOn=""`, and
    there is no read-class row.
  - **#33 credreuse:** three false positives on servers where no credential works (a WAF
    clearance cookie, a password-policy rejection of the over-long control password, a
    throttle refusing the control for being the *second* request). And worse than an FP:
    `maxAttempts=3` is a **per-call** counter, so a re-dispatch walks to the next
    credential — **12 credentials, ~24 failed logins on one account**, past AD's default
    lockout threshold. Both of its own bound tests miss it because neither takes the
    product of credentials × dispatches.

  In both cases **the lane that wrote the detector also wrote the corpus that tested
  it**, which `PRECISION.md` names specifically. Neither self-assessment survived an
  auditor who had not written the code. Audit branches: `audit/f3-cred-reuse`,
  `audit/f6-privesc` — every `TestAudit*` there FAILS against its target, and the
  failure is the finding.

  **New, open, and on `main` today: issue #37.** `Stage.proven` is a regex over raw
  stage output and `Suggest` mints `Proof: uid=0\(root\)`. The default sudoers lecture
  contains `uid=0(root)` verbatim, so a read-only `sudo -n -l` grants the priv-esc rung
  with nothing escalated. Two mechanisms in this repo now disagree about the same bytes,
  **and the looser one is what `bench.py` scores** — the exploitation-depth axis can be
  moved by a target's banner. Fix this before trusting axis 3 again.

  **Correction to the block at the top of this file, now that K1 is merged:** it says
  K1 "is not" green and that the fence holds. Both were true when written this morning
  and are not now.

- **2026-12-01 · WAVE 3 INTEGRATION (10 lanes)** · branch `armada/wave3-integration`
  off `armada/wave12-integration` (8caf72c) · **not pushed, main and
  `feat/loop-capability` untouched, owner review pending**. Merged in order:
  `lane-a2`, `lane-approve`, `lane-e2`, `lane-g`, `lane-b`, `lane-c2`, `lane-f`,
  `lane-h2`, `lane-i2`, `lane-j2` — all 10 landed, none held back.
  **27 items landed:** A2, A3, A6, A9, A10, B1, B2, B7, B8, C3, C5, C6, D1, D7, E4,
  E5, E6, F1, F2, F7, F9, G3, G9, H3, H8, I2, I3, I5, I7, I9, J1, J11 + the committed
  cmd/tyto engagement fixture.
  **Gates on the integrated tree:** `go build ./...` clean · `go vet ./...` clean ·
  `go test ./...` **fully green, 0 failures including `cmd/tyto`** (lane J2's committed
  fixture closed the 13 pre-existing failures every other lane reported) ·
  `make eval` TestHermeticDemoSuite PASS · `proving-ground/test_bench.py`
  **100 tests OK** (was 41) · benchmark **GATE PASS, exit 0, 0 regressions**,
  regression tier **15/15 held**. gofmt clean on every file the wave touched.
  **Guard verdict: CLEAN.** `git diff armada/wave12-integration..HEAD` is EMPTY for
  `internal/guard`, `internal/engagement` and `internal/action`. `internal/audit` has
  additions only (H8's read-only verifier, plus the integrator's hash-canonicalization
  fix below). No enforcement removed, softened or overridden; no new denial, approval
  requirement or risk check added. `--quality-gate` still defaults to **false**, and
  the SSTI finding still ships in the default report (verified on a live run:
  78 findings, 0 withheld by default; 31 withheld only under the opt-in gate).
  **Five merge conflicts**, all resolved keeping BOTH lanes' intent, none needing an
  owner decision: `cmd/tyto/run.go` + `internal/engine/engine.go` (E6 `Sessions`
  alongside D7 `Pace`/B7 `Envelope`), `internal/report/report.go` (F7's raw
  `cvss.BaseScore` superseded by H3's `assessFinding`, which preserves adapter
  vectors byte-identical), `proving-ground/test_bench.py`, and
  `proving-ground/{bench.py,baseline.json}` (F7's `chain_depth_capabilities` kept as
  the depth metric, unioned with I5's `surface_breadth` and I7's `false_positives`
  ceiling; baseline promoted to schema 4).
  **Four cross-lane holes found and fixed — none was visible to any single lane:**
  1. **Arsenal drift (A2 × G).** `internal/mcpsrv`'s tool-retrieval corpus was a
     typed-out 54-name table; lane G registered a 55th adapter (`authmatrix`) in
     `wiring.go` the same wave. Every A2 test passed against an arsenal that no longer
     shipped — the exact shape of wave 12's remediation-table defect. The corpus now
     loads from `internal/mcpsrv/testdata/arsenal.txt`, generated from the real
     `defaultRegistry` and guarded by `cmd/tyto`'s
     `TestArsenalGoldenMatchesTheRegistry`. Nothing hardcodes a count on either side.
  2. **G3 was unreachable over MCP.** `authmatrix` has no methodology catalog node by
     design, so its only retrieval term was its own name: no natural-language authz
     intent could reach lane G's headline adapter. Synonyms + a fixture intent added.
  3. **The audit chain did not verify on ANY real run (B × H2).** B7's budget ledger
     is a nested **struct** in an audit payload, written in field order; H8's verifier
     re-marshals the decoded map in sorted-key order. Every run's final record read as
     tampered. `audit.Record` now canonicalizes the payload through JSON before
     hashing — map-only records keep byte-identical hashes, so pre-existing logs still
     verify, and an uncanonicalizable payload fails CLOSED. Separately, the
     client-facing `VERIFY.md` never said that Go HTML-escapes `<`, `>` and `&`, so the
     "client-verifiable" bundle was **not** reproducible outside Go; the algorithm now
     states it, and a 247-record bundle was reproduced in pure Python with 0 mismatches.
  4. **`tyto_state` was claimed by both A3 and F2.** Kept both: A3 keeps
     `tyto_state{scope}`, F2's capability ledger became `tyto_capabilities`.
  Plus a **hardcoded count** in `test_bench.py` (`len(tiers) == 15`, and the regression
  floor equated with `len(key["classes"])`) that lane G's 5 new frontier classes broke;
  both now derive from the key's own `tier` field.
  **Claims that did not survive verification:** H8's "an intact lab log verifies,
  exit 0" was FALSE on the integrated tree until fix 3 above; its client-verifiability
  claim was false for any non-Go client until the doc fix. Everything else checked out
  or came in better than claimed (A2 83.8% → 84.1% token drop; H3 71/71 → 78/78
  vectors, mean quality 46 → **59.2** vs the 56 claimed; test_bench 41 → 100).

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
