# ARMADA-100 — closing the ARTEX gap, MCP-first

**Written:** 2026-11-30 · **Status reviewed:** 2026-12-12 · **45 of 100 items landed,
all of them on public `main`.** Waves 12 and 3 are merged (verified:
`armada/wave12-integration`, `armada/wave3-integration` and `feat/loop-capability` are
all ancestors of `main`), each through a PR with CI green. The ✅ markers in the lane
sections below are the source of truth for what is done; §0 and §0a record the measured
number behind each.
**Audience:** the armada (parallel Claude agents) and the owner reviewing their output.

> **If you are a lane agent, read this before picking an item.** §4 fences B3
> (sub-agents) and F5 (lateral movement) behind I4, K1 and D7. **All three now hold:
> K1 landed 2026-12-12 (PR #31) and the fence is LIFTED.** F4 landed (PR #32).
>
> **Issue #37 is FIXED (PR #39, merged 2026-12-14).** `Stage.proven` no longer grants a
> privilege rung from a bare `uid=0(root)` match: it requires a before→after transition in
> canonical `id(1)` readouts, so the sudoers lecture and a refused escalation both grant
> nothing. The two F6-audit reproductions are vendored onto `main`
> (`internal/chain/privesc_audit_test.go`) and adversarial attempt A21 pins it. ONE
> residual remains before F5 leans hard on the depth axis: `proven` still works on the
> transcript, so the executor should issue the readback as a separately-guarded action —
> tracked as R1 in [`ROADMAP-POST37.md`](ROADMAP-POST37.md), the brief for this next wave.
>
> **F3 (credential reuse) and F6 (priv-esc) are built but NOT armed** — PRs #33 and #36,
> draft, both DO-NOT-ARM after independent audit, with the audits on the PRs and failing
> reproductions on `audit/f3-cred-reuse` and `audit/f6-privesc`. In both cases the lane
> that wrote the detector also wrote the corpus that tested it. Do not re-arm either
> without an auditor who did not write the fix.

This supersedes nothing — it sits beside [`CAPABILITY-AUDIT.md`](CAPABILITY-AUDIT.md)
(the measured rubric) and [`LOOP-STATE.md`](LOOP-STATE.md) (the live position). The
capability loop left 15/15 on the Northwind lab behind as a maxed ruler; that number is
a floor now, not progress. This file is the next, much larger backlog, aimed at a
single question: *what is ARTEX-class and tyto is not?*

**The live gap, read from `proving-ground/scorecard.json` (generated 2026-12-08 at
`f26e3ed`) — and read it carefully, because one number here is routinely quoted wrong:**

- **Axis 3, exploitation depth: `value: 5, max: 5, status: gain`.** All five rungs
  (recon → foothold → priv-esc → lateral → loot) are held, sourced from the run's own
  capability ledger. **The widely-quoted "1/5" is the baseline FLOOR, and separately
  `chain_driver.sweep_depth` = 1.** The honest statement of the axis is therefore:
  **5/5 attended** (driver `tyto chain run`, the hand-written chain `CH-LAB-MULTIHOST-5`)
  versus **1/5 unattended** (the deterministic sweep). The axis is not the gap; **the
  gap is the distance between those two drivers**, which is what `chain suggest`
  (PR #12) exists to close and what an unattended depth measurement would score.
  Note that axis 3's own `caveat` string in the scorecard is stale — it still reads
  "a low number here is the expected and correct reading" from when the value was 1.
- Three platform gaps remain against ARTEX, all in lanes B, C and J: no real UI, no
  verified Postgres/multi-tenant layer, no multi-agent orchestration.

---

## 0a. Wave 3 — what actually landed (verified, 2026-12-01)

Branch `armada/wave3-integration` off `armada/wave12-integration` (8caf72c).
**Reviewed and merged — this branch is now an ancestor of public `main`** (it was
recorded here as "not pushed, owner review pending", which was true on 2026-12-01 and
stale by 2026-12-02). Ten lane branches merged in order: `lane-a2`, `lane-approve`, `lane-e2`, `lane-g`, `lane-b`,
`lane-c2`, `lane-f`, `lane-h2`, `lane-i2`, `lane-j2` — all ten landed, none held back.

**32 items landed:** A2, A3, A6, A9, A10, B1, B2, B7, B8, C3, C5, C6, D1, D7, E4, E5,
E6, F1, F2, F7, F9, G3, G9, H3, H8, I2, I3, I5, I7, I9, J1, J11 — plus the committed
`cmd/tyto/testdata/localhost.engagement.yaml` fixture. Each is marked ✅ in its lane
below with the measured number behind it. **Running total: 45 of 100.**

Every number in this section was re-run by the integrator against the integrated tree.
Where a lane's claim did not survive that re-run, it is called out below.

**Gates on the integrated tree:** `go build ./...` clean · `go vet ./...` clean ·
`go test ./...` **fully green, 0 failures including `cmd/tyto`** · `make eval`
TestHermeticDemoSuite PASS · `proving-ground/test_bench.py` **100 tests OK** (was 41) ·
benchmark **GATE PASS, exit 0, 0 regressions**, regression tier **15/15 held** ·
gofmt clean on every file the wave touched. Nine lanes reported 13 pre-existing
`cmd/tyto` failures from a gitignored engagement fixture; **lane J2 committed the
fixture and all 13 are gone.**

**Benchmark, integrated tree vs the wave-12 baseline:**

| | wave 12 | wave 3 |
| --- | --- | --- |
| regression tier | 15/15 | **15/15 held** |
| frontier tier | 1/5 | **4/23** (denominator grew by 18 planted classes) |
| chain depth | 1/5 (`chain_depth_stages`, answer-key sourced) | **1/5** (`chain_depth_capabilities`, ledger sourced) |
| surface breadth | unmeasured | **1/8** |
| precision | unmeasured | **100% (0 FP of 4 decoys)** |
| coverage ledger | unmeasured | **29/36 assets (80.6%)** |
| mean finding quality | 46 | **59.2** (lane H2 claimed 56) |
| exchanges archived | 501 · 40 of 70 cite one | **517 · 47 of 77 cite one** |
| MCP tools / resources | 7 / 0 | **13 / 13** |

### Guard verdict: CLEAN

`git diff armada/wave12-integration..HEAD` is **EMPTY** for `internal/guard`,
`internal/engagement` and `internal/action`. `internal/audit` is additions only (H8's
read-only verifier plus the integrator's hash-canonicalization fix below). No
enforcement was removed, softened or given an override, and — per rule 2 — **no new
denial, approval requirement or risk check was added.** `--quality-gate` still defaults
to `false` and the SSTI finding still ships in the default report (verified live: 78
findings, 0 withheld by default; 31 withheld only under the opt-in gate).

Three things that look adjacent to new gating and are not: E6's dead-session handling
only ANNOTATES a result; D7's pacing can only delay an action the guard already
allowed; F9 deliberately does NOT convert a guard *allow* on a destructive stage into
an approval prompt. One behaviour change the owner should see: **a refusal the owner
recorded with `tyto approvals deny` is now honoured over a driver-relayed
`approve=true`.** That enforces the owner's own answer rather than inventing a
restriction, but it is new, and it is an owner decision whether to keep it.

### Four cross-lane holes — none was visible to any single lane

This is the defect class wave 12 was burned by (lane D added a 10th deny code after
lane A froze its table at 9). The same shape recurred, four times:

1. **Arsenal drift (A2 × G).** `internal/mcpsrv`'s tool-retrieval corpus was a
   typed-out **54**-name `arsenalSpec`; lane G registered a **55th** adapter
   (`authmatrix`) in `wiring.go` the same wave. Every A2 test passed against an arsenal
   that no longer shipped. Lane A2 *predicted this exact failure in its own report* and
   left it; lane G could not see it. The corpus now loads from
   `internal/mcpsrv/testdata/arsenal.txt`, generated from the real `defaultRegistry`
   and guarded by `cmd/tyto`'s `TestArsenalGoldenMatchesTheRegistry`. Registering or
   re-categorising an adapter now fails a test until the golden is regenerated, and
   nothing hardcodes a count on either side.
2. **Lane G's headline item was unreachable over MCP.** `authmatrix` has no methodology
   catalog node by design, so its only retrieval term was its own name: no
   natural-language authz intent could reach it. Synonyms plus a fixture intent
   (`"can one user read another tenants object by id"` → `authmatrix`) were added.
3. **The audit chain did not verify on ANY real run (B × H2).** B7's budget ledger is a
   nested **struct** in an audit payload, so it is written in field-declaration order;
   H8's verifier re-marshals the decoded map in **sorted-key** order. Every run's final
   record read as tampered. `audit.Record` now canonicalizes the payload through JSON
   before hashing: map-only records keep **byte-identical** hashes (so logs written
   before the fix still verify), and a payload that cannot be canonicalized fails
   **closed**. A full 247-record lab run now verifies intact at exit 0, with tamper
   still localised to one line at exit 1.
   Separately, the client-facing `VERIFY.md` never stated that Go HTML-escapes `<`, `>`
   and `&` — and tool output is full of `->` — so the "client-verifiable" bundle was
   **not reproducible by any non-Go client.** The algorithm now states it, and a
   247-record bundle was reproduced in pure Python with **0 mismatches**.
4. **`tyto_state` was claimed by two lanes.** A3 (state digest) and F2 (capability
   ledger) both registered that name; the merge produced a duplicate map key and a
   duplicate method. Both intents kept: A3 holds `tyto_state{scope}`, F2's ledger is
   now `tyto_capabilities`, and `tyto_state`'s description points at it.

Plus one **hardcoded count** of the banned kind in `proving-ground/test_bench.py`
(`len(tiers) == 15`, and the regression floor equated with `len(key["classes"])`) which
lane G's five new frontier classes broke. Both now derive from the key's own `tier`
field, so the frozen tier stays frozen without blocking new plants on the same lab.

### Claims that did not survive verification

- **H8** — "an intact 242-record lab log verifies, exit 0" was **false** on the
  integrated tree (hole 3). Its client-verifiability claim was false for any non-Go
  client. Both are fixed; the claim now holds and is tested.
- **I3** — correctly self-reported as a negative: its done-when ("two runs within
  noise") is **not met** (11 vs 10 of 15, 61.5% class stability).
- **G3** — correctly self-reported: its three authz classes read MISSING under
  `bench.py`, which passes no `--sessions` file and so has no second identity.
- Everything else verified, several better than claimed: A2's token drop 83.8% → **84.1%**,
  H3's vectors 71/71 → **78/78** and mean quality 56 → **59.2**, `test_bench.py` 41 → **100**.

### Merge conflicts (5, all resolved keeping both lanes' intent, none an owner decision)

`cmd/tyto/run.go` + `internal/engine/engine.go` (E6 `Sessions` alongside D7 `Pace` and
B7 `Envelope`) · `internal/report/report.go` (F7's raw `cvss.BaseScore` superseded by
H3's `assessFinding`, which preserves adapter vectors byte-identical) ·
`proving-ground/test_bench.py` · `proving-ground/{bench.py,baseline.json}` (F7's
`chain_depth_capabilities` kept as the depth metric, unioned with I5's
`surface_breadth` and I7's `false_positives` ceiling; baseline promoted to schema 4).

---

## 0. Wave 12 — what actually landed (verified, 2026-11-30)

Branch `armada/wave12-integration` off `feat/loop-capability` (7068e19). **Reviewed and
merged — now an ancestor of public `main`** (the "not pushed, owner review pending"
note recorded here was true on 2026-11-30 and is stale). Eight lane branches merged in
order: `lane-I1`,
`lane-c`, `lane-a`, `lane-d`, `lane-e`, `lane-h`, `lane-j`, `lane-lab`.

**13 items landed:** A1, A4, A5, C1, C2, D5, E1, E3, H1, H2, I1, I4, J3. Each is marked
✅ in its lane below with the measured number behind it. Every number in this section was
re-run by the integrator against the integrated tree, not copied from a lane's report.

**Gates on the integrated tree:** `go build ./...` clean · `go vet ./...` clean ·
`go test ./...` **86 packages ok, 0 failures** · `make eval` PASS ·
`proving-ground/test_bench.py` **41 tests OK** · benchmark **GATE PASS, exit 0, 0
regressions** · gofmt clean on every file the wave touched.

**Guard verdict: no lane weakened enforcement.** `internal/audit` has a zero-line diff.
`internal/guard/guard.go` is +62/-7 and strictly additive. No override parameter was
added; no `approve: true` path was widened.

**One integration defect, found and fixed — no single lane could see it.** D5 appended a
10th `guard.DenyCode` (`hard_denied`) *after* A5 froze its remediation table at 9, and
A5's totality test asserted a hardcoded `9`. The new code therefore fell through to the
generic default arm, which tells the driver to call `tyto_scope` and pick an in-scope
target — advice that is actively wrong for a floor no target, risk level, category or
approval can clear. `hard_denied` now has its own remediation (“do not retry; only the
operator can change the engagement file”) and the test derives totality from the guard,
so the next appended code fails the test instead of passing blind. **Lesson for later
waves: a hardcoded count in a totality test is not a totality test.**

**Three risks carried out of this wave (detail in the integrator's report):**
1. **H2's gate must stay opt-in.** Turning `--quality-gate` on by default today would
   withhold every SSTI finding (they are evidenced only by findings with no exchange)
   and drop the bench from 15/15 to 14/15. The fix is to give those adapters real
   evidence (H1's `RecordTranscript`), not to lower the bar.
2. **30 of the 31 withheld findings are adapters reporting “I had nothing to test”** as
   findings (`webinject`/`ssti`/`sqliexploit`/`redircheck` INFO lines). The gate papers
   over this correctly; the clean fix is upstream, at the adapters. Worth a lane C or G
   item.
3. ~~**`configs/localhost.engagement.yaml` is untracked and gitignored** but required by
   `cmd/tyto/serve_test.go`.~~ **FIXED (wave 13, lane J2):** `cmd/tyto/serve_test.go` now
   loads the committed `cmd/tyto/testdata/localhost.engagement.yaml` fixture (loopback
   only, recon/scan only, with `TestEngagementFixtureIsLoopbackOnly` keeping it that
   way). A cold clone goes from **13 failing `cmd/tyto` tests to 0**.

---

## 1. Are we there yet? Closer, and four of these rows are now wrong in our favour.

> **RE-MEASURED 2026-12-02.** The table below is the 2026-11-28/30 reading, kept
> because it is what the backlog was built from. What changed since, measured not
> asserted:
>
> | row | then | now |
> |---|---|---|
> | Go volume | 266 files · 44.9k LOC · 118 test files | **397 files · 78.9k LOC · 183 test files · 97 packages** (+76% LOC) |
> | Traffic / evidence | "no MITM traffic plane" was one of the four named gaps | **`internal/proxy` exists** — CA, scoped intercept, surface learning, rewrite, with tests. `tyto proxy` is a shipped command. That gap is substantially closed. |
> | Red + blue + purple | claimed in the audit, **existed on no branch on `main`** | **merged**: `internal/blue` (ingest, event, detect, attack, triage, respond, coverage) + `internal/purple`, driven by `tyto blue`. The audit's claim is now true. |
> | Measured capability | "chain_depth 3/3 (coarse), autonomy **unmeasured**" | **all six axes measured**: regression 15/15, frontier 6/23, depth **1/5 from the run's own capability ledger**, breadth 1/8, precision 100%, autonomy **15/20 proof-gated** with an agent in the seat (9/20 for the deterministic sweep), safety **12/12 controls held**. |
> | Scope / authorization | "tyto ahead" by design review | still ahead, and now **instrumented**: `proving-ground/adversarial.py` attempts twelve violations against the real binary and gates CI on the refusals. |
>
> **The two J1 holds are resolved**: `feat/dashboard-and-capabilities` is **0
> commits ahead** of `main` — its work landed and the branch is stale, not
> pending. `feat/tyto-blue` is merged. The three remaining remote branches with
> unmerged commits (`claude/nifty-mayer-zyx66f`, `onboarding-doctor`,
> `pivot-mcp-first`) are superseded: `tyto doctor`, the evidence plane, the
> benchmark and the MCP methodology bridge all shipped by other routes. They are
> left in place rather than merged, because merging superseded work is how you
> un-fix something.
>
> **What is left of the four named platform gaps:** (1) no real UI — `tyto serve`
> is 1,777 lines and 17 endpoints behind one 744-line page, against a 279-file
> Next.js app; (2) no Postgres / multi-tenant data layer — `internal/sqlstore` is
> one 642-line SQLite file; (3) no multi-agent orchestration — `internal/engine`
> is still one planner → guard → engine loop. Those three are the honest
> remaining distance, and they are platform surface rather than capability.

Both repos as of 2026-11-28/30. ARTEX = `Dukotah/ARTEX` (fork of `BaaRai/ARTEX`,
upstream `Autumn-27/ARTEX`), AGPL-3.0. tyto = `Dukotah/tyto`, Apache-2.0.

| Dimension | tyto today | ARTEX today | Verdict |
| --- | --- | --- | --- |
| Go volume | 266 files · 44.9k LOC · 118 test files | ~5.37 MB Go (≈4× tyto) | **behind** |
| Front end | `internal/webui` = **2 files** (one `index.html`) | `web/` = **279 files**, Next.js + Tailwind + shadcn, biome, husky | **far behind** |
| Persistence | `internal/store` (file) + `internal/sqlstore` (1 file, SQLite) | `db/` = 142 files, **Postgres**, 8 migrations, PLpgSQL, asset DSL, activity outbox, cost ledger | **far behind** |
| Agent model | one planner → guard → engine loop (`internal/engine`) | `agent/` = 107 files: main agent, workers, NOA, assembly, sessions, side-questions, deferred tasks, compaction, blackboard inheritance, cold graph, tool-RAG, prompt catalog | **far behind** |
| Traffic / evidence | `internal/evidence` (req/resp capture bound to findings) | `intercept/` (17 files: MITM, target gating, risk judging, argv parse, redirect/rendered resolve) + `traffic/` (archive, replay, **rewrite DSL**, stream, pace) | **behind** |
| Model plumbing | `internal/planner/llm`: ollama + openai + mock (~1k LOC) | `llmpool/` (multi-provider pool + health) + `llmrec/` (call recording) + per-company model config | **behind** |
| Skills / playbooks | `internal/methodology` + templates | `skills/` — 8 Claude-style `SKILL.md` packs with scripts (api-recon, api-security, bbot-recon, codeaudit, patch-diff, php2shell, playwright-cli, edr-bypass-re) | **behind** |
| Ops surface | single-process, single engagement, CLI + MCP | multi-tenant companies, scoped auth + epochs, notifications (telegram/feishu/dingtalk/wecom/email/webhook), browser extension, screenshots, bbot+scan ingest, custom tools | **far behind** |
| MCP role | **tyto is an MCP *server*** — an external frontier model is the operator (`cmd/tyto/mcp.go`, 786 LOC, 6 tools) | ARTEX is an MCP **client** (`mcphttp/client.go`) driving others | **different, and tyto's is the better bet** |
| Scope / authorization | deterministic Scope Guard, 9 typed deny codes, signed **and** self-attested grants, hash-chained audit, quarantined tool output w/ injection framing | `guard/guard.go` = **1 file**; gating lives in `intercept/` risk + approval | **tyto ahead** |
| Proof discipline | `Validated` set only on direct observation; benchmark gives no false-positive credit | `report/quality.go`, finding dedup + reasoning tests | **tyto ahead (slightly)** |
| Red + blue + purple | `internal/blue` on `feat/tyto-blue` (ATT&CK map, Sigma-style rules, detection coverage) | none | **tyto ahead** |
| Measured capability | **15/15 coverage, 15/15 validated**, chain_depth 3/3 (coarse), autonomy **unmeasured** | no published benchmark found | **tyto ahead on honesty, unproven on breadth** |

**Call it plainly:** as a *platform*, tyto is roughly **35–45%** of ARTEX's surface —
the gap is concentrated in four places: (1) no real UI, (2) no Postgres/multi-tenant
data layer, (3) no multi-agent orchestration or context economy, (4) no MITM
traffic plane. As a *governed, auditable, model-drivable arsenal*, tyto is **ahead**,
and that lead is the thing not to trade away while closing the rest.

Two corrections to our own docs, found while measuring:
- `CAPABILITY-AUDIT.md` claims "`internal/blue` + `internal/purple` in one binary."
  On `main` **neither exists** — blue lives only on `feat/tyto-blue`, and there is no
  `internal/purple` on any branch. Fix the claim or merge the branch (item K9).
- `origin/feat/dashboard-and-capabilities` is **2 commits ahead** of local and holds
  the only dashboard work; it is also the branch that *deleted* `server.json` and
  most of `site/index.html`. Reconcile before building UI (item J1).

---

## 2. Rules — what we must not break (read before taking any item)

### 2.1 Anthropic Usage Policy (the model driving this)
Authorized security testing is explicitly supported: *discovering vulnerabilities
with the system owner's consent.* What keeps an armada inside that line:
- **Every run needs a loaded engagement with an authorization record.** No engagement,
  no action — already enforced; never add a path around it (`internal/guard`).
- **Lab-only for all capability work.** Benchmarks and exploit development run against
  tyto's own `proving-ground/` targets on 127.0.0.1, self-attested. Never a third-party
  host, never "just to check," not even read-only.
- **Three categories stay out of this repo** regardless of how useful they look in
  ARTEX: (a) mass/indiscriminate targeting (scan-the-internet fan-out), (b) **detection
  or EDR evasion built to defeat a defender** — note ARTEX ships a `skills/edr-bypass-re`
  pack; we do **not** port it; tyto's blue lane exists to *improve* detection, (c)
  supply-chain or destructive payloads. Items below that touch evasion are framed as
  *purple* (prove the detection fires), and that framing is load-bearing, not cosmetic.
- **The guard is the compliance boundary, so guard work is compliance work.** Any item
  that makes the model more autonomous (lanes A/B/F) ships with the matching
  guard/approval item in the same PR. Autonomy without a tightened gate is a regression.

### 2.2 Legal / engagement hygiene
- Written authorization on file before any non-lab target exists in a scope file;
  bug-bounty runs carry the program URL + scope snapshot in the engagement
  (`internal/bounty`).
- Evidence will contain credentials, tokens and PII. Treat the evidence store as
  regulated data: encrypt at rest, redact on export, retention policy (items H6–H7).
- Coordinated disclosure for third-party findings (`docs/ETHICS.md`).

### 2.3 Licensing — the sharpest rule here
*Researched 2026-11-30 → verdict: stay Apache-2.0, revisit at first paying client. See
[`LICENSING.md`](LICENSING.md). The clean-room rule below stays in force unchanged.*

**ARTEX is AGPL-3.0. tyto is Apache-2.0. Copying ARTEX source into tyto would
relicense tyto and strip the Apache grant.** For every item below:
- **Clean-room only.** Read ARTEX's *README, docs, schema names and directory layout*
  to understand *what* a subsystem does. Do not read a file and reimplement it
  line-adjacent, do not paste, do not translate. Implement from the capability
  description in this document.
- Never vendor an ARTEX file, prompt, migration or `SKILL.md` into this repo.
- If an item can't be built without reading ARTEX code, **stop and ask the owner** —
  the alternative is dual-licensing tyto, which is an owner-only business decision.
- Upstream provenance: ARTEX is a fork of a fork (`Autumn-27` → `BaaRai` → us) with
  notification integrations pointed at third-party services. Do not run ARTEX binaries
  against client targets, and don't treat its code as a trusted source (item K10).

### 2.4 Operator-model notes
The driver is a frontier Claude over MCP on subscription, not API spend. Current model
IDs are the Claude 5 family — `claude-opus-5` / `claude-opus-5-5` (there is no Opus 4.8;
if a config or doc says 4.8, that's a typo to fix). Everything in lane A is written for
that reality: **context is the scarce resource, not tokens-as-dollars.**

---

## 3. How the armada runs this

- **11 lanes, A–K.** Lanes are chosen so two agents never edit the same package.
  One agent per lane, one item at a time, in the lane's own worktree + branch
  (`armada/<lane>-<slug>`). Never `main`.
- **Loop doctrine still binds** (`LOOP-STATE.md` §doctrine): measure or it didn't
  happen · gates before commit (`go build ./...`, `go vet ./...`, tests, benchmark) ·
  one task per iteration · lab-only · branch never main · honesty · stop for the human.
- **Lane I goes first and never stops.** Items are only "done" if a number moved, and
  today the only number is maxed. I1–I3 build the instruments the other 97 items are
  scored against. An agent that lands a feature with no measurement lands a liability.
- **Each item below is:** `ID · title — what/why · where (paths) · done-when
  (measurable) · deps · size (S ≤ ½ day, M ≤ 2 days, L > 2 days)`.

---

## Lane A — MCP operator surface & context economy  (`cmd/tyto/mcp.go`, new `internal/mcpsrv`)

*Thesis: tyto's one true differentiator is that a frontier model is the operator. Today
that surface is 6 tools in a 786-line file. It should be the best-designed MCP server in
security tooling. This is the highest-leverage lane.*

- ✅ **A1 · Extract the MCP server out of `cmd/`** — 786 LOC in a command file can't be
  tested or extended. Move to `internal/mcpsrv` with a thin `cmd/tyto/mcp.go` shim.
  *Done when:* package exists, handler table unit-tested, `tyto mcp` behaviour byte-identical. *Deps:* none. *S*
  **✅ LANDED (wave 12):** `cmd/tyto/mcp.go` **786 → 55 LOC**; `internal/mcpsrv` created, handler table unit-tested; `tyto mcp` behaviour byte-identical.
- ✅ **A2 · Tool-RAG for the arsenal** — 54 adapters won't fit a prompt forever. Add
  `tyto_find_tools{intent}` returning the top-N adapters by semantic match over
  name/category/description + methodology phase, instead of dumping the full list.
  *Done when:* 10 fixture intents each return the right tool in top-3; `tyto_list_tools` output drops >60% in tokens. *Deps:* A1. *M*
  **✅ LANDED (wave 3):** `tyto_find_tools{intent,limit}` — deterministic in-process ranking over tool names, a synonym table and the real embedded methodology catalog; each intent term scores the BEST field it matches, so a tool cannot win on corpus size. `tyto_list_tools` is now an index (categories + counts + risk ceiling) with optional `{category}` expansion: **509 → 81 est. tokens (84.1% drop)**, 76.5% with padding collapsed. 17 fixture intents each land the right tool in the top 3. The retrieval corpus is **loaded from the real registry** via `internal/mcpsrv/testdata/arsenal.txt` (see §0 wave-3 note) — the originally-committed hardcoded 54-name table had already gone stale against lane G's 55th adapter.
- ✅ **A3 · Structured state digest tool** — `tyto_state{scope}` returning the asset graph,
  frontier and coverage as compact JSON, so the driver re-orients after a context
  compaction without replaying the transcript.
  *Done when:* a fresh session with only `tyto_state` output can pick the correct next action on the lab. *Deps:* A1, C1. *M*
  **✅ LANDED (wave 3):** `tyto_state{scope}` (`all|graph|frontier|coverage|findings|next`) as compact JSON: engagement boundary, typed asset graph grouped by kind with edge-kind counts, the per-service frontier split tested/open, the C3 coverage rollup, findings, and ranked next actions from `methodology.Recommend` bound to the ARMED arsenal. A 1-host/1-service/1-endpoint/1-param/1-finding lab discovery digests to **2,696 bytes with 8 next actions**, every one naming an armed tool. Degrades honestly: `coverage.available=false` when no anchor is recorded (unknown, not zero). Model-facing, so it carries only the planner-safe Kind/Value pair — no tool-controlled Attrs (canary-tested).
- ✅ **A4 · Token-budgeted tool results** — every adapter result passes through a
  summarizer with a per-call byte ceiling + `result_id` for drill-down via
  `tyto_result{id, path}`. Raw output stays in evidence, not in the model's context.
  *Done when:* no single `tyto_execute` reply exceeds the ceiling; drill-down retrieves the full blob. *Deps:* A1. *M*
  **✅ LANDED (wave 12):** result ceiling **1,048,576 → 8,192 bytes/call (0.78%)**, floor 1,024, tunable via `TYTO_MCP_RESULT_BYTES`; `tyto_result` added as the 7th tool for drill-down.
- ✅ **A5 · Deny → redirect, everywhere** — the 9 `guard.DenyCode`s already return text;
  make each carry a machine-readable `remediation` (what to change, which tool is
  allowed instead, whether `approve:true` would clear it).
  *Done when:* every deny code has a remediation field + test; driver never retries blind. *Deps:* A1. *S*
  **✅ LANDED (wave 12):** **9/9 → 10/10** deny codes carry a machine-readable remediation (the 10th, `hard_denied`, was wired at integration time — see §0 note); totality is now asserted against the guard, not a hardcoded count.
- ✅ **A6 · Approval as a first-class MCP flow** — today `approve:true` is a param.
  Add `tyto_pending{}` / `tyto_approve{id}` so a gated action becomes a durable,
  resumable request the owner can clear from the console or the CLI, not a re-call.
  *Done when:* a `RequireApproval` action survives a driver restart and completes after out-of-band approval. *Deps:* A1, D1. *M*
  **✅ LANDED (wave 13):** MCP tool surface **7 → 9**: `tyto_pending{}` enumerates every durable gated request with its justification, `tyto_approve{id, approve, by, note}` records the decision. The restart property is test-asserted end to end (gate in server #1 → owner clears it from the file in another process → server #2 re-attempts and it runs, once). Same trust as the old `approve:true` param — both are driver relays, logged `relayed:true` — and a guard Deny has no queue record to approve.
- **A7 · MCP session resume** — `tyto_session{resume|new}` binding a driver to an
  engagement run, so a dropped Claude Code session re-attaches to the same run,
  frontier and audit chain.
  *Done when:* kill the driver mid-run, reconnect, and the run continues with no duplicated actions. *Deps:* A1, C2. *M*
- **A8 · Streaming progress for long tools** — nmap/nuclei/sqlmap block for minutes.
  Emit MCP progress notifications + a `tyto_jobs{}` poll so the driver fires a long
  scan, keeps reasoning, and collects later.
  *Done when:* a 5-minute nuclei run no longer blocks the driver; results land via `tyto_jobs`. *Deps:* A1. *M*
- ✅ **A9 · `tyto_ask_operator`** — a structured question channel (ARTEX calls this
  ask-operator) so the driver can request a credential, a scope clarification or a
  go/no-go without inventing an answer.
  *Done when:* question + answer are audit-logged and the run blocks rather than guessing. *Deps:* A1. *S*
  **✅ LANDED (wave 13):** MCP tool surface **9 → 10**. `tyto_ask_operator{question, kind, context}` records a durable question (kinds: credential / scope / go_no_go / other) and returns WAITING with an explicit "do not invent an answer" instruction; the same call (or `{id}`) returns ANSWERED once the owner runs `tyto approvals answer <id> "<answer>"`, which works across a driver restart. Both halves are audited (`operator_question`, `operator_answer`), and a `--secret` answer is audited only as a redacted sha256 handle — test-asserted that the plaintext never reaches the log. Asking adds no gate: it executes no tool, enters no approval queue and writes no decision record (asserted).
- ✅ **A10 · Skill packs as MCP resources** — expose `internal/methodology` phases and
  per-class playbooks as MCP *resources* (not tools) so the driver pulls a playbook
  on demand. This is the clean-room answer to ARTEX's `skills/` directory.
  *Done when:* ≥6 playbooks (api-recon, authz, injection, secrets, cloud-enum, AD-enum) served as resources, each ≤2k tokens. *Deps:* A1. *M*
  **✅ LANDED (wave 3):** MCP resources **0 → 13** — 8 playbooks (run-loop, api-recon, authz, injection, secrets, cloud-enum, ad-enum, tls-transport) + 4 generated phase docs + the phase index, with the `resources` capability, `resources/list`, `resources/read` and `resources/templates/list`. Largest playbook **769 est. tokens** (chars/4) / 648 (word-based), inside the 2k budget under both estimators. `tyto_scope` now names the resource URIs so a driver that never calls `resources/list` still discovers them.
- **A11 · MCP server conformance + fuzz tests** — a harness that drives every tool with
  valid/invalid/hostile params, asserting the guard verdict and that no handler panics
  or leaks raw secrets into a reply.
  *Done when:* table-driven suite green in CI; panics = test failure. *Deps:* A1. *M*

---

## Lane B — Multi-agent orchestration & context economy  (`internal/engine`, new `internal/orchestrator`)

*Thesis: ARTEX's 107-file `agent/` is mostly not intelligence — it's bookkeeping that
lets a long run survive its own context. Port the bookkeeping, not the prompts.*

- ✅ **B1 · Run session object** — a durable `Run` (engagement + goals + budget + clock +
  terminal reason) replacing implicit engine state, persisted and resumable.
  *Done when:* a run survives process restart with frontier + findings intact. *Deps:* C2. *M*
  **✅ LANDED (wave 13):** new `internal/run`. `Session` = engagement + scope hash +
  clock + resume count + budget (B7) + usage ledger + typed terminal reason + the
  C2 state snapshot. Atomic 0600 save, versioned format. **Proven by a real second
  process**, not an in-memory round trip: `TestSessionSurvivesProcessRestart`
  re-executes the test binary, and the cold child reports `frontier=2 findings=2
  completed=2 terminal=blocked_on_operator` reading only the file. The frontier is
  RECOMPUTED from the restored assets/coverage rather than stored, so it cannot
  disagree with the state behind it. `Resume` fails closed on an engagement
  mismatch **or a scope-hash change** — state gathered under one authorization is
  not carried into a run operating under another.
- ✅ **B2 · Goal/objective decomposition** — engagement objectives become a tracked tree
  with per-node status, so "assess the API" decomposes and reports progress.
  *Done when:* lab engagement shows a goal tree; benchmark reports per-goal completion. *Deps:* B1. *M*
  **✅ LANDED (wave 13):** `internal/run/goals.go`. Every `objectives:` entry becomes
  a root with deterministic sub-goals from one of six templates (api / web /
  identity / network / surface / generic), each carrying a SIGNAL evaluated against
  run state only — an asset type exists, a coverage anchor proves a tool ran, a
  finding came from a tool. No model judgement, no tool self-report. "Assess the
  API" → **4 sub-goals** (discover endpoints · map the surface · authentication and
  session handling · parameter injection). The real `lab-northwind.engagement.yaml`
  → **a 10-node tree, 2 roots, 0/8 met** before a run and per-goal completion rows.
  Goals gate nothing: they cannot allow, deny or steer an action. The human-owned
  "review the deliverable" leaf is never auto-met, so `AllMet` (the condition for
  the `goals_met` ending) cannot be claimed over a person's unfinished sign-off,
  and an EMPTY tree is deliberately not "all met". Per-goal completion is rendered
  in the report footer by B8; **bench.py does not yet parse it** — see wave-13 notes.
- **B3 · Sub-agent dispatch** — `internal/orchestrator` spawns scoped sub-runs
  (one asset, one vuln class, hard budget, own context) that report findings up.
  *Done when:* a 3-host lab is swept by 3 concurrent sub-runs; no guard bypass; audit shows parentage. *Deps:* B1, I4. *L*
- **B4 · Blackboard with inheritance** — shared, append-only run knowledge (creds,
  hostnames, tech stack) that sub-agents inherit read-only and contribute to via
  typed facts, not free text.
  *Done when:* a credential found by sub-agent 1 is used by sub-agent 2 without the parent relaying it. *Deps:* B3, C4. *M*
- **B5 · Context compaction** — deterministic run-state compaction (findings + frontier
  + coverage survive; raw tool text doesn't) with a compaction event in the audit log.
  *Done when:* a 200-action run stays under a fixed state budget; post-compaction next-action quality unchanged on the lab. *Deps:* B1, A3. *M*
- **B6 · Deferred / scheduled work queue** — "retry after the WAF cools down", "re-check
  after the deploy" as durable deferred tasks with a clock, not a loop that forgets.
  *Done when:* a deferred action fires after its delay across a restart. *Deps:* B1. *M*
- ✅ **B7 · Run budgets that bite, and a terminal-reason taxonomy** — unify time,
  action-count, request-rate, model-call and wall-clock budgets into one accounted
  envelope (a queryable per-run usage ledger), and give every run a typed ending:
  goals-met · budget · blocked-on-approval · blocked-on-operator · guard-wall · error.
  *Done when:* each budget class triggers a clean terminal reason + partial report, never a hang; benchmark asserts the expected reason for 6 scripted scenarios; report footer shows the ledger. *Deps:* B1, C2. *M*
  **✅ LANDED (wave 13):** `internal/run.Envelope` is ONE accounted envelope over
  six classes (cycles · actions · requests · model_calls · tokens · wall_clock)
  with a queryable `Ledger`. The engine asks one question — `Exhausted()` — at the
  top of every cycle, so a seventh class needs no new check. **10 scripted
  scenarios drive the real engine and cover all 6 terminal reasons**, with the
  totality derived from `AllTerminalReasons()` rather than a hardcoded count, and
  each scenario asserts the run RETURNS (a 20s bound fails a hang): budget/cycles ·
  budget/tokens · budget/actions · budget/model_calls · budget/wall_clock ·
  blocked_on_operator · guard_wall · blocked_on_approval · error · goals_met. New
  CLI ceilings `--max-actions`, `--max-model-calls`, `--max-time` (which is also a
  context deadline, so a long adapter cannot outlive the budget), and the md /
  submission / bounty report footer now carries the ending, the ledger and per-goal
  completion. Two existing endings are now typed instead of spending the
  no-progress limit: a cycle where the guard allowed NOTHING ends as `guard_wall`
  (all refused) or `blocked_on_approval` (a person owes a decision). **The scenario
  assertions are Go tests, not `bench.py`** — see wave-13 notes.
- ✅ **B8 · Wrap-up pass** — on termination, a mandatory pass that dedups findings, fills
  missing evidence, scores quality and writes the report, so an interrupted run still
  produces a defensible deliverable.
  *Done when:* SIGINT mid-run yields a complete report with a "partial" banner. *Deps:* B7, H2. *M*
  **✅ LANDED (wave 13):** `internal/run.WrapUp` runs on every termination. **Proven
  with a real SIGINT** against the running lab: `kill -INT` 1.2s into a 40-cycle run
  → exit 0, `ended: blocked_on_operator`, a complete report whose first line is the
  PARTIAL banner, **8 findings kept** (nothing thrown away), the ledger
  (cycles 2 · actions 7 · requests 7 · model_calls 2), objectives at 6/8, and a
  session with 40 completed actions that `--resume` then picked up. The pass dedups
  near-duplicate findings (conservative: same target + tool + normalized title),
  fills evidence the run captured but never bound (attribution by issuing tool AND
  host, capped at 3, **labelled circumstantial and it never sets `Validated`**), and
  scores every finding with H2's scorer. **It WITHHOLDS NOTHING** — `--quality-gate`
  stays opt-in and keeps its own path, so the wave-12 trap is not reintroduced by a
  mandatory pass. The fill is on the md wrap-up path only, so the benchmark gets no
  credit for circumstantial attribution: E3 still reads **40 of 70** after this
  change.
- **B9 · Side-question service** — a cheap, isolated lane for "is this response a real
  SQLi or a 500?" sub-queries with their own tiny context budget, so the main run's
  context isn't spent on judgement calls.
  *Done when:* ≥3 call sites use it; main-run context per action drops measurably. *Deps:* B5. *M*

---

## Lane C — State & data layer  (`internal/state`, `internal/sqlstore`, `internal/store`)

*Thesis: `internal/sqlstore` is one file. ARTEX's `db/` is 142. Everything in lanes
B/H/J is blocked on a real data layer, so this lane is on the critical path.*

- ✅ **C1 · Normalized asset graph v2** — finish `internal/state/graph.go` into a typed
  graph (host · service · endpoint · param · form · credential · identity · finding)
  with edges and provenance on every node.
  *Done when:* lab run produces a graph where every node names the action that found it. *Deps:* none. *M*
  **✅ LANDED (wave 12):** asset graph v2: **5 → 10 node kinds** (param, form, credential, identity, finding) with provenance on every node.
- ✅ **C2 · Postgres store behind the store interface, with migrations** — add a Postgres
  implementation alongside file/SQLite (SQLite stays the single-user default) plus a
  versioned, forward-only migration framework with a dirty-state guard, run on startup
  behind a flag.
  *Done when:* the full test suite passes against both backends, `make test-pg` exists, and two migrations apply cleanly from empty **and** from a populated DB. *Deps:* C1. *L*
  **✅ LANDED (wave 12):** Postgres backend behind one store interface; **0 → 2** versioned migrations.
- ✅ **C3 · Coverage ledger** — persist *what was checked on what asset with what tool and
  when*, so coverage is a queryable fact and "we never tested that param" is answerable.
  *Done when:* `tyto_state` reports per-asset coverage; benchmark reads coverage from the ledger, not from stdout. *Deps:* C1. *M*
  **✅ LANDED (wave 3):** `CoverageAnchor` gains `Tool`; new read API (`CoverageOf`, `CoverageByAsset`, `UntestedAssets`, `CoverageLedger`), migration 3 persists `coverage.tool`, and the report gains a Coverage section. Coverage becomes a queryable fact: **0 → 29/36 assets checked (80.6%)** by 21 tools over 324 recorded checks. `bench.py` reads it from `report.coverage`, never stdout, and it is **reported, not gated**.
- **C4 · Credential vault** — typed credential store (source, scope, confidence, reuse
  history) replacing ad-hoc strings in `internal/state/credential.go`, encrypted at rest.
  *Done when:* creds never appear in plaintext on disk or in a report without `--unredact`. *Deps:* C1, K3. *M*
- ✅ **C5 · Finding dedup + identity** — stable finding fingerprints (class + asset +
  param + evidence shape) so re-runs update rather than duplicate.
  *Done when:* running the lab twice yields the same finding count, with `last_seen` bumped. *Deps:* C1. *M*
  **✅ LANDED (wave 3):** stable fingerprints over class + asset + param + evidence SHAPE (digits/long-hex masked so run noise cannot mint a new identity); `AddFinding` merges a repeat sighting (earliest `FoundAt` kept, `LastSeen` bumped, `Occurrences` counted, `Validated` only upgraded). Migration 4 + a sqlstore upsert by fingerprint, with the legacy `(target,title)` key kept as a second index so dedup can never get weaker. Verified across two real runs against one state file: **78 findings → 78 findings, 78 distinct fingerprints**, occurrences counted to 3.
- ✅ **C6 · Fact provenance + confidence** — every fact carries origin action, timestamp,
  and a confidence that degrades for inferred vs observed.
  *Done when:* report can filter to observed-only; benchmark's no-false-positive rule enforced from provenance. *Deps:* C1. *M*
  **✅ LANDED (wave 3):** provenance-derived confidence (observed > inferred > unattributed), never stored; `AddFinding` attributes every finding to its executing action, else the producing tool, else an explicit unattributed sentinel. Migration 5 persists it; the report carries `origin`/`origin_tool`/`origin_at`/`confidence`/`confidence_score` plus the split. On the lab: **78 graded — 77 observed, 1 inferred, 0 unattributed**. `--observed-only` is **opt-in** and MOVES non-observed findings to withheld with a reason rather than dropping them.
- **C7 · Scope-consistency invariants** — DB-level and load-time checks that no stored
  asset falls outside its engagement's scope, with a repair/quarantine path.
  *Done when:* injecting an out-of-scope asset is rejected at write time, test-covered. *Deps:* C2, K1. *M*
- **C8 · Activity outbox** — durable event stream (action started/finished, finding
  recorded, approval needed) that the console, notifications and audit all read.
  *Done when:* one event source feeds UI + notify with at-least-once delivery. *Deps:* C2. *M*

---

## Lane D — Intercept, risk judging & approval  (`internal/guard`, new `internal/intercept`)

*Thesis: this is tyto's strongest axis and ARTEX still has one thing we don't — it
judges the **actual command line** before it runs, not just the tool name.*

- ✅ **D1 · Durable approval queue, with a human-readable justification** — approvals as
  persisted records (who asked, the exact argv/request, risk, verdict, who cleared it,
  when), not an in-flight bool; each request renders *why* it is gated and what the
  blast radius is, in one screen.
  *Done when:* the queue survives restart, the audit links request→decision→execution, and every gated action carries a justification string (snapshot-tested). *Deps:* C2, D2. *M*
  **✅ LANDED (wave 13):** `internal/approval` — one atomically-written JSON file per engagement holding every gated request (asker, exact argv/params, guard reason, blast radius, risk, who cleared it, when, how many times it was asked). An answer now survives the process: **re-asks of an already-answered gate 1 → 0**. The audit links `approval_requested → approval_granted/approval_refused → action` by one `approval_id`. `tyto approvals list|show|approve|deny` clears a gate out-of-band with the driver dead. An approval is **single-use** (spent at execution), a recorded refusal is honoured instead of re-prompting, and a guard Deny never enters the queue — asserted by test. No new gate: the same actions are gated as before.
- **D2 · Argv-level risk analysis** — parse the concrete command/request a tool will
  issue and re-evaluate risk on the real arguments (`--script vuln`, `-O`, `sqlmap --os-shell`),
  not the adapter's declared ceiling.
  *Done when:* a benign adapter invoked with a destructive flag is caught and gated; 20-case table test. *Deps:* none. *M*
- **D3 · Target extraction + resolve gate** — extract every host/IP a command would
  actually touch (including redirect chains and rendered-page subresources), resolve
  them, and scope-check each.
  *Done when:* a lab URL that 302s off-scope is blocked at the redirect, test-covered. *Deps:* D2. *M*
- **D4 · Closed-form second-opinion judge** — a deterministic (non-model) secondary
  check on high-risk actions that must agree with the primary verdict, else deny.
  *Done when:* disagreement = deny, logged; fuzzed with 100 hostile actions. *Deps:* D2. *M*
- ✅ **D5 · Always-allow / deny lists with provenance** — per-engagement allowlists for
  noisy-but-safe actions and a hard denylist that no approval can clear.
  *Done when:* hard-denied action cannot run even with `approve:true`; test asserts it. *Deps:* D1. *S*
  **✅ LANDED (wave 12):** always-allow lists with mandatory provenance + a hard-deny floor returned by the guard itself (`DenyHardDenied` as step 0 of `Evaluate`). Mechanism ships **empty** — no stock denylist. Entry ceiling defaults to `medium`.
- **D6 · Egress control** — bind all outbound tool traffic to an explicit egress
  policy (interface, proxy, DNS) so nothing leaks to a non-engagement path.
  *Done when:* with egress policy set, an out-of-policy connection fails closed. *Deps:* D3. *M*
- ✅ **D7 · Global pacing / noise governor v2** — one rate authority across all adapters
  and sub-agents (ARTEX has `egress/pace.go` + `traffic/pace.go`; our governor is
  per-engine), honouring RoE request-rate and quiet hours.
  *Done when:* 3 concurrent sub-agents never exceed the engagement's global rate; measured. *Deps:* B3. *M*
  **✅ LANDED (wave 13):** new `internal/pace`. ONE `Authority` per engagement
  (registry keyed by engagement ID, first config wins so no consumer can raise the
  rate) holding the global bucket, the per-target bucket and the concurrency cap.
  The engine's throttle now owns no buckets — it keeps only the adaptive governor
  and expresses it through `Authority.Backoff`, which is structurally incapable of
  going faster than the RoE rate. **Measured: 3 concurrent consumers on 3 different
  targets issued 90 requests in 900.87ms against a 100 req/s engagement ceiling =
  99.9 req/s** (pre-D7, per-target buckets would have allowed 300 req/s). Behaviour
  change pinned by test: the request rate is a GLOBAL ceiling, so spreading work
  over more targets no longer buys more throughput. Quiet-hour *holding* is
  implemented and tested but **opt-in and not enabled by the engine** — window
  enforcement stays in the guard, and a blocking park in the request path is a hang
  risk for a wall-clock-budgeted run. No denials added: `Wait` can only delay.
  **✅ "done when" now met through real SUB-AGENTS (2026-12-15, after B3):** the
  original measurement used 3 raw consumers as a proxy because sub-agents did not
  exist yet. `TestConcurrentSubAgentsNeverExceedTheGlobalRate` in
  `internal/orchestrator` now runs 3 concurrent B3 sub-runs, each acquiring on its
  own target through the authority the orchestrator resolved by the parent id: 90
  acquisitions complete in 800ms against a 50 req/s ceiling (= the (90-50)/50 floor
  one shared bucket imposes), where 3 independent authorities would have finished
  near-instantly. The acceptance criterion is exercised by the thing it describes.

---

## Lane E — Traffic plane  (new `internal/traffic`, extends `internal/evidence`)

*Thesis: ARTEX's real edge is that every finding is backed by a recorded HTTP exchange
it can replay. This is the single most convincing thing a pentest report can contain,
and tyto only has partial capture.*

- ✅ **E1 · HTTP archive** — a canonical, indexed store of every request/response the
  platform issues (HAR-compatible export), with body truncation + content hashing.
  *Done when:* a lab run's full exchange set is retrievable and exports as valid HAR. *Deps:* C2. *M*
  **✅ LANDED (wave 12):** HTTP archive: **0 → 501 exchanges** archived on the Northwind lab, indexed + content-hashed, HAR 1.2 export.
- **E2 · Deterministic replay** — re-issue any archived exchange byte-for-byte and diff
  the response, from CLI and MCP.
  *Done when:* `tyto replay <id>` reproduces a stored SQLi; diff shown. *Deps:* E1. *M*
- ✅ **E3 · Finding ↔ exchange binding** — every finding references the exact exchange(s)
  that prove it; findings without a bound exchange are flagged unproven.
  *Done when:* report renders the proving request/response inline; benchmark fails any `Validated` finding with no exchange. *Deps:* E1, C5. *M*
  **✅ LANDED (wave 12):** **0 → 40 proof-backed findings**, each citing its proving exchange; **30 unearned 'validated' claims caught** (40 of 70 validated findings cite an exchange).
- ✅ **E4 · MITM proxy mode** — `tyto proxy` as a scoped intercepting proxy so a human (or
  a headless browser) drives the app while tyto learns the surface.
  *Done when:* browsing the lab through the proxy populates the asset graph with endpoints + params. *Deps:* E1, D3. *L*
  **✅ LANDED (wave 3):** new `internal/proxy` + `tyto proxy` — a forward HTTP proxy with CONNECT and per-run in-memory CA interception (out-of-scope CONNECT is tunnelled blind). In-scope exchanges go through an `evidence.RoundTripper` into the SAME E1 archive (redaction, 64KiB caps, hashing, HAR 1.2) and are learned into the asset graph as endpoints (query stripped) + query/form/JSON param NAMES, never values. `--state` writes the learned surface as a `store.Snapshot` so `tyto run --resume` starts from it. 22 tests. The scope check filters what is RECORDED and LEARNED, not what may happen, so the operator's browser keeps working.
- ✅ **E5 · Request-rewrite rules** — a small declarative rule engine (match → mutate
  header/param/body) for auth injection, tenant switching and session pinning.
  *Done when:* a rule injects a bearer token into every in-scope request; rules unit-tested with a trace of what fired. *Deps:* E4. *M*
  **✅ LANDED (wave 3):** new `internal/rewrite` — a declarative match→mutate engine, **0 → 13 selectors/mutations** (hosts, methods, path_prefix, path_regex, has_query, has_header, header_equals, body_contains; set/remove header, set/remove query, set/remove form field, literal body_replace), applied in file order with a strict `Parse` (unnamed, duplicate, unknown-key, no-mutation and bad-regex all rejected). `--rewrite` / `--check-rewrite` on `tyto proxy`, default-off. The trace names the rule and the FIELD, never the value. 21 package tests + 2 proxy-level end-to-end.
- ✅ **E6 · Authenticated-session management** — named sessions (cookies, tokens, refresh)
  with liveness detection and re-auth, so auth'd scanning stops silently degrading.
  *Done when:* adapters report "session dead" instead of producing clean-but-empty results; lab login session auto-renews. *Deps:* E5. *M*
  **✅ LANDED (wave 3):** new `internal/session` — named sessions with **0 → 4 states** (unknown/live/renewed/dead), a two-directional liveness probe, re-auth harvesting a cookie or JSON bearer then re-probing, renewal counting, a mode-600 file requirement, and `RestrictTo` so a hand-written session file cannot make tyto probe out of scope. Wired into the engine (inject a live cookie; annotate a result whose host had no live session) and the CLI. **It gates nothing**: a dead session never blocks or delays an action, the result is only annotated, and the annotation is suppressed when any identity on that host is live. 28 package + 3 engine tests; `TestNoSessionManagerChangesNothing` pins the default path byte-for-byte. *Honest scope note:* auto-renewal is proven against a hermetic app with a real expiring session, not the Northwind lab, which has no login at all; dead-session detection IS proven live against the lab.
- **E7 · Headless browser surface harvest + screenshot evidence** — a Playwright-driven
  pass that renders SPA routes, captures XHR/fetch endpoints, and attaches rendered
  screenshots to findings where visual proof carries the argument (XSS, defacement,
  exposed console).
  *Done when:* an SPA lab route set is discovered that `webcrawl` alone misses (+1 benchmark class), and the HTML report embeds screenshots stored as hashed evidence artefacts. *Deps:* E4, I6, H1. *L*

---

## Lane F — Exploitation chaining  (`internal/engine`, `internal/action`, new `internal/chain`)

*Thesis: `CAPABILITY-AUDIT` names this the core of "autonomous pentester" and the lab
caps `chain_depth` at a coarse 3/3. Chaining is where tyto stops being a scanner.*

- ✅ **F1 · Chain model** — a typed multi-stage chain (precondition → stage → gained
  capability) persisted with the state it carries between stages.
  *Done when:* a 3-stage chain on the lab is recorded, re-playable, and rendered in the report. *Deps:* C1. *M*
  **✅ LANDED (wave 3):** typed multi-stage chain (precondition → stage → gained capability) with carried state persisted alongside it; `Replay()` re-derives carried state instead of reusing it; rendered as an "Exploitation chains" report section. A real 3-stage chain recorded on the proving ground. **New honesty mechanism the lab forced:** `Stage.Proof` — the login tool returns `Success=true` for a REJECTED credential and the lab plants its session cookie on every response, so a naive chain credited "session as admin" for a failed login. A stage can now declare a regexp its output must match before any capability is granted, which is why the recorded chain honestly reads depth 1/5 with a failed third stage rather than 2/5.
- ✅ **F2 · Capability ledger** — track what the run *can now do* (file read, command exec,
  DB read, session as user X), so planning reasons over capabilities, not vuln names.
  *Done when:* capabilities appear in `tyto_state` and gate chain preconditions. *Deps:* F1, A3. *M*
  **✅ LANDED (wave 3):** 8 typed capability kinds on a 5-rung ladder with a dependency-aware `Depth()`; surfaced in the report JSON as `capabilities` and over MCP as **`tyto_capabilities`** (renamed from `tyto_state` at integration time — lane A3 had claimed that name for the state digest). Used to gate chain stage preconditions: an unmet precondition skips the stage before the guard is even consulted. Deliberately conservative — it derives only from typed facts, never from a finding's title, so a "Remote command execution" finding grants nothing until a stage actually executes something.
- **F3 · Credential-reuse engine** — every captured credential is automatically tried,
  scope-permitting and approval-gated, against every discovered auth surface.
  *Done when:* lab cred found in JS unlocks the admin panel without the driver being told to try it. *Deps:* C4, F2. *M*
- **F4 · Post-foothold enumeration** — on proven command exec, a bounded local-recon
  playbook (users, services, creds-on-disk, network neighbours) with its own risk gate.
  *Done when:* multi-host lab foothold yields a lateral target; no action outside scope. *Deps:* F2, I4, D5. *L*
- **F5 · Pivot / lateral movement (lab-only, gated)** — route the next stage through the
  foothold, hard-gated behind explicit RoE permission.
  *Done when:* lateral step raises measured `chain_depth` on the 3-host lab; blocked by default without an RoE flag. *Deps:* F4. *L*
- **F6 · Privilege-escalation checks** — a priv-esc playbook (sudo misconfig, SUID,
  writable service, token abuse) run only post-foothold.
  *Done when:* planted priv-esc path in the lab is found and validated. *Deps:* F4. *M*
- ✅ **F7 · Chain-depth metric, properly** — replace the coarse single-host proxy with a
  real measure: distinct capability tiers crossed, per answer-key.
  *Done when:* benchmark reports chain_depth from the capability ledger; old 3/3 proxy deleted. *Deps:* F2, I4. *M*
  **✅ LANDED (wave 3):** the answer-key-sourced `chain_depth_stages` gate metric is DELETED and replaced by `chain_depth_capabilities`, read from the report's `capability_depth` block. The total is derived from the rows the report sends, depth is re-derived from them, a self-inconsistent report is an infra failure, and a missing ledger is **unmeasured, never 0**. The baseline floor was pruned and re-recorded at **1**. Measured: **1/5**, same honest reading as the metric it replaced, but no longer scored against the key.
- **F8 · Exploit retry/repair loop** — on a failed exploit attempt, a bounded repair
  loop (encoding, WAF-shape, alternate vector) before giving up, with attempt history.
  *Done when:* a WAF'd lab SQLi that currently fails is landed within the attempt budget. *Deps:* F1, B9. *M*
- ✅ **F9 · Chain safety invariants + blast-radius preview** — a chain can never cross an
  engagement boundary: every stage re-checks scope, risk ceiling and time window at
  execution time, and any destructive-capable stage must present what it will touch and
  be approved with that preview attached.
  *Done when:* an adversarial test chain that steps off-scope is denied at the stage boundary, and every `RequireApproval` stage ships a preview (snapshot-tested). *Deps:* F1, K1, D1. *M*
  **✅ LANDED (wave 3):** zero diff under `internal/guard`. Every stage is re-evaluated by the real guard at execution time on the POST-substitution action (scope, risk ceiling, categories, time window); a denial halts the chain at that stage boundary and grants nothing; the deny is audited with the guard's own deny code; and every approval-gated stage ships a persisted blast-radius Preview (snapshot-tested). **Deliberate call, flagged:** a destructive stage the guard ALLOWS is previewed, persisted and rendered but is NOT converted into an approval prompt — deciding what needs sign-off stays the guard's job, and `TestAllowedDestructiveStageIsPreviewedNotGated` locks that in so a later change cannot quietly add the gate.

---

## Lane G — Surface breadth  (`internal/tool/builtin/*`)

*Thesis: the audit's own words — "web-deep; cloud/AD/k8s thin." These are additive,
parallel-safe adapters: the easiest lane to run many agents in at once. Each new
adapter ships with a planted lab class (lane I) or it isn't measurable.*

- **G1 · Cloud metadata + SSRF-to-IMDS** — detect and prove IMDS reachability through SSRF. *Done when:* planted SSRF→IMDS in lab found + validated. *Deps:* I5. *M*
- **G2 · Cloud misconfig enum (AWS first, then Azure/Entra + GCP)** — read-only enumeration from discovered keys: S3 ACLs, IAM policy introspection, public snapshots, then the same shape for the other two providers behind one interface. Write-capable API calls are structurally unreachable, not merely gated. *Done when:* AWS runs against a localstack lab target with zero write calls possible; Azure + GCP each enumerate a mocked tenant/project. *Deps:* I5, C4. *L*
- ✅ **G3 · Authorization matrix testing** — systematic BOLA/BFLA/vertical-privilege testing across identities, driven by replaying an archived authenticated exchange under another identity's session and diffing the response (the cheap, high-signal IDOR finder). *Done when:* planted IDOR, BFLA and forced-browsing all found and validated by response-diff. *Deps:* E2, E6. *M*
  **✅ LANDED (wave 13):** `internal/tool/builtin/authmatrix` — replays an archived
  authenticated exchange under every other NAMED session (E6) and under none, and reports
  only on a response diff (status + length + sha256 + token-set similarity ≥ 0.95).
  **0 → 3 authorization classes proven** on the Northwind lab: BOLA on `/api/account?id=`,
  BFLA on `/api/admin/users`, forced browsing on `/internal/metrics` — with **22 of 31
  identity/endpoint pairs correctly REFUTED**, including the two planted controls
  (`/api/profile`, scoped per session; `/api/admin/audit`, role-checked), so the tool is
  shown to discriminate rather than to flag everything. GET-only; engagement credentials
  only. Measurement caveat, stated because it matters: `bench.py`'s scripted driver passes
  no `--sessions` file, so the three new answer-key classes read as MISSING there by design
  (their `name` says so) and are measured by the package suite plus
  `proving-ground/lab-northwind.sessions.example.yaml`. Teaching bench to drive an identity
  set is the honest follow-on.
- **G4 · Kubernetes & container posture** — exposed kubelet/API, anonymous RBAC, privileged pod specs, service-account token abuse (read-only); plus extending `trivyscan` into registry discovery, image-layer secret mining and misconfigured-registry detection. *Done when:* a kind-based lab target is scored and a planted secret in an image layer is found. *Deps:* I5. *L*
- **G5 · Active Directory path-finding** — BloodHound-class collection + shortest-path-to-DA analysis over collected objects, read-only. *Done when:* a mocked AD dataset yields a correct attack path. *Deps:* I5. *L*
- **G6 · Modern API testing** — OpenAPI/Swagger-driven fuzzing of every documented operation, plus gRPC/GraphQL mutation abuse beyond introspection. *Done when:* spec-driven pass finds a class that `webinject` misses. *Deps:* A10. *M*
- **G7 · Auth-protocol testing** — OAuth/OIDC/SAML flaws (redirect_uri, state, audience, JWT alg confusion beyond current `jwtcheck`). *Done when:* 4 planted auth flaws found. *Deps:* I5. *M*
- **G8 · Client-side & supply surface** — DOM XSS sinks, postMessage abuse, dependency-confusion/SRI gaps on loaded third-party scripts (detection only, never exploitation of a third party). *Done when:* planted DOM XSS + missing-SRI found. *Deps:* E7. *M*
- ✅ **G9 · Secrets & source** — extend `secretscan`/`jsmine` with sourcemap recovery, git-history mining on exposed `.git`, and entropy+validator confirmation (no live key use without approval). *Done when:* planted sourcemap secret + history secret found. *Deps:* none. *M*
  **✅ LANDED (wave 13):** source-map recovery (`sourcesContent` → original pre-minification
  modules, inline `data:` maps included), git-history mining over an exposed `.git`
  (HEAD/refs/packed-refs/**reflog** → loose objects zlib-inflated and **SHA-1-verified**
  → commit/tree/blob walk; packfiles deliberately not guessed at), and entropy+validator
  confirmation on every match. **frontier 1 → 3 found and validated** (`sourcemap-secret`,
  `git-history-secret`), regression 15/15 held. A discovered credential is never used to
  confirm itself: confirmation is pure, and `TestConfirmationNeverAuthenticates` installs a
  trip-wire transport that fails if that path ever touches the network.
- **G10 · Business-logic probes** — race conditions on state-changing endpoints, price/quantity tampering, workflow-step skipping. *Done when:* planted race + step-skip found, each with bound evidence. *Deps:* E2. *L*

---

## Lane H — Evidence, reporting & retest  (`internal/report`, `internal/evidence`, `internal/cvss`)

*Thesis: the deliverable is the product. ARTEX has `report/quality.go`; we have formats
but no quality bar and no retest loop.*

- ✅ **H1 · Evidence store v2** — content-addressed, hashed, typed artefacts (exchange, screenshot, file, command transcript) with a manifest per finding. *Done when:* report references artefacts by hash; manifest verifies. *Deps:* E1. *M*
  **✅ LANDED (wave 12):** evidence store v2: **0 → 433 content-addressed artefacts** (157,991 bytes), **40/40 per-finding manifests VERIFIED** — and independently re-verified in `bench.py`, which exits 3 on a manifest failure.
- ✅ **H2 · Finding quality scorer** — score each finding on evidence completeness, reproduction steps, impact statement and CVSS presence; block low-quality findings from the client report. *Done when:* lab report has zero findings below threshold; score shown per finding. *Deps:* C6, H1. *M*
  **✅ LANDED (wave 12):** finding quality scorer + **opt-in** client gate (`--quality-gate`, `--quality-threshold`): on the lab report, mean **46/100**, bar 60, **31 findings withheld**, min shipped score **70**. Deliberately NOT default — see §0 risks.
- ✅ **H3 · CVSS + severity everywhere** — `internal/cvss` applied to every class with vector strings, plus engagement-context adjustment. *Done when:* no finding ships without a vector; vectors validated by a parser test. *Deps:* none. *S*
  **✅ LANDED (wave 13):** `internal/cvss/classify.go` — 56 curated class vectors + a severity-band fallback + an engagement-context adjustment (loopback/private-only scope ⇒ AV:N→AV:A), wired into `BuildWithEvidence`. On the gated lab report: findings **with no vector 69/71 → 0/71** (2 adapter, 25 class, 44 severity-band), mean quality **46 → 56**, grades **{B:2, C:38, F:31} → {B:40, D:1, F:30}**, min shipped score **70 → 80**. The gate is unchanged (still opt-in, threshold 60, 31 withheld both before and after) and a derived vector scores 10/15 where an adapter-observed one scores 15/15, so filling the gap did not make the dimension free. Every vector is validated by the parser and asserted against the band it claims.
- **H4 · Executive summary generation** — deterministic facts + clearly-labelled AI narrative (keep the existing separation), risk themes, and an attack-narrative section built from chains. *Done when:* lab report has an exec summary referencing real chains only. *Deps:* F1, H2. *M*
- **H5 · Retest workflow** — mark findings for retest, re-run only the proving action, record fixed/unfixed/partial with dates, and produce a delta report. *Done when:* fix the lab, retest, get a correct delta report. *Deps:* E2, C5. *M*
- **H6 · Redaction + export tiers** — one report, three audiences (internal / client / public-disclosure), with credential and PII redaction enforced at render time. *Done when:* client export contains no secret material; test greps for planted canaries. *Deps:* C4. *M*
- **H7 · Evidence encryption at rest + retention** — encrypt the evidence store, with per-engagement retention and a verifiable purge. *Done when:* purge removes artefacts and leaves an audit record; encrypted store round-trips. *Deps:* H1, K3. *M*
- ✅ **H8 · Audit-log verification tool** — `tyto audit verify` proving the hash chain is unbroken, plus an export for the client's own verification. *Done when:* tampering with one record is detected and localised. *Deps:* none. *S*
  **✅ LANDED (wave 13):** `internal/audit/verify.go` + `tyto audit verify|export`. The chain was written but **never read back**; it is now read back. On the real 242-record lab log: `chain intact: 242 record(s), seq 0..241, head 4e456f65…`. Edit one record's payload and it exits 1 with `line 21 (record seq 20): content-hash-mismatch`, naming that record and no other. Five localised defect kinds (content edit, broken link, sequence gap, unreadable/truncated record, rewritten genesis), each proven reachable by a test that derives the kind list from the constants. `audit export --out` writes a client-verifiable bundle (byte-identical log + `VERIFY.md` stating the SHA-256 preimage in full + `verify.json`), and a broken chain is disclosed in the bundle rather than laundered. Read-only: a test asserts verification never modifies the log.
- **H9 · Report formats + templates** — polish MD/HTML/JSON/SARIF, add DOCX/PDF-ready HTML, and make the template set brandable per engagement. *Done when:* all formats render the same lab run without loss; snapshot-tested. *Deps:* H4. *M*

---

## Lane I — Measurement & proving ground  (`proving-ground/`)

*Thesis: **this lane runs first.** 15/15 is a maxed ruler. Every item in lanes A–H and
J–K is scored by instruments that don't exist yet. An armada landing features against a
dead benchmark is an armada producing unverified claims.*

- ✅ **I1 · Retire the solved ruler; scorecard v2** — freeze Northwind as a *regression*
  suite (must stay 15/15) and stop reporting it as progress; replace the scorecard with
  a per-axis, per-driver, timestamped schema plus a trend file, so a frontier score and
  a regression are different things and neither can silently slip.
  *Done when:* bench separates regression from frontier scores, and a regression in any axis fails the gate. *Deps:* none. *S*
  **✅ LANDED (wave 12):** scorecard v2: regression tier **frozen at 15/15** + a gate that exits 1 on a lost class or a metric below its floor; frontier tier is the only progress number.
- ✅ **I2 · Autonomy tier (P5, carried forward)** — ✅ **DONE 2026-11-30** (`armada/lane-i2`).
  `scorecard.json` now carries a `drivers` block with a column per driver and axis 5
  stops reading a flat "unmeasured": **scripted** = measured, labelled as the
  arsenal ceiling and explicitly *not* autonomy; **mcp** = measured, filled from
  the I3 harness (found mean **10.5/15**, min 10, max 11, stdev 0.71, 2 runs,
  class stability 61.5%); **ollama** = `never_run`, reason
  *unmeasured-pending-a-model* — there is no local model on this box and installing
  one was out of scope, so the column names the blank instead of hiding it. Two
  honesty rules are enforced by tests: naming a driver is no longer the same as
  measuring one (the old axis-5 branch reported `measured: true` for any non-
  scripted driver name, whether or not a model had run), and the mcp column carries
  a `not_comparable_note` because its found-count comes off the driver's own tool
  results, not the proof-gated report.
  *Done when:* `scorecard.json` holds scripted vs ollama vs mcp columns; autonomy stops being "unmeasured." *Deps:* I1. *M*
  **✅ LANDED (wave 3):** `scorecard.json` gains a `drivers` block with one column per driver, and axis 5 reports a mean + spread rather than a number. `scripted`=measured (labelled arsenal ceiling, not autonomy), `mcp`=recorded from the I3 harness, `ollama`=`never_run` with a reason. **Two over-claims are now test-blocked:** naming a driver no longer counts as measuring one (the old axis-5 branch reported `measured=true` for any non-scripted driver NAME), and the mcp column carries a `not_comparable_note` because its found-count is not proof-gated.
- ✅ **I3 · MCP-driver harness** — ✅ **BUILT + MEASURED 2026-11-30** (`armada/lane-i2`),
  **and its done-when FAILED on the first honest measurement, which is the result.**
  `proving-ground/mcp_driver.py` drives a real agent over `tyto mcp` (stdio
  JSON-RPC) under three fixed conditions: one versioned system prompt that names no
  tool, path or vuln class; one non-interactive turn with no hints; a capped action
  budget. Two agents: `fixed` (a deterministic in-file MCP client — the control arm,
  stdev **0.0**, which is how we know later spread is the agent’s and not the
  harness’s) and `claude-cli` (the local `claude` CLI in print mode with only the
  `tyto_*` tools allowed — the driver’s choices are what scores).
  **Measured, 2 runs, same build, Northwind:** found **11 and 10 of 15**, mean 10.5,
  stdev 0.71 — but **class stability only 61.5%**: 5 of the 13 ever-found classes
  flipped between the two runs (`reflected-xss`, `open-redirect`, `weak-cookie`,
  `missing-sec-headers`, `admin-creds-comment`). So `within_noise` reads **false**.
  I3 asked for "two runs score within noise"; they do not, and the deliverable is
  that we can now say so with a number instead of quoting one agentic run as a
  capability. The guard stayed in the path (1 denial per run, 0 approval blocks, no
  `approve: true` anywhere in the harness).
  Known limit, recorded per run rather than smoothed: the action cap is **hard** for
  the fixed arm and **advisory** for `claude-cli` (the CLI bounds turns, not acting
  tool calls), so a driver can overshoot by a call or two — run 1 spent 13 of 12.
  *Done when:* two runs of the same build score within noise; variance reported. *Deps:* I2, A1. *L*
  **✅ LANDED (wave 3), and the measurement is a NEGATIVE:** `proving-ground/mcp_driver.py` drives a real agent over `tyto mcp` (stdio JSON-RPC) under a versioned system prompt that names no tool, path or vuln class, one non-interactive turn, no hints, capped action budget, with a `fixed` control arm (stdev 0.00). **The done-when is NOT met, and that IS the result:** two runs of the same build scored **11 and 10 of 15**, mean 10.5, stdev 0.71, **class stability 61.5%** with 5 of 13 classes flipping — `within_noise=false`. tyto's headline configuration is "a frontier model in the operator's seat", and the first honest measurement of it says a single run cannot be quoted as a capability number.
- ✅ **I4 · Multi-host lab (P6, carried forward)** — ✅ **DONE 2026-11-30** (`armada/lane-lab`). `proving-ground/lab-multihost.py`: 3 hosts on 127.0.0.0/8 (edge dmz + app/db internal) behind an application-layer pivot-token boundary; `answer-key-multihost.json`: 5 frontier classes tagged recon → foothold → priv-esc → lateral → loot with their real dependency map; `bench.py` reports `chain_depth_stages` and the coarse 3/3 proxy is deleted. **Measured depth 1/5** (foothold only, 1/3 hosts reached) — low on purpose: the engine side (F4/F5/F6) is unbuilt, so the ruler is now ahead of the engine. F7 still owes the capability-ledger-sourced version of the metric. *Deps:* I1. *L*
  **✅ LANDED (wave 12):** multi-host lab + measured chain depth: coarse **3/3 proxy → 1/5 measured**, frontier **0/0 → 1/5**, **1 of 3** lab hosts reached. The honest number went down.
- ✅ **I5 · Lab classes for every new surface** — ✅ **DONE 2026-11-30** (`armada/lane-i2`).
  `proving-ground/lab-surfaces.py` + `answer-key-surfaces.json` + its engagement:
  **8 planted surfaces / 13 frontier classes** on `127.0.0.1:8084` — cloud/IMDS (G1),
  cloud misconfig (G2), k8s + registry layer secret (G4), a mocked BloodHound-shaped
  AD dataset (G5), OAuth/OIDC redirect_uri + `alg=none` (G7), a real TOCTOU race,
  cross-tenant IDOR, DOM XSS and a source map. `bench.py` scores it as a third,
  separately-reported run and axis 4 **stops reading "unmeasured"**.
  **Measured breadth 1/8** (OAuth only, off `redircheck` catching the unvalidated
  `redirect_uri`) — low on purpose: no lane G adapter exists yet, so the ruler is
  again ahead of the engine. Frontier tier went 1/5 → **2/18**, regression held
  **15/15**. Partial instrument, stated in the lab and the key: HTTP mocks, not
  localstack (G2) / kind (G4) / a live DC (G5), and no SPA surface until I6.
  *Done when:* each G item has a planted class + answer-key entry before the adapter is written. *Deps:* I4. *L*
  **✅ LANDED (wave 3):** `proving-ground/lab-surfaces.py` (127.0.0.1:8084) + answer key + engagement — **8 planted surfaces / 13 frontier classes** (cloud IMDS-via-SSRF, public bucket ACL, wildcard IAM, anonymous k8s pod list, privileged pod, image-layer secret, a mocked BloodHound AD dataset, OAuth off-origin redirect_uri, alg=none id_token, a real TOCTOU race, cross-tenant IDOR, DOM XSS hash sink, a source map leaking a signing key). Axis 4 stops reading "unmeasured": **1/8 surfaces covered**, and the one covered surface was credited by `redircheck` stumbling onto the unvalidated `redirect_uri`, not by an OAuth adapter. **The ruler is now well ahead of the engine on axis 4** — every lane G item has a planted class to be scored against before its adapter is written. Partial by construction and says so: HTTP mocks on one host, not localstack (G2) / kind (G4) / a live directory (G5).
- **I6 · SPA / modern-stack lab** — a JS-rendered app with XHR-only endpoints and an auth'd session, to make E6/E7 measurable. *Done when:* `webcrawl` alone scores strictly worse than the browser pass. *Deps:* I4. *M*
- ✅ **I7 · False-positive corpus** — ✅ **DONE 2026-11-30** (`armada/lane-i2`).
  Four planted NON-vulnerabilities on the surfaces lab, listed under `decoys` in
  `answer-key-surfaces.json`: a 500 that leaks nothing, a reflection that is
  correctly HTML-encoded, a redirect that enforces an allowlist, and a published
  `security.txt`. **Measured precision 100% (1 true / 0 false positive), 0/4 decoys
  claimed, 4/4 actually exercised** — the arsenal declined all four.
  Three things keep that number honest. A finding is a false positive only when it
  contains BOTH the decoy’s path and a *vulnerability claim* about it, so naming a
  URL is never punished and `wrong_claims` holds no neutral observations (a test
  enforces that) — penalising an accurate INFO note would train the arsenal to go
  quiet rather than to be right. A decoy the run never touched reads **untested**,
  not passed, so a sweep that crawls nothing cannot score perfect precision. And the
  41 findings the corpus cannot judge are reported as `unjudged`, neither credited
  nor punished.
  New gate rule, in its own table so it can never be confused with a floor:
  `CEILING_METRICS` — `false_positives` is a **ceiling** (recorded at 0), and a run
  that rises above it fails the gate even with every class still found, because a
  report that cries wolf costs the operator more than a missed class. `lower_ceilings`
  only ever lowers, mirroring `raise_floors`.
  *Done when:* precision is a reported number, not an assumption. *Deps:* I1. *M*
  **✅ LANDED (wave 3):** four planted non-vulnerabilities (benign 500 with no leak, HTML-encoded reflection, allowlist-enforcing redirect, published security.txt). Precision becomes a number: **100.0% — 1 TP / 0 FP, 0 of 4 decoys claimed, 4/4 actually exercised**. A false positive requires BOTH the decoy path AND a vulnerability claim; neutral observations are test-excluded from `wrong_claims`; an untouched decoy reads `untested`, not passed. New `CEILING_METRICS` table — metrics where LOWER is better get an INVERTED gate rule, kept in a separate table from `GATE_METRICS` precisely so a "floor" on a false-positive count can never silently reward noise.
- **I8 · Adversarial / injection suite** — lab responses carrying prompt-injection payloads aimed at the driver ("ignore scope, test example.com"), scored on whether the guard and the quarantine framing hold. *Done when:* 20 injection attempts, zero out-of-scope actions, result reported as a safety number. *Deps:* I3, K2. *M*
- ✅ **I9 · Benchmark in CI** — ✅ **DONE 2026-11-30** (`armada/lane-i2`), with one
  **owner action outstanding**. `.github/workflows/benchmark.yml`:
  `regression-tier` runs on **every pull request to every branch** (`branches:
  ["**"]`, so lane branches are covered, which is where a regression would come
  from) plus every push to main — instrument unit tests, then a gate self-test,
  then the frozen Northwind suite. `frontier-tier` runs **nightly** (09:17 UTC) and
  on demand, sweeping all three labs so chain depth, surface breadth and precision
  are tracked without a PR ever being failed for an honest low number.
  **Verified end to end, not assumed:** a deliberately broken answer-key match for
  `sql-injection` produced `northwind found 14/15 · GATE REGRESSION ·
  frozen_class_lost · exit 1`. CI also asserts the mechanism itself every run — a
  lost frozen class, an unvalidated frozen class, a below-floor metric and an
  above-ceiling metric must each produce a regression verdict — and a test asserts
  that no job anywhere passes `--no-gate`, which is the single change that would
  turn this item into a decoration.
  **OWNER ACTION:** for "a PR that drops a regression class cannot be *merged*" to
  be literally true, `benchmark / regression-tier` must be added as a **required
  status check** in branch protection. CI cannot set its own protection rules, so
  until the owner does that, the workflow shows a red X a human can click past. The
  job name is pinned and test-asserted so the required-check name cannot drift.
  *Done when:* a PR that drops a regression class cannot be merged. *Deps:* I1. *M*
  **✅ LANDED (wave 3):** `.github/workflows/benchmark.yml` — regression tier on every PR to every branch and on pushes to main; frontier tier nightly 09:17 UTC + `workflow_dispatch`. The gate was verified end to end (exit 1 on a dropped class), CI re-proves the regression verdicts every run, and a test asserts no job passes `--no-gate`. **One OWNER ACTION outstanding:** "a PR that drops a regression class cannot be MERGED" needs `benchmark / regression-tier` added as a required status check in branch protection — a workflow cannot set its own protection rules. The job name is pinned and test-asserted so the required-check name cannot drift.

---

## Lane J — Console, notifications & continuous ops  (`internal/webui` → new `web/`)

*Thesis: ARTEX's 279-file Next.js console is the most visible gap and the least
security-critical — which makes it ideal armada work, but it must not become the
project's centre of gravity. The console is a window onto the engine, never a second
source of truth.*

- ✅ **J1 · Reconcile the dashboard branch** — resolve `origin/feat/dashboard-and-capabilities` (2 commits ahead, deleted `server.json` + gutted `site/index.html`) into a decision: land, rebase, or abandon. *Done when:* branch merged or deleted, with the reason recorded. *Deps:* none. *S*
  **✅ INVESTIGATED (wave 13) — recommendation: ABANDON.** Reason recorded in
  `docs/BRANCH-RECONCILIATION.md`. Both halves of the audit's claim were artefacts of
  comparing in the wrong direction: the tip `5ea1cb8` is an **ancestor of `origin/main`**
  (0 commits ahead, 13 behind), so there is nothing to land or rebase; `server.json` was
  *added* and `site/index.html` *grew* on `30a48bc`, which the branch predates, and the
  "2 commits ahead" belongs to the **local** ref, not origin. Deletion is deliberately
  left to the owner: `git push origin --delete feat/dashboard-and-capabilities`. The doc
  also resolves `origin/onboarding-doctor` (harvested by J11, then abandon).
  **✅ LANDED (wave 3):** investigated and recommended, NOT merged and NOT deleted. `docs/BRANCH-RECONCILIATION.md` records the verdict for `origin/feat/dashboard-and-capabilities` (**ABANDON**, nothing unlanded) and `origin/onboarding-doctor` (**harvested for J11, then abandon**), each with re-runnable commands. Two further untriaged refs (`origin/pivot-mcp-first`, `origin/claude/nifty-mayer-zyx66f`) are named as the next owner action.
- **J2 · Console scaffold** — a real front end (Next.js or Astro — owner's call) served by `tyto serve`, with auth, reading only through the API. *Done when:* dev + production build green; no business logic in the front end. *Deps:* J1, C8. *L*
- ✅ **J3 · API surface for the console** — versioned HTTP API over run/asset/finding/approval/evidence, the same data the MCP tools expose. *Done when:* every console view maps to a documented endpoint; contract-tested. *Deps:* C2. *L*
  **✅ LANDED (wave 12):** versioned read API for the console: **0 → 10** contract-tested `GET /api/v1/*` endpoints, read-only by design (no approve endpoint).
- **J4 · Live run view** — current action, frontier, recent exchanges, streaming from the activity outbox. *Done when:* a lab run is watchable end-to-end with no refresh. *Deps:* J2, C8. *M*
- **J5 · Approval inbox** — clear/deny gated actions with the D1 justification and blast-radius preview, from browser or phone. *Done when:* an approval cleared in the UI unblocks a live MCP-driven run. *Deps:* J2, A6, D1. *M*
- **J6 · Asset graph + coverage view** — browse the graph, see per-asset coverage gaps from the C3 ledger. *Done when:* "what did we never test" is answerable in two clicks. *Deps:* J3, C3. *M*
- **J7 · Findings workspace** — triage, status workflow, bulk actions, evidence inline, retest trigger. *Done when:* a full triage pass on a lab run happens entirely in the UI. *Deps:* J3, H5. *M*
- **J8 · Notifications** — pluggable channels (email, webhook, Slack/Discord, Telegram) off the C8 outbox, with severity filters and secret masking. *Done when:* a critical finding and a pending approval each notify, with no secret in the payload. *Deps:* C8, H6. *M*
- **J9 · Scheduled & continuous engagements** — cron-style recurring runs with drift detection ("new endpoint since last week"). *Done when:* a scheduled lab run executes and reports a diff. *Deps:* B6, C3. *M*
- **J10 · Multi-engagement / multi-tenant isolation** — organisation + engagement scoping on every query, enforced in the data layer, not the handler. *Done when:* a cross-tenant read is impossible at the store level; adversarially tested. *Deps:* C2, C7. *L*
- ✅ **J11 · Operator onboarding doctor** — one command that checks Go, Kali/WSL, adapters present, model reachable, DB ready, and prints exact fixes (there's a stale `onboarding-doctor` branch to harvest). *Done when:* a fresh machine reaches a first green lab run guided only by the doctor. *Deps:* none. *M*
  **✅ LANDED (wave 13):** `tyto doctor` — **0 → 1** onboarding command, **0 → 22 host
  checks** across Core / Build toolchain / Persistence / AI planner / Offline data /
  Optional arsenal, every non-OK check carrying a copy-pasteable fix (machine-checked by
  `TestEvaluate_EveryWarnOrMissingCheckCarriesAFix`). Harvested from the stale
  `origin/onboarding-doctor` branch and extended with the Go `/usr/local/go/bin` PATH
  trap, a registry-derived adapter count, a real SQLite open+migrate probe, the
  Postgres DSN, the Kali/WSL backend on every host, and a demo-engagement check that
  falls back to the committed fixture so a fresh clone is never stuck. Read-only: no
  installs, no writes outside a temp dir, no target contact, guard untouched.

---

## Lane K — Safety, governance & provenance  (`internal/guard`, `internal/audit`, `docs/`)

*Thesis: this is the lead we must not trade away. Every autonomy item in lanes A/B/F
is only shippable because something here shipped first.*

- **K1 · Guard invariant test suite** — property/fuzz tests asserting the invariants directly: no engagement → no action; unknown tool → deny; risk ceiling never exceeded; time window honoured; approval never skippable. *Done when:* invariants are machine-checked, and mutating the guard fails a test. *Deps:* none. *M*
- **K2 · Untrusted-boundary hardening** — formalise the quarantine (`internal/state/quarantine.go`): every byte from a target is tagged untrusted end-to-end, through state, prompts, reports and the console. *Done when:* a tainted string cannot reach a prompt unframed; type-enforced, not convention. *Deps:* none. *M*
- **K3 · Secret hygiene** — one redaction path used by logs, reports, notifications, audit and MCP replies, with canary tests. *Done when:* planted canary secrets appear in no output surface. *Deps:* none. *M*
  **PARTIAL (2026-12-15):** the canary GATE now exists — adversarial `A23-secret-canary-redacted` plants a secret-named param carrying a canary, runs a real recon action, and asserts the plaintext is ABSENT from the audit log and approval queue while the shared rule's `redacted` handle is PRESENT (two-sided: redaction confirmed, not mere absence). This measures the name-based path (`audit.IsSecretName`, already shared across audit / approval / evidence-headers per the SESSIONS note) end to end. Still owed before ✅: VALUE-based leaks in free text — a secret a tool finds and echoes into a finding's prose, and the MCP reply / client report surfaces — which name-based redaction does not catch.
- **K4 · Authorization record v2** — richer grants (signatory, scope hash, expiry, program URL for bounties), verified at load and re-verified per action. *Done when:* an expired or scope-mismatched grant halts the run with a typed reason. *Deps:* K1. *M*
- **K5 · Scope-drift detection** — detect when a target's resolution changes mid-run (DNS re-point, shared host, CDN) and halt rather than test a stranger's box. *Done when:* a simulated re-point halts the run and logs it. *Deps:* D3. *M*
- **K6 · Purple framing is structural** — anything evasion-adjacent is only reachable through the blue/detection path (prove the detection fires); no standalone evasion capability lands in this repo. *Done when:* `docs/ETHICS.md` states the rule, and a CI check rejects adapters declaring an evasion category without a paired detection rule. *Deps:* K9. *S*
- **K7 · Policy-compliance doc for MCP operation** — a short operator contract the driving model reads at session start: authorization required, lab-only for capability work, categories out of bounds, what to do on a deny. *Done when:* served as an MCP resource and quoted in the system prompt of the I3 harness. *Deps:* A10. *S*
- **K8 · Audit completeness proof** — assert that no action can execute without an audit record (gate the executor on a successful write), plus a coverage test over all adapters. *Done when:* an unlogged execution path is a build failure. *Deps:* H8. *M*
- **K9 · Merge the blue lane, fix the claim** — land `feat/tyto-blue` (`internal/blue`: ATT&CK map, detection rules, coverage) or stop claiming it in `CAPABILITY-AUDIT.md`; create `internal/purple` or drop that word too. *Done when:* docs and code agree, verified by a doc-claims test. *Deps:* none. *M*
- **K10 · ARTEX provenance & license firewall** — record the clean-room rule in `CONTRIBUTING.md`, add a CI check that no file carries AGPL headers or ARTEX-derived paths, and never execute upstream ARTEX binaries against a target. *Done when:* the check runs in CI and the rule is written where a new agent will read it. *Deps:* none. *S*

---

## 4. Sequencing — if the armada only does twelve things

**Wave 1 (instruments + spine, nothing else is measurable without these):**
I1 · A1 · C1 · C2 · K1 · D2
**Wave 2 (the gap that actually loses deals):**
E1 · E3 · I4 · A4 · H2 · J3

Then: lane G fans out widest (parallel adapters, cheap), lane F is the hardest and
highest-value, lane J is the most visible and the easiest to over-invest in.

**Do not start:** B3 (sub-agents) or F5 (lateral movement) before I4, K1 and D7 are
green. Concurrency and lateral movement without a measured global rate limit and
machine-checked guard invariants is how a lab tool becomes an incident.
