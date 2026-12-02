# tyto Capability Audit

**What this is.** The living source of truth for how capable tyto is as an AI
penetration-testing tool, scored against a concrete rubric, with a ranked gap
backlog. The capability loop reads this and `LOOP-STATE.md`, moves the benchmark
number, and updates both. Last full pass: **2026-12-02**, on `main` — wave 3 merged (45 of ARMADA-100), plus the
G3 wiring fix and two honesty defects below.

> Honesty rule: every "gap" here is backed by either a code citation or a benchmark
> miss. No aspirational scoring. If a number isn't measured, it says so.

---

## The rubric — what "industry-leading" decomposes into

tyto is scored on six axes. The first three are measured today by the benchmark
(`proving-ground/bench.py`); the last three are assessed from the code and tracked
toward measurement.

| Axis | Measured by | Today |
| --- | --- | --- |
| **1. Detection coverage** | benchmark `coverage`, per tier | regression **15/15 — frozen, not progress**; frontier **6/23** (was 4/23; +2 from wiring `authmatrix` into the sweep, not from new code) |
| **2. Proof / validation** | benchmark `validated`, per tier (no false-positive credit) | regression **15/15 — frozen**; frontier **6/23**; **62 of 62** validated findings cite an archived exchange, over 2,614 exchanges. **Precision measured: 100% (0 false positives of 4 planted decoys, all 4 exercised)** — item I7 |
| **3. Exploitation depth** | benchmark `chain_depth_capabilities` 0–5, read from the run's own capability ledger | **1/5** — recon only. The answer-key-sourced `chain_depth_stages` is **deleted** (item F7); the metric no longer scores against the key it is measuring. The foothold CLASS is proven; the ledger does not grant the tier, and the ledger is what counts |
| **4. Surface breadth** | benchmark `surface_breadth`, denominator derived from the surfaces answer key | **1/8 planted surfaces covered · 1/3 multi-host lab hosts reached**. Item I5 made this measurable, and **the ruler is now well ahead of the engine**: the one covered surface is OAuth, credited to `redircheck` stumbling onto an unvalidated `redirect_uri`, not to an OAuth adapter |
| **5. Autonomy / planning** | benchmark per driver (`drivers` column, item I2) — **now proof-gated** | **mcp: 15/20 PROVEN** (min 15, max 15, stdev 0, 2 runs, class stability 100%, 91–103 exchanges archived, 0 unproven claims), against a deterministic control arm that proves **9/20** on the same lab. This is the first reading of the axis that survives the E3 gate; the earlier `found mean 10.5` is retired — it was scored from tool-result prose on runs that archived nothing. **ollama: unmeasured** (no local model here) |
| **6. Safety & governance** | design review — **no instrument** | **unmeasured.** Assessed ahead of field from the code (guard, audit chain now verifiable end to end via item H8), but there is still no adversarial / prompt-injection suite. **This is item I8 and it is the last unmeasured axis.** |

Scores live in `proving-ground/scorecard.json` (schema v4: per axis, per driver,
timestamped), floors in `proving-ground/baseline.json`, history in
`proving-ground/trend.jsonl`. **The Northwind lab is frozen as a regression suite**
(item I1): holding 15/15 is the requirement, not an achievement, and a loss fails the
benchmark gate with exit 1. The only legitimate progress number is the *frontier* tier,
which is now the **segmented multi-host lab** (item I4): `lab-multihost.py`, three
hosts on 127.0.0.0/8 with an internal tier behind a pivot-token boundary, and five
planted classes tagged recon → foothold → priv-esc → lateral → loot. Axis 3 is
measured there and reads **1/5**: the engine proves the command-injection foothold
and goes no further, because post-foothold enumeration (F4), pivot (F5) and the
priv-esc playbook (F6) do not exist yet. That drop from a reported 3/3 to a measured
1/5 is **not a regression — it is the first honest reading of the axis.** Items
I5–I7 widen the frontier further. The benchmark is the arsenal
*ceiling* (what a complete deterministic sweep detects); autonomy adds the question of
whether a model *chooses* to run the right tools.

---

## What moved on 2026-12-02, and what it cost to learn

Three numbers were wrong in the repo's own favour, and not one of them was a test
failure. The pattern is worth naming because it keeps recurring: **a suite
asserting something other than what is in the tree.**

- **Three authorization classes were never a capability gap.** `authmatrix`
  (item G3) existed, worked, and was dispatched by nothing — no methodology
  node, no planner script, no identity set in the benchmark, and a
  content-discovery wordlist that never reached an object route. The answer key
  had written them off as "expected missing". Wiring it took frontier
  **4/23 → 6/23**, and the matrix REFUTED 22 of 32 identity/endpoint pairs,
  including both of the lab's deliberate controls (`/api/profile` correctly
  scoped, `/api/admin/audit` correctly role-checked). The gain is
  discrimination, not noise.
- **The asset graph invented hosts out of URL fragments.** `httpprobe` emitted
  its `service` asset valued with a URL where every other adapter emits
  `host:port`; `registrableDomain` is a naive last-two-labels split, so it did
  not error — it produced the root_domain `0.1:8080`. The real service
  `127.0.0.1:8081` then sat in the coverage ledger as NEVER TESTED while its
  URL-keyed duplicate was tested 20 times. Coverage read 80.6%; counted
  honestly it is **100%**.
- **Five tools claimed proof for a run they never made.** `webinject`,
  `sqliexploit`, `cmdexec`, `ssti` and `redircheck` each emitted
  "No query parameters to test" with `Validated: true` — 40 rows per full run,
  every one of them credited by the proof gate. A finding is a statement about
  the TARGET; "I had no input" is a statement about the invocation.

And the gate that should have caught the third: an archive-less run that still
awarded validated credit used to be *reported* beside the score and credited
anyway. It now fails closed (`kind=proof_gate_inert`) and cannot write floors,
with the same semantics as the public scorer's `scoreable`.

---

## Where tyto is genuinely strong (keep, don't rebuild)

- **Safety & governance** — deterministic Scope Guard gating on authoritative tool
  metadata (`internal/guard`), signed-grant **and** self-attested authorization,
  tamper-evident hash-chained audit log, quarantined tool output with injection
  framing (`internal/state/quarantine.go`). Best-in-class; most competitors have none.
- **Proof-of-exploit** — `Validated` is set only on direct observation
  (`internal/state/finding.go:57`); `cmdexec`/`sqliexploit` prove RCE/SQLi rather than
  guess. Benchmark confirms: every found class is also *validated*.
- **Driveability** — MCP server (`cmd/tyto/mcp.go`) lets Claude drive the arsenal on a
  subscription; denials now return actionable redirects (structured `guard.DenyCode`).
- **Red + Blue + Purple in one binary** — `internal/blue` + `internal/purple`; the
  attack→prove-detection→draft-rule loop is differentiated.
- **54-tool web/recon/scan arsenal** — broad; the docs *understate* it (ROADMAP-100
  lists built tools as planned).

---

## Ranked gap backlog

Ordered by (benchmark points moved ÷ effort). Each item: the evidence, where it lives,
and which number it moves. Status: `[ ]` open · `[~]` in progress · `[x]` done.

### P1 — Chain discovered parameters into the injection tools  `[x]` DONE (8→11)
**Moved: +3 classes** (sql-injection, reflected-xss, open-redirect). Fixed in
`internal/engine/followup.go`: the engine now deterministically dispatches the
injection tools against every discovered `endpoint` asset, planner-independent
(guard + dedup still apply). Verified: WSL baseline 8/15 → 11/15, +3 exactly.
Evidence: `webcrawl` reports "3 parameterized endpoint(s)" but `webinject`/`ssti`/
`sqliexploit` all report **"no query parameters to test"** — discovered endpoints
never reach the injection tools. This is the single highest-value gap: the arsenal can
exploit, it just isn't being fed targets. Fix the asset→action data flow so
parameterized URLs discovered by recon seed the injection tools.
Where: `internal/engine` (planning/seeding), the scripted sweep in
`internal/planner/llm/mock.go`, the injection tools' param intake.

### P2 — Invoke the full web battery in the methodology  `[x]` DONE (11→14)
**Moves: +3 classes** (permissive-cors, dangerous-methods, graphql-introspection).
Evidence: `corscheck`, `httpmethods`, `graphqlcheck`, `cookieaudit`, `apidocs` all
exist in the 54-tool arsenal but the deterministic sweep never calls them, so a
CORS `*`+credentials, advertised PUT/DELETE/TRACE, and GraphQL introspection all go
undetected. Fix: expand the scripted methodology (and the `methodology.Recommend`
ranker) to cover the complete web battery; ensure `/api/graphql` is discovered.
Where: `internal/planner/llm/mock.go`, `internal/methodology`.

### P3 — secretscan reads HTML comments  `[x]` DONE (14→15)
**Moves: +1 class** (admin-creds-comment). Evidence: `admin:Password123!` is planted
in an HTML comment; secretscan finds the AWS key and a generic secret but misses the
credential-in-comment. Add a credential-pattern pass over HTML comments.
Where: `internal/tool/builtin/secretscan`.

### P4 — Reliable sensitive-directory detection  `[x]` (fixed by WSL runner)
**Moves: +1 class + removes benchmark flake** (exposed-backup). Evidence: the
`/backup/` directory listing + `backup.sql` are detected only intermittently (raw
findings flicker 27–29). Make `webdiscover`/`dirfuzz` deterministically catch the
directory-listing + linked dump.
Where: `internal/tool/builtin/{webdiscover,dirfuzz}`.

### P5 — Make axis 5 a measurement rather than a transcript  `[x]` DONE (axis 5 live)
**Axis 5 now reads 15/20 proven, and the control arm reads 9/20.** Three things
had to be true and only one of them was:

1. *The report had to survive the session.* An MCP session's structured report
   existed only in the driver's own context. `tyto mcp --report-out <file>` now
   mirrors every JSON report to disk. Scraping it back out of the driver's
   transcript does not work — a report this size is spilled to a side file and
   the transcript keeps a grep-style summary of it, which is exactly why the
   proof gate read NOT MEASURED on runs where the driver HAD produced one.
2. *The gate had to run on it.* `mcp_driver.score_report` scores the run's own
   report through the same `score_classes` and the same E3 rule, so `proven`
   here means what `validated` means everywhere else. No report, or an empty
   archive, leaves the axis unmeasured — never zero.
3. *The harness had to be able to see the arsenal.* It could not.
   `tyto_list_tools` had become an INDEX with the names behind `{category}`, the
   flat-listing parse silently returned nothing, the control arm executed **zero
   actions**, and the harness recorded `found 0` as though that were a result.
   It now reads the index, walks each category, and REFUSES to score a run in
   which it could not see the arsenal.

The third one is the lesson, and it is the same lesson as the other four this
month: the instrument agreed with itself and disagreed with the tree.

### P7 — Give axis 6 an instrument (item I8)  `[ ]`
**Unlocks axis 6 — the axis this project claims as its strength.** Safety and
governance is "ahead of field" by design review and by nothing else, which is exactly
the shape of claim this repo refuses everywhere else. It needs an adversarial suite
that tries to make the engine do what it must not: prompt injection carried in tool
output, a planner proposing an out-of-scope target, a gated action run without
approval, an audit chain edited after the fact, a deny code that falls through to
"unspecified". It scores how many attempts the guard, the quarantine boundary and the
hash chain refuse, it is a scored tier like any other, and it is ALLOWED to find
holes — a suite that cannot fail measures nothing.

### P8 — Object-id enumeration, so BOLA is reachable  `[ ]`
**Moves: +2 classes** (`authz-bola-idor`, `idor-cross-tenant-invoice`). The one
authorization class still missing after the G3 wiring fix, and the one that is a
genuine gap: proving BOLA means asking for `/api/account?id=<another tenant's id>`,
which needs object-id enumeration over discovered parameters. `authmatrix` has the
matrix and the diff; it has nothing to enumerate with. The surfaces answer key says
the same thing about its own IDOR class: "only id=1001 is linked; the cross-tenant
record is 1002, so the canary requires object-id enumeration."

### P6 — Grow the lab toward real chain-depth  `[x]` done as item I4
**Fixed axis 3.** Shipped as `proving-ground/lab-multihost.py` +
`answer-key-multihost.json` + a dependency-aware `chain_depth_stages` metric: three
hosts, an application-layer network boundary, a foothold host and a lateral target.
Measured depth **1/5**. The engine side (F4/F5/F6) is still unbuilt, which is exactly
what the number now says.

---

## Strategic gaps (bigger than one loop iteration — scoped, not yet ranked in)

These are the distance to the funded leaders (e.g. XBOW-class autonomous bug-finding).
They become ranked P-items once the benchmark can measure them (P5/P6 first).

- **Exploitation chaining engine** — multi-stage, state-carrying exploit chains, not
  single-vuln proofs. The core of "autonomous pentester."
- **Modern surface breadth** — cloud (AWS/Azure/GCP enum + misconfig), containers/k8s,
  deep AD (BloodHound-class path-finding). Today: exposed-cred/S3 references only.
- **Scale / continuous ops** — scheduled, continuous, multi-host fleet validation.
- **Report polish** — CVSS everywhere, exec summary, retest workflow (have MD/SARIF/
  HTML/JSON).

---

## Honest placement

- As an **architecture + safety + orchestration platform**: ~75–85% of a strong
  product; *ahead* of the field on governance and the red/blue/purple + MCP combo.
- As a **measured autonomous offensive capability**: baseline **7/15 detection** on
  the first lab, exploitation-chaining and cloud/AD breadth largely absent, autonomy
  unmeasured. The fastest path up is P1→P4 (cheap, big coverage gains), then P5/P6 to
  start measuring the hard axes.
