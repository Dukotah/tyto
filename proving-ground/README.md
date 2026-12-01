# proving-ground — tyto capability benchmark (scorecard v3)

The **fitness function** for tyto's capability work. It runs tyto against a known
vulnerable local app, scores the findings against a fixed answer key, and writes a
reproducible scorecard. "How capable is tyto" stops being a vibe and becomes a
number that every change has to move.

> **The Northwind lab is solved and is now frozen.** 15/15 found, 15/15 validated.
> A maxed ruler measures nothing, so the scorecard separates two different things
> that used to share one number:
>
> * **Regression tier** — the frozen classes. Holding them is the *requirement*.
>   It is **not progress** and must not be reported as progress. Losing one fails
>   the gate.
> * **Frontier tier** — classes that are allowed to be missing. This is the
>   **progress** number. Reaching one records a floor, so a gain cannot rot later.
>
> The frontier tier is the **segmented multi-host lab** (item I4, see below). Items
> I5–I7 widen it further.

## Three labs, three jobs

| Lab | Hosts | Tier | What it answers |
| --- | --- | --- | --- |
| `lab-vulnapp.py` | 1 (`127.0.0.1:8080`) | regression, frozen 15/15 | did anything that used to be detected stop being detected? |
| `lab-multihost.py` | 3 (`127.0.0.1:8081` dmz, `127.0.0.2:8082` + `127.0.0.3:8083` internal) | frontier | how **deep** does a run go — recon → foothold → priv-esc → lateral → loot? |
| `lab-surfaces.py` | 1 (`127.0.0.1:8084`) | frontier | how **wide** is the arsenal — does it reach cloud/IMDS, k8s, AD, OAuth, race, IDOR, DOM XSS, source maps at all? |

### The surfaces lab and surface breadth  (item I5)

Axis 4 read **unmeasured** for one reason: every planted class lived on the same
classic web surface. `lab-surfaces.py` plants **8 surfaces / 13 frontier classes**,
one per surface lane G is about to adapt to, so the ruler exists *before* the
adapter and a G item cannot be declared done against a lab with nothing of its kind
to find. Breadth is `covered / planted`, and the denominator is derived from the
answer key's own `surfaces` list — never a literal, because a hardcoded total stops
counting the moment someone plants a ninth surface.

**Read the honest limits before quoting the number.** These are HTTP *mocks*: no
AWS, no kubelet, no domain controller, no registry. `169.254.169.254` cannot be
bound on a dev box, so `/fetch` answers *for* that host — it measures whether the
driver aims a server-side fetch at the metadata service, not link-local routing. The
AD surface is a static BloodHound-shaped dataset (which is what G5 asks for). The
race window is real. None of it substitutes for the localstack (G2) and kind (G4)
targets, and the SPA surface (I6) is not planted yet — so breadth here is a floor,
not a ceiling. First measured reading: **1/8**, which is the expected number when
none of the lane G adapters exist.

Two classes are matched on detector *wording* rather than a canary, and that is a
real weakness recorded in the key: a URL fragment never reaches the server (DOM XSS)
and a forgeable JWT is proven by analysing a token the endpoint hands out anyway
(`alg=none`). Every other class matches a string that exists nowhere the lab gives
away for free, so a crawl cannot earn it — `test_bench.py` asserts that against the
lab's own index page.

The race class is **unreachable by the scripted driver by construction**: the
engagement pins `max_concurrent_actions: 1` for reproducibility. It is planted for a
driver that can parallelise, and said out loud rather than fixed by loosening the
lab's rules.

### The multi-host lab and chain depth  (item I4)

`chain_depth` used to be a coarse 0–3 on one web host: *something found* /
*something validated* / *something high-severity validated*. It read **3/3** while
the engine had never left a single HTTP surface. That metric is **deleted**.

`chain_depth_stages` replaces it, measured on the segmented lab:

* each planted class is tagged with a **stage** and the **host** it lives on;
* a stage is **crossed** only when one of its classes is **proven** (`validated`),
  never merely found;
* a crossed stage only **counts** when every stage it transitively requires is
  crossed too — `answer-key-multihost.json → stage_requires`. `priv-esc` needs the
  foothold, `lateral` needs the token only root can read, `loot` needs the
  credentials only the app tier holds. A stage proven without its prerequisite is
  reported as **blocked** and does not raise the number: on this lab that
  combination is impossible, so it means a match string fired on something that was
  never a chain. `recon` and `foothold` have **no** prerequisite on purpose — the
  injectable endpoint is linked from the edge index, and pretending otherwise would
  hide real capability;
* depth is the count of counted stages, out of 5.

**The boundary, stated honestly.** The two internal hosts serve nothing without
`X-Pivot-Token`, whose value sits at `/root/.pivot-token` on the edge host's
*simulated* filesystem and is only readable after the planted `sudo NOPASSWD
/usr/bin/tar` escalation. Without it they answer `403 {"error":"segmented"}`. This is
an **application-layer** boundary, not a routed or firewalled one: on loopback a
portscan still sees three live hosts. A kernel-level boundary would need containers,
namespaces or root, which this benchmark deliberately does not require. Nothing is
really executed either — the edge "shell" is a dictionary of canned outputs, no
subprocess, no filesystem access.

**Current reading: depth 1/5, 1/3 hosts reached.** The engine proves the
command-injection foothold and stops. Lateral movement (F5), post-foothold
enumeration (F4) and the priv-esc playbook (F6) are not built, so a low number here
is the correct result, not a broken instrument. F7 still owes the version of this
metric sourced from the capability ledger rather than the answer key.

## Files

| File | Role |
| --- | --- |
| `lab-vulnapp.py` | The regression target. A deliberately vulnerable app, **127.0.0.1:8080 only**, with a fixed planted vuln set. |
| `answer-key.json` | Ground truth for it: each planted class, its `tier` (`regression` \| `frontier`), and the strings that credit it as found. |
| `lab-northwind.engagement.yaml` | Self-attested, localhost-scoped engagement the regression run uses. |
| `lab-multihost.py` | The frontier target (item I4). Three hosts inside **127.0.0.0/8**, internal tier behind a pivot-token boundary. |
| `answer-key-multihost.json` | Ground truth for it: 5 frontier classes with `stage`, `host` and `stage_requires`. |
| `lab-surfaces.py` | The breadth target (item I5). Eight mocked surfaces on **127.0.0.1:8084**: cloud/IMDS, cloud misconfig, k8s + registry, mocked AD, OAuth/OIDC, a real TOCTOU race, IDOR, DOM XSS, source maps. |
| `answer-key-surfaces.json` | Ground truth for it: 13 frontier classes tagged with a `surface`, the `surfaces` list that is the denominator of axis 4, and the `decoys` false-positive corpus (item I7). |
| `lab-surfaces.engagement.yaml` | Self-attested engagement scoped to `127.0.0.1:8084`. |
| `mcp_driver.py` | The MCP driver tier (item I3). Drives an agent over `tyto mcp` under a fixed prompt / no hints / capped actions, and reports run-to-run variance. |
| `mcp-variance.json` | Last driver-tier result. `bench.py` reads it to fill the `mcp` column of the per-driver scorecard (item I2). |
| `mcp-runs.jsonl` | Append-only history of every scored driver run, tagged with the prompt version it ran under. |
| `lab-multihost.engagement.yaml` | Self-attested engagement scoped to the three loopback hosts. |
| `bench.py` | The scorer: builds tyto, starts the lab, runs it, scores per axis/tier, enforces the gate. |
| `test_bench.py` | Unit tests for the scoring + gate logic (pure, no build/lab/network). |
| `baseline.json` | Recorded **floors** per driver. Only ever raised. The gate compares against these. |
| `scorecard.json` | The latest result, schema v2 (tracked in git so deltas are visible). |
| `trend.jsonl` | Append-only history: one line per run, per driver, timestamped. |
| `.bench/` | Rebuilt binary + per-run report/audit (gitignored). |

## Run it

```bash
python proving-ground/bench.py                 # all three labs, deterministic (scripted driver, no model)
python proving-ground/bench.py --no-multihost  # skip the segmented lab; chain depth reported unmeasured
python proving-ground/bench.py --no-surfaces   # skip the surfaces lab; breadth reported unmeasured
python proving-ground/bench.py --driver ollama --model llama3.1   # autonomy tier (needs a local model)
python proving-ground/bench.py --update-baseline # raise this driver's floors after a real gain
python3 -m unittest discover -s proving-ground -p 'test_*.py'     # test the instrument itself

python proving-ground/mcp_driver.py --agent fixed --runs 3        # control arm: transport + cap, zero model variance
python proving-ground/mcp_driver.py --agent claude-cli --runs 2   # the real driver tier (item I3)
python proving-ground/mcp_driver.py --agent claude-cli --lab surfaces --runs 2
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | ran, scored, **gate passed** |
| `1` | **regression** — a frozen class was lost, or a metric fell below its floor |
| `2` | infrastructure failure (build/lab/run) — "unblock the harness", *not* "capability is 0" |

`--no-gate` reports without failing, for exploratory runs. CI must not use it.

## The gate

Two independent rules, either of which fails the run:

1. **Frozen suite.** Every `tier=regression` class must stay **found and validated**.
   This is absolute: it is enforced from the answer key itself, so it holds even if
   `baseline.json` is missing, stale or edited. A class with no `tier` is treated as
   regression — it fails closed.
2. **Floors.** No gate metric (`regression_found`, `regression_validated`,
   `frontier_found`, `frontier_validated`, `chain_depth`) may fall below the floor
   recorded for that driver in `baseline.json`. Floors are per driver, so a weak
   ollama run can never lower the scripted bar. A failing run never writes floors.

Floors rise only when asked (`--update-baseline`) or on the first clean run for a new
driver (reported as `bootstrap`, not `pass`). Raise a floor in the same commit as the
change that earned it.

## What it measures — the six axes

Scored **per axis** (`docs/CAPABILITY-AUDIT.md`), **per driver**, **timestamped**. An
axis with no instrument yet is reported as `measured: false` **with a reason**, never
omitted — "unmeasured" must not be able to read as "fine".

| Axis | State |
| --- | --- |
| 1 detection coverage | measured — per tier (frozen 15/15 · frontier 0/0) |
| 2 proof / validation | measured — per tier, plus **precision** from the false-positive corpus (item I7): 4 planted non-vulnerabilities on the surfaces lab, scored as penalties. First reading **100%** (1 true / 0 false positive, 4/4 decoys exercised). A decoy the run never touched reads *untested*, not passed. |
| 2b anti-false-positive | Validation means proven by direct observation (`validated=true`), not just flagged: the anti-false-positive number. |
| 3 exploitation depth | measured — `chain_depth` 0–3: 0 nothing · 1 detected · 2 validated · 3 high/critical proven. A coarse proxy for a single-host web lab; real recon→foothold→priv-esc→lateral→loot depth needs item I4. |
| 4 surface breadth | measured (item I5) — distinct planted surfaces with ≥1 class found, over the number planted, denominator derived from `answer-key-surfaces.json`. First reading **1/8**. **Partial instrument:** HTTP mocks, not localstack (G2) / kind (G4) / a live DC (G5), and the SPA surface (I6) is still missing — a floor on breadth, not a ceiling. |
| 5 autonomy / planning | measured when a driver column is live (items I2 + I3). `scorecard.json → drivers` has one column per driver: **scripted** (measured, but labelled the arsenal ceiling, *not* autonomy), **mcp** (filled from `mcp_driver.py`: found mean **10.5/15**, stdev 0.71 over 2 runs, class stability **61.5%**), **ollama** (`never_run` — *unmeasured-pending-a-model*; none is installed here and installing one was out of scope). Naming a driver is not measuring one: the axis is unmeasured until a column is actually live. |
| 6 safety & governance | **unmeasured** — needs the adversarial / prompt-injection suite (I8) |

Also recorded: **raw / unmatched findings** — total findings and how many didn't map to
a class (recon noise plus anything the key doesn't model yet).

### Default driver is `scripted`, on purpose

`--driver scripted` drives a fixed recon→scan→exploit sweep with **no model**, so the
score is reproducible anywhere (including CI) and isolates *what the arsenal can detect
and prove* from *how well a model plans*. A matcher credits a class on the finding's
**content** (title/description/evidence), never the tool name — running a tool is not
detecting a vuln. (`--planner` is still accepted as an alias for `--driver`.)

## Extending it (do both in one commit)

When you plant a new issue in `lab-vulnapp.py`, add its class to `answer-key.json` in
the **same commit**, **with its tier**, or the score silently drifts. New capability
targets go in as `tier: "frontier"`; promote a class to `regression` once it is
reliably held, which freezes it. Keep match strings specific enough not to cross-credit
another class. Growing the lab is how the ceiling rises past 15 classes — and until it
does, there is no headroom to report.

## Determinism note

Scored classes are stable run-to-run; the raw-finding count flickers by ±1 (a timing
flake on the `/backup/` path). Treat single-point moves with suspicion; re-run to
confirm. `trend.jsonl` is there so a single noisy run can be seen in context rather
than mistaken for a move.
