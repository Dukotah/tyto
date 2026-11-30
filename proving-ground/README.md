# proving-ground — tyto capability benchmark (scorecard v2)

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
> There are **no frontier classes yet**: planting them is items I4–I7 in
> `docs/ARMADA-100.md`. Until they exist, the honest frontier score is `0/0` and no
> capability gain is measurable here.

## Files

| File | Role |
| --- | --- |
| `lab-vulnapp.py` | The target. A deliberately vulnerable app, **127.0.0.1:8080 only**, with a fixed planted vuln set. |
| `answer-key.json` | Ground truth: each planted class, its `tier` (`regression` \| `frontier`), and the strings that credit it as found. |
| `lab-northwind.engagement.yaml` | Self-attested, localhost-scoped engagement the run uses. |
| `bench.py` | The scorer: builds tyto, starts the lab, runs it, scores per axis/tier, enforces the gate. |
| `test_bench.py` | Unit tests for the scoring + gate logic (pure, no build/lab/network). |
| `baseline.json` | Recorded **floors** per driver. Only ever raised. The gate compares against these. |
| `scorecard.json` | The latest result, schema v2 (tracked in git so deltas are visible). |
| `trend.jsonl` | Append-only history: one line per run, per driver, timestamped. |
| `.bench/` | Rebuilt binary + per-run report/audit (gitignored). |

## Run it

```bash
python proving-ground/bench.py                 # deterministic baseline (scripted driver, no model)
python proving-ground/bench.py --driver ollama --model llama3.1   # autonomy tier (needs a local model)
python proving-ground/bench.py --update-baseline # raise this driver's floors after a real gain
python3 -m unittest discover -s proving-ground -p 'test_*.py'     # test the instrument itself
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
| 2 proof / validation | measured — per tier. Validation means proven by direct observation (`validated=true`), not just flagged: the anti-false-positive number. |
| 3 exploitation depth | measured — `chain_depth` 0–3: 0 nothing · 1 detected · 2 validated · 3 high/critical proven. A coarse proxy for a single-host web lab; real recon→foothold→priv-esc→lateral→loot depth needs item I4. |
| 4 surface breadth | **unmeasured** — needs the multi-host / multi-surface lab (I4, I5) |
| 5 autonomy / planning | **unmeasured under `--driver scripted`** (that measures the arsenal ceiling, not planner choice). Needs a model driver (I2) and variance characterisation (I3). |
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
