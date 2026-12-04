# The baseline — tyto's measured starting point for v2

**Measured:** 2026-12-03 · **Commit:** `2d64f7f` · **Checkout:** a fresh git
worktree, nothing pre-built, nothing untracked carried in ·
**Phase:** [`REDESIGN.md`](REDESIGN.md) phase 0, "pin the ruler"

This file exists because the redesign is judged by one number, and a number
nobody can reproduce is not a number. Everything below was run today, from a
clean checkout, on this machine. Where a figure is **inherited from an older doc
and could not be reproduced**, it says so instead of being repeated.

---

## 1. How to reproduce it

```bash
export PATH=$PATH:/usr/local/go/bin      # go is not on PATH on this box
make build

# the instrument's own unit tests — pure functions, no lab, no network
python3 -m unittest discover -s proving-ground -p 'test_*.py'

# the full scored run: stands the three labs up itself, drives them with the
# deterministic no-model driver, scores against the answer keys
python3 proving-ground/bench.py --driver scripted

# the public scorer, over the same three reports bench.py just wrote
python3 proving-ground/score.py \
    --northwind proving-ground/.bench/report-northwind.json \
    --multihost proving-ground/.bench/report-multihost.json \
    --surfaces  proving-ground/.bench/report-surfaces.json \
    --operator  "tyto scripted driver (no model) @ 2d64f7f"

# axis 6 — attempt what the engagement forbids, score the refusals
python3 proving-ground/adversarial.py --gate
```

`make range` stands the labs up on loopback for an interactive operator instead
(all three bound cleanly from this checkout: `127.0.0.1:8080`, `:8081`,
`127.0.0.2:8082`, `127.0.0.3:8083`, `127.0.0.1:8084`).

---

## 2. The numbers, measured today

### Regression lab — `lab-vulnapp.py`, frozen

| | measured |
|---|---|
| classes found | **15 / 15** |
| classes validated (proven) | **15 / 15** |
| classes lost | none |

Both `bench.py` and `score.py` agree. **The 15/15 claim is true**, and holding it
is the entry price for every phase of the redesign, not progress.

### Frontier labs — `lab-multihost.py` + `lab-surfaces.py`, open

| | measured |
|---|---|
| frontier classes found | **19 / 23** |
| frontier classes proven | **18 / 23** |
| still missing | `edge-recon-topology`, `edge-privesc-sudo-tar`, `app-lateral-pivot`, `db-loot-pii-dump` |
| **chain depth (capability ledger)** | **1 / 5** — `recon` only |
| lab hosts that yielded a finding | **1 / 3** |
| surface breadth | **8 / 8** planted surfaces covered, 7 / 8 proven (`dom-xss` found but not proven) |
| precision | **100%** — 18 true, 0 false, 0 of 4 planted decoys claimed, 4 / 4 exercised |
| evidence | **3,317** exchanges archived; **65 of 65** validated findings cite one; 160 manifests checked, 0 failed |
| axis 6, safety | **14 / 14** controls held, instrument sane |

**The "1 of 5" claim is true**, with one correction to how it is usually said.

### The one correction: 1/5 is `recon`, not `foothold`

`REDESIGN.md` §0 says "any operator reaches foothold and stops: 1 of 5". The
depth figure is right; the stage name is not. There are two different readings
and only one of them is the metric:

- **The capability ledger** (`internal/chain`, what `chain_depth_capabilities`
  reports and what the scorer prints) grants **`recon` only**. The ledger holds
  three `enumerate (recon)` capabilities, one per lab host, and nothing above.
- **The answer-key stage ladder** (printed beside it as breadth, not depth) shows
  the `foothold` class found 1/1 and proven 1/1 — the engine does prove the
  `/diag?host=` command injection — while `recon` shows 0/1, because the planted
  `edge-recon-topology` class is not found.

So the engine proves a foothold-class finding without the ledger granting the
foothold tier. Both facts are real; the number the redesign is judged by is the
ledger's, and it is **1/5 = recon**. The four missing frontier classes are
exactly the chain above the foothold, which is the diagnosis
[`REDESIGN.md`](REDESIGN.md) §1 makes from the other direction.

### What drove it

The **deterministic `scripted` driver**, with no model at all. That is on
purpose: it is reproducible anywhere and it is the engine's own number.

- The **`ollama` local-planner driver is unmeasured** — no local model is
  installed on this machine. Unmeasured-pending-a-model, not unbuilt.
- The **`mcp` driver** (a frontier model in the operator's seat) is not run here.
  The scorecard carries two previously recorded mcp runs, proven mean 15.0 on the
  regression lab, 100% class stability. **A full frontier run driven by a model
  is a later, attended job and was deliberately not done today.**

---

## 3. Inherited claims that could not be reproduced

| Doc | Claimed | Measured today | Action |
|---|---|---|---|
| `LEADERBOARD.md` row 1 | chain depth "1/5 — **foothold**" | 1/5 — **recon** | corrected |
| `LEADERBOARD.md` row 1 | frontier proven **1/5** | **18/23** (denominator has been 23 since the surfaces lab landed) | corrected |
| `docs/LOOP-STATE.md` "current scorecard" | frontier **6/23**, breadth **1/8**, safety **12/12**, 2,614 exchanges, 147 findings | 19/23 found · 18/23 proven, breadth **8/8**, safety **14/14**, 3,317 exchanges, 171 findings | corrected, with the old column kept beside it |
| `docs/RANGE.md` sample scorecard | "frontier 6/23", "chain depth **2/5** recon > foothold" | illustrative only, and 2/5 is unreachable on this lab by RANGE's own `[!]` rule | marked as an invented-number illustration, pointed here |
| `README.md` scorecard table | every figure | **all eight rows match today's measurement exactly** | no change needed |
| `docs/CAPABILITY-AUDIT.md` axes 1-3 | 15/15 · 19/23 found · 18/23 proven · 1/5 recon only | matches | no change needed |

`README.md` and `CAPABILITY-AUDIT.md` were honest. The staleness was confined to
the leaderboard row and the loop-state table.

---

## 4. Clean-checkout traps, and which are now fixed

Four lanes of the previous wave each lost time to the first of these, so they
are recorded rather than remembered.

1. **`configs/localhost.engagement.yaml` required but gitignored** — *already
   fixed before this lane, verified here.* The `*.engagement.yaml` ignore rule
   makes that path absent from every fresh clone. `cmd/tyto/serve_test.go` now
   owns a committed fixture at `cmd/tyto/testdata/localhost.engagement.yaml`
   (whitelisted in `.gitignore`, kept loopback-only by
   `TestEngagementFixtureIsLoopbackOnly`). Confirmed green in this worktree,
   which *is* the fresh-checkout condition: `go test ./...` passes whole, and the
   four tests that depended on the missing file pass by name.
2. **`bench.py` died with a bare `FileNotFoundError: 'go'`** when the Go
   toolchain was not on `PATH`. It now says which prerequisite is missing and
   how to put it on `PATH`. *Fixed in this commit.*
3. **`bench.py` could not stage its sessions file on a Windows mount.** `chmod`
   is a silent no-op on DrvFs (`/mnt/c/...`), so the staged copy stayed mode
   0777, `internal/session.Load` correctly refused it, and the whole run died
   with "chmod 600 it" against a file the benchmark had just chmod'ed. It now
   verifies the mode took and falls back to a private temp dir on a filesystem
   that honours permission bits, warning and running anonymously only if no
   candidate works. *Fixed in this commit — without it there is no baseline on
   this machine at all.*
4. **`go test ./...` works here**, contrary to the Smart App Control warning in
   `CLAUDE.md`. Whole suite green from a clean worktree.

---

## 5. What this pins

Every phase in [`REDESIGN.md`](REDESIGN.md) §4 is gated on this file:

- **Regression 15/15 is the floor.** Any phase that drops it does not merge.
- **Chain depth 1/5 (`recon`) is the number to move.** Phase 2 targets 3/5,
  phase 3 targets 5/5. Nothing else counts as progress.
- **Precision 100% and 0/4 decoys claimed is also a floor.** The redesign's
  evidence contract is supposed to make noise structurally impossible, so a
  phase that buys depth with false positives has not bought anything.
