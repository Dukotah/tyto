# Branch reconciliation

One file, one purpose: every long-lived branch on `origin` resolved to a
**land / rebase / abandon** decision with the evidence that produced it, so a
stale ref never again gets mistaken for unlanded work.

Each entry records the commands anyone can re-run to check the finding, because
the first J1 audit got the direction of the comparison backwards and that cost a
lane a wave.

---

## `origin/feat/dashboard-and-capabilities` — **ABANDON (delete)**

**Owner's one line:** nothing on this branch is unlanded; delete the ref.

```sh
git push origin --delete feat/dashboard-and-capabilities
git branch -d feat/dashboard-and-capabilities     # the local ref too; also an ancestor of main
```

**The claim in `docs/ARMADA-100.md` (J1):** the branch is "2 commits ahead of
local AND is the branch that deleted `server.json` + gutted `site/index.html`".

**What is actually true:** both halves of that claim are artefacts of comparing
in the wrong direction. The branch is strictly *behind* every live ref and
carries no unique work.

### Evidence

Branch tip is `5ea1cb8 feat(mcp): MCP server + docs + landing page`.

1. **It is already merged.** The tip is an ancestor of `origin/main`, `main`,
   `armada/wave12-integration` and `polish/front-door`:

   ```
   $ git merge-base --is-ancestor origin/feat/dashboard-and-capabilities origin/main && echo CONTAINED
   CONTAINED
   $ git log --oneline origin/main..origin/feat/dashboard-and-capabilities
   (empty — zero commits main does not have)
   ```

2. **It is 13 commits behind main, 0 ahead.**

   ```
   $ git rev-list --left-right --count origin/feat/dashboard-and-capabilities...origin/main
   0   13
   ```

3. **"2 commits ahead of local" is reversed.** The *local* ref (`30a48bc`) is
   the one that is 2 ahead; `origin` is 0 ahead. Both of those local commits are
   themselves already on `main`:

   ```
   $ git rev-list --left-right --count feat/dashboard-and-capabilities...origin/feat/dashboard-and-capabilities
   2   0
   $ git log --oneline origin/feat/dashboard-and-capabilities..feat/dashboard-and-capabilities
   30a48bc site: make landing page discoverable + acquisition-ready; add MCP manifest
   6c055af docs: operator runbook + engagement template for agent-driven engagements
   ```

4. **Nothing was deleted or gutted.** `server.json` was *added* by `30a48bc`,
   which the branch simply predates, and `site/index.html` *grew* (15,160 →
   19,450 bytes) on the same commit. Diffing `local → origin` therefore shows
   `server.json` disappearing and `index.html` shrinking — that is the branch
   being older, not the branch removing anything. `origin/main` and
   `armada/wave12-integration` both carry `server.json` and the 19,450-byte
   page today:

   ```
   $ git ls-tree origin/main --name-only -- server.json site/index.html
   server.json
   site/index.html
   ```

5. **Its console work is already in the engine.** The two console commits
   (`d9c6691` active-model + status dots, `4e5c1d5` New Assessment panel) are
   ancestors of `main`, and their handlers are live in
   `cmd/tyto/serve.go` (`handleCreateEngagement`, exercised by
   `cmd/tyto/serve_test.go`).

**Why not "land" or "rebase":** there is nothing to land — a merge would be a
no-op — and nothing to rebase, because the branch contributes no commit that
`main` lacks. Keeping the ref has a real cost: it is the only branch whose name
promises unshipped dashboard work, and it has already sent one audit and one
lane down a false trail.

**Not done here, by instruction:** this lane did not delete the branch or merge
it. The deletion is the owner's call; the one-liner above is the whole action.

---

## `origin/onboarding-doctor` — **HARVESTED, then abandon**

**Owner's one line:** its one useful commit is now on `armada/lane-j2`; delete
the ref after that lands.

```sh
git push origin --delete onboarding-doctor     # after lane-j2 is integrated
```

`4c03164 feat(doctor): add 'tyto doctor' environment diagnostic` was the only
commit worth keeping. J11 harvested `cmd/tyto/doctor.go` and
`cmd/tyto/doctor_test.go` from it and extended them (Go PATH trap, adapter
count, SQLite probe, Postgres DSN, Kali/WSL on every host, demo-engagement
fallback). The branch's other two commits are superseded:

- `4e3e529 fix(quickstart): ship the localhost demo engagement the docs promise`
  committed `configs/localhost.engagement.yaml` with a gitignore exception.
  Wave 13 solved the same problem the other way, with
  `cmd/tyto/testdata/localhost.engagement.yaml` — a *test* fixture, so a
  config file an operator is expected to edit can never silently change what
  the suite asserts. `tyto doctor` bridges the two by offering the `cp`.
- `b43b6fc fix(mcp): record real category name, not a control rune` — **already
  fixed upstream, verified.** The MCP exec path moved to
  `internal/mcpsrv/exec.go`, which builds the action with
  `Category: t.Category().String()`; `grep -rn 'string(t.Category())'` over the
  wave-12 tree returns nothing. Nothing to re-apply.

Both of this branch's remaining commits are therefore superseded, and the one
worth keeping is in lane J2's history. Delete the ref once lane J2 integrates.
