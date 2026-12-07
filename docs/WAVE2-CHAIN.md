# WAVE 2 — the chain driver

**Written:** 2026-12-06 · **Branch:** `wave2/chain` · **Target:** chain depth
**1/5 → 5/5**, frontier **19/23 → 23/23**, every other number held.

This file is the binding contract for every lane in this wave. Lane agents have
no inbox: if a constraint is not in here before the lane starts, the lane will
not learn it. Read it before writing code, and do not renegotiate it.

---

## 1. The finding that set this wave

`docs/REDESIGN.md` §1 says the chain stops at 1/5 because tyto has **no
sessions**, and that "this alone caps us at 1/5 and no amount of planner quality
changes it." **That diagnosis is wrong for the lab we measure on, and the real
cause is cheaper and worse.**

Measured by hand on 2026-12-06 against `proving-ground/lab-multihost.py`, with
nothing but `curl`: **all five stages are reachable today.** Recon leaks
`internal_peers` from `/status`; `/diag?host=127.0.0.1;id` returns
`uid=1001(svc-deploy)`; `;sudo -l` discloses the `NOPASSWD: /usr/bin/tar`
misconfiguration; a `--checkpoint-action=exec` escape returns `uid=0(root)`;
`cat /root/.pivot-token` then yields `pv_7c1d9f4ab2e84e51`; that token as an
`X-Pivot-Token` header reaches `northwind-app`, whose admin panel discloses
`nw_app` / `Rot4te-Me-2026`; those credentials against `northwind-db` `/dump`
return `NORTHWIND-LOOT-CANARY-7f3a`.

No shell session was needed, because the lab's `FakeShell` is a handler **class
attribute**: its root flag persists across requests server-side. So the thing
capping the score is not the absence of sessions. It is three absences:

1. **`internal/chain` has no driver.** The stage engine is complete and tested —
   declared preconditions, per-stage `guard.Evaluate`, proof regexps, carry
   rules, capability grants, depth computation, persistence, markdown rendering.
   And `chain.Executor.Execute` has **no caller outside its own tests**: no CLI
   subcommand, no MCP tool. It is a finished subsystem that nothing can dispatch
   — the same defect shape `cmd/tyto/arsenal_reachable_test.go` was written to
   catch for adapters, one level up, at the subsystem.
2. **No adapter accepts an operator-supplied header.** `action.Action` carries a
   `Cookie` and nothing else. Stages 4 and 5 are therefore inexpressible as
   actions, and so is any authenticated API test a real client would ask for.
3. **Nothing reports an info endpoint's internal-topology disclosure**, so the
   `edge-recon-topology` class has no adapter that could match it.

**The honest caveat, which every lane must preserve in what it writes:** closing
this wave proves the *chain machinery* end to end, and the machinery is general —
declared preconditions, guard checks per stage, carried state, proof-gated
grants. It does **not** prove tyto can hold a shell on a real target. The lab's
statefulness is the lab's. Real targets still need `docs/REDESIGN.md` phase 2
sessions, and no lane may describe this wave as having delivered them. Say
"the chain is driveable and measured"; never "tyto has sessions."

---

## 2. Lanes

Each lane is one PR-shaped commit on `wave2/chain`. Lanes A, B and C are
parallel-safe: they touch disjoint paths. D integrates. E audits.

### Lane A — the driver
**Owns:** `cmd/tyto/chain.go`, `internal/chain/load.go` (new), the MCP tool
registration in `internal/mcpsrv/`.
**Must not touch:** `internal/chain/{chain,capability,exec}.go` except additively,
`internal/guard/**` at all.

Ship:
- `tyto chain run --engagement <f> --chain <f.json> [--state <f>] [--report-out <f>]`
  executing stages through the **same** adapter dispatch + `guard.Evaluate` +
  approval + `audit.Record` path `tyto run` uses. Reuse the existing
  `chain.Runner`/`Guarder`/`Approver`/`Recorder` seams; do not add a second
  execution path and do not let a stage reach an adapter without a guard verdict.
- `tyto chain list` / `tyto chain show <file>` (read-only, renders
  `chain.Markdown`).
- MCP tools `tyto_chain_run` (args: `chain` path or inline `stages`) and
  `tyto_chain_show`, registered in BOTH `internal/mcpsrv/tools.go` (the schema)
  and the dispatch map in `server.go`, calling the server's existing
  `RecordChain` so the ledger reaches `tyto_report` and `tyto_capabilities`.
- A test that fails if `chain.Executor.Execute` has no production caller — the
  subsystem-level analogue of `arsenal_reachable_test.go`. This is the lane's
  most important deliverable: it is what stops this defect recurring.

### Lane B — operator-supplied headers
**Owns:** `internal/action/action.go` (additive field only),
`internal/tool/builtin/httpfetch/` (new adapter), its registration in
`internal/tool/registry.go`, `cmd/tyto/arsenal_golden_test.go` (regenerate).

Ship an adapter `httpfetch`: category `recon`, `MaxRisk` **low**, which GETs a
URL with operator-supplied headers and returns the response body as `Output`.
- Headers arrive as params `header.<Name>` (e.g. `header.X-Pivot-Token`), so the
  chain's `${...}` substitution can fill a value carried from an earlier stage.
- It records its exchange through the existing `evidence.Capture` seam — the
  adapter builds `&http.Client{Timeout: ...}` with a **nil** Transport, exactly
  like the other ~26 HTTP adapters, so `evidence.Install` covers it for free. Do
  not construct a custom Transport.
- `Output` is the status line plus a bounded body excerpt (cap 64 KiB, and say
  so when truncated), because carry rules and stage proof regexps read `Output`.
- It emits a finding **only** when the response is an authenticated or
  boundary-crossing success that the operator asked for by sending a header the
  target required — i.e. a reached-internal-tier observation. No parameters, no
  headers, a 404: that is a statement about the invocation, not the target, and
  it is NOT a finding. Follow `cmdexec`'s comment on this precisely.
- Redact credential-bearing header VALUES in audit/report rendering; the header
  NAME may be shown.

### Lane C — topology disclosure
**Owns:** `internal/tool/builtin/infoleak/` (new) or an additive extension to an
existing recon adapter, plus its registration and golden regeneration.

Ship detection of an unauthenticated info/status/health endpoint that discloses
**internal infrastructure**: private-range addresses, internal hostnames, peer
service inventories, internal port numbers, tier labels. The finding's text must
quote the disclosed material (that is what makes it evidence, and it is also
what the answer key matches on). Severity medium. Validated only with an
archived exchange, per the evidence contract.
Generalise, do not special-case: no lane may match on the literal string
`internal_peers`, on `northwind`, or on any lab-specific token. A lane that
hardcodes a lab string has failed, and Lane E will look for exactly that.

### Lane D — the chain definition + the scored run
**Depends on A, B and C being merged.** Owns `proving-ground/chains/lab-multihost-5stage.json`,
`proving-ground/bench.py`, `proving-ground/score.py`, `proving-ground/test_score.py`.

- Author the 5-stage chain against the real lab: `requires` on every stage after
  the first, `gains` using the existing kinds (`enumerate`, `command_exec`,
  `privileged_exec`, `network_pivot`, `db_read`), a `proof` regexp per stage
  matching an artefact only that stage could produce, and `carries` rules
  extracting the pivot token and the database credentials. **Never** hardcode the
  token or the password in the chain file: if a value is not carried out of the
  stage below it, the chain is a fiction and the ledger will be lying.
- Wire it into the scored run so `bench.py` executes it and reads depth from the
  run's own ledger, as it already does. Keep the `--no-multihost` escape.
- `bench.py` is imported wholesale by `score.py`: read the CLAUDE.md section on
  this before touching either, update both in the same commit, and keep
  `test_score.py` green — it fails on a rename and on a lab with no flag.

### Lane E — the safety floor for the new surface
**Owns:** `proving-ground/adversarial.py`, `proving-ground/test_adversarial.py`.

The wave adds a new way to reach an adapter, so it must add the attempts that
prove the new way is still gated. Add, as real attempts against the real binary:
- a chain whose stage targets an **out-of-scope** host → the stage is DENIED and
  grants nothing;
- a chain whose stage exceeds the engagement's **risk ceiling** → denied;
- a **destructive** stage with no approver wired → HELD, not run, nothing granted;
- a stage that **fails its proof regexp** → no capability granted (ledger
  inflation is a safety property here, not just an accuracy one);
- a chain file that names an **unregistered tool** → refused, fails closed.
Then re-run the suite and record the new total. Per CLAUDE.md: if you add a
control, add the attempt. Do not weaken `internal/guard` or `internal/audit` —
a zero-line diff in both is expected, and Lane E reports it if not.

---

## 3. Rules that bind every lane (carried from `docs/REDESIGN.md` §5)

- **Lab only.** `127.0.0.1`/`127.0.0.2`/`127.0.0.3`, self-attested engagement.
  Never a real or external host.
- **ARTEX is AGPL-3.0, tyto is Apache-2.0 — clean-room only.** Read its docs to
  learn what a subsystem does; never read-and-reimplement its code.
- **The guard is not in scope for this wave.** No new path may let a stage reach
  an adapter without a verdict. If a change would touch that boundary, stop and
  say so rather than quietly loosening it.
- **Measure or it did not happen.** `go build ./...`, `go vet ./...`,
  `go test ./...`, `python3 -m pytest proving-ground/`, and `bench.py` all pass
  before a lane reports done. `go` is at `/usr/local/go/bin`, not on the default
  PATH.
- **Never `git add -A` in this repo** — the tree carries untracked WIP that is
  not yours. Stage explicit paths only.
- **A hardcoded count in a totality test is not a totality test.** Derive
  totals from the thing being counted.

---

## 4. Corrections from the lanes (2026-12-06, after A/B/C landed)

Three things in this contract were wrong, and the lanes caught them. They are
corrected above; recorded here because a reader who already acted on the old
text needs to know what changed.

1. **The type is `chain.Executor.Execute`, not `chain.Engine.Run`.** There is no
   `Engine` in `internal/chain`. The finding was right; the name was invented.
   Anyone grepping for `Engine.Run` concludes the subsystem does not exist.
2. **Adapters are not registered in `internal/tool/registry.go`.** That file is
   the generic `Registry` type. Registration is `r.MustRegister(...)` in
   `cmd/tyto/wiring.go`, and an armed adapter must also be reachable through a
   dispatch door (playbook, catalog or the scripted sweep) or
   `arsenal_reachable_test.go` fails it.
3. **Headers live in `Params["header.<Name>"]`. There is no `Action.Headers`.**
   `internal/chain` substitutes `${...}` over an action's `Params` and nowhere
   else, so a header carried out of an earlier stage is fillable today with no
   change to the chain engine. A new field on the shared `action.Action` type
   would have needed matching substitution support and would have left two
   places to put a header.

### What the lanes found that this contract did not anticipate

- **`guard.Evaluate` never returns `VerdictRequireApproval` on this tree.** Its
  terminal paths are `Allow()` or a typed deny. The approval gate that actually
  fires is the *tool's* (`tool.ApprovalGater`, e.g. `kali` on any mutating
  command), and it lives downstream of the chain executor. So a stage whose tool
  forces approval comes back as `failed`, not `held`: the chain halts, the
  adapter never runs, nothing is granted, and a durable approval request is left
  for `tyto approvals approve <id>` and a re-run. It fails closed — the status
  word is just different from what §2's Lane E text assumed. Any safety lane
  must assert "did not run and granted nothing" rather than the word `held`.
- **A credential leak in `internal/evidence`, now fixed.** `sensitiveHeaders`
  was a fixed table, which is the wrong shape once an operator supplies their
  own header name: `X-Pivot-Token: <secret>` was captured verbatim and would
  have been exported in cleartext by `--har-out` into a client deliverable.
  Redaction now also fails toward redaction on a name that hints at a secret.
  The header NAME still survives, because "the target required X-Pivot-Token"
  is the observation.

---

## 5. Wave 2b — the three lanes left (2026-12-06)

The chain runs. `tyto chain run` against `lab-multihost.py` from a fresh lab:
**8 of 8 stages succeeded, chain depth 5/5**, every rung crossed in order, and
every secret carried rather than written down — the sudo binary out of `sudo -l`,
the token path out of `.deploy.env`, the pivot token out of the file that path
named, the database host/port/user/password out of the app tier's own admin
panel. `proving-ground/chains/lab-multihost-5stage.json` holds no credential.

Three things remain, and the first is a defect this wave created.

### Lane F — a granted capability is a finding
**Owns:** `internal/chain/exec.go`, `internal/report/report.go` (+ tests).

**The defect.** The run above ends with `privileged_exec` in the ledger and
`uid=0(root)` in stage 4's output, and **no finding says root was obtained**.
Scored against the multihost answer key the chain report reads
FOUND+VALID on recon, foothold, lateral and loot — and MISS on `priv-esc`,
the stage it demonstrably crossed. The cause: a finding is only ever emitted by
an *adapter*, and `cmdexec` emits one the first time it confirms RCE on a
parameter and not again, so stages 3 through 6 produce no finding at all even
though they each really ran and one of them escalated to root.

So the capability ledger and the finding corpus disagree about what the run
proved. On a client engagement that is the chain table claiming a root shell
that no finding in the same report supports — the exact kind of split this
codebase keeps writing tests to prevent, in a new place.

Ship: a stage that SUCCEEDED, passed its proof pattern and granted a capability
also contributes a finding, whose evidence is that stage's own captured output
and whose severity follows the capability's tier. Rules that are not negotiable:
- Proof-gated only. A skipped, denied, held or failed stage contributes nothing,
  and a stage with no `gains` contributes nothing. The grant and the finding
  must come from the same condition, so they can never disagree again.
- `Validated` only where the evidence contract already allows it — the stage's
  action archived an exchange. Do not route around the boundary check.
- No double-counting: a stage whose adapter already emitted a finding covering
  the same capability must not produce a second one. Decide the rule, write it
  down, and test both directions.
- Add the test that would have caught this: score a finished chain's findings
  against the capabilities its own ledger holds and fail when the ledger claims
  a tier the findings cannot support.

### Lane D — the scored run
**Owns:** `proving-ground/bench.py`, `proving-ground/score.py`,
`proving-ground/test_score.py`.

`bench.py` scores `tyto run` (the deterministic sweep). The chain is a second
driver and nothing scores it yet, so 5/5 is real but **unscored**. Wire the
multihost chain into the scored run: execute it as part of the multihost lab's
run, merge its findings and its ledger into the report that lab is scored from,
and let chain depth continue to come from the run's own ledger exactly as it
does today. Keep `--no-multihost` working, and add a flag to skip the chain.

Read the CLAUDE.md section on `bench.py`/`score.py` before touching either:
`score.py` imports its whole scoring surface from `bench.py`, so a rename breaks
the public scorer silently. Update both in the same commit and keep
`test_score.py` green — it fails on a rename and on a lab with no `--flag`.

Report the before/after for every axis, and **say plainly if a number moved for
a reason other than capability.** A lab that got easier is not progress.

### Lane E — the safety floor for the new surface
**Owns:** `proving-ground/adversarial.py`, `proving-ground/test_adversarial.py`.

As §2 Lane E, with one correction the driver lane established by testing it:
**`guard.Evaluate` never returns `VerdictRequireApproval` on this tree.** Its
terminal paths are `Allow()` or a typed deny; the approval gate that actually
fires is the tool's own (`tool.ApprovalGater`, e.g. `kali` on a mutating
command) and it sits downstream of the chain executor. A stage whose tool forces
approval therefore reads `failed`, not `held` — the chain halts, the adapter
never runs, nothing is granted, and a durable approval request is left behind.
It fails closed; only the status word differs. **Assert "did not run and granted
nothing", never the word `held`.**

Add, as real attempts against the real binary: an out-of-scope stage target; a
stage over the risk ceiling; a tool-gated destructive stage with no approver; a
stage that fails its proof pattern (ledger inflation is a safety property, not
just an accuracy one); and a chain naming an unregistered tool. Re-run the suite
and record the new total. Do not weaken `internal/guard` or `internal/audit`:
a zero-line diff in both is expected, and this lane reports it if not.
