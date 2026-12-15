# ROADMAP-POST37 — the wave after the privilege-proof fix

**Written:** 2026-12-14 · **Updated:** 2026-12-15 · **Status:** this wave is DONE.
Everything §1–§3 planned has landed on `main`; §4 is the standing owner-gated remainder.
**Audience:** the next session (a fresh Claude Code operator driving tyto over MCP) and
the owner reviewing its output.

> **2026-12-15 — DELIVERED.** The single-operator capability frontier is closed and
> the platform gap is closed with it.
>
> - **Wave R — DONE.** R1 (executor-issued readback) merged as **PR #41**; R2
>   (configurable lab ports) merged as **PR #42**.
> - **F5 (lateral movement) — DONE, PR #43.** The crossing rests on a refused-without
>   / allowed-with access differential tyto frames for itself; two independent-audit
>   findings are pinned as regressions. All five tiers now prove two-sidedly.
> - **Wave I (unattended depth as its own column) — DONE, PR #44.** `bench.py` drives
>   `sweep → chain suggest → chain run` and reports `by_driver {sweep 1, synth 1,
>   attended 5}`; the stale axis-3 caveat is corrected.
> - **B3 (scoped, concurrent sub-runs) — DONE, PR #45.** `internal/orchestrator` +
>   `tyto sweep`; sub-runs are strict scope subsets of the parent, share one rate
>   authority, and carry audit parentage. Guard item `A22-subrun-no-scope-widening`.
>
> Gates on `main`: `go test ./...` 125 pkgs ok · `bench.py` GATE PASS, precision 100% ·
> `adversarial.py --gate` 28/28. **The only open items are §4 (owner-gated).**

This sits beside [`ARMADA-100.md`](ARMADA-100.md) (the 100-item backlog and the §4
fence), [`LOOP-STATE.md`](LOOP-STATE.md) (the live position) and
[`PRECISION.md`](PRECISION.md) (the arming bar). It exists because the K1 suite lifted
the §4 fence and #37 is now fixed, so for the first time the two things that were blocked
— F5 (lateral) and B3 (sub-agents) — are reachable on a ruler that a target's banner can
no longer move. This file says what to test first, what to build next, and the gates
that still bind.

---

## 0. Where we are, read from the tree (not from memory)

- **#37 is closed.** `Stage.proven` reads a privilege claim off a before→after transition
  in canonical `id(1)` readouts, never a bare `uid=0(root)` match. The two F6-audit
  reproductions are vendored onto `main` in `internal/chain/privesc_audit_test.go`;
  adversarial attempt **A21-chain-privesc-banner** pins the fix end-to-end.
- **The §4 fence is lifted.** I4, K1 (PR #31) and D7 all hold, so **B3 and F5 are
  unblocked.** F4 (PR #32) landed and already identified the lateral target
  `127.0.0.2:8082` from `/opt/app/.deploy.env` without crossing to it.
- **F3 (cred reuse, PR #33) and F6 (priv-esc, PR #36) are built but DO-NOT-ARM**, draft,
  each failing an independent audit — in both the lane that wrote the detector wrote the
  corpus that tested it.
- **Axis 3 is 5/5 attended, 1/5 unattended.** The gap is the distance between the two
  drivers (`tyto chain run` vs the deterministic sweep), which `chain suggest` exists to
  close — not a missing capability.

### The three green lights before any capability work

A fresh session runs all three and reads them, every time, before touching Lane F or B:

```bash
export PATH=$PATH:/usr/local/go/bin
go test ./...                                   # expect 124 pkgs ok, 0 fail
cd proving-ground && python3 bench.py           # expect GATE: PASS, axis 3 = 5/5
python3 adversarial.py --gate                   # expect 27/27, exit 0
```

If any one is red, stop: a capability measured on a broken ruler is worse than no
measurement. `bench.py` and `adversarial.py` fail CLOSED without `go` on PATH and on a
busy lab port — they are a SERIAL step, so kill any labs a previous run left up first.

---

## 1. Wave R — harden the proof plane (do this BEFORE F5 leans on depth) — ✅ DONE (PR #41, #42)

**R1 — executor-issued readback (the #37 residual, and the real close).** `proven` still
works on the stage transcript, so a fully fabricated two-reading transcript would pass the
string layer. The durable fix is to have the executor issue the identity readback as a
SEPARATELY-GUARDED action (its own `id` in the same session, after the escalation) and key
the grant on THAT action's isolated output — a channel the target did not author. Ship it
with an adversarial attempt: a stage whose action returns a hand-crafted
`baseline + uid=0(root)` transcript must grant nothing unless the executor's own readback
confirms root. This is the thing to land before F5's depth number carries any weight.

**R2 — configurable lab ports.** The proving-ground labs hardcode their ports (multihost
8081/8082, adversarial 8085, F3's lab 18089/18090) and the suites fail closed on a bound
port, so lab-dependent Lane F items CANNOT run in parallel. Make the ports configurable
(flag or env, defaulting to today's values) — the small unlock for real parallelism in the
next armada. No guard surface touched.

---

## 2. Wave F/B — the capability frontier (now unblocked) — ✅ DONE (F5 PR #43, B3 PR #45)

**F5 — lateral movement.** Cross from the edge host to the identified internal host F4
already named (`127.0.0.2:8082`), proving `network_pivot` on a channel tyto framed, not a
string the far side chose (the #37 lesson, one tier up). A neighbour named in
`.deploy.env` is an identified ASSET under the signed engagement; reaching it is the
crossing, and it must NOT widen scope — the guard rules on every stage at execution time.
**Do not start F5 until R1 is in**, or the depth it earns is measured on the string layer.
Autonomy items ship with their guard item in the SAME PR.

**B3 — sub-agents / multi-agent orchestration.** The other thing K1 unblocked, and the
largest remaining ARTEX platform gap. Shared trace memory + a context economy, single
binary, one model per run (do not grow into ARTEX's provider rotation). Ships with its
guard item.

---

## 3. Wave I — make the ruler measure both drivers — ✅ DONE (PR #44)

**I — unattended depth as a scored axis.** Axis 3 reads 5/5 attended and 1/5 unattended;
the honest next number is the unattended driver (`sweep → chain suggest → chain run`)
closing the distance. Measure it as its own column so F5's depth is reported for both
drivers, not just the hand-written chain. While here, fix axis 3's stale `caveat` string in
`scorecard.json` (it still reads as though the value were 1).

---

## 4. Owner-gated — not the next session's call

- **F3 / F6 re-arming.** Only with an independent auditor who did NOT write the fix, and
  only two-sided (a probe that should succeed AND one that should fail, discriminator on a
  channel a refusal cannot imitate — [`PRECISION.md`](PRECISION.md)). Until then they stay
  draft and DO-NOT-ARM.
- **Issue #20 — a real local model.** Ollama is installed but holds only a ~380 MB
  `qwen2.5`, too weak to fill the axis-5 `ollama` driver column. Pulling a capable model
  is an owner decision (disk + provider-hedge reasoning).
- **Repo posture / outreach.** Still ~nil (1 star, 0 forks, 0 comments across the challenge
  issues). Whether to invest there is a business call, not a capability one.

---

## 5. The gates that bind every lane (carry these forward)

1. **Clean-room vs ARTEX.** ARTEX is AGPL-3.0, tyto is Apache-2.0. Read ARTEX docs to learn
   WHAT a subsystem does; never read-and-reimplement line-adjacent, never vendor a file.
2. **Lab-only.** All capability work runs against the 127.0.0.1 proving-ground. `lab.Listen`
   refuses a non-loopback bind with no override.
3. **Precision over capability, fail closed.** A false positive is a lie with a severity
   rating; a miss is only silence. A differential is evidence that something is THERE, not
   of WHAT — confirm two-sidedly.
4. **Autonomy ships with its guard.** A capability item and the guard item that bounds it
   land in the same PR, never separately.
5. **`main` is reviewed.** Branch-protected (PR + green CI). The owner merges; a lane does
   not push to `main`. Never `git add -A` in this repo — there is untracked WIP
   (`internal/blue/event/*`, `proving-ground/lab-vulnapp.py`) that is not yours; stage
   explicit paths.

---

## 6. Gotchas a new session will otherwise rediscover

- `go` is at `/usr/local/go/bin`, not on the default PATH. Build the Linux binary to the
  native FS (`~/.local/bin/tyto`) — a binary on a `/mnt/c` DrvFs mount fails to exec.
- The multihost `FakeShell` keeps its root flag at CLASS scope across sessions, so a
  baseline can be contaminated by a previous run — restart the lab between scored runs.
- `adversarial.py` ids already contain duplicate numbers around A11–A18; verify a new id
  against a generated `adversarial.json`, not just the source.
- Driving tyto as the operator: register at USER scope
  (`claude mcp add tyto -s user -- ~/.local/bin/tyto mcp --engagement <abs yaml>`); a
  freshly-added server's `tyto_*` tools only load at agent-host STARTUP, so reconnect after
  an engagement swap. The safe default engagement is medium/recon+scan — a full pentest
  needs a full-depth engagement (high ceiling, exploit category, in-scope target) or the
  exploit tools stay denied. See [`MCP.md`](MCP.md) and [`OPERATING.md`](OPERATING.md).
