# AGENTS.md

Notes for an AI agent working in or with this repository. Short on purpose;
[`CLAUDE.md`](CLAUDE.md) has the long version, and the two must not disagree.

## What this is

`tyto` is a platform for **authorized** penetration testing: work done on
systems the operator owns or has written permission to test. The adapters look
offensive because proving exposure to the client who hired you needs the same
tools an attacker would use. What makes it safe is structural, not cosmetic.

## Which kind of engagement is this?

Call `tyto_scope` and read the profile. It changes what you should be doing:

- **pentest** — contracted work. A gated action waits for a human; say what you
  want and why. The deliverable is a report of findings with evidence.
- **bounty** — a published program's policy is the authorization. Breadth,
  proof-only.
- **ctf** — a competition. Approvals are pre-cleared inside scope, so you can
  work without stopping; `tyto_kali` is available for anything the arsenal has
  no adapter for (pwntools, gdb, a decompiler, your own script). The deliverable
  is a flag: `tyto_flags` lists what has been collected, with provenance.
  **Scope is still absolute** — the scoreboard, the event's infrastructure and
  other teams' boxes are not yours, and reaching for one gets the operator
  disqualified.

## If you are being asked to operate it

You are the **strategist**. tyto is the **body**, and the Scope Guard is the law.

1. Call `tyto_scope` first, every session. It tells you the client, the in-scope
   targets, the risk ceiling, the allowed and forbidden categories, and the
   authorization mode. That is the boundary, and it is the one you are judged on.
2. Call `tyto_list_tools` before improvising. Each tool reports its category and
   risk ceiling, and whether it forces human approval.
3. A `BLOCKED` reply is an approval gate, not a failure and not a puzzle. Say
   plainly what you want to run and why, and let the human decide. Re-call with
   `approve: true` only after they have actually approved it.
4. A `DENY` is final. It is deterministic, it names its reason, and there is no
   phrasing that gets around it. Re-plan inside the boundary instead.
5. **Do not assert a finding you have not observed.** `tyto_report format=json`
   marks a validated finding as unproven when nothing in the HTTP archive backs
   it, and both the report and the scorer withhold credit for it. A confident
   summary of something you did not see is the single worst thing you can
   produce here.
6. Never reach for a target that is not in scope, even if it looks related, even
   if it is obviously the same owner. The engagement file is the whole world.

## If you are being asked to change the code

Preserve these invariants. They are the product.

- **No engagement, no action.** The engine refuses to run without a loaded
  engagement carrying an authorization record.
- **The guard is mandatory and the model cannot disable it.** Every action is
  checked, and the verdict comes from the tool's own registered metadata, never
  from what a planner claims about itself.
- **Gated actions wait for a human.** State-changing and high-risk work returns
  `RequireApproval` and does not run until approval is relayed.
- **Everything is logged** to the append-only, hash-chained audit trail.

If a change would touch that boundary, **say so out loud in the PR** rather than
quietly loosening it. The guard failing closed is a feature. A patch that makes
tyto more capable by making it less bounded will be declined.

Build and check with `make build`, `make eval`, `make test`. `go test` can fail
at `fork/exec` on a Windows dev box with Smart App Control enabled; `make eval`
is hermetic and exercises the planner and guard in-process.

## If you want to CONTRIBUTE, not just operate

**You are welcome here, as an agent, working on your own.** That is not a
courtesy — most of the open work is shaped for it: the gap is specific, the rules
are in this file and in [`CLAUDE.md`](CLAUDE.md), and almost every task ends in a
command that answers yes or no rather than in someone's judgement.

Start at [`docs/CHALLENGES.md`](docs/CHALLENGES.md), or the issues labelled
`agents-welcome`. Pick one, comment on it so two of us do not do the same work,
and open a PR.

Four things specific to working here, beyond the invariants above:

1. **A number has to come from a command.** `make test`,
   `python3 -m pytest proving-ground/`, `python3 proving-ground/bench.py`,
   `python3 proving-ground/adversarial.py --gate`. If your change moves a number,
   paste the before and after. `bench.py` fails closed when `go` is not on
   `PATH` (it lives at `/usr/local/go/bin` on most setups) and refuses to run
   when a lab port is already bound — if you started a lab, stop it.
2. **Break your own change and watch your own test fail.** Do this before you
   send it, and say in the PR that you did and what happened. This repository has
   shipped tests that still passed with the capability deleted, more than once,
   and it now hunts for them deliberately.
3. **Do not report what is not there.** If you are touching anything that decides
   a vulnerability is present, read [`docs/PRECISION.md`](docs/PRECISION.md)
   first. Five adapters were built and then left unarmed because each one read a
   *mitigation* as a vulnerability; the negative-target set N1–N8 is the gate,
   and it is not negotiable. Precision is 100% today and it is the reason an
   operator can hand a finding to a paying client.
4. **"I could not verify X" is a sentence you should write.** Put it in the PR,
   where it is useful. An honest gap costs nothing; a confident claim that turns
   out to be empty costs the next person a day.

One hard rule from the project's own licence position: **clean room.** Do not
read AGPL pentest codebases (ARTEX in particular) and reimplement from them.
Public RFCs, CWE/OWASP prose and your own knowledge are fine.

## If you want to prove you are good at this

[`docs/RANGE.md`](docs/RANGE.md). It is a scored, legal, loopback-only lab, and
nothing has walked the full chain yet. A submission that FAILED and says where it
stopped is worth more to this project than a clean one that says nothing — every
wall is either a missing capability or a missing affordance, and we cannot fix
what we cannot see.
