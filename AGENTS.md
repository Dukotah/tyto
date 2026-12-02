# AGENTS.md

Notes for an AI agent working in or with this repository. Short on purpose;
[`CLAUDE.md`](CLAUDE.md) has the long version, and the two must not disagree.

## What this is

`tyto` is a platform for **authorized** penetration testing: work done on
systems the operator owns or has written permission to test. The adapters look
offensive because proving exposure to the client who hired you needs the same
tools an attacker would use. What makes it safe is structural, not cosmetic.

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

## If you want to prove you are good at this

[`docs/RANGE.md`](docs/RANGE.md). It is a scored, legal, loopback-only lab, and
nothing has walked the full chain yet.
