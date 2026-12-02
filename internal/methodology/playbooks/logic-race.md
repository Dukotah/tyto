# Business logic and race conditions

Scanners find classes of bug that have a payload. This class has none: the
request is well formed, the parameters are legal, the authorization is correct,
and the application still ends up in a state it was written to forbid. You find
it by reading the application's own rules off its responses and then breaking
one of them.

## Find the rationed operations first

Logic flaws live where something is allowed a bounded number of times: a
discount code, a signup bonus, a referral credit, a one-shot transfer, a
"cancel within 24 hours", a trial upgrade. Inventory them before testing
anything.

- `apidocs` and `webcrawl` to list the state-changing operations the app has.
- `jsmine` for the client-side copy of the rules — the front end usually states
  the limit the server is supposed to enforce ("one per customer").
- `login` so the operations run as a real identity; most rationed operations are
  invisible to an anonymous caller.

Write the rule down in words before you test it: "coupon LAUNCH50 may be
redeemed once per account". A finding in this class is always a quoted rule and
a response that breaks it.

## Then attack the gap between the check and the change

The classic failure is time-of-check to time-of-use: the server reads the
remaining count, decides it is allowed, and only then writes the new count. Two
requests that arrive inside that window both read "1 remaining" and both
proceed.

- `racecheck` is the probe. It fires a small bounded burst of identical requests
  concurrently (four by default, eight at the hard cap — a probe, never a load
  test: `dos` is a forbidden category and this needs nothing like it), then
  sends one more request. It reports only when the burst produced more than one
  success AND that follow-up request is refused, because an endpoint that keeps
  answering 2xx is repeatable by design and not a race at all.
- It changes state on purpose, so it is categorised exploit at high risk. Expect
  the Scope Guard to hold it unless the engagement allows exploitation, and read
  the deny's remediation rather than trying to restate the action.
- Note what it quotes: the successful responses, and any use counter in them
  that ended higher than one. That counter is the client's loss, stated in the
  server's own words.

## Neighbouring checks

- `authmatrix` and `accesscontrol` for the other half of the logic surface:
  operations that are correctly rationed per account but reachable as somebody
  else's account.
- Sequencing matters. Run the read-only recon first; a crawler that follows a
  redeem link consumes the single use you were going to test. `racecheck` will
  restore a fresh state where a sibling reset endpoint exists, and will say so
  plainly where it cannot.

## What not to report

A burst that gets one success is a refutation — say so. Repeated successes on
an endpoint that was never single-use are a false positive, and the benchmark's
decoy corpus is built to catch exactly that claim.
