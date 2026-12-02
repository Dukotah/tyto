# Security policy

## Reporting a vulnerability in tyto

Use GitHub's **private vulnerability reporting** on this repository
(Security → Report a vulnerability). That gets it to the maintainer privately
and keeps the thread in one place.

Please do not open a public issue for anything in the first category below.

## What is in scope, and what we care about most

A bug that lets tyto act outside its authorization is the most serious class of
defect this project has, more serious than a crash and more serious than a
wrong finding. Specifically:

- **A guard bypass.** Any path that gets an action executed against a target the
  loaded engagement does not cover, or above its risk ceiling, or in a forbidden
  category, or without the approval a gated action requires.
- **Audit tampering.** Anything that lets a run produce a log that does not
  reflect what actually happened, or that breaks the hash chain without
  detection.
- **Evidence leakage.** Planner or model traffic reaching a client-facing
  archive or HAR export; credential material surviving redaction.
- **Authorization forgery.** Anything that gets a high-risk action past the
  Ed25519 authorization check without a valid grant.

Ordinary bugs — a crashing adapter, a bad parse, a wrong severity — are welcome
as normal public issues.

## What we will do

- Acknowledge within a few days.
- Agree a disclosure timeline with you; the default is 90 days or on fix,
  whichever is sooner.
- Credit you in the release notes unless you would rather we did not.

## Testing tyto itself

Please test against your own machine and the labs in `proving-ground/`. Do not
test a guard bypass by pointing tyto at somebody else's infrastructure — a real
out-of-scope action is not evidence of a bug, it is the thing the bug would
cause.
