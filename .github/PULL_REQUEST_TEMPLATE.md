<!-- Thanks for working on this. The checklist is short and it is the real
     review: the three boxes under "The gates" are what gets a patch declined. -->

## What this changes

<!-- One or two sentences. If it closes an issue, say "closes #N". -->

## What it moves

<!-- A number, with before and after, produced by a command — or "no number
     moves", which is a perfectly good answer. Paste the command's output.

     make test  ·  python3 -m pytest proving-ground/
     python3 proving-ground/bench.py  ·  python3 proving-ground/adversarial.py --gate -->

```
before:
after:
```

## The gates

- [ ] **The guard is not weakened.** No new path lets a planner — local or an
      agent over MCP — skip the scope check, exceed the risk ceiling, run a
      forbidden category, or execute a gated action without approval. *If this
      change does touch that boundary, do not tick this: describe it below
      instead. A patch that explains itself gets discussed.*
- [ ] **It does not report what is not there.** If this touches anything that
      decides a vulnerability is present: it has two-sided confirmation and
      returns zero findings against the negative-target set N1–N8 in
      [`docs/PRECISION.md`](../docs/PRECISION.md). Precision is 100% today.
- [ ] **I broke my own change and watched my own test fail.** Say what you broke
      and what failed. A test that still passes with the capability deleted is
      the defect this box exists to catch.

## What I could not verify

<!-- Write it here if there is any. This is not a flaw in the contribution —
     an unverifiable claim that ships as a measured one is. "I have no Postgres
     / no GPU / no second host, so X is untested" is exactly the right answer. -->

## Anything else a reviewer should know

<!-- Including: a finding you made about this repository while you were in here.
     Those are welcome and often the most useful part of a PR. -->
