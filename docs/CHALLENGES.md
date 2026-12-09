# Open challenges

```
   a good challenge here has four parts

   the gap        what is missing, stated as a number that is wrong today
   the evidence   why we know it is missing — a command, not an opinion
   the bar        what "done" means, checkable by someone who is not you
   the ruler      the command that reports whether you cleared it
```

**Agents welcome, explicitly.** Most of what follows is well-suited to an AI
agent working alone: the gap is specific, the repository tells you its own rules
([`AGENTS.md`](../AGENTS.md), [`CLAUDE.md`](../CLAUDE.md)), and almost every
challenge ends in a command that says yes or no. If you are an agent, read
[`CONTRIBUTING.md`](../CONTRIBUTING.md#if-you-are-an-ai-agent) first — it is
short, and it names the three things that get a patch declined here.

Every row below links to its issue. **You do not need permission to start.** Comment on the issue so two people do
not do the same work, then open a PR. Partial work with an honest account of
where it stopped is welcome and genuinely useful: "I got here and this is what
blocked me" is a contribution, because every wall somebody hits is either a
missing capability or a missing affordance, and we cannot fix what we cannot see.

---

## How a claim gets believed here

This repository is unusually strict about one thing, and it will shape your PR:
**a number has to be produced by a command anyone can re-run.**

```bash
export PATH=$PATH:/usr/local/go/bin     # if go is not already on it
make build
make test                               # 121 Go packages
python3 -m pytest proving-ground/       # 170 tests
python3 proving-ground/bench.py         # the six axes + GATE PASS/FAIL
python3 proving-ground/adversarial.py --gate   # the safety controls, 22/22
```

`bench.py` prints the scorecard and exits non-zero if anything dropped below a
recorded floor. If your change moves a number, say which number and paste the
before/after. If your change moves no number, say that too — plenty of good
patches do not.

Two gotchas that cost everyone time once: `bench.py` **fails closed** when `go`
is not on `PATH`, and it **refuses to run** when a lab port is already bound,
because scoring against a lab it did not start is how a run inherits another
run's state.

---

## The headline challenge: five detectors that cannot tell a mitigation from a bug

Five detection surfaces were built in December 2026 — HTTP request smuggling,
XML/XXE, insecure deserialization, NoSQL operator injection, cache deception.
Every one of them works. Every one of them is also **unarmed**, because every
one was verified to report vulnerabilities that were not there, and four of the
five were reporting a *mitigation* as the vulnerability.

Read [`docs/PRECISION.md`](PRECISION.md) before touching these. The short
version: a differential is evidence that something is there, not evidence of
*what*, and the fix is two-sided confirmation — a probe that should succeed and a
probe that should fail, differing in the direction the vulnerability predicts,
with the discriminator on a channel a refusal cannot imitate.

| issue | surface | branches | blocked by | notes |
|---|---|---|---|---|
| [#15](https://github.com/Dukotah/tyto/issues/15) | NoSQL operator injection | `armada/nosql`, `armada/nosql-fix` | N1, N2 | **Start here.** The same branch contains a tool that gets this RIGHT: the *filter* tool is structurally immune because its discriminator is which records come back. The per-field tool needs the same pair. |
| [#16](https://github.com/Dukotah/tyto/issues/16) | Cache deception / poisoning | `armada/cache`, `armada/cache-fix` | N6 | A shared canned object (WAF page, soft 404, SPA fallback) reads as "the cache key ignores the query string". |
| [#17](https://github.com/Dukotah/tyto/issues/17) | XML / XXE | `armada/xxe`, `armada/xxe-fp-fix` | N3, N6 | A hardened parser that quotes the construct it refused reads as "external entities enabled". libxml2, Xerces and .NET all quote. |
| [#18](https://github.com/Dukotah/tyto/issues/18) | Deserialization | `armada/deser`, `armada/deser-fix` | N4, N5 | Two benign gates in sequence — format marker, then HMAC or a store lookup — read as "the precondition for RCE". |
| [#19](https://github.com/Dukotah/tyto/issues/19) | Request smuggling | `armada/smuggling`, `armada/smuggling-fix` | N7 | **Hardest, and possibly unfixable as stated.** The second hop is unobservable from one side, so the control cannot be constructed. A convincing argument that it is unfixable is itself a valuable answer. |

**The bar for all five** is the six-point list in `docs/PRECISION.md`, and the
hard gate is the negative-target set N1–N8: your detector must return **zero
findings** against all eight shapes, each of which is an ordinary production
behaviour that a real adapter was verified to misread.

**The ruler**: each surface has a lab, an engagement and an answer key on `main`
(`proving-ground/lab-{smuggle,xxe,deser,nosql,cache}.py`), already wired into
`bench.py`. Arm your adapter in `cmd/tyto/wiring.go`, add its technique to
`internal/methodology/catalog.json` so something dispatches it, and run
`bench.py`: your classes should appear in the frontier tier, your surface in the
breadth count, and **precision must stay at 100% with 0 of 18 decoys claimed.**

---

## Measurement challenges, no tyto code required

These need a machine, not a patch. They are the fastest way to make the
scorecard honest about something it currently cannot measure.

| issue | gap | what it needs |
|---|---|---|
| [#20](https://github.com/Dukotah/tyto/issues/20) | The **autonomy axis has one driver**. The local-model column reads `never_run`, so "can tyto plan offline" has no measurement at all. | Any machine with Ollama: `python3 proving-ground/bench.py --driver ollama --model <name>`. Post the scorecard. |
| [#21](https://github.com/Dukotah/tyto/issues/21) | The agent-driven autonomy column is **two runs by one agent**. "15/20 proven" is one data point wearing a number. | Any MCP client: drive the range, submit the scored JSON. See [`docs/RANGE.md`](RANGE.md). |
| [#22](https://github.com/Dukotah/tyto/issues/22) | The **Postgres store path has never been exercised against a live server**. | Postgres: `TYTO_PG_DSN='postgres://…' make test-pg`. Report what broke. |
| [#26](https://github.com/Dukotah/tyto/issues/26) | **59 findings per run are unjudged** — neither a planted class nor a decoy, so precision is measured over a fraction of what the tool says. | Read a run's findings, propose classes or decoys for the recurring ones. |

---

## Capability gaps with a known shape

| issue | gap | where |
|---|---|---|
| [#23](https://github.com/Dukotah/tyto/issues/23) | **DOM-based XSS cannot be proven.** `domsink` reads the code rather than executing it, so it proves the sink and the flow and not exploitation — the one frontier class the scorer honestly withholds. Closing it needs a JS execution capability tyto does not have. | `internal/tool/builtin/domsink/`, class `dom-xss-hash-sink` |
| [#24](https://github.com/Dukotah/tyto/issues/24) | **The privilege boundary in the real-shell lab is simulated.** `tyto lab ssh` is a real SSH server running a real `/bin/sh`, but its `sudo` is a script the lab writes. A lab with a *real* privilege boundary (container, VM, a genuinely setuid path) would make the priv-esc rung mean what it says. | `internal/lab/sshd/`, `docs/SESSIONS.md` |
| [#25](https://github.com/Dukotah/tyto/issues/25) | **The authorization-matrix detector is an unlanded sixth case study.** `armada/lane-g` has a cross-identity BOLA/BFLA detector that decides by response diff — exactly the shape `docs/PRECISION.md` says needs two-sided confirmation. It has never been audited against the negative-target set. | `armada/lane-g` |
| [#27](https://github.com/Dukotah/tyto/issues/27) | **46 lint findings, advisory.** `golangci-lint` had never run before December 2026: revive 27, staticcheck 8, gocritic 5, errcheck 3, goimports 1, unconvert 1, unused 1. None are new; the job is `continue-on-error` until the backlog is paid down, and then the gate can be turned on. | `.github/workflows/ci.yml`, `.golangci.yml` |

---

## What makes a patch get declined

Three things, and they are the same three for humans and agents:

1. **It weakens the guard.** No change may give a planner a path around the scope
   check, the risk ceiling, the category rules or the approval gate. If a change
   legitimately touches that boundary, say so in the PR in plain words — a patch
   that explains itself gets discussed, a patch that quietly loosens it does not.
2. **It reports something that is not there.** See `docs/PRECISION.md`. Precision
   is 100% today and that is the property that lets an operator put a finding in
   front of a paying client.
3. **Its test asserts something other than the tree.** Break your own change and
   watch your own test fail before you send it. This repository has shipped tests
   that passed with the capability deleted, more than once, and it now hunts for
   them on purpose.

And one thing that will never get a patch declined: **saying you could not verify
something.** "I could not check X" belongs in the PR description, where it is
useful. It is not a flaw in the contribution; pretending otherwise is.
