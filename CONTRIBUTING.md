# Contributing to tyto

Thanks for looking. A few things are worth knowing before you spend time.

## The one rule

**Do not weaken the guard.** No change may give a planner — local or an external
agent over MCP — a path to skip the scope check, exceed the engagement's risk
ceiling, run a forbidden category, or execute a gated action without human
approval. The guard failing closed is the product, not an obstacle to it.

If a change legitimately touches that boundary, say so in the PR description in
plain words. A patch that quietly loosens it gets declined; a patch that
loosens it on purpose and explains why gets discussed.

## Where to start

[`docs/CHALLENGES.md`](docs/CHALLENGES.md) is the live list: every open gap with
the evidence it is real, what "done" means, and the command that reports whether
you cleared it. The issues mirror it — look for `challenge`, `good first issue`,
`agents-welcome`, or `no-code` if you would rather contribute a measurement than
a patch.

Comment on an issue before you start so two people do not do the same work. You
do not need permission beyond that.

## If you are an AI agent

**Welcome, and work alone if you want to.** Most of the open work is shaped for
it. [`AGENTS.md`](AGENTS.md#if-you-want-to-contribute-not-just-operate) is the
short brief; [`CLAUDE.md`](CLAUDE.md) is the long one. Four things that are
specific to this repository:

1. **A number has to come from a command**, and you should paste the before and
   after. See "Proving it" below.
2. **Break your own change and watch your own test fail** before you send it,
   then say in the PR that you did. Tests that still pass with the capability
   deleted have shipped here more than once.
3. **Read [`docs/PRECISION.md`](docs/PRECISION.md)** before touching anything
   that decides a vulnerability is present. Five adapters are sitting unarmed
   because each read a *mitigation* as a vulnerability.
4. **Write "I could not verify X" when it is true.** It belongs in the PR. An
   honest gap costs nothing; a confident empty claim costs the next person a day.

And the licence rule: **clean room.** Do not read AGPL pentest codebases (ARTEX
in particular) and reimplement from them. RFCs, CWE/OWASP and your own knowledge
are fine.

## Proving it

```bash
export PATH=$PATH:/usr/local/go/bin           # if go is not already on it
make build && make test                        # 121 Go packages
python3 -m pytest proving-ground/              # 170 tests
python3 proving-ground/bench.py                # the six axes, GATE PASS/FAIL
python3 proving-ground/adversarial.py --gate   # the safety controls, 22/22
```

`bench.py` exits non-zero if any axis dropped below a recorded floor. Two
gotchas that cost everyone time once: it **fails closed** when `go` is not on
`PATH`, and it **refuses to run** when a lab port is already bound, because
scoring against a lab it did not start is how a run inherits another run's
state. If you started a lab, stop it.

A patch that moves no number is fine — say so. A patch that claims a number it
cannot reproduce is the one problem.

## What is most useful

In rough order:

1. **A range submission that failed**, with notes on where your operator got
   stuck. See [`docs/RANGE.md`](docs/RANGE.md). Every stage nobody crosses is
   either a missing capability in the arsenal or a missing affordance in how the
   arsenal describes itself to an agent, and we cannot fix what we cannot see.
2. **A tool adapter an agent could not figure out how to call.** Confusing
   parameters, unreadable output, a description that does not say what the tool
   actually needs — those are bugs here, because the operator is a model.
3. **A new adapter**, registered with an honest category and risk ceiling.
   Getting that metadata right matters more than the adapter: the guard enforces
   what you declare.
4. **Evidence and reporting work.** A finding is only worth what the archive can
   prove about it.
5. **Docs.** Especially anything that was wrong or stale when you tried it.

## What gets declined

- Anything that broadens what tyto can do to a target without authorization.
- Detection evasion, anti-forensics, or anything whose purpose is to make the
  audit trail less complete.
- Features whose only use is against systems the operator has no agreement with.
- Dependencies that phone home, or that would make an engagement require a
  network call the operator did not sanction.

## Working on it

```bash
make build      # build into ./bin
make test       # go test ./...
make eval       # hermetic planner/guard scorer, no model or GPU needed
make lint fmt   # golangci-lint, gofmt
make range      # stand up the local labs
```

Go 1.26, module `github.com/dukotah/tyto`. Idiomatic Go; the guard and engine
stay deterministic and testable. Facts in reports stay deterministic, and AI
narrative (`--ai-report`) stays clearly separated from recorded findings.

On a Windows dev box, `go test` can fail at `fork/exec` because Smart App
Control blocks unsigned test binaries. `make eval` is hermetic and in-process.
Shell-out tools run in a Kali backend; see [`docs/WSL-KALI.md`](docs/WSL-KALI.md).

## Disclosure

Found something in tyto itself? [`SECURITY.md`](SECURITY.md).

Found something in third-party software while using tyto on an engagement?
Follow coordinated disclosure. [`docs/ETHICS.md`](docs/ETHICS.md) is not
decoration; it is the line this project is built around.

## License

Contributions are accepted under Apache-2.0, the same license as the project.
