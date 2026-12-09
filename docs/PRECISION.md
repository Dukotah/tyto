# Precision: why a differential is not a vulnerability

```
   a response differed
          |
          +-- the target is vulnerable
          +-- a middlebox refused the probe
          +-- a mitigation worked
          +-- two benign gates answered in sequence
          +-- an edge served one canned object for a route it does not have
```

tyto's measured precision is **100%** — 18 true positives, 0 false positives, 0 of
4 planted decoys claimed. That number is the reason an operator can put a finding
from this tool in front of a client, and it is the number this page exists to
protect.

**A false positive is worse than a miss.** A miss is silence; a false positive is
a lie with a severity rating on it, and the operator is the one who has to stand
behind it in a room with the client. An adapter that cannot be made precise does
not get armed, however real the capability underneath it is.

---

## What happened, and why it is written down

Five new detection surfaces were built in December 2026 — HTTP request smuggling,
the XML/XXE surface, insecure deserialization and prototype pollution, NoSQL
operator injection, and the caching layer. All five compiled, passed their own
test suites, bound loopback only, left the Scope Guard untouched, and found every
class their labs planted.

All five were also **verified to report vulnerabilities that were not there** —
not by review, but by adversarial auditors who wrote their own not-vulnerable
servers and ran the adapters against them. Each lane then fixed the false
positive it was shown, kept its true positives, kept refusing its decoys, and
passed a mutation check proving the fix was load-bearing.

**And every one of them then produced a NEW false positive of the same class.**
That is the finding. It is not five mistakes; it is one mistake with five faces,
and the faces are worth naming because the next adapter will wear one of them.

| surface | what the detector concluded | what was actually there |
|---|---|---|
| NoSQL | `$ne` operator injection, High — and Critical auth bypass when the baseline was a 401 | A deny-list answering banned operators with **HTTP 200** `{"error":"operator not permitted"}`, in front of an app with no database at all |
| XXE | "External entity processing is enabled on this parser" | A **hardened** parser that refused the DTD and **quoted the construct it refused** in its error message — which libxml2, Xerces and .NET all do |
| deserialization | "deserialises client-controlled Java serialization data… the precondition for remote code execution" | Two benign gates in sequence: a format-marker check, then an HMAC (or a session-store lookup). **No deserialiser anywhere** |
| smuggling | CL.TE desync, High | A **single-process** server implementing a smuggling *mitigation*: silently blackhole any request whose Content-Length disagrees with the bytes on the wire |
| cache | "the cache key ignores the query string, any caller can place content on the canonical url" | An edge serving **one canned object** for routes it has no entry for — a WAF 403 page, a soft 404, an SPA `index.html` fallback |

Read the column on the right again. Four of those five are **mitigations or
hardening**. The tool was reporting the defence as the vulnerability.

---

## The rule

**A differential is evidence that something is there. It is not evidence of what.**

Every one of those detectors reasoned: *I sent a probe, the response differed
from the baseline, therefore the thing I was probing for is present.* Each fix
added a CONTROL — a second probe that should behave like the baseline if the
target is merely refusing — and each control was then defeated by a shape it did
not model:

- a status-code gate is blind to **a refusal delivered as a 200**, which is the
  ordinary SPA and JSON-RPC idiom;
- a shape-sensitive control is blind to a filter that keys on the **operator
  name**;
- a whole-body echo control is blind to a parser that **quotes only the construct
  it rejected**;
- a signature-vocabulary check is blind to a gate that **says nothing**;
- and in the smuggling case the second hop is **unobservable from one side**, so
  no probe set can hold the ambiguity constant while removing the hop. A control
  that cannot be constructed is not a control.

So a longer list of refusal shapes is not the answer. The answer is a different
shape of test:

> **TWO-SIDED CONFIRMATION.** Send a probe that should SUCCEED and a probe that
> should FAIL, and require them to differ **in the direction the vulnerability
> predicts**. And the discriminator must not live on the same channel the
> mitigation speaks on.

The NoSQL lane demonstrates both halves of this by accident. Its *filter* tool is
structurally immune to the soft-200 deny-list, because its confirmation is a
TRUE/FALSE pair whose discriminator is **which records come back** — a channel a
status-code-based refusal cannot imitate. Its *per-field* tool has no such pair,
so it has nothing to fall back on when the status gate goes blind, and that is
precisely where the new Critical false positive appeared.

Three corollaries, each paid for:

1. **The severity must be supported by what the probe observed, not by what the
   class usually means.** "Critical authentication bypass" was claimed from a
   401→200 transition without ever checking that the 200 *looked like* a
   successful login — the body was a CAPTCHA challenge. "The authenticated
   response was cached" was claimed without knowing whether the cookie in hand
   was an auth cookie.
2. **Whoever writes the fix must not write the corpus that tests it.** The NoSQL
   lane's five decoys were all HARD refusals — 400, 403, 404, identical 401 —
   because those were the shapes it had just learned to handle. There was no
   soft-200 refusal among them. The corpus was shaped to the fix, so it could not
   fail.
3. **"I could not check X" is a blocking problem, not a pass.** Several claims
   here were unverifiable against the real thing they describe (no real MongoDB,
   no real CDN, no real two-hop proxy pair), and an unverifiable claim does not
   get to ship as a measured one.

---

## The bar for arming an adapter

An adapter is registered in `cmd/tyto/wiring.go` — armed, dispatchable, able to
reach a client target — only when all of this holds:

1. **Two-sided confirmation** for every class it reports, with the discriminator
   on a channel a refusal cannot imitate. If the capability genuinely cannot be
   confirmed two-sidedly, it reports at most INFO and never Validated.
2. **It passes the negative-target set below**, which is not optional and not
   negotiable: these are shapes that were each verified to produce a false
   positive in a real adapter.
3. **A decoy for each negative target is in the lab's answer key**, so the
   false-positive corpus catches a regression rather than a reviewer.
4. **An adversarial auditor who did not write the fix** has run it against its
   own not-vulnerable servers and signed off.
5. **The declared `Category` and `MaxRisk` cover the blast radius**, including
   who ELSE on the target is affected, and anything that can affect another user
   implements `tool.ApprovalGater`.
6. **Every finding cites evidence that proves the specific claim** — not that the
   tool issued some requests. See `internal/evidence/proof.go`.

### The negative-target set

Any detector reasoning from a response differential must return ZERO findings
against all of these. Each one is a real, ordinary production shape:

| | shape |
|---|---|
| N1 | **Soft-200 refusal.** The probe is rejected, and the rejection arrives as `200` with an error body. |
| N2 | **Name-keyed filter.** A deny-list that blocks on the operator/parameter/header NAME, not on its shape, and lets a benign-looking equivalent through. |
| N3 | **Quoting refusal.** A parser that rejects the construct and echoes the construct it rejected in its error message. |
| N4 | **Silent gate.** A rejection with no distinguishing vocabulary at all — no error text, no signature words, just a different status or an empty body. |
| N5 | **Two benign gates in sequence.** Format/marker check, then auth or a store lookup: three distinct answers, no vulnerability. |
| N6 | **Shared canned object.** One response served for every route the edge has no entry for: WAF block page, soft 404, SPA fallback, maintenance page. |
| N7 | **Mitigation that drops.** A middlebox that silently blackholes the malformed/ambiguous request instead of answering it. |
| N8 | **Merely slow.** A target whose baseline latency is high and variable, where a timing probe must not read slowness as a signal. |

The labs in `proving-ground/` plant N1 through N8 across the five modern surface
labs' decoys. An adapter that trips one of them is not armed, and the scorecard's
precision axis is where that shows up.

---

## Where the five adapters are

They are not on `main`, and not armed. The code is real, the capability is real,
and every one of them is one two-sided-confirmation rewrite away from being
useful:

| surface | branch | fix branch | what blocks it |
|---|---|---|---|
| request smuggling | `armada/smuggling` | `armada/smuggling-fix` | N7; and the second hop is unobservable from one side, so the current rule may be unfixable as stated |
| XML / XXE | `armada/xxe` | `armada/xxe-fp-fix` | N3, N6 |
| deserialization | `armada/deser` | `armada/deser-fix` | N4, N5 |
| NoSQL injection | `armada/nosql` | `armada/nosql-fix` | N1, N2 — the per-field tool needs the filter tool's two-sided test |
| cache deception | `armada/cache` | `armada/cache-fix` | N6 |

Their labs, engagements, answer keys and decoys ARE on `main` and are scored by
`bench.py`, which is the part that outlives them: the next attempt is measured
against a ruler that already knows how these detectors lie.
