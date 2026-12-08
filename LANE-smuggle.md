# LANE: HTTP request smuggling / desync (`armada/smuggling`)

Integration contract for the integrator. Everything in here was measured on this
box; the transcripts below are real output, not illustrations.

## POST-AUDIT FIX WAVE — read this before the rest of the file

An adversarial auditor ran this adapter against a negative target of their own
and got **two validated high-severity false positives**. Everything below the
"What landed" heading was written before that, and four claims in it are now
wrong. What changed:

1. **The false positive, and the fix.** A single hop that silently BLACKHOLES
   any request carrying a `Transfer-Encoding` header — an inline WAF rule, an IDS
   DROP, an L7 firewall signature, which drop rather than reset because a reset
   tells the prober something — satisfied every condition of the old decision
   rule and was reported as both a CL.TE and a TE.CL desync, on an application
   with **no second hop at all**. The old rule's only control removed the header
   *along with* the framing ambiguity, so it could not tell "the two hops
   disagree" from "something on the path drops this header". There is now a
   **second control (control B, `aligned()`)**: the variant's `Transfer-Encoding`
   header line kept byte for byte, obfuscated spelling included, with a body both
   framings read identically (`0\r\n\r\n`, `Content-Length: 5`) so no hop can be
   left waiting and no pair can desync on it. If control B hangs, the hang
   follows the header and the claim is **refused**. This is the fix the auditor
   named; theirs used `Transfer-Encoding: identity`, and keeping the probe's own
   spelling is strictly stronger, because a WAF rule keyed on the obfuscation
   would not drop a normalised control.
2. **Category raised from `scan` to `exploit`.** The probe writes bytes into a
   connection real front-ends pool across clients, so its side effect lands on
   other users of the target. An engagement contracted for non-intrusive scanning
   (`allowed_categories: [recon, scan]`) silently admitted it. It is NOT
   `dos` — nothing floods or exhausts. **The catalog entries must say
   `"category": "exploit"`** (see below). Risk stays high; the ApprovalGater
   stays.
   *Operating consequence, measured:* with category exploit at risk high,
   `guard.requiresAuthorization` applies, so a **client** engagement (not
   `mode: self-attested`) is denied `authorization_required` unless its
   authorization record carries a verified grant covering the target at that
   tier. `approve: true` does not substitute for a grant. The lab engagement is
   self-attested and is unaffected.
3. **No `http.Client` traffic at all.** The old "one archived GET per run"
   compensation was backwards: `internal/engine` binds a finding's proof to the
   action's CAPTURED exchanges when there are any, so that unrelated 200 GET
   became the archived proof behind a high-severity smuggling claim, and the
   transcript branch was never reached. `reach()` is deleted and the adapter
   holds no http.Client; reachability was always measured by the per-path
   baseline anyway. Gap #2 below said the opposite and was wrong.
4. **End-to-end through the guard IS now measured** (gap #3 below was honest at
   the time, and is now closed): `e2e_test.go` registers the adapter in its own
   registry — `cmd/tyto/wiring.go` untouched — builds the real guard over the
   lab's RoE, the real durable approval queue and the real MCP dispatch, and
   measures gate → `approve: true` → execution → a CL.TE finding, with
   `approval_requested` / `approval_granted` / `action` all in the audit. Two
   negative halves come with it: a `[recon, scan]` engagement is denied on
   category, and a `medium` ceiling is denied on risk.
5. **`lab-smuggle.engagement.yaml` did not parse at all** —
   `tyto engagement validate` failed with *line 18: could not find expected ':'*,
   an unquoted plain scalar containing `": "`. So no scored run could ever have
   loaded this lab. The objectives are quoted now and it validates. The auditor
   missed this one; it was found while re-pointing the file at the raised
   category.
6. **A fourth decoy is planted**, `/dropte/*` in `lab-smuggle.py`, with its
   entry in the answer key: the TE-dropping middlebox above. The lab now plants
   3 classes and 4 decoys.
7. **Finding prose.** The Description used to report the hang as a definite
   duration taken from a timed-out trial ("hung for 6.005s" where the honest
   statement is "no response within 6.005s"). It now prints the exchange's own
   description, and names control B as the reason a dropping middlebox is ruled
   out.

Measured after the fix (`hang_ms=1500 probe_timeout_ms=6000 trials=2`,
`python3 -I proving-ground/lab-smuggle.py`):

```
/clte/order   1 finding  CL.TE   validated=true
/tecl/order   1 finding  TE.CL   validated=true
/tete/order   1 finding  TE.TE   validated=true
/slow/order   0 findings
/stall/order  0 findings  REFUSED at control A
/strict/order 0 findings
/dropte/order 0 findings  REFUSED at control B: "the hang follows the HEADER"
```

3/3 classes, **0/4** decoys claimed — the three classes are unchanged from before
the fix, so the detector was not blinded. `go test ./internal/tool/builtin/reqsmuggle/
-count=1` is green with 20 test functions (was 14), including the auditor's
negative target as `TestMiddleboxThatDropsTransferEncodingIsNotReportedAsADesync`.

## What landed

1. **`internal/tool/builtin/reqsmuggle/`** — a detector for front-end/back-end
   framing disagreement: **CL.TE**, **TE.CL**, and **TE.TE** (obfuscated
   `Transfer-Encoding` spellings: space or tab before the colon, a prefixed
   value, a duplicated header with the non-chunked one first). It proves the
   disagreement with a bounded **differential timing** signal and nothing else.
2. **`proving-ground/lab-smuggle.py`** — a real two-hop pair on loopback
   (front-end `127.0.0.1:8091`, back-end on a kernel-assigned loopback port),
   with per-route framing policies and three decoys.
3. **`proving-ground/answer-key-smuggle.json`** — 3 classes, 3 decoys.
4. **`proving-ground/lab-smuggle.engagement.yaml`** — `max_risk: high`,
   `allowed_categories: [recon, scan]`, loopback-only scope.

### What it does NOT do (read this before scoring it)

- **No weaponisation, by design.** It never smuggles a second request line,
  never prefixes another user's request, never attempts cache poisoning. There
  is no code path in this lane that can poison a cross-user queue, and the lab
  deliberately cannot be used to practise one (its front-end opens a fresh
  back-end connection per request instead of pooling).
- **No H2.CL / H2.TE.** Honest gap. Those shapes need hand-built HTTP/2 frames
  with a `content-length` or `transfer-encoding` header that the h2 layer is
  supposed to reject; Go's `net/http2` normalises or refuses exactly that, and
  writing an h2 framer by hand was out of scope for one lane. Nothing is
  planted for it in the lab and nothing in the answer key claims it, so the
  gap cannot be scored as a miss. `res.Output` says so on every run.
- **No automatic endpoint discovery.** It probes the target URL's own path, plus
  any `paths=` the caller passes. A desync lives in the hop pair, so one
  reaching path proves it; guessing a path list would only spend requests.
- **Not a HAR-archived exchange.** See "Evidence" below — the probes are raw
  sockets, so their proof is a hashed transcript, not a HAR entry.

## Risk, category, and the approval gate

```
Name     reqsmuggle
Category action.CategoryExploit  (RAISED post-audit: the probe writes into a pooled connection)
MaxRisk  action.RiskHigh
Gate     implements tool.ApprovalGater
```

`NeedsApproval` returns **true for every run except `mode=baseline`**. The reason,
stated in the code comment at the gate: an ambiguously framed request is by
construction a request one hop considers finished and the other does not, so the
unconsumed bytes sit in the front-end→back-end connection — and real front-ends
pool those **across clients**. The party at risk is not the operator and not the
client's server, it is **another user of the target**, whose next request can be
glued onto our leftover prefix and come back mangled or hung. `mode=baseline`
sends only well-formed requests with a truthful `Content-Length`, cannot desync
anything, and therefore runs unattended (and reaches no conclusion).

I touched nothing in `internal/guard`, `internal/audit`, `internal/approval` or
`internal/engagement`.

## Exact lines you need

### `cmd/tyto/wiring.go`

import block:

```go
	"github.com/dukotah/tyto/internal/tool/builtin/reqsmuggle"
```

registration (alphabetically it sits between `redircheck` and `registryscan`):

```go
	// HTTP request smuggling / response-queue desync (CL.TE, TE.CL, TE.TE).
	// Exploit category (raised post-audit), RiskHigh, and ApprovalGater-gated: an
	// ambiguous probe can leave bytes in a pooled front-end connection and affect
	// OTHER users of the target, so a human approves every probe that is not
	// mode=baseline.
	r.MustRegister(reqsmuggle.New())
```

### `internal/methodology/catalog.json`

Two entries, the http/https pair (same shape as `hostheader`), so the tool is
dispatched on any HTTP service and `cmd/tyto/arsenal_reachable_test.go` stays
green:

```json
{
  "id": "http-request-smuggling",
  "name": "HTTP request smuggling / desync detection",
  "phase": "vuln-analysis",
  "category": "exploit",
  "tool": "reqsmuggle",
  "applies_to": {
    "service": "http"
  },
  "why": "test whether a front-end and back-end disagree about request body framing (CL.TE, TE.CL, obfuscated TE.TE), which is the precondition for smuggling another user's request"
},
{
  "id": "https-request-smuggling",
  "name": "HTTP request smuggling / desync detection",
  "phase": "vuln-analysis",
  "category": "exploit",
  "tool": "reqsmuggle",
  "applies_to": {
    "service": "https"
  },
  "why": "test whether a front-end and back-end disagree about request body framing (CL.TE, TE.CL, obfuscated TE.TE), which is the precondition for smuggling another user's request"
}
```

### `internal/mcpsrv/findtools.go`

```go
	"reqsmuggle":   {"smuggling", "smuggle", "desync", "desynchronization", "cl.te", "te.cl", "te.te", "chunked", "transfer-encoding", "content-length", "framing", "queue", "pipeline", "pipelining", "front-end", "frontend", "proxy", "cdn", "load-balancer", "keep-alive", "request-queue", "poisoning", "h2", "downgrade"},
```

### `internal/mcpsrv/testdata/arsenal.txt`

One row for `reqsmuggle` — category `exploit`, risk `high`.

### `proving-ground/bench.py` + `score.py` (your call, not mine)

`bench.py` needs the key and engagement paths and `score.py` a matching flag, or
the public scorer under-reports by omission. Suggested names, matching the
existing `SURF_KEY` pattern:

```python
SMUG_KEY = ROOT / "answer-key-smuggle.json"
SMUG_ENGAGEMENT = ROOT / "lab-smuggle.engagement.yaml"
```

and `score.py` a `--smuggle` flag in `LAB_ENGAGEMENTS`. I did not edit either
file (shared-file rule), and `proving-ground/test_score.py::LabParity` derives
its expectations from `bench.py`'s own `Path` vars, so **adding the key file
alone breaks nothing today** — it is simply unscored until you wire it.

No new Go dependency. Standard library only (`net`, `crypto/tls`, `net/http`,
`net/url`); `go.mod`/`go.sum` untouched.

## How to run the lab

```bash
python3 proving-ground/lab-smuggle.py          # front-end on 127.0.0.1:8091
python3 proving-ground/lab-smuggle.py 9091      # optional alternate port
```

Routes: `/clte/*` (CL front, TE back), `/tecl/*` (TE front, CL back),
`/tete/*` (strict-TE front, lenient-TE back), and the decoys `/slow/*`
(uniformly 1.2s), `/stall/*` (stalls any body containing a CRLF, like an inline
WAF), `/strict/*` (400s any request carrying both framing headers — the correct
behaviour), and `/dropte/*` (silently blackholes anything carrying a
`Transfer-Encoding` header, both hops framing on Content-Length — the
false-positive shape the audit caught). `/` prints the route list.

A correct scored run claims exactly these three class ids and **no decoy**:

```
smuggle-clte-desync      <- a CL.TE finding naming .../clte
smuggle-tecl-desync      <- a TE.CL finding naming .../tecl
smuggle-tete-obfuscated  <- a TE.TE finding naming .../tete
```

Each one needs an **approved** action. A driver that never approves scores 0/3
here by construction; the answer key states that rather than hiding it behind a
weakened gate. The classes are `tier=frontier` for the same reason — the adapter
demonstrably finds all three (below), but no end-to-end engine run has earned
them yet.

## MY OWN MEASURED RESULTS

Build, vet, format, package tests (`export PATH=$PATH:/usr/local/go/bin`):

```
$ go build ./...                                            # clean
$ go vet ./internal/tool/builtin/reqsmuggle/                # clean
$ gofmt -l internal/tool/builtin/reqsmuggle/                # prints nothing
$ go test ./internal/tool/builtin/reqsmuggle/ -count=1
ok  github.com/dukotah/tyto/internal/tool/builtin/reqsmuggle  27.233s
```

14 test functions (plus 7 sub-cases of the decision-rule table), all passing.
The integration tests stand up a **real two-hop pair in Go** — a front-end
goroutine that frames the body under its own policy, forwards exactly the bytes
it believed in to a back-end goroutine on another loopback socket, and relays
the reply. The hangs are produced the way a desync produces them; nothing in the
harness knows what the adapter is looking for. `httptest.Server` cannot be used
for any of it, because `net/http` owns the framing that is under test.

Against the real lab (`hang_ms=1500 probe_timeout_ms=6000 trials=2`):

```
=== /clte/order  findings=1
FINDING SMUGGLE-lab-1 | HTTP request smuggling: CL.TE desync at http://127.0.0.1:8091/clte/order | validated=true
    trial 1: NO RESPONSE within 6.005268548s
    trial 2: NO RESPONSE within 6.003493044s
    control (same 11 body bytes, Transfer-Encoding removed, Content-Length corrected to 11): HTTP/1.1 200 OK in 1.087216ms
    baseline after the probe: HTTP/1.1 200 OK in 720.224µs
    verdict: CONFIRMED ... the hang follows the framing ambiguity, not the endpoint
  (the TE.CL probe on the same route answered in 690µs -> correctly NOT claimed)

=== /tecl/order  findings=1   TE.CL desync      (CL.TE probe answered in 983µs -> not claimed)
=== /tete/order  findings=1   TE.TE desync      (both canonical probes answered in <1ms;
                                                 the space-before-colon spelling hung 2/2)

=== /slow/order   findings=0  baseline 1.2015s -> threshold 3.6044s; every probe answered in 1.201s
=== /stall/order  findings=0  REFUSED: "the same body with the ambiguity removed also took
                              NO RESPONSE within 6.003885003s (limit 500.803133ms)"
=== /strict/order findings=0  every probe got HTTP/1.1 400 Bad Request in <1ms
```

So on the lab: **3/3 classes, 0/3 decoys claimed, precision 3/3.**

### The probe-body correction, and the negative control for it

The CL.TE timing probe published everywhere ends its body with a bare `X` — an
*invalid* next chunk size. That probe hangs a CL.TE pair **and also hangs any
lone server that honours `Transfer-Encoding`**, because it sits waiting for the
rest of a chunk header. Reporting a desync against a one-hop application is the
worst thing this adapter could do, so both probe bodies here are **complete
messages under their own encoding**, cut short only by the `Content-Length` we
declare. I verified the difference rather than asserting it — with the textbook
body pasted back in:

```
--- FAIL: TestSingleHopTEServerIsNotReported     want classes [], got [CL.TE]
--- FAIL: TestTECLPairIsFoundAndNotMislabelledAsCLTE  want [TE.CL], got [CL.TE TE.CL]
--- FAIL: TestProbeBodiesAreCompleteUnderTheirOwnEncoding
      CL.TE body is not a complete chunked message, so a lone TE server would hang on it: EOF
```

i.e. the textbook probe produces one outright false positive and one
misattributed class on this test set. `TestProbeBodiesAreCompleteUnderTheirOwnEncoding`
is there so a future "simplification" back to the famous payload fails fast.

A second precision rule falls out of the same thinking: **TE.TE is claimed only
where the canonical spelling AGREED and an obfuscated spelling did not.** If the
plain `Transfer-Encoding: chunked` already desyncs a body shape, an obfuscated
spelling of it hanging too is the same observation counted twice, so those
variants are skipped with a logged reason. That is why `/clte` yields exactly one
finding and not five.

## The decision rule (why a false report is unlikely)

A finding needs **all** of:

1. a well-formed baseline on the **same path** answering promptly;
2. the hang exceeding `max(baseline × 3, baseline + hang_ms)` — ratio for slow
   targets, absolute floor for fast ones;
3. the hang reproducing on `trials` (default 2) **independent connections**;
4. the **disambiguated control** — identical body bytes, `Transfer-Encoding`
   removed, `Content-Length` corrected — answering within
   `baseline × 1.5 + 500ms`. This is what refutes a merely slow or
   body-sensitive endpoint, and the `/stall` decoy exists to make it
   load-bearing;
5. the **aligned control** (control B, added post-audit) — the SAME
   `Transfer-Encoding` header line in the same spelling, with a body both
   framings read identically — answering within the same ceiling. This is what
   refutes a middlebox that drops requests carrying the header, which control A
   cannot do because it deletes the header along with the ambiguity. The
   `/dropte` decoy exists to make it load-bearing;
6. a **post-probe baseline** still prompt, so a server degrading mid-run is not
   read as a desync.

If the baseline is so slow that the required hang would exceed the probe
deadline, the endpoint is **refused outright** with the arithmetic printed.
Every refusal, with its measurement, is in `res.Output`. `decide()` is a pure
function of the measurements and is table-tested per refusal branch.

Params: `paths`, `trials` (1-5), `baseline_requests` (1-5), `hang_ms`
(50-25000), `probe_timeout_ms` (100-25000), `mode=baseline`. Out-of-range values
are an error in `res.Err`, never silently clamped.

## Evidence: what is and is not archived

- The probes go out over a hand-written `net.Conn`. `net/http`'s client cannot
  send them — it rejects a `Content-Length` that disagrees with the body, and
  refuses malformed header spellings, which is the test. **Those exchanges are
  therefore NOT in the HTTP evidence archive.** This is the gap the proof gate
  should know about.
- **CORRECTED POST-AUDIT.** The compensation this section used to claim first —
  one ordinary `http.Client` GET per run, archived — was not a compensation but
  a defect, and it is gone along with the adapter's http.Client.
  `internal/engine` binds a finding's proof to the action's CAPTURED exchanges
  when there are any and falls back to `evidence.BindTranscriptProof` only when
  there are none, so that GET *replaced* the real proof: the archived artefact
  behind a high-severity smuggling claim was an unrelated 200 of the home page.
  The adapter now issues **no http.Client traffic at all**, so the bound proof is
  the **full probe transcript, raw request bytes included** (`res.Output`), as a
  hashed artefact the client can recompute. `proof_test.go` asserts the capture
  count is zero under a real `evidence.Install` + `TagContext`, which is the
  engine's own branch condition.
- Findings carry `Repro` as a copy-pasteable `printf ... | nc host port` with
  CRLFs escaped, so the exact bytes survive JSON and a report renderer.

## No fake capability

- No string, path, parameter name or payload in the adapter exists because of
  the lab. The adapter knows nothing about `/clte`, `/tecl`, `/tete` or port
  8091: paths come from the action target, and the class is decided purely from
  response timing against controls. The Go tests use their own independently
  written harness on ephemeral ports, and both labs/harness and adapter were
  checked against each other only through the generic probe set.
- Nothing emits a finding for "there was nothing here to test". An unreachable
  target, a conformant server, a slow endpoint and a baseline-only run all
  return `Success=true` with the explanation in `res.Output` and zero findings.
- Clean room: no ARTEX or AGPL source consulted. The probe shapes come from
  public desync literature and from RFC 9112 §6.1/§6.3 framing rules; the
  single-hop-safety correction and the canonical-vs-obfuscated TE.TE rule were
  reasoned out here and are, as far as I know, stricter than the published
  recipe.

## Honest gaps, in one list

1. **H2.CL / H2.TE not implemented and not planted.** Needs a hand-rolled h2
   framer; Go's h2 stack normalises away the thing being tested.
2. **Raw-socket exchanges are not in the HAR archive** (transcript proof only).
3. **CLOSED post-audit for the MCP path, still open for `tyto run`.** The
   guard → durable approval queue → `approve: true` → execute path is now
   measured end to end in `e2e_test.go` over the real guard, the real queue and
   the real MCP dispatch, with the audit chain asserted. What is still NOT
   measured is a full `tyto run` with the planner driving, and nothing can
   measure it until the adapter is registered in `cmd/tyto/wiring.go` and the
   catalog — the integrator's files. So "3/3 on the lab" remains an adapter
   measurement, not a scored-run measurement.
4. **Response-queue poisoning is not detected**, only framing disagreement. A
   pair that desyncs without a timing differential (e.g. one where both hops
   answer promptly but the queue drifts) is invisible to this lane. Detecting
   that honestly needs the cross-user observation this lane refuses to build.
5. **TLS targets use `InsecureSkipVerify`** (pentest targets routinely have
   broken certs). Noted at the call site; nothing secret is sent.
6. The lab's front-end does not pool back-end connections, so **the lab cannot
   show impact**, only the disagreement. Stated in the lab docstring and the
   answer key.
7. **A middlebox that drops TE *and* a genuine desync on the same path is
   reported as neither.** Control B cannot separate them: if the path drops
   anything carrying the header, every probe and the control all hang, and the
   rule refuses. That is the correct direction to fail — a miss is silence, a
   false positive is a lie with a severity rating — but it is a real blind spot,
   and it is wider than the old rule's. An operator who suspects a desync behind
   a TE-dropping WAF has to reach the back-end another way; `res.Output` names
   the refusal and its measurement so they know to.
8. **Timing is still the only signal.** A desync that produces no differential
   (both hops answer, the queue drifts) is invisible, as is one on a path whose
   baseline is slow enough that the required hang exceeds the probe deadline —
   that endpoint is refused outright with the arithmetic printed.

## Files

```
internal/tool/builtin/reqsmuggle/reqsmuggle.go
internal/tool/builtin/reqsmuggle/reqsmuggle_test.go
internal/tool/builtin/reqsmuggle/middlebox_test.go     (the auditor's negative target)
internal/tool/builtin/reqsmuggle/proof_test.go         (zero captured exchanges)
internal/tool/builtin/reqsmuggle/e2e_test.go           (guard -> approval -> execute)
proving-ground/lab-smuggle.py
proving-ground/answer-key-smuggle.json
proving-ground/lab-smuggle.engagement.yaml
LANE-smuggle.md
```
