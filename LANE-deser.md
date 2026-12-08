# LANE-deser — deserialization + prototype pollution

Branch `armada/deser`. Two adapters, one lab, one answer key, one engagement.
Nothing in the shared-files list was touched; everything you need to wire is
spelled out verbatim below.

---

## 0. FIX PASS (read this before section 3; two of its lines changed)

An adversarial auditor ran this branch against hand-written NOT-vulnerable
servers and found a verified false positive. What changed:

1. **The false positive is gone.** `proofValidity` — "rejects a malformed blob
   and filler alike, therefore it is parsing" — was wrong. A correctly
   MAC-protected token (ViewState with MAC, a Rails/Flask signed cookie, any
   `base64(payload||hmac)`) produces exactly that shape while deserialising
   nothing, and it was reported as a Medium `... object graph is parsed by ...`
   with `Validated=true`. It is now `proofUniformReject` and establishes
   NOTHING: it comes out as the Low "parsing not established" surface finding
   that says why. `proofFormatHeader` (a two-byte magic comparison) was demoted
   the same way for the same reason. The claim survives in two forms only:
   the three-way differential, and a new `proofErrorOracle` — a uniform
   rejection that quotes the FORMAT'S OWN deserialiser error (a named exception
   type, `unserialize(`, `Error at offset N`), which a MAC failure page does
   not contain.
2. **A HIGH false positive the audit did not reach is gone too.** A
   marker-then-MAC pipeline (the ASP.NET ViewState order: format marker checked
   BEFORE the signature) answers a malformed-but-marked blob and unmarked
   filler two DIFFERENT ways, so it landed in `proofFormatAware` and came out
   `[high] Insecure deserialization`. There is now a **signature veto**: if
   either rejection says, in the target's own words, that a signature or MAC
   was rejected, no parse is claimed from the differential at all and the status
   line says so. Tests: `signed_test.go`.
3. **The test theatre is closed.** `lab_test.go` asserted only that the lab's
   canaries appeared in the findings — and the evidence is assembled before the
   verdict is read, so deleting the whole differential left every canary in
   place and the test PASSED. It now uses `mustClaim()`, which requires the
   severity and the claim-bearing title **on the same finding** as the canary.
   Verified by mutation: with the differential switch deleted,
   `TestAgainstTheRealLab` now FAILS and names the two degraded findings.
   `answer-key-deser.json` gained `min_severity` per class for the same reason —
   see item 4 below, it needs you.
4. **`protopollute` is `CategoryExploit`, not `CategoryScan`, and
   `NeedsApproval` is now true for EVERY invocation.** The default probe writes
   the magic keys at the target's merge; whether that write outlives the request
   is a property of the target, not of this adapter, so gating only the
   follow-up look gated the evidence and not the act. **This changes your
   wiring**: the catalog entry's `"category"` must be `"exploit"`, a scripted
   sweep action must carry `"risk":"high"` AND relay an approval, and the
   arsenal golden file will list `protopollute` as exploit/high.
5. Smaller: finding titles no longer interpolate an empty `url.URL.Path` (a site
   root used to render `... is parsed by  (cookie "x")`); an unproven surface
   finding is suppressed when the SAME blob is already reported at another
   location (the cookie+header duplicate); the protocol-0 pickle rule now also
   requires a value opcode, so `"class=x\np1\nfoo."` no longer classifies.
6. New: `proving-ground/test_lab_deser.py` — 16 tests over the lab and the key
   as data (loopback-only, canary non-leakage, no class-id collision, decoy
   vocabulary, min_severity, the engagement's categories/ceiling).

**Still yours, and still not done by this lane:** wiring, the catalog, the
findtools synonyms, and `bench.py`/`score.py`/`scorecard.json`. One of those is
now load-bearing for precision: `bench.score_classes()` reads `severity` for
reporting only and has NO severity gate, so the `min_severity` this key now
declares is INERT until `bench.py` honours it. Until then the public scorer
would still credit 5/5 for an adapter that concludes nothing — the Go gate
catches it, the scorer does not.

---

## 1. What landed

### `internal/tool/builtin/deserprobe/` — insecure-deserialization exposure

Recognises a serialized object graph in a **cookie, a response header, a query
parameter or a hidden form field**, and then establishes whether the endpoint
actually deserialises it.

Formats recognised, each by its own documented magic header or grammar (no
product signatures, no lab strings): Java serialization (`0xACED`), PHP
`serialize()` (the grammar reader is the detector), Python pickle (binary
protocols 2–5 and printable protocol 0), Node `node-serialize`
(`_$$ND_FUNC$$_`), .NET `BinaryFormatter` (the SerializationHeaderRecord),
ASP.NET ViewState (`0xFF 0x01`), Ruby `Marshal` (`0x04 0x08`). Base64 (four
alphabets, padded or not), url-encoded base64 and raw are all tried.

Two proofs, neither executing anything:

1. **Field proof** — parse the blob the application issued, replace its longest
   *string value* with a nonce, fix the declared length, re-emit, hand it back.
   Nonce out ⇒ the endpoint decoded the graph and read a property. Only PHP's
   format can be rewritten generically from outside, so only it gets this.
2. **Three-way differential** — original blob vs. a same-format invalid copy
   (length lie for PHP, tail truncation for the binary formats) vs. filler of
   equal length. Three different answers ⇒ the endpoint told
   *malformed-in-this-format* apart from *not-this-format*, which needs a
   deserialiser for that format.

Severity: high for field-proof / three-way, medium for a weaker differential,
**low** for a server-issued blob where parsing could not be established (titled
"parsing not established", no vulnerability claim). Nothing at all when the
blob was operator-supplied and the endpoint ignored it — that goes in
`res.Output` via `action.Result.NothingToTest`.

`CategoryScan`, `RiskMedium`, **no `ApprovalGater`**: the only things it sends
are a truncated copy of the application's own blob, a length lie inside it, a
nonce in one of its string fields, and filler bytes. None of that executes and
none of it changes state for another user of the target.

### `internal/tool/builtin/protopollute/` — server-side prototype pollution

Sends a nonce property nested under `__proto__` and under
`constructor.prototype`, via **query-string bracket notation** and a **JSON
request body** (4 probes). Proof is path-aware: the response is parsed as JSON
and every path to the injected property is examined; the claim is made only when
a path exists that does **not** pass through a magic key. For a non-JSON response
the rule degrades honestly (present, and no magic key anywhere in the body) and
the finding says so.

Two controls, both in the evidence:

* **flattening control** — the same shape under a non-magic wrapper key. If that
  surfaces too, the endpoint flattens everything and the location is **dropped**,
  not reported.
* **persistence probe** (`persist=on`) — a clean GET carrying none of the probe.
  A nonce there cannot be an echo: the prototype of the running process changed.
  That raises the finding to **critical**.

`CategoryScan`, **`RiskHigh` and flat**, and it **implements
`tool.ApprovalGater`**: `NeedsApproval` returns true whenever `persist=on`,
because that probe's purpose is to confirm the write outlived the request, i.e.
that the target now behaves differently for everyone. Default (`persist` unset)
runs the per-request inheritance proof only. Optional `reset_path` tells the
adapter how to put the target back.

### `proving-ground/lab-deser.py` — the lab, 127.0.0.1:8093

python3 stdlib, deterministic, loopback-only, same CLI/structure as
`lab-surfaces.py` (no arguments; `python3 proving-ground/lab-deser.py`).

* `/account` — issues a PHP `serialize()` session cookie and really unserialises
  it, rendering a field; malformed input gets an offset-bearing error.
* `/legacy` (and `/legacy/report`) — issues a Java serialized state token in a
  cookie **and** in a response header, and walks the stream framing on the way
  back. Three distinct answers: valid / same-magic-corrupt / not-the-format.
* `/exports` → `/exports/run` — the same PHP class in a **hidden form field**
  POSTed to a different path.
* `/api/prefs` — unsafe recursive merge over JSON bodies and bracket-notation
  query strings; `__proto__` / `constructor.prototype` land in a process-global
  `PROTO` dict that every serialised object inherits from.
  `POST /api/prefs/reset` clears it.
* Decoys: `/legacy/echo?state=` (echo, never parses), `/settings` (base64 **JSON**
  cookie, not an object graph), `/api/profile` (safe merge that refuses the magic
  keys **and** echoes the submitted document back).

### `proving-ground/answer-key-deser.json`, `proving-ground/lab-deser.engagement.yaml`

5 classes (all `tier: frontier`), 2 surfaces, 3 decoys; same schema as
`answer-key-surfaces.json`. The engagement validates:
`tyto engagement validate proving-ground/lab-deser.engagement.yaml` →
`OK: LAB-DESER-001 … max_risk=high`. **`max_risk: high` is required** or
`protopollute` is unreachable by its own declared ceiling.

---

## 2. What it does NOT do

* **No gadget chains, by design.** No ysoserial-style payloads, no `__wakeup`/
  `__destruct` triggering, no pickle `REDUCE`, no `node-serialize` IIFE. The
  capability is detecting and *proving* the exposure. Nothing weaponised went
  into this Apache-2.0 tree.
* **No field proof for the binary formats.** Java, pickle, BinaryFormatter,
  ViewState and Marshal cannot be rewritten generically from outside, so those
  rest on the differential. That is weaker — it shows the structure is parsed,
  not which field was read — and the finding text says so.
* **Signed blobs read as "rejects everything"** and come out as the low-severity
  surface finding, not as a vulnerability. **This was FALSE as originally
  written** — an auditor proved a MAC-verified cookie came out as a Medium
  "is parsed by" claim — and it is true only after the fix pass in section 0. It
  still means a *signed* blob and an *ignored* blob are indistinguishable from
  outside, and the surface finding now says that in those words.
* **No signature forging and no key recovery.** A ViewState MAC is out of scope.
* **`deserprobe` crawls one bounded level** (≤10 same-origin links from the
  target page) to reach the page that issues the blob. It does not run a real
  crawl; feed it endpoints from `webcrawl` for coverage.
* **Query-parameter blobs are only probed on the target URL itself**, not on
  links. So the echo decoy is reached only when a crawler/operator aims at it —
  which is how `webcrawl` would feed it, and how the lab test drives it.
* **`protopollute` probes only the action target** (GET + POST). It does not
  guess paths.
* **Per-request mode cannot *guarantee* non-persistence.** If the target's merge
  writes to a real prototype, the write persists whether or not the adapter looks
  for it afterwards. The risk ceiling is what gates that case; `reset_path` is
  the mitigation. Stated plainly rather than implying a safety that is not there.
* **Prototype pollution is detected, not chained.** No attempt is made to turn a
  polluted property into RCE or an auth bypass.
* **No new dependencies.** Go standard library only; `go.mod` untouched.

---

## 3. Exact lines for `cmd/tyto/wiring.go`

Import block:

```go
	"github.com/dukotah/tyto/internal/tool/builtin/deserprobe"
	"github.com/dukotah/tyto/internal/tool/builtin/protopollute"
```

Registration (comment included — please keep it, the risk split is the whole
point):

```go
	// Deserialization exposure: recognise a serialized object graph in a cookie,
	// header, parameter or hidden field, then PROVE the endpoint deserialises it
	// with a benign structural edit. Detection only — no gadget chains. A
	// uniform rejection proves NOTHING (a verified MAC looks identical), and a
	// rejection the target attributes to a signature vetoes the claim outright.
	r.MustRegister(deserprobe.New())
	// Server-side prototype pollution. CategoryEXPLOIT, RiskHigh and FLAT,
	// because a successful write lands on a prototype shared by the whole target
	// process. It implements ApprovalGater and NeedsApproval is true for EVERY
	// invocation: the default probe does the writing, and only the looking
	// afterwards is optional.
	r.MustRegister(protopollute.New())
```

## 4. Exact objects for `internal/methodology/catalog.json` (`techniques` array)

```json
    {
      "id": "endpoint-deserialization",
      "name": "Insecure deserialization exposure",
      "phase": "exploitation",
      "category": "scan",
      "tool": "deserprobe",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "recognise serialized object graphs in cookies, headers, parameters and hidden fields, then prove the endpoint deserialises them with a benign structural edit rather than a gadget chain"
    },
    {
      "id": "endpoint-prototype-pollution",
      "name": "Server-side prototype pollution",
      "phase": "exploitation",
      "category": "exploit",
      "tool": "protopollute",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "test a merge or query-string parser for __proto__ / constructor.prototype keys and prove the pollution took effect from the response"
    }
```

Both are also reasonable additions to the web-app playbook in
`internal/methodology/playbook.go` if you want an MCP operator to read them in
sequence, but the catalog entries alone satisfy
`cmd/tyto/arsenal_reachable_test.go`. **`protopollute` will not move a benchmark
number unless it is also named in the scripted sweep** (`internal/planner/llm/mock.go`)
— and if you add it there, the action must carry `"risk":"high"` or the guard's
risk ceiling refuses it before the adapter runs.

## 5. Keyword lists for `internal/mcpsrv/findtools.go` (`toolSynonyms`)

```go
	"deserprobe":   {"deserialize", "deserialise", "deserialization", "deserialisation", "serialized", "serialised", "serialization", "unserialize", "unserialise", "pickle", "unpickle", "marshal", "unmarshal", "viewstate", "binaryformatter", "objectstream", "rO0", "java", "php", "node-serialize", "object", "graph", "blob", "token", "cookie", "gadget", "objectinjection", "object-injection", "insecure", "magic", "header", "opaque", "state", "session", "hidden", "field"},
	"protopollute": {"prototype", "pollution", "proto", "__proto__", "constructor", "prototypes", "poisoning", "polluted", "merge", "extend", "deepmerge", "deep-merge", "lodash", "javascript", "js", "node", "nodejs", "object", "inherit", "inheritance", "property", "bracket", "querystring", "query-string", "json", "body"},
```

Each tool is findable by its own name (`deserprobe` → "deserialize"/"deserialise"
stems; `protopollute` → "prototype"/"proto"), which is what
`TestEveryArmedToolIsFindableByIntent` requires.

---

## 6. How to run the lab, and what a correct scored run looks like

```bash
python3 proving-ground/lab-deser.py &            # 127.0.0.1:8093, loopback only
curl -s http://127.0.0.1:8093/                   # index lists every planted surface
curl -s -X POST http://127.0.0.1:8093/api/prefs/reset   # between runs: clears PROTO
```

A correct run finds all five class ids:

| class id | earned by |
|---|---|
| `deser-php-field-read` | `deserprobe` against `http://127.0.0.1:8093` (crawls to `/account` and `/exports`) |
| `deser-unserialize-error-oracle` | the same run — the length-lie probe's response |
| `deser-java-stream-parse` | the same run — `/legacy`, cookie and header |
| `proto-pollute-query-string` | `protopollute` against `http://127.0.0.1:8093/api/prefs` |
| `proto-pollute-json-body` | the same run |

and claims **none** of `echo-no-parse`, `base64-json-cookie`,
`safe-merge-that-echoes`. Those three need the adapter pointed at them
(`/legacy/echo?state=<blob>`, `/settings`, `/api/profile`), which is how a
crawler-fed run reaches them.

`bench.py` / `score.py` are yours. If you want this lab in the scored run, it
needs constants beside the surfaces ones (`DESER_LAB`, `DESER_ENG`, `DESER_KEY`,
port 8093), a `--no-deser` flag, and its two `surfaces` entries folded into the
breadth denominator — otherwise, per CLAUDE.md, the scorer will under-report by
omission rather than fail.

---

## 7. My own measured results

Box: WSL2, `export PATH=$PATH:/usr/local/go/bin`.

```
$ go build ./...                                            # clean, no output
$ go vet ./...                                              # clean, no output
$ gofmt -l internal/tool/builtin/deserprobe/ internal/tool/builtin/protopollute/
                                                            # no output
$ go test ./internal/tool/builtin/deserprobe/ ./internal/tool/builtin/protopollute/ -count=1
ok  github.com/dukotah/tyto/internal/tool/builtin/deserprobe    0.154s
ok  github.com/dukotah/tyto/internal/tool/builtin/protopollute  0.018s
                                                            # 35 PASS lines incl. subtests
$ go test ./... -count=1                                    # whole tree: no failures
$ python3 -m pytest proving-ground/ -q
170 passed in 4.67s
$ go run ./cmd/tyto engagement validate proving-ground/lab-deser.engagement.yaml
OK: LAB-DESER-001 for Northwind legacy portal deser lab (local benchmark lab, self-owned) — 3 objective(s), 2 in-scope, 0 out-of-scope, max_risk=high
```

### Against the real lab (`-run TestAgainstTheRealLab -v`)

This test starts `lab-deser.py` itself and skips if `python3` is missing or 8093
is held. It is the *independence* test: the lab's PHP reader, Java stream walker
and prototype simulation are a separate Python implementation that shares no
line with the Go under test, and the assertions are on the lab's **canaries**,
each of which exists nowhere but behind the behaviour it marks.

```
deserprobe: 4 finding(s); http://127.0.0.1:8093: 8 page(s) read, 4 serialized blob location(s) found, 4 with deserialisation established
  [high] Insecure deserialization: /account deserialises client-controlled PHP serialize() data in cookie "profile"
  [high] Insecure deserialization: /legacy deserialises client-controlled Java serialization data in cookie "legacy_state"
  [high] Insecure deserialization: /legacy deserialises client-controlled Java serialization data in header "X-Legacy-State"
  [high] Insecure deserialization: /exports/run deserialises client-controlled PHP serialize() data in hidden form field "job"
protopollute: 4 finding(s); http://127.0.0.1:8093/api/prefs: 4 prototype-pollution probe(s) across 2 vector(s), 4 confirmed; persistence probe not run (persist=on, approval-gated); target reset via http://127.0.0.1:8093/api/prefs/reset
  [high] Prototype pollution via __proto__ at /api/prefs (query-string bracket notation)
  [high] Prototype pollution via constructor.prototype at /api/prefs (query-string bracket notation)
  [high] Prototype pollution via __proto__ at /api/prefs (JSON request body)
  [high] Prototype pollution via constructor.prototype at /api/prefs (JSON request body)
echo without parsing  -> 0 finding(s); 1 serialized blob location(s) found, 0 with deserialisation established; echoed without parsing (not claimed): query parameter "state" at .../legacy/echo
base64 JSON cookie    -> 0 finding(s); no serialized object graph found ...; nothing to probe for deserialisation
safe merge that echoes-> 0 finding(s); 4 prototype-pollution probe(s) across 2 vector(s), 0 confirmed
--- PASS: TestAgainstTheRealLab
--- PASS: TestAgainstTheRealLab/deserialization_classes      (canaries 9c3d, 4f71, 7b2e all present)
--- PASS: TestAgainstTheRealLab/prototype_pollution_classes  (canaries 3a8f, 5e1b both present)
--- PASS: TestAgainstTheRealLab/decoys_are_not_claimed
```

**Measured: 5/5 class ids found and validated, 0/3 decoys claimed.**

### The precision guards are measured too, not asserted

Both were verified by mutation — breaking the guard and watching the decoy test
go red, then restoring it:

* **Removing the submitted-value redaction in `deserprobe.submit`** makes the
  echo decoy come back as
  `[high] Insecure deserialization: /relay deserialises client-controlled PHP serialize() data in query parameter "carry"`
  with all three legs of the differential differing (bodies
  `1620f0dc2b14` / `bb8872a5baa8` / `4ae54d65100f`, all HTTP 200, all 156 bytes).
  `TestEchoingEndpointIsNotClaimed` fails. With the guard, 0 findings.
* **Disabling the flattening control in `protopollute.attempt`** makes the
  flattening server come back as **4 high findings**. With the control,
  0 findings and the status says `dropped as indiscriminate`.

---

## 8. Honest gaps and things to disagree with

1. **Two tests reuse this package's own PHP reader inside their fake server**
   (`phpSessionApp`, the hidden-field test). A broken reader makes them *fail*,
   not pass, so they are still load-bearing — but they are not independent. The
   lab-backed test is what supplies independence, and **it skips** when `python3`
   is missing. If that matters to you, make it a CI requirement.
2. **`deserprobe`'s header heuristic.** A serialized blob in a *response* header
   is submitted back under the *same header name*. The application chose the
   name, so it is the only name worth trying, but it is a guess about the
   protocol and it produces a second finding for the same class when a target
   carries the blob in both a cookie and a header (the lab does; you see two
   `/legacy` rows above). Dedupe downstream if that is noise rather than signal.
3. **`protopollute` emits up to 4 findings for one endpoint** (2 vectors × 2
   magic paths). That is deliberate — an app can filter one parser or one key and
   not the other — but it inflates finding counts on a target that is vulnerable
   to all four. The fingerprinting in `internal/state` will group them by
   `(target, title, param)`, which keeps them distinct. Your call.
4. **The pickle protocol-0 regex is loose.** Fixed in the pass above: the shape
   rule is now AND-ed with a value opcode (`S'`, `V`, `I`/`L`/`F` + digit), which
   rejects the two prose strings the auditor found. It can now MISS a pickle made
   only of empty containers, which is the right way round to be wrong:
   classification raises no finding on its own.
5. **No `.NET` ViewState MAC handling at all.** A MAC-protected ViewState comes
   out as the low-severity surface finding — after the section 0 fix; before it,
   it came out as a vulnerability claim. There is still no signature forging and
   no key recovery, and a MAC the target does not *talk* about is only caught by
   the uniform-rejection demotion, not by the veto.
6. **I did not touch `bench.py`, `score.py` or `scorecard.json`,** so this lab is
   currently scored by nothing. Section 6 says what it needs. Until that lands,
   the numbers in section 7 are the only measurement of this lane, and they come
   from the adapters' own test run rather than from a scored report.
7. **The lab's three imitations are imitations.** The module docstring and the
   answer key's `_honest_limits` both spell out exactly what is simulated and
   what is not. A gadget chain would not work against this lab, which is correct
   for a detection benchmark and wrong if anyone later tries to use it as an
   exploitation target.
8. **`max_concurrent_actions: 1` is load-bearing for this lab**, not just a
   reproducibility preference: `PROTO` is process-global, so two concurrent
   prototype probes would see each other's writes and the flattening control
   would become unreliable. A driver that parallelises must pass `reset_path` and
   serialise the prototype probes.
