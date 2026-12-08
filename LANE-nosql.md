# LANE-nosql — NoSQL injection

Branch: `armada/nosql`. Lane port: `127.0.0.1:8094`.
Shared files were NOT touched. Everything the integrator has to wire is below,
verbatim.

## AUDIT FIXES (read this first — the wiring changed)

An adversarial auditor RAN the first build against hand-written NOT-vulnerable
servers and got five false-positive classes out of it, including three validated
Highs on an application implementing the recommended mitigation and a Critical
"server-side JavaScript execution" caused by a WAF returning 403. All five are
fixed, each by a decision rule rather than by a severity change, and each is now
pinned by a test that fails when the rule is broken (verified by mutation).

What changed that the integrator must know:

1. **There are now THREE tools, not two.** Filter-level `$where`/`$expr` probing
   moved out of `nosqlinject` into **`nosqlfilter`** — `CategoryExploit`,
   `RiskHigh`, unconditional `tool.ApprovalGater`. The probe drops the
   application's own conditions, which on a real MongoDB is an unindexed
   server-side-JavaScript predicate over a whole collection; the adapter's own
   Impact text calls that a denial-of-service primitive, and a DoS primitive does
   not belong inside a `CategoryScan`/`RiskMedium` tool that fires unattended. The
   alternative (an opt-in param on the scanner) was rejected because `MaxRisk` is
   a static declaration the guard snapshots and the per-param risk classifier
   lives in `cmd/tyto/wiring.go`, which this lane does not own.
2. **`nosqlinject` stays `CategoryScan`/`RiskMedium`** and is now genuinely that:
   per-field predicates only, every one of them ANDed with the app's own filter.
3. **Two new decision legs** in `nosqlinject`: a DIRECTION test (a probe whose
   status the baseline never returned is a REFUSAL — validation, a $-key
   blocklist, a WAF — and is abandoned, not reported) and a SEMANTIC control
   (`{"$eq":<fresh token>}` means exactly what the baseline scalar meant, so an
   endpoint that evaluates the object as a predicate must answer it like the
   baseline; one that reacts to the SHAPE answers it like the probe and is
   abandoned). Cost: one extra request per candidate finding.
4. **`nosqlfilter` requires a TRUE/FALSE confirmation.** A filter operator is
   claimed only when the predicate answers both ways: the true value differs from
   the baseline AND the false value reads like the no-match baseline. Each
   operator also carries its OWN control value, so the control and the probe
   differ only in the KEY — the first build compared `$expr: {"$eq":[1,1]}`
   against a shared control value of `"return true"`, which differ in content.
5. **The bypass claim needs an authorization boundary**: 401/403 → 2xx/3xx, or a
   newly minted session cookie. A 404 → 200 is the REST not-found idiom and is
   now reported as operator injection at High, not as a Critical auth bypass.
6. **`maxSites` 6 → 8 and `detectBudget` 400 → 600** (max 1500), because the lab
   now serves eight forms. `nosqlfilter` has its own budget (120, max 400).
7. **The lab gained the auditor's three negative servers as decoys** —
   `/api/login-typed` (the mitigation itself, with a distinguishable 400),
   `/policy/search` (a $-name policy layer in front of an app with no store) and
   `/catalogue/item` (a public, injectable, 404-idiom lookup, where only the
   BYPASS claim is penalised). The decoy corpus is 2 → 5, and
   `proving-ground/test_lab_nosql.py` (16 tests) pins all of it.

## What landed

Two adapters in one package, `internal/tool/builtin/nosqlinject`:

- **`nosqlinject`** (CategoryScan / RiskMedium) — DETECTION of MongoDB-style
  operator injection in three encodings: a nested object in a JSON body, a
  bracketed query-string key (`param[$ne]=x`, which qs / Rack / PHP / Express'
  extended parser all turn into an object for free), and the same brackets in a
  form-encoded body. It also probes **filter-level** operators (`$where`,
  `$expr`) in isolation. It finds its own endpoints and field names: from
  `params`, from the target's own query string, or by parsing every `<form>` out
  of the HTML the target serves.

- **`nosqlextract`** (CategoryExploit / RiskHigh / **`tool.ApprovalGater`,
  `NeedsApproval` returns true unconditionally**) — blind character-by-character
  recovery of a stored value through an injectable `$regex`, inside an explicit
  request budget (default 320, hard cap 2048, checked before every request).

### The decision rule (this is the part that matters)

Nothing is reported on "the response changed". Every claim is a three-way
differential where only the SHAPE of the payload differs:

| leg | what is sent |
|---|---|
| baseline | `field = "<random>"` — a value that cannot match |
| baseline' | `field = "<other random>"` — the determinism check |
| control | the same payload in a NON-operator shape (JSON: the operator object as a *string*; query/form: `field[<benign-key>]=<random>`) |
| probe | the operator as an object / `field[$ne]=<random>` |

A finding requires `baseline == baseline'` **and** `control == baseline` **and**
`probe != baseline`. Response bodies are compared with every value the adapter
sent scrubbed out, so an endpoint that merely echoes its input cannot create a
difference. Four named false-positive shapes and why each is excluded are in the
package comment; each has its own test.

`Validated=true` only where a differential was directly observed, or (extraction)
where the recovered value passed both confirmations.

### What it does NOT do

- **No timing oracle.** Blind extraction needs a boolean channel and verifies one
  before it starts (`$regex` matching everything vs `$regex` matching nothing must
  differ). If there is none it extracts nothing and says so. A timing signal is
  not distinguishable from load on a real target or from scheduler noise on
  loopback, so none is attempted.
- **No `$where` payload engineering.** It proves the key reaches the filter; it
  does not write JavaScript to exfiltrate through it.
- **No second-order injection**, no `$lookup` / aggregation-pipeline abuse, no
  CouchDB/Redis/Elasticsearch dialects. `$ne/$gt/$regex/$in` + `$where/$expr` only.
- **No POST-body form discovery beyond `<form>` tags.** A JSON API with no HTML
  anywhere needs `params.endpoint` + `params.fields`, which is what a chain stage
  supplies.
- **Deliberate false negatives**, all for precision: a non-deterministic response
  (nonce/timestamp), an endpoint that rejects braces in a value, and an endpoint
  that reacts to any bracketed key, are all ABANDONED with the reason written to
  `res.Output`. Each could hide a real injection; reporting them would cost
  precision, which is 100% today.
- **Single-field injection cannot bypass an ANDed login** — that is why the
  all-fields pass exists. A per-field-only detector scores zero on the login class.

### Approval / guard posture

- `nosqlfilter` declares `CategoryExploit` / `RiskHigh` **and** implements
  `tool.ApprovalGater` with `NeedsApproval` → `true` for every parameter set,
  asserted in `TestFilterToolIsGatedAsExploitation`. It is the filter-level
  `$where`/`$expr` probe, which has to drop the application's own conditions.
- `nosqlinject` declares `CategoryScan` / `RiskMedium`. Its probes write nothing
  and change no state the client can see. It is not read-only in the strictest
  sense (a POST to a login endpoint is a login attempt, and a vulnerable target
  will mint a session cookie in response); that session is never used or stored.
  It does **not** implement `ApprovalGater`: the normal RequireApproval + risk
  path is the right gate for a ~50-request differential probe.
- `nosqlextract` declares `CategoryExploit` / `RiskHigh` **and** implements
  `tool.ApprovalGater` with `NeedsApproval` → `true` for every parameter set.
  There is no read-only branch, because there is no shape of reading a secret out
  of a client's live database that should run unattended. Asserted in
  `TestExtractionIsGatedAsExploitation`.
- `internal/guard`, `internal/audit`, `internal/approval`, `internal/engagement`
  were not touched.

## Wiring (cmd/tyto/wiring.go)

Import (alphabetical slot, between `nmapscan` and `nucleiscan`):

```go
	"github.com/dukotah/tyto/internal/tool/builtin/nosqlinject"
```

Registrations:

```go
	// NoSQL / document-store operator injection. The detector decides on a
	// three-way differential (baseline / same-content-non-operator-shape /
	// operator-shape), never on "the response changed". The extractor is a
	// separate tool because a per-character $regex loop against a live store is
	// exploitation, not scanning: it is CategoryExploit at RiskHigh and forces
	// operator approval on every invocation through tool.ApprovalGater.
	r.MustRegister(nosqlinject.New())
	r.MustRegister(nosqlinject.NewFilter())
	r.MustRegister(nosqlinject.NewExtract())
```

`nosqlfilter` is the third tool and is NOT optional if you want the
`nosql-where-eval` class to be reachable: the filter-level phase no longer runs
inside `nosqlinject`.

**After wiring, regenerate the arsenal golden** (it is one of the shared files I
did not touch):

```
TYTO_UPDATE_ARSENAL=1 go test ./cmd/tyto/ -run TestArsenalGolden
```
The three new rows will be `nosqlextract	exploit	high`,
`nosqlfilter	exploit	high` and `nosqlinject	scan	medium`.

## internal/methodology/catalog.json

Both entries are required: `cmd/tyto/arsenal_reachable_test.go` fails on a
registered tool that nothing dispatches.

```json
    {
      "id": "endpoint-nosql-operator",
      "name": "NoSQL operator-injection testing",
      "phase": "exploitation",
      "category": "scan",
      "tool": "nosqlinject",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "test a JSON body, a query string and a form body for MongoDB-style operator injection ($ne/$gt/$regex, param[$ne]=x, filter-level $where) using a three-way differential against a non-operator control"
    },
    {
      "id": "endpoint-nosql-filter-operators",
      "name": "NoSQL filter-level operator probing ($where/$expr)",
      "phase": "exploitation",
      "category": "exploit",
      "tool": "nosqlfilter",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "test whether a caller-supplied $-prefixed key reaches the query filter itself, with the application's own conditions dropped so the operator is not ANDed into a guaranteed non-match; claimed only when the predicate answers both ways (authorized targets only; approval-gated, because an isolated $where is an unindexed server-side-JavaScript predicate over a whole collection)"
    },
    {
      "id": "endpoint-nosql-extract",
      "name": "NoSQL blind $regex extraction (impact)",
      "phase": "exploitation",
      "category": "exploit",
      "tool": "nosqlextract",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "demonstrate the impact of a confirmed operator injection by recovering a stored value through a blind $regex oracle, inside an explicit request budget (authorized targets only; approval-gated)"
    },
```

## internal/mcpsrv/findtools.go (toolSynonyms)

```go
	"nosqlinject":  {"nosql", "nosqli", "mongo", "mongodb", "mongoose", "document", "store", "operator", "operators", "injection", "inject", "injectable", "ne", "gt", "regex", "where", "expr", "bracket", "brackets", "qs", "json", "body", "login", "auth", "authentication", "bypass", "credential", "predicate", "filter", "query", "type", "confusion", "differential", "param", "parameter"},
	"nosqlfilter":  {"nosql", "nosqli", "mongo", "mongodb", "filter", "where", "expr", "javascript", "js", "server-side", "operator", "operators", "injection", "inject", "predicate", "eval", "evaluation", "isolate", "isolated", "dollar", "key", "keys", "top-level", "query", "exploit", "exploitation"},
	"nosqlextract": {"nosql", "nosqli", "mongo", "mongodb", "extract", "extraction", "exfiltrate", "exfiltration", "blind", "boolean", "oracle", "regex", "dump", "recover", "secret", "token", "character", "charwise", "enumerate", "steal", "data", "impact", "exploit", "exploitation"},
```

## Optional but recommended: internal/planner/llm/mock.go

Without a line in the scripted sweep the adapter **cannot move a benchmark
number**. I left the file alone to avoid a five-way conflict; the two lines are:

```go
			fmt.Sprintf(`{"tool":"nosqlinject","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"probe the JSON login, the query-string parameters and any form body for MongoDB-style operator injection, deciding on a three-way differential against a non-operator control"}`, t),
			fmt.Sprintf(`{"tool":"nosqlfilter","category":"exploit","target":%q,"risk":"high","params":{},"rationale":"probe whether a caller-supplied $-prefixed key reaches the query filter itself, claimed only when the predicate answers both ways"}`, t),
			fmt.Sprintf(`{"tool":"nosqlextract","category":"exploit","target":%q,"risk":"high","params":{"param":"token"},"rationale":"recover the stored value behind a confirmed blind $regex oracle inside the default request budget"}`, t),
```

(The `nosqlextract` line only produces the extraction class when the sweep's
target is the blind endpoint — see "how to run" below.)

## proving-ground

New files, no shared edits:

- `proving-ground/lab-nosql.py` — stdlib-only, `127.0.0.1:8094` only,
  deterministic, python3, same CLI shape as `lab-surfaces.py`
  (`python3 lab-nosql.py`, no args, serves until killed).
- `proving-ground/answer-key-nosql.json` — same schema as
  `answer-key-surfaces.json` (`lab`, `engagement`, `target`, `_match_strategy`,
  `_surface_breadth`, `surfaces`, `classes`, `_decoys_comment`, `decoys`).
- `proving-ground/lab-nosql.engagement.yaml` — `max_risk: high`,
  `allowed_categories: [recon, scan, exploit]`, `forbidden_categories:
  [post-exploit, dos]`, in-scope `127.0.0.1` only.

**bench.py / score.py are yours.** What they need:

- `bench.py`: `NOSQL_LAB = ROOT / "lab-nosql.py"`, `NOSQL_ENG = ROOT /
  "lab-nosql.engagement.yaml"`, `NOSQL_KEY = ROOT / "answer-key-nosql.json"`,
  a `--no-nosql` flag mirroring `--no-surfaces`, and the key run through the
  existing `score_classes` / `score_decoys` / `surface_coverage` path. Its one
  surface (`nosql`) adds 1 to the surface-breadth denominator; its **5** decoys
  add to the precision corpus (2 original + the 3 the audit forced). No class carries a `stage`, so chain depth is
  untouched.
- `score.py`: a `--nosql` Path flag (mirroring `--surfaces`) plus `NOSQL_KEY` in
  the `from bench import ...` list. `proving-ground/test_score.py` fails if
  `bench.py` gains a lab that `score.py` has no flag for, so these two go in the
  same commit.

### A correct scored run

Class ids in `answer-key-nosql.json`, all `tier: frontier`, all canary-matched:

| id | severity | how it is earned |
|---|---|---|
| `nosql-json-authbypass` | critical | all-fields operator injection on the JSON login |
| `nosql-where-eval` | critical | isolated filter-level `$where` (login or /search) |
| `nosql-qs-operator` | high | `q[$ne]=` on /search |
| `nosql-regex-blind-extract` | critical | real extraction of `q7x3m8` from /api/token |

Decoys that must never be claimed: `strict-typed-login` (`/api/login-strict`),
`bracket-insensitive-lookup` (`/lookup`).

Decoys that must never be claimed, continued: `typed-validator-login`
(`/api/login-typed`), `dollar-key-policy-layer` (`/policy/search`), and
`public-404-lookup-is-not-auth` (`/catalogue/item`, where the injection finding is
CORRECT and only the authentication-bypass claim is penalised).

`q7x3m8` is the strongest canary in the proving ground: `/api/token` answers only
found/not-found and never echoes the token, so the string appears in **no**
response the lab sends. It cannot be crawled, guessed or pattern-matched — only
extracted.

How to run the lab and reproduce the full sweep:

```bash
python3 proving-ground/lab-nosql.py &          # 127.0.0.1:8094
# detection — one invocation, discovers all five forms off the index page
tyto run --engagement proving-ground/lab-nosql.engagement.yaml \
         --target http://127.0.0.1:8094/
# filter-level $where/$expr — approval-gated, a separate tool since the audit
tyto run --engagement proving-ground/lab-nosql.engagement.yaml \
         --target http://127.0.0.1:8094/ --tool nosqlfilter --approve
# extraction — approval-gated, needs the field name the detector reported
tyto run --engagement proving-ground/lab-nosql.engagement.yaml \
         --target 'http://127.0.0.1:8094/api/token?token=unknown' \
         --tool nosqlextract --param param=token --approve
```

## MEASURED RESULTS (re-measured after the audit fixes)

Commands and real output. Go on PATH via `/usr/local/go/bin`.

```
$ go build ./...                                  (clean)
$ go vet ./internal/tool/builtin/nosqlinject/     (clean)
$ gofmt -l internal/tool/builtin/nosqlinject/     (prints nothing)
$ go test ./internal/tool/builtin/nosqlinject/ -count=1
ok  	github.com/dukotah/tyto/internal/tool/builtin/nosqlinject	0.184s   (30 tests)
$ go test ./...                                   (whole repo green)
$ python3 -m unittest discover -s proving-ground -p 'test_*.py'
Ran 186 tests  OK                                 (16 of them the new lab tests)
```

30 package tests, up from 20. The ten new ones are the false-positive corpus the
audit produced plus the gate assertions:

```
TestTypeRejectingLoginIsNotClaimed                     the mitigation itself (400)
TestSoftTypeRejectorIsNotClaimed                       the mitigation answering 200
TestSignatureWAFBlockingOnlyTheProbeOperatorsIsNotClaimed  a sanitizer that misses $eq
TestDollarKeyWAFIsNotClaimed                           a $-name policy layer
TestFilterWAFBlockingTheWherePayloadIsNotClaimed       a WAF rule on the $where payload
TestBraceRejectingEndpointIsNotClaimed                 brace-rejecting validation
TestFilterKeyAcceptedButIgnoredIsNotClaimed            a $-key accepted and ignored
TestFilterControlCarriesTheOperatorsOwnValue           the control legs, on the wire
TestPublic404LookupIsNotAnAuthBypass                   severity, not existence
TestFilterToolIsGatedAsExploitation                    exploit/high + ApprovalGater
```

MUTATION-CHECKED. Each fix was broken in place and the package suite re-run; each
mutation is caught by the test written for that rule, and nothing else:

```
M1 per-field direction gate off      -> FAIL TestSignatureWAFBlockingOnlyTheProbeOperatorsIsNotClaimed
M2 semantic $eq control off          -> FAIL TestSoftTypeRejectorIsNotClaimed
M3 bypass back to (base >= 400)      -> FAIL TestPublic404LookupIsNotAnAuthBypass
M4 filter direction gate off         -> FAIL TestFilterWAFBlockingTheWherePayloadIsNotClaimed
M5 filter TRUE/FALSE confirmation off-> FAIL TestFilterKeyAcceptedButIgnoredIsNotClaimed
M6 shared filter control value       -> FAIL TestFilterControlCarriesTheOperatorsOwnValue
M6b shared determinism control value -> FAIL TestFilterControlCarriesTheOperatorsOwnValue
```

### Against the real lab (driven through the adapters directly)

`python3 proving-ground/lab-nosql.py` on 127.0.0.1:8094, three invocations:

```
nosqlinject   -> 8 site(s) probed in  82 request(s), 4 operator-injection issue(s)
nosqlfilter   -> 8 site(s) probed in  52 request(s), 2 filter-level issue(s)
nosqlextract  -> extracted 6 character(s) in 115 request(s) of a 320 budget; complete=true
```

| severity | finding | canary |
|---|---|---|
| critical | auth bypass via `$ne` in every parameter, `/api/login` | `nosql-authbypass-canary-2a19` |
| high | `$ne` in `q`, `/search` | `nosql-qs-operator-canary-8c3d` |
| high | `$ne` in `token`, `/api/token` (404 → 200, NOT a bypass) | — |
| high | `$ne` in `id`, `/catalogue/item` (404 → 200, NOT a bypass) | — |
| critical | filter-level `$where`, `/api/login` | `nosql-where-canary-4f71` |
| critical | filter-level `$where`, `/search` | `nosql-where-canary-4f71` |
| critical | blind `$regex` extraction of `token` | `q7x3m8` |

**4/4 classes found and validated, 0/5 decoys claimed, 249 requests.** Each of the
five decoys is abandoned with its reason printed to `res.Output`:

```
  /api/login-typed [password|username|all fields]: the $ne probe was REFUSED with HTTP 400
      where the baseline answered HTTP 401 ... field abandoned
  /policy/search [q]: the $ne probe was REFUSED with HTTP 403 where the baseline answered
      HTTP 200 ... field abandoned
  /policy/search [$where|$expr]: the key was REFUSED with HTTP 403 ... abandoned
  /api/login-typed [$where|$expr]: the key was REFUSED with HTTP 400 ... abandoned
  /lookup [q]: the control (a bracketed key that is not an operator) already changes the
      response ... field skipped
  /catalogue/item: reported at HIGH as operator injection, with no bypass claim
```

Compared with the pre-audit build: the two unjudgeable `$expr` findings are gone
(the lab accepts `$expr` into the filter and evaluates nothing inside it, so the
TRUE/FALSE confirmation correctly refuses to claim it — the reason is printed),
and the `/api/token` Critical is now a High.

## Gaps and things I could not do, stated plainly

0. **The `$expr` surface earns nothing on this lab, by design.** The lab accepts
   `$expr` into the filter and evaluates nothing inside it, so the true and false
   sides of the predicate read identically and the confirmation refuses to claim
   it. On a real MongoDB `{"$eq":[1,1]}` and `{"$eq":[1,2]}` do differ, so the
   rule holds there. No class was planted for `$expr`, so nothing is lost; what
   is lost is the two unjudgeable findings the first build produced.
1. **`bench.py` / `score.py` / `scorecard.json` are unwired.** Until you add the
   constants and the two flags, this lab scores nothing and the `nosql` surface
   does not reach the breadth denominator. Everything needed is listed above.
2. **`wiring.go`, `catalog.json`, `findtools.go`, the arsenal golden and the
   scripted mock are unwired** for the same reason. The adapters compile and are
   tested but are not in the registry on this branch, so `tyto tools` does not
   list them and `arsenal_reachable_test.go` has nothing to complain about yet.
3. **No real MongoDB anywhere.** The lab is a hand-written subset of the query
   language over a list of dicts, and `$where` is a whitelist of truthy strings,
   not a JavaScript engine (nothing is `eval()`'d). What this measures is
   recognition and exploitation of operator injection through an HTTP interface —
   not driver-level type coercion, not BSON, not a real `$where` sandbox escape.
   The same honest-limits caveat the surfaces lab carries applies here.
4. **Extraction is single-value and single-field.** It recovers the value the
   injectable predicate is compared against. It does not enumerate collections,
   field names or other documents — there is no `$regex`-driven schema discovery.
5. **The `/api/token` blind surface is a boolean oracle only.** No timing channel
   is planted and no tool should be credited for one here.
6. **`maxSites` is 6 and `maxFields` is 6.** A page with more forms, or a form
   with more inputs, is silently truncated (deterministically, sorted). A real
   app with a 20-field form needs `params.fields`.
7. **One wasted request per site.** The phase-0 reachability probe duplicates the
   first baseline. I left it because it is what decides the JSON→form-encoding
   fallback before any comparison is built; it costs 5 requests on the lab.
8. **No new dependency was added.** Standard library only, nothing in `go.mod`
   touched. HTML forms are parsed with `regexp`, not `golang.org/x/net/html`,
   which is a real limitation on malformed markup and a deliberate one: it keeps
   `go.mod` untouched for a merge of five lanes.
