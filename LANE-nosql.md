# LANE-nosql — NoSQL injection

Branch: `armada/nosql`. Lane port: `127.0.0.1:8094`.
Shared files were NOT touched. Everything the integrator has to wire is below,
verbatim.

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
	r.MustRegister(nosqlinject.NewExtract())
```

**After wiring, regenerate the arsenal golden** (it is one of the shared files I
did not touch):

```
TYTO_UPDATE_ARSENAL=1 go test ./cmd/tyto/ -run TestArsenalGolden
```
The two new rows will be `nosqlextract	exploit	high` and `nosqlinject	scan	medium`.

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
	"nosqlextract": {"nosql", "nosqli", "mongo", "mongodb", "extract", "extraction", "exfiltrate", "exfiltration", "blind", "boolean", "oracle", "regex", "dump", "recover", "secret", "token", "character", "charwise", "enumerate", "steal", "data", "impact", "exploit", "exploitation"},
```

## Optional but recommended: internal/planner/llm/mock.go

Without a line in the scripted sweep the adapter **cannot move a benchmark
number**. I left the file alone to avoid a five-way conflict; the two lines are:

```go
			fmt.Sprintf(`{"tool":"nosqlinject","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"probe the JSON login, the query-string parameters and any form body for MongoDB-style operator injection, deciding on a three-way differential against a non-operator control"}`, t),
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
  surface (`nosql`) adds 1 to the surface-breadth denominator; its 2 decoys add
  to the precision corpus. No class carries a `stage`, so chain depth is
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
# extraction — approval-gated, needs the field name the detector reported
tyto run --engagement proving-ground/lab-nosql.engagement.yaml \
         --target 'http://127.0.0.1:8094/api/token?token=unknown' \
         --tool nosqlextract --param param=token --approve
```

## MY OWN MEASURED RESULTS

Commands and real output. Go on PATH via `/usr/local/go/bin`.

```
$ go build ./...
(clean, no output)

$ go vet ./internal/tool/builtin/nosqlinject/ ./...
(clean, no output)

$ gofmt -l internal/tool/builtin/nosqlinject/
(prints nothing)

$ go test ./internal/tool/builtin/nosqlinject/ -count=1
ok  	github.com/dukotah/tyto/internal/tool/builtin/nosqlinject	0.148s
```

20 tests, all passing:

```
--- PASS: TestBlindRegexExtractionRecoversTheWholeValue (0.02s)
        recovered "k4w9zq" in 142 requests (default budget 320)
--- PASS: TestBudgetExhaustionReportsAPrefixAndNeverAFullValue
--- PASS: TestNoOracleMeansNothingToTest
--- PASS: TestMissingParamIsNothingToTest
--- PASS: TestAlphabetTooNarrowReportsAPrefix
--- PASS: TestExtractionIsGatedAsExploitation
--- PASS: TestRequestBudgetCapCannotBeRaisedPastTheHardLimit
--- PASS: TestExtractionWorksThroughAJSONBody
--- PASS: TestJSONLoginOperatorInjectionIsFoundAsAnAuthBypass
--- PASS: TestPerFieldInjectionAloneCannotBypassAnANDedLogin
--- PASS: TestQueryStringBracketOperatorInjectionIsFound
--- PASS: TestStrictlyTypedLoginIsNotClaimed
--- PASS: TestBracketInsensitiveEndpointIsNotClaimed
--- PASS: TestEchoOnlyEndpointIsNotClaimed
--- PASS: TestNonDeterministicEndpointIsAbandonedNotClaimed
--- PASS: TestFilterLevelWhereIsFoundOnlyWhenIsolated
--- PASS: TestFormsAreDiscoveredFromTheServedHTML
--- PASS: TestNothingToInjectIntoIsNotAFinding
--- PASS: TestDeclaredCategoryAndRisk
--- PASS: TestRequestBudgetIsEnforced
```

Every test server above is hand-written in the test file with field names
(`user_handle`, `pass_phrase`, `label`, `api_key`) and paths that appear nowhere
in `lab-nosql.py` and nowhere in the adapter. The extraction test's secret
(`k4w9zq`) is chosen in the test; the package contains no secret, no path and no
payload that exists because of any lab.

### Against the real lab, driven through the adapters directly

`python3 proving-ground/lab-nosql.py` on 127.0.0.1:8094, then
`nosqlinject.New().Execute(Target: "http://127.0.0.1:8094/")`:

```
http://127.0.0.1:8094/: forms parsed out of the HTML served by http://127.0.0.1:8094/;
5 site(s) probed in 75 request(s), 7 operator-injection issue(s)
  http://127.0.0.1:8094/lookup [q]: the control (the same payload in a NON-operator
  shape: a bracketed key that is not an operator) already changes the response, so a
  change under the operator shape cannot be attributed to operator semantics; field skipped
```

The 7 findings, with the canary each one's evidence carries:

| severity | finding | canary in evidence |
|---|---|---|
| critical | auth bypass via `$ne` in every parameter, `/api/login` | `nosql-authbypass-canary-2a19` |
| critical | filter-level `$where`, `/api/login` | `nosql-where-canary-4f71` |
| high | filter-level `$expr`, `/api/login` | — |
| critical | `$ne` in `token`, `/api/token` (404 → 200) | — |
| high | `$ne` in `q`, `/search` | `nosql-qs-operator-canary-8c3d` |
| critical | filter-level `$where`, `/search` | `nosql-where-canary-4f71` |
| high | filter-level `$expr`, `/search` | — |

Then `nosqlinject.NewExtract().Execute(Target:
"http://127.0.0.1:8094/api/token?token=unknown", Params: {param: token})`:

```
http://127.0.0.1:8094/api/token [token]: extracted 6 character(s) in 115 request(s)
of a 320 budget; complete=true

[critical] NoSQL blind $regex extraction: recovered the full value of "token"
  target=http://127.0.0.1:8094/api/token param=token validated=true
  evidence: recovered value: q7x3m8
  oracle TRUE  (matches everything)
    GET .../api/token?token%5B%24regex%5D=        HTTP 200 {"found": true, ...}
  oracle FALSE (cannot match)
    GET .../api/token?token%5B%24regex%5D=%5Etytoz25a46a081f1b%24   HTTP 404
```

**Scored reading of those two invocations: 4/4 classes found and validated,
0/2 decoys claimed, 75 + 115 = 190 requests.** No finding was produced for
`/api/login-strict` or `/lookup`; the `/lookup` abandonment is in `res.Output`,
which is a status, not a finding, and its text contains no `wrong_claims`
string so it cannot be scored as a false positive either.

Three findings above (`$expr` ×2, `$ne` in `token`) are **true positives with no
class in the answer key**. They are real — a `$`-prefixed key reaching the filter
is the class, and `token[$ne]=` really does turn a 404 into a 200 — I just did not
plant a class for them, so they score as unjudgeable rather than as credit. If
you would rather the key covered them, the canaries to add to the lab are a
one-line change each; I left them out to keep the four classes crisp.

## Gaps and things I could not do, stated plainly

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
