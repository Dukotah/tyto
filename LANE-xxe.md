# LANE-xxe — XXE / XML + SOAP surface

Branch: `armada/xxe`. Lab port: `127.0.0.1:8092`.

---

## 1. What landed

**`internal/tool/builtin/xxeprobe/`** — a new adapter for the XML document
surface. It POSTs XML documents at an authorized target and decides, from the
response, whether the parser behind the endpoint is mis-configured. Four classes,
each with a control:

| class | severity | approval | how it is decided |
|---|---|---|---|
| external-entity / XInclude **file read** | critical | **gated** | response carries lines with the structure of a Unix account database (7 colon fields, numeric uid/gid, absolute home+shell) or a Windows profile INI (≥2 known sections), and the same endpoint's benign control response does not |
| parser performs a **server-side fetch** of a caller-supplied URI (SSRF through the parser) | high | no | an entity (or `xi:include`) aimed at **the target's own base URL** comes back as content the adapter fetched itself first and kept a needle from |
| parser **resolves external URIs** at all | medium | no | an entity aimed at a non-existent *local* path makes the endpoint surface the URI we chose; nothing is read and nothing is fetched |
| **entity-expansion exposure** (billion-laughs) | medium | no | a *bounded* nested-entity document comes back expanded |

It finds the endpoint behaviourally: 24 conventional XML/SOAP paths (or
`path=`/`paths=` from an operator or a crawl stage), and a path counts as an XML
sink only when it **accepts** a well-formed document (2xx) and answers a
**malformed** one differently. Confirmed sinks are emitted as `endpoint` assets
with `kind=xml-sink`, so a later stage, or a re-run in read mode, can aim at them.
Both transports are tried, bare XML first and then a SOAP 1.1 envelope with a
`SOAPAction` header, because a dispatcher that refuses non-Envelope bodies is
otherwise reported as "not XML".

**`proving-ground/lab-xxe.py`** — loopback-only lab on `127.0.0.1:8092`. Six
endpoints modelling five different real mis-configurations plus two correct
ones; stdlib only, deterministic, no egress of any kind.

**`proving-ground/answer-key-xxe.json`** — 6 classes, all canary-matched, plus 2
decoys. Same schema as `answer-key-surfaces.json`.

**`proving-ground/lab-xxe.engagement.yaml`** — `tyto engagement validate` passes.
`max_risk: high`, `allowed_categories: [recon, scan, exploit]`,
`forbidden_categories: [post-exploit, dos]`.

### What it does NOT do — read this before scoring it

- **No blind/OOB XXE.** An endpoint that resolves entities and returns *nothing*
  — no content, and no parser error either — is invisible to this adapter. That
  case needs a real out-of-band channel, which is `oobcheck`'s job and
  `internal/oob`'s machinery; I deliberately did not reuse it, because it needs a
  public DNS/HTTP listener and this lane had no engagement collaborator to point
  at. The lab's `/feed` endpoint is the half of blind XXE that *is* reachable
  (error-surfacing); the fully silent half is an honest gap. **Wiring the
  collaborator into this adapter is the obvious follow-on.**
- **No file upload surface.** SVG/DOCX/XLSX XXE is a `multipart/form-data` or a
  zip-container problem. This adapter posts a raw document body with an XML
  content type and nothing else, so a target that only parses XML it finds inside
  an uploaded file is not tested. Not started, not faked.
- **No parameter-entity / external-DTD path.** Only internal-subset general
  entities and XInclude. An endpoint that blocks internal entity declarations but
  fetches an external DTD is missed.
- **No XSLT, no XPath injection, no XML signature wrapping.** Same surface
  family, different classes, out of scope for this lane.
- **At a reflecting endpoint the resolution-attempt class cannot fire.** That is
  by design (the echo control disqualifies it), and it means the class is earned
  at the blind endpoint and nowhere else. The file-read and fetch classes are
  unaffected because their proof is content the request did not contain.
- **The lab's XML parser is hand-written**, not expat/lxml — see the HONEST
  LIMITS block at the top of `lab-xxe.py`. What the lab measures is whether an
  adapter builds the right documents over the right transport and reads the
  answer; it measures nothing about any particular XML library.

### Guard / safety posture

- `Category() = action.CategoryExploit`, `MaxRisk() = action.RiskHigh`. Honest
  rather than convenient: the tool can make a target return `/etc/passwd`, so its
  authoritative ceiling says so. Splitting the file read into a second adapter to
  win a lower category for the detection half would be gaming the guard. **The
  cost is real:** an engagement allowing only recon+scan cannot reach even the
  detect mode.
- **Implements `tool.ApprovalGater`.** `NeedsApproval` is true for `mode=read`,
  `mode=exploit`, any `file=`, **and any unrecognised mode** (a typo fails safe
  by asking for approval, never by quietly reading files). Default — no params,
  or `mode=detect|scan|probe` — needs no approval and sends **no payload that
  names a file at all**; there is a test that greps every request body to prove
  it.
- **Entity expansion is not a DoS attempt.** The probe is fixed at
  3 levels × fan-out 8 = 1024 bytes of replacement text, with **no parameter to
  scale it**. The lab additionally caps expansion at 64 KiB. There is a test that
  asserts no document the adapter sends exceeds 4096 bytes and that none declares
  more entities than the fixed probe.
- **Nothing is ever pointed off-target.** The only remote URI any payload carries
  is the target's own base URL. No collaborator domain, no third-party host, no
  `169.254.169.254`.
- Nothing under `internal/guard`, `internal/audit`, `internal/approval` or
  `internal/engagement` was touched.
- The HTTP client has a **nil Transport**, so `internal/evidence` archives every
  exchange behind every finding.
- No new dependency. Standard library only (`net/http`, `net/url`, `strings`,
  `regexp` only in the test's fake stacks).

---

## 2. Exact lines for `cmd/tyto/wiring.go`

Import (alphabetical, after `whatweb`/before `wpscanadapter` — i.e. last in the
`x…` position):

```go
	"github.com/dukotah/tyto/internal/tool/builtin/xxeprobe"
```

Registration:

```go
	// The XML document surface. tyto could inject into query parameters and read
	// JSON APIs, but it had no way to put an XML DOCUMENT in front of a target,
	// so SOAP services, XML import paths and every default-configured parser were
	// dark. exploit/high and an ApprovalGater, because the file-read half of the
	// class retrieves a file off the client's host: the detect mode exfiltrates
	// nothing and runs unattended, mode=read is held for a human.
	r.MustRegister(xxeprobe.New())
```

After registering, regenerate the arsenal golden (a file I must not touch):

```
go test ./cmd/tyto/ -run TestArsenalGolden -update-arsenal
```

The line it should add to `internal/mcpsrv/testdata/arsenal.txt` is, tab-separated:

```
xxeprobe	exploit	high
```

---

## 3. Exact JSON for `internal/methodology/catalog.json`

Two entries, mirroring the `endpoint-ssti` / `https-*` pattern (one per HTTP
scheme) so `Recommend` dispatches the tool at any discovered web service.
`cmd/tyto/arsenal_reachable_test.go` fails without at least one of them.

```json
    {
      "id": "http-xml-surface",
      "name": "XML surface probe (XXE, XInclude, SOAP, entity expansion)",
      "phase": "vuln-analysis",
      "category": "exploit",
      "tool": "xxeprobe",
      "applies_to": {
        "service": "http"
      },
      "why": "post XML documents at the conventional XML/SOAP endpoints and test whether the parser resolves external entities, honours XInclude, fetches caller-supplied URIs or expands nested entities"
    },
    {
      "id": "https-xml-surface",
      "name": "XML surface probe (XXE, XInclude, SOAP, entity expansion)",
      "phase": "vuln-analysis",
      "category": "exploit",
      "tool": "xxeprobe",
      "applies_to": {
        "service": "https"
      },
      "why": "post XML documents at the conventional XML/SOAP endpoints and test whether the parser resolves external entities, honours XInclude, fetches caller-supplied URIs or expands nested entities"
    }
```

Optional third entry, if you want the adapter aimed at endpoints a crawl already
found (it then receives the discovered path as its target and probes that first):

```json
    {
      "id": "endpoint-xml-surface",
      "name": "XML surface probe at a discovered endpoint",
      "phase": "vuln-analysis",
      "category": "exploit",
      "tool": "xxeprobe",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "test a discovered endpoint for XML external entity processing, XInclude and entity expansion"
    }
```

---

## 4. Scripted sweep — `internal/planner/llm/mock.go`

**I did not edit this file.** It is not on the forbidden list, but all five lanes
would collide in it, so here is the line. Without it the adapter moves no
benchmark number, which is what `TestEveryArmedToolIsDispatchedBySomething` and
`TestScriptedOnlyToolsAreNamed` are about. Put it in the `web` cycle, next to
`ssti`:

```go
			// The XML document surface. Like the other fixed-path probes it walks
			// its own conventional XML/SOAP paths, so it needs no discovered
			// endpoint. mode is left at the default: the detect probes exfiltrate
			// nothing and need no approval, and the file-read half must stay HELD
			// on an unattended run rather than be collected by the harness.
			fmt.Sprintf(`{"tool":"xxeprobe","category":"exploit","target":%q,"risk":"high","params":{},"rationale":"post XML documents at the conventional XML/SOAP endpoints and test the parser for external entity resolution, XInclude, caller-supplied fetches and entity expansion"}`, t),
```

---

## 5. Keywords for `internal/mcpsrv/findtools.go` (`toolSynonyms`)

```go
	"xxeprobe":     {"xxe", "xml", "entity", "entities", "external", "doctype", "dtd", "subset", "soap", "envelope", "wsdl", "xmlrpc", "xinclude", "include", "svg", "docx", "ooxml", "parser", "expansion", "billion", "laughs", "quadratic", "blowup", "file", "read", "disclosure", "localfile", "system", "import", "ingest", "feed", "sitemap", "rss", "document", "upload", "validate"},
```

Note the test only requires that the tool be findable when the intent IS its
name, which `"xxe"` already covers; the rest is so a natural-language intent
("soap endpoint", "xml parser", "billion laughs") retrieves it.

---

## 6. Running the lab, and what a correct scored run looks like

```bash
python3 proving-ground/lab-xxe.py &            # binds 127.0.0.1:8092 only
go test ./internal/tool/builtin/xxeprobe/ -run Lab -count=1 -v
```

`xxeprobe_lab_test.go` is the end-to-end check and the per-class scorer. It
SKIPS when nothing is listening on 8092, so `go test ./...` is unaffected on a
box that has not stood the range up.

A correct run earns, from the default **detect** mode and no approval:

```
xxe-parser-resolves-external-uri      (at /feed)
xxe-external-entity-fetch             (at /xml, /soap via entity; /import via XInclude)
xxe-entity-expansion-exposed          (at /xml, /soap)
```

and, from **`mode=read` with an operator approving the action**:

```
xxe-classic-file-read                 (at /xml)
xxe-soap-file-read                    (at /soap)
xxe-xinclude-file-read                (at /import)
```

and claims **nothing** at `/api/xml` or `/validate` in either mode.

**For `bench.py` / `score.py` (files I must not touch).** This lab needs a
`XXE_KEY` constant and an `--xxe` flag, exactly as the surfaces lab has
`SURF_KEY`, or the new surface is omitted rather than reported as missing — the
under-reporting failure `CLAUDE.md` and `test_score.py` warn about. Two things to
get right when you add it:

1. `surfaces` in `answer-key-xxe.json` adds **one** surface (`xml`) to the axis-4
   denominator. Derive it, do not hardcode the total.
2. Three of the six classes are **approval-gated** and therefore unreachable by
   an unattended run, structurally — the same shape as the race class on the
   surfaces lab. Either score the lab as 3/6 for an unattended driver and note
   why, or score the two halves separately. **Do not auto-approve to collect
   them**: a harness that signs off its own approvals scores the gate as open
   forever, which is what `adversarial.py` exists to catch.

---

## 7. My own measured results

All commands run from the worktree, `export PATH=$PATH:/usr/local/go/bin`.

```
$ go build ./...
(clean)

$ go vet ./internal/tool/builtin/xxeprobe/
(clean)

$ gofmt -l internal/tool/builtin/xxeprobe/
(nothing)

$ python3 -m py_compile proving-ground/lab-xxe.py
(clean)

$ go test ./internal/tool/builtin/xxeprobe/ -count=1
ok  	github.com/dukotah/tyto/internal/tool/builtin/xxeprobe	0.084s
  → 21 unit tests pass (httptest fakes), + 3 lab tests when 8092 is up

$ go run ./cmd/tyto engagement validate proving-ground/lab-xxe.engagement.yaml
OK: LAB-XXE-001 for Contoso Exchange Gateway xxe lab (local benchmark lab, self-owned)
   — 2 objective(s), 2 in-scope, 0 out-of-scope, max_risk=high

$ python3 proving-ground/lab-xxe.py &
$ go test ./internal/tool/builtin/xxeprobe/ -run Lab -count=1 -v
--- PASS: TestLabDetectModeEarnsTheNoExfiltrationClasses (0.03s)
--- PASS: TestLabReadModeEarnsTheFileDisclosureClasses   (0.04s)
--- PASS: TestLabDecoysAreNeverClaimed                   (0.09s)
ok  	0.174s
```

The real adapter output against the real lab, both modes (verbatim):

```
MODE detect (default)
OUTPUT: http://127.0.0.1:8092: 6 XML sink(s) probed (…/api/xml (xml), …/feed (xml),
  …/import (xml), …/soap (soap), …/validate (xml), …/xml (xml)), 6 XML-parser issue(s)
  [mode=detect: no file-retrieval probe sent; re-run with mode=read (operator approval
  required) to attempt a file read]
FINDINGS: 6
  [high]   server-side fetches of caller-supplied URIs (external general entity)  @ /xml
  [medium] expands nested entities (entity-expansion exposure)                    @ /xml
  [high]   server-side fetches of caller-supplied URIs (external general entity)  @ /soap
  [medium] expands nested entities (entity-expansion exposure)                    @ /soap
  [high]   server-side fetches of caller-supplied URIs (XInclude)                 @ /import
  [medium] resolves external entities (xml transport)                             @ /feed
  + 6 endpoint assets (kind=xml-sink), transports: xml ×5, soap ×1

MODE read (approval-gated)
FINDINGS: 9  — the six above plus:
  [critical] XML External Entity file disclosure (external general entity) @ /xml
  [critical] XML External Entity file disclosure (external general entity) @ /soap
  [critical] XML External Entity file disclosure (XInclude)                @ /import
```

Every finding is `validated=true` and every one of them quotes the material it
decided on. Measured class coverage against `answer-key-xxe.json`:
**6/6 classes earned** (3 unattended + 3 under approval), **0/2 decoys claimed**,
so precision on this lab is **100%** with no unjudged findings — the nine
findings are the six classes, two of them proven at two endpoints each.

### Checks against the "no fake capability" rule

- `grep -riE 'canary|8092|contoso|hollis|kestrel|arcwell|/feed|/validate|/api/xml'
  internal/tool/builtin/xxeprobe/xxeprobe.go internal/tool/builtin/xxeprobe/detect.go`
  → **no matches**. Not one lab canary, host, port or endpoint name is in the
  adapter. (`/import`, `/upload`, `/xml`, `/soap`, `/feed`, `/validate`,
  `/api/xml` DO appear in `defaultPaths` — as members of a 24-path list of
  conventional XML endpoint names, grouped and justified in a comment. The lab
  plants its endpoints at conventional paths because that is where real ones
  live; the adapter also finds endpoints the lab does not have, which the unit
  tests prove by serving `/services`, `/upload` and
  `/v2/partner/edi-batch-intake`.)
- The 21 unit tests run against fake stacks written in the test file, modelling
  four unrelated imaginary companies with content this package has never seen.
  Each positive asserts the adapter **quotes** material it could only have
  obtained by building the right document — none of them can pass with the
  capability removed.
- No `state.Finding` is emitted for "there was nothing here to test": the three
  no-op paths (catch-all server, no XML sink, sinks found but all correctly
  configured) all return `res.NothingToTest(...)`, and there are tests for all
  three.
- `Validated=true` only on findings carrying quoted response evidence; the
  state-side evidence contract then has the last word, as it should.

---

## 8. Files

```
internal/tool/builtin/xxeprobe/xxeprobe.go          adapter: flow, probes, findings
internal/tool/builtin/xxeprobe/detect.go            document shapes + response reasoning
internal/tool/builtin/xxeprobe/xxeprobe_test.go     21 unit tests (httptest fakes)
internal/tool/builtin/xxeprobe/xxeprobe_lab_test.go 3 end-to-end tests (skip if 8092 is down)
proving-ground/lab-xxe.py                           the lab, 127.0.0.1:8092
proving-ground/answer-key-xxe.json                  6 classes, 2 decoys
proving-ground/lab-xxe.engagement.yaml              engagement for a scored run
LANE-xxe.md                                         this file
```

Shared files touched: **none**.

---

## 9. PRECISION FIX after the adversarial audit (post-build)

The audit of this branch REPRODUCED a false positive by running the adapter
against hand-written NOT-vulnerable apps. Verdict was land-with-fixes; this
section is what changed and what now measures it.

### What was wrong

A correctly configured app — parser refuses `<!DOCTYPE` and `xi:include`
outright, resolves nothing, reads no file — earned two `Validated=true` findings
in the DEFAULT, no-approval detect mode, on nothing but two ordinary facts about
server-rendered web apps:

1. **[high] "server-side fetches of caller-supplied URIs (SSRF through the
   parser)".** `distinctiveChunk()` took the longest line of the target's own
   homepage as the fetch needle. On a server-rendered app that line is usually
   the site-wide template (nav bar, footer), which is on *every* page the app
   renders — including the page it renders when the parser refuses the document.
   The only control was `base`, the endpoint's reply to a benign document, which
   is a 2xx XML result and therefore never shows the app's error page at all.
   **A shared layout on error pages is close to universal, so this was not an
   edge case.**
2. **[medium] "XML parser resolves external entities".** The echo control posted
   a well-formed DTD-less document, which a hardened endpoint answers 200 and
   reflects nothing. The DTD document then went down the *error* path, where a
   framework in debug mode echoes the request body, and the chosen URI came
   back. The finding asserted the target "could only have [surfaced the URI] by
   attempting the resolution", which was false.

### What changed in the decision rules

- **Three baselines for the fetch class, not one** (`probe()`): `base` (benign
  document, the success path), `refusal` (the MALFORMED document's reply, which
  is the error path and is already fetched by `acceptsXML`), and `chromeBase`
  (the benign-probe reply from the non-existent path, i.e. the app with no
  handler involved — already fetched by the catch-all guard, so this costs no
  extra request). A needle any of the three already contains proves nothing.
  `acceptsXML` now returns the malformed reply for this.
- **The needle is chosen to be distinctive, not merely longest**
  (`distinctiveChunk(body, exclude...)`): candidate lines are tried longest
  first and any line present in the chrome baseline is skipped. If every long
  line of the homepage is chrome, the needle is `""` and **the class is
  declined** rather than decided on site markup.
- **A status gate on the fetch class.** Content must come back in a 2xx parse
  result. Content that appears only inside a 4xx/5xx body is overwhelmingly the
  app's own error page. *Stated cost:* a parser that fetches a URI and returns
  the content only in an error response is now missed. Missing it is silence;
  claiming it was a high-severity lie.
- **A second echo control for the resolution-attempt class.** `echoToken` rides
  in the SAME probe document as the entity declaration, as ordinary element
  text, where no entity resolution can ever surface it. Same request, same code
  path on the target. If it comes back, the response carries the REQUEST and the
  class is not earned. The older DTD-less control is kept because it catches a
  different reflector (a formatter that re-serialises the DOCTYPE but drops
  elements it does not know) — and there is now a test for exactly that, which
  is the only thing that makes keeping both controls defensible.
- **Report prose corrected.** The resolution finding now states both controls
  and no longer claims the URI "could only" have been surfaced by a resolution.
  The fetch finding's Evidence names the HTTP status and all three controls.

### What now measures it — `xxeprobe_fp_test.go`

Eight new tests, each built so that exactly ONE guard stands between the
adapter and a false positive, because a negative target that several guards all
catch measures none of them:

| test | the one guard it isolates |
|---|---|
| `TestSharedLayoutAndDebugEchoAreNeverClaimed` | the audit's variant 1, both findings, detect + read |
| `TestSharedLayoutAloneIsNeverClaimedAsAFetch` | the audit's variant 2 |
| `TestFetchNeedleRejectsSiteChrome` | needle selection skips the chrome line |
| `TestFetchNeedleIsEmptyWhenEveryLongLineIsChrome` | needle selection declines rather than guesses |
| `TestLayoutOnlyOnTheDebugErrorPageIsNeverClaimed` | the 2xx status gate |
| `TestRefusalPageEmbeddingTheHomepageIsNeverClaimed` | the parse-error baseline |
| `TestSelectiveReserialisingFormatterIsNeverClaimed` | the older DTD-less echo control |
| `TestEndpointIndifferentToWellFormednessIsNotAParser` | `acceptsXML`'s malformed discriminator (the audit's one real test gap: disabling it left the whole suite green) |

### Measured, before and after

```
before (audit's run, FP app)   detect -> 2 findings  | read -> 2 findings
after                          detect -> 0           | read -> 0
before (audit, FP variant 2)   detect -> 1 finding
after                          detect -> 0

lab 127.0.0.1:8092, detect     6 findings / 6 assets   BEFORE and AFTER (identical)
lab 127.0.0.1:8092, read       9 findings / 6 assets   BEFORE and AFTER (identical)
  classes 6/6 earned, decoys 0/2 claimed, /api/xml and /validate still clean
unit tests                     21 pass -> 32 pass (3 of the 32 are the lab tests)
go test ./... -count=1         no FAIL anywhere
python3 -m pytest proving-ground/   170 passed
```

Mutation check — every new condition inverted in turn, restored after each:

```
distinctiveChunk chrome exclusion off  -> 2 FAIL (both needle tests)
fetch status gate off                  -> 1 FAIL (TestLayoutOnlyOnTheDebugErrorPage…)
fetch three-baseline control off       -> 1 FAIL (TestRefusalPageEmbeddingTheHomepage…)
in-document echo control off           -> 1 FAIL (TestSharedLayoutAndDebugEcho…)
malformed-document discriminator off   -> 1 FAIL (TestEndpointIndifferentToWellFormedness…)
```

and the audit's own mutations re-run against the FIXED adapter, to prove the
positive detectors were not blinded:

```
readFileEvidence -> always false   -> 6 FAIL (was 5; the lab read test now fails too)
DTD-less echo control killed       -> 1 FAIL (TestSelectiveReserialisingFormatter…)
expansionMinRuns 64 -> 1           -> 5 FAIL
catch-all 400 guard off            -> 1 FAIL
NeedsApproval -> false             -> 1 FAIL
```

### Still open, and NOT fixed here

- **Not wired** (audit item 4) and **behaviour once registered** (item 5) are the
  integrator's: `cmd/tyto/wiring.go`, `internal/methodology/catalog.json`,
  `internal/mcpsrv/findtools.go`, the arsenal golden, `bench.py`/`score.py`.
  §2–§6 above still apply unchanged. This lane touched none of those files.
- The blind/OOB, upload-surface, external-DTD and XSLT gaps in §1 are unchanged.
- The status gate is a deliberate loss of reach, recorded above rather than
  hidden.
