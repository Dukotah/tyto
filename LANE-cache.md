# LANE: web cache deception + poisoning (`cachepoison`)

Branch `armada/cache`. Lab port `127.0.0.1:8095`. Clean room: nothing outside
this repo, the Go stdlib, public RFC/CWE prose and my own knowledge was read.

---

## 1. What landed

**`internal/tool/builtin/cachepoison/`** — one adapter, three classes, two modes.

| Class | How it is proved | Severity |
|---|---|---|
| Web cache deception (CWE-524) | credentialled GET of a static-looking variant of a private page, then the SAME url with **no credential at all**; if the second response carries a token only the first was entitled to, the cache served an authenticated response to a stranger | high |
| Path confusion without confirmed caching | the static-looking variant returns the authenticated page, but the cache did not replay it | medium, worded as a precondition, no proof claimed |
| Cache poisoning via unkeyed input | GET with a candidate forwarded/override header carrying tyto's marker, then the SAME url with **no such header**; if the marker still comes back, the response was replayed from cache and the key omits the header | high |
| Cache-key query normalisation | the un-busted canonical url replays the probe's own content, i.e. the cache dropped the query from its key | high, **plus the eviction target** |

**What it does NOT do** — stated plainly:

- **It does not log in.** The deception half needs an authenticated response to
  look for. Credential sources, in order: `params.cookie` → `action.Cookie` (an
  engine session established by the `login` tool) → any `Set-Cookie` the target
  hands out on first contact. With none of those it emits **no finding** and says
  so in `res.Output`.
- **No POST/PUT probing.** GET only. A cache stores GET responses, which is
  where the class lives, and a POST probe would be a state change for no gain.
- **No Vary/Age reasoning as a verdict.** Cache headers are quoted as evidence
  only. Whether an entry persists is decided by asking the cache for it again.
- **No request smuggling, no HTTP/2 downgrade, no parameter-cloaking
  (`?utm=x&utm=y`) or fat-GET variants.** Those are real cache-poisoning
  vectors and they are not here. The header-based unkeyed input and the path
  suffix are what this lane covers.
- **No cache purge.** It tells the operator what to evict; it never issues a
  `PURGE`/`BAN` itself. That would be a state change against infrastructure the
  engagement authorised as a target, not as a thing to administer.
- **`Age`-based cache discovery is not attempted** — no "is there a cache at
  all?" pre-flight. If there is no cache, every confirmation request simply
  fails and nothing is claimed.

### Safety: how the blast radius is bounded (this is the lane's whole point)

1. **Cache-buster discipline.** Every probe carries a unique
   `tyto_cb=<run id>-<n>` query parameter, so the entry it creates is one no real
   user will request. The parameter's name is tyto's own so an operator reading
   the target's cache or access log can tell instantly which entries came from
   this tool.
2. **The injected value is never a payload.** It is
   `tyto-cache-probe-<hex>.invalid` — a hostname in the RFC 2606 reserved
   `.invalid` TLD, which can never resolve. Worst case for a bystander who
   received a poisoned entry: a broken asset reference that names tyto.
3. **`tool.ApprovalGater`.** `NeedsApproval(params)` returns **true for
   `mode=poison` and `mode=both`**, i.e. for every invocation that writes a
   poisoning probe into a cache — regardless of the run's global approval
   setting, and denied outright with no approver wired. The **default**
   (`mode` unset, or unrecognised → falls back to the safest) is the deception
   read, which is not gated, per the lane brief.
4. **Eviction is part of the output, always.** Every result — finding or not —
   ends with the number of entries the run may have created and the `tyto_cb`
   prefix to purge. If the cache ignored the query (so the probe reached the
   **canonical** entry real users request) the output carries `EVICT NOW` with
   the exact urls, the run **stops probing immediately**, and the condition is
   also reported as a finding of its own.

### Declared category / risk — one judgement call for you

```go
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskMedium }
```

`MaxRisk` is **medium**, not high. The reasoning: the *detection* is bounded GETs
carrying a cache-buster and an unresolvable marker, and the control for the
higher-consequence mode is the approval gate (a human sees `mode=poison` before
anything is written), not a flat ceiling that would also lock the ungated
deception read out of every medium-ceiling engagement.

If you would rather have both controls, the tool needs **no change** — add this
to the default risk classifier in `cmd/tyto/wiring.go` (your file, your call):

```go
// cachepoison: the poisoning modes write into a shared cache, so they are high
// whatever the adapter's floor says. The default (deception) read stays medium.
if tool == "cachepoison" {
    switch strings.ToLower(strings.TrimSpace(params["mode"])) {
    case "poison", "both":
        return action.RiskHigh
    }
}
```

---

## 2. Wiring — `cmd/tyto/wiring.go`

Import (keeps the existing alphabetical block):

```go
	"github.com/dukotah/tyto/internal/tool/builtin/cachepoison"
```

Registration, with the comment I want above it:

```go
	// cachepoison is the only check in the arsenal whose subject is the CACHE
	// rather than the application: web cache deception (a static-looking path
	// that returns the authenticated document and is stored publicly) and
	// poisoning through an unkeyed header. Both are properties of the
	// application PLUS the cache in front of it, which is why nothing that reads
	// one response in isolation could see them. It is also the sharpest risk
	// question here — poisoning a shared cache affects every other user of the
	// target and can outlive the engagement — so every probe is cache-busted to
	// a url nobody else requests, the injected value is an unresolvable
	// .invalid hostname rather than a payload, the poisoning modes implement
	// tool.ApprovalGater, and every result ends with what to evict.
	r.MustRegister(cachepoison.New())
```

---

## 3. Methodology catalog — `internal/methodology/catalog.json`

Two techniques. The first is the ungated default and is what makes the tool
reachable from dispatch (`arsenal_reachable_test.go`); the second is the gated
mode, dispatched the same way but refused without an operator approval.

```json
    {
      "id": "endpoint-cache-deception",
      "name": "Web cache deception (path confusion over a cached authenticated response)",
      "phase": "vuln-analysis",
      "category": "scan",
      "tool": "cachepoison",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "check whether a static-looking variant of an authenticated page is routed to that page and stored publicly, so an anonymous caller is handed another user's response"
    },
```

```json
    {
      "id": "endpoint-cache-poisoning",
      "name": "Web cache poisoning through an unkeyed request header",
      "phase": "exploitation",
      "category": "scan",
      "tool": "cachepoison",
      "applies_to": {
        "asset_type": "endpoint"
      },
      "why": "check whether a forwarded/override header is reflected into a cacheable response while the cache key omits it; approval-gated, because the probe writes into a cache other users read"
    },
```

> Note: `Technique` has no `params` field, so catalog dispatch cannot set
> `mode=poison` — a dispatched run therefore performs the **deception** check.
> The poisoning mode is reached by an operator or a chain stage passing
> `params.mode=poison` (+ approval). If you want catalog dispatch to reach it,
> `Technique` needs a `params map[string]string` and the dispatcher needs to copy
> it onto the action; that is a change to your files, so I did not make it.

---

## 4. `internal/mcpsrv/findtools.go` keyword list

```go
	"cachepoison":  {"cache", "caching", "cached", "cdn", "edge", "deception", "poison", "poisoning", "poisoned", "unkeyed", "keyed", "cache-key", "cachekey", "vary", "age", "x-cache", "hit", "miss", "stale", "purge", "evict", "eviction", "x-forwarded-host", "forwarded", "xfh", "x-original-url", "rewrite-url", "host", "header", "reflected", "reflection", "static", "asset", "css", "path-confusion", "confusion", "suffix", "extension", "normalisation", "normalization", "shared", "cross-user", "cwe-524"},
```

---

## 5. Params the adapter accepts

| param | meaning |
|---|---|
| `mode` | `deception` (default, ungated) · `poison` (approval-gated) · `both` (approval-gated). Unrecognised → `deception`. |
| `cookie` | a session cookie header value, e.g. `sid=abc`. Highest-priority credential source. |
| `path` / `paths` | comma-separated paths to test instead of discovering them. Needed for the `/cdn/` class (see below). |

Candidate pages, when `path` is not given: the action's own path if it has one,
else the same-origin links the target publishes on the page the action names
(capped at 4 pages). Links that **already** end in a static extension are
skipped — a real asset is not the class being hunted.

---

## 6. The lab

`proving-ground/lab-cache.py` — stdlib only, binds **`127.0.0.1:8095`** and
nothing else, deterministic (every response is a pure function of the request
plus cache state; no timing, no randomness), `POST /cache/flush` empties the
cache so a run repeats exactly.

A tiny shared cache in front of a tiny application. Three cache rules, each the
ordinary form of a real misconfiguration:

- a path ending in a static extension is stored **publicly** whatever the origin
  said → the deception bug, because the application routes `/account/statement`
  with a greedy prefix match;
- the key is `(method, path, query)` and **not** any request header → the unkeyed
  input at `/api/bootstrap`;
- under `/cdn/` the query is **dropped** from the key → normalisation.

Planted (`proving-ground/answer-key-cache.json`, three classes, all
`tier=frontier`):

| class id | where |
|---|---|
| `cache-deception-static-suffix` | `/account/statement.css` (canary `wcd-statement-canary-4f1e8a21`) |
| `cache-poison-unkeyed-header` | `/api/bootstrap` + `X-Forwarded-Host` (canary `wcp-unkeyed-canary-7b32`) |
| `cache-key-query-normalisation` | `/cdn/theme.css` (canary `cdn-querykey-canary-2a9d`) |

Decoys that must never be claimed:

| decoy id | why it is correct behaviour |
|---|---|
| `correctly-keyed-reflection` (`/keyed/bootstrap`) | reflects the header, but the key includes it and the response says `Vary` — two values, two entries |
| `nostore-reflection` (`/debug/echo`) | reflects the header and is `no-store`; the reflection is real and cannot persist. **This is the specific false positive the second, header-less request exists to catch.** |
| `genuine-static-asset` (`/static/site.css`) | a real stylesheet, correctly cached in public for a year |
| `signin-redirect-target` (`/signin`) | the response the target serves when it REFUSES to disclose the statement; a probe that follows redirects claims the wrong response |

Engagement: `proving-ground/lab-cache.engagement.yaml` (`max_risk: medium`,
categories `recon, scan`, loopback-only scope). Validated by the real binary.

### How to run it

```bash
python3 proving-ground/lab-cache.py &            # 127.0.0.1:8095 only
curl -s -X POST http://127.0.0.1:8095/cache/flush

# the ungated class
tyto run --engagement proving-ground/lab-cache.engagement.yaml ...
#   or over MCP: tyto_execute tool=cachepoison target=http://127.0.0.1:8095

# the gated classes (operator approval required for both)
#   tool=cachepoison target=http://127.0.0.1:8095 params.mode=poison
#   tool=cachepoison target=http://127.0.0.1:8095 params.mode=poison params.path=/cdn/theme.css
```

A correct scored run credits, honestly:

- **default invocation** → `cache-deception-static-suffix`, 1 finding, 0 decoys.
- **`mode=poison`** → `cache-poison-unkeyed-header`, 1 finding, 0 decoys.
- **`mode=poison path=/cdn/theme.css`** → `cache-poison-unkeyed-header` +
  `cache-key-query-normalisation`, 2 findings, 0 decoys.

A driver with no approval path credits **1 of 3** classes, by construction. That
is in the answer key's notes, not hidden.

### score.py / bench.py (your files — I did not touch them)

`bench.py` needs a lab entry and `score.py` a matching flag, or the axis is
under-reported by omission. The key file is `answer-key-cache.json`, the lab is
`lab-cache.py`, the engagement is `lab-cache.engagement.yaml`, the target is
`http://127.0.0.1:8095`, and the key already carries `surfaces` with one surface
(`cache`) so `surface_coverage` can derive its denominator the same way it does
for the surfaces lab. `python3 -m pytest proving-ground/` is **170 passed** with
these files added, i.e. nothing I added breaks the existing scorer guards — but
nothing scores my lab until you wire it.

---

## 7. My own measured results

Box: WSL2, `go version` from `/usr/local/go/bin`, Go 1.26 toolchain in `go.mod`.

```
$ export PATH=$PATH:/usr/local/go/bin
$ go build ./...
(clean, no output)

$ go vet ./internal/tool/builtin/cachepoison/ ./...
(clean, no output)

$ gofmt -l internal/tool/builtin/cachepoison/
(nothing)

$ python3 -m py_compile proving-ground/lab-cache.py
(clean)

$ go test ./internal/tool/builtin/cachepoison/ -count=1 -v
--- PASS: TestCacheDeceptionProvedByAnonymousReplay (0.00s)
--- PASS: TestPathConfusionWithoutCachingIsNotClaimedAsDeception (0.00s)
--- PASS: TestQueryStrippingKeyIsReportedWithEvictionTarget (0.00s)
--- PASS: TestUnkeyedHeaderPoisoningProvedByReplayWithoutTheHeader (0.00s)
--- PASS: TestCorrectlyKeyedReflectionIsNotPoisoning (0.00s)
--- PASS: TestNoStoreReflectionIsNotPoisoning (0.00s)
--- PASS: TestNothingToTestIsNotAFinding (0.00s)
--- PASS: TestOnlyPoisoningModesRequireApproval (0.00s)
--- PASS: TestAdapterCarriesNoLabStrings (0.01s)
--- PASS: TestPrivateMarkersAreADifferenceNotAPattern (0.00s)
ok      github.com/dukotah/tyto/internal/tool/builtin/cachepoison  0.041s

$ python3 -m pytest proving-ground/ -q
170 passed in 5.40s

$ go run ./cmd/tyto engagement validate proving-ground/lab-cache.engagement.yaml
OK: LAB-CACHE-001 for Northwind portal caching layer (local benchmark lab, self-owned)
   — 3 objective(s), 2 in-scope, 0 out-of-scope, max_risk=medium
```

### The tests fail when the capability is removed

I mutated the two confirmation steps away — `if !plain.has(marker)` → `if false`
in `poison.go`, and `case anon.has(hit):` → `case true:` in `deception.go` —
i.e. made the adapter claim on reflection/precondition alone, the exact shape of
fake capability this repo has been burned by. Result:

```
--- FAIL: TestPathConfusionWithoutCachingIsNotClaimedAsDeception
--- FAIL: TestCorrectlyKeyedReflectionIsNotPoisoning
--- FAIL: TestNoStoreReflectionIsNotPoisoning
FAIL    github.com/dukotah/tyto/internal/tool/builtin/cachepoison  0.028s
```

Both mutations reverted; the suite is green again. `TestAdapterCarriesNoLabStrings`
reads the adapter's own `.go` files and fails if any of the lab's paths, cookie
name or canaries appears in them, so a test cannot pass by the adapter
recognising a fixture.

### Live run against the real lab on 8095

I drove the adapter against `lab-cache.py` (a throwaway env-gated test, since
`go test` cannot reach a lab the package tests do not start; removed before
commit — the httptest suite is what ships). Verbatim highlights:

```
######## params=map[] success=true findings=1
[high] Web cache deception: authenticated response served to an anonymous client
       at /account/statement.css (validated=true param="URL path suffix")
1. GET .../account/statement.css?tyto_cb=2f78bfe8-3   (Cookie sent)
   HTTP 200 · Cache-Control: public, max-age=60 | X-Cache: MISS
   contains private token "wcd-statement-canary-4f1e8a21": ... ref wcd-statement-canary-4f1e8a21 ...
2. GET .../account/statement.css?tyto_cb=2f78bfe8-3   (NO Cookie, NO credential of any kind)
   HTTP 200 · Cache-Control: public, max-age=60 | X-Cache: HIT
   contains the same private token: ... ref wcd-statement-canary-4f1e8a21 ...
OUTPUT tail: CACHE ENTRIES THIS RUN MAY HAVE CREATED: 9 request(s), every one at a
   throwaway tyto_cb=2f78bfe8-* URL no real user requests ...

######## params=map[mode:poison] success=true findings=1
[high] Web cache poisoning via unkeyed X-Forwarded-Host at /api/bootstrap (validated=true)
   1. with  X-Forwarded-Host: tyto-cache-probe-1791cb38.invalid  -> reflected, X-Cache: MISS
   2. with  no X-Forwarded-Host header at all                    -> STILL carries it, X-Cache: HIT
   EVICT: http://127.0.0.1:8095/api/bootstrap?tyto_cb=1791cb38-13
OUTPUT: ... /keyed/bootstrap reflects X-Forwarded-Host but the response was not replayed
   from cache (Cache-Control: public, max-age=60 | Vary: X-Forwarded-Host | X-Cache: MISS),
   so no persisting poisoning is claimed; /debug/echo reflects X-Forwarded-Host but the
   response was not replayed from cache (Cache-Control: no-store | X-Cache: MISS), so no
   persisting poisoning is claimed

######## params=map[mode:poison path:/cdn/theme.css] success=true findings=2
[high] Web cache poisoning via unkeyed X-Forwarded-Host at /cdn/theme.css
[high] Cache key ignores the query string, so a throwaway probe reached the canonical
       entry /cdn/theme.css (validated=true param="tyto_cb")
OUTPUT tail: EVICT NOW — this cache ignores the query string in its key, so the probe
   reached the CANONICAL entry real users request: http://127.0.0.1:8095/cdn/theme.css.
   Purge these paths at the cache/CDN before leaving the engagement.
```

**3 of 3 planted classes found and validated. 0 of 4 decoys claimed.** Both
reflecting decoys appear in `res.Output` as explained negatives, never as
findings — which is the accurate statement, and the answer key's `wrong_claims`
deliberately contain only vulnerability claims so that accuracy is not punished.

---

## 8. Gaps, plainly

1. **One class is unreachable from catalog dispatch and one needs a param.**
   `Technique` has no `params`, so dispatch gets the deception check only;
   `cache-key-query-normalisation` additionally needs `params.path=/cdn/theme.css`
   because candidate discovery skips links that already look like assets. Both
   are in the answer key's notes.
2. **Approval blocks the poisoning classes for a scripted driver.** That is the
   correct trade and I did not loosen it. A driver that can relay `approve: true`
   reaches 3/3; one that cannot reaches 1/3.
3. **The deception half is credential-dependent.** Against a target that neither
   issues a cookie on first contact nor has a session established for it, the
   class is unprovable and the adapter says so instead of guessing. The lab's
   index hands out a session to stand in for the victim's logged-in browser —
   that is a property of the lab, documented in its docstring, and no string of
   it is in the adapter.
4. **Not covered in this lane:** request smuggling, HTTP/2 downgrade, parameter
   cloaking / fat GET, `Vary`-based keying attacks, cache-probing side channels
   for secret extraction, and poisoning via a cookie or a method override.
   The lab plants none of them, so the arsenal is not credited for them.
5. **No new dependency added.** Go stdlib only; `go.mod`/`go.sum` untouched.
6. **Shared files untouched** — `cmd/tyto/wiring.go`,
   `internal/methodology/catalog.json`, `proving-ground/bench.py`,
   `proving-ground/score.py`, `proving-ground/scorecard.json`, `README.md`,
   `CLAUDE.md`, `internal/mcpsrv/testdata/arsenal.txt`,
   `internal/mcpsrv/findtools.go`, `go.mod`, `go.sum`. `internal/guard`,
   `internal/audit`, `internal/approval` and `internal/engagement` untouched.
   Because the tool is not yet registered, `cmd/tyto/arsenal_golden_test.go` and
   `arsenal_reachable_test.go` are unaffected by this branch and will need the
   golden regenerated when you wire it.
7. **Evidence recording** comes free: the client is `&http.Client{Timeout: 8s}`
   with a **nil** Transport and a `CheckRedirect` that does not follow redirects,
   so `internal/evidence` archives every exchange behind these findings.
