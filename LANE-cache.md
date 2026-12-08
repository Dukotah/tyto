# LANE: web cache deception + poisoning (`cachepoison`)

Branch `armada/cache`, then `armada/cache-fix` (the fix pass; `armada/cache`
was checked out by another worktree and could not be committed to from mine).
Lab port `127.0.0.1:8095`. Clean room: nothing outside this repo, the Go stdlib,
public RFC/CWE prose and my own knowledge was read.

> **THIS FILE HAS BEEN REWRITTEN AFTER AN ADVERSARIAL AUDIT.** The audit
> reproduced a report-damaging FALSE POSITIVE (any cookie-differential response
> was called "the authenticated response", at HIGH, with Impact prose asserting
> personal data) and three other blocking problems. Section 9 is the fix pass:
> what changed, what it cost, and what the integrator still owes. Where this
> file and section 9 disagree, section 9 is right.

---

## 1. What landed

**`internal/tool/builtin/cachepoison/`** — one adapter, three classes, two modes.

| Class | How it is proved | Severity |
|---|---|---|
| Web cache deception (CWE-524) | credentialled GET of a static-looking variant of a private page, then the SAME url with **no credential at all**; if the second response carries a token only the first was entitled to, the cache replayed a session-differential response to a stranger | **high only when the operator supplied the session AND the anonymous caller cannot get the document at all; otherwise medium** (see §9.1) |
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

### Declared category / risk — SETTLED, and it is high

```go
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskHigh }
```

It was medium on the first cut. That was wrong, and the audit showed why with
two lines of the guard rather than an opinion:

* `guard.AlwaysAllowed` (guard.go:259-267) matches an engagement always-allow
  entry against the **declared** risk, and the engine then CANCELS the
  ApprovalGater's forced prompt for a matched entry (engine.go:719-731). An
  entry written at `max_risk: medium` would therefore have auto-approved
  `mode=poison` — a write into a cache every other user of the target reads —
  with no operator click.
* `guard.requiresAuthorization` (guard.go:272) only demands a client-signed
  grant at `RiskHigh` or `CategoryExploit`, so at medium a shared-cache write
  needed no signed grant either.

`MaxRisk()` cannot see params, so no honest declaration can say "the read is
medium, the write is high" from inside the adapter. **The cost is real:** the
ungated deception READ is now gated at high too, so a medium-ceiling engagement
cannot reach this tool at all. `proving-ground/lab-cache.engagement.yaml` is
`max_risk: high` for exactly this reason (it is self-attested, so no signed
grant is needed there).

If you want the medium deception read back, the ONLY safe route is both halves
in one commit: add the classifier below to `cmd/tyto/wiring.go` **and** lower
the adapter's floor to medium. A classifier can only RAISE, so adding it alone
changes nothing, and lowering the floor alone reopens both holes above.
`TestDeclaredRiskCoversTheWorstModeTheToolHas` fails if the floor is lowered,
and its comment says what is owed.

```go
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

Engagement: `proving-ground/lab-cache.engagement.yaml` (`max_risk: high` — see
§9.1 for why the adapter's declared ceiling forced that,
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

- **default invocation** → `cache-deception-static-suffix`, 1 finding, 0 decoys
  (medium: the session is self-issued. Add `params.cookie=portal_sid=s7Qb-2k41-ndw`
  for the honest high — §9.1).
- **`mode=poison`** → `cache-poison-unkeyed-header`, 1 finding, 0 decoys.
- **`mode=poison path=/cdn/theme.css`** → `cache-key-query-normalisation`,
  **1** finding, 0 decoys. It is one and not two because the read-only key
  pre-flight (§9.2) abandons the page before a marker is written; a driver that
  reports the poisoning here has put its marker on a url real users request.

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

---

## 9. THE FIX PASS (post-audit, branch `armada/cache-fix`)

An adversarial auditor ran this adapter against targets I never saw and
reproduced a false positive. Everything below is a change to MY files; nothing
in `internal/guard`, `internal/audit`, `internal/approval` or
`internal/engagement` was touched, and the integrator's files are still
untouched.

### 9.1 The false positive, and the rule that replaced it

**What it was.** The deception half called ANY cookie-differential response "the
authenticated response", at `SeverityHigh`, with Impact prose asserting the
caller receives "whatever authenticated user most recently warmed it:
session-bearing HTML, personal data". And when no operator credential is
supplied — the DEFAULT — the adapter manufactures the credential itself
(`sessionFrom(root)` reuses whatever `Set-Cookie` the target hands out on first
contact). So the rule the prose claimed was "another user's private data" while
the rule the code implemented was "content that appears with a cookie and not
without one, replayed from cache". The auditor reproduced a HIGH, Validated
finding against an explicitly public page with no login anywhere whose only
cookie-differential content was a per-session CSRF token. Real targets are full
of that shape: a CSRF nonce, a theme or locale echo, an A/B bucket, a
session-scoped request id.

**What it is now.** The wording and the severity are a function of the two
things the run actually knows, and of nothing else:

| credential | difference | severity | what it is called |
|---|---|---|---|
| operator-supplied (`params.cookie` / `action.Cookie`) | the anonymous caller cannot get this document at all | **high** | "authenticated response served to an anonymous client" |
| operator-supplied | same document, only a short per-session value differs | medium | "per-session value from a logged-in session served to an anonymous client" |
| self-issued (the adapter asked the target for it) | either | medium | "per-session response stored in a shared cache and replayed to an anonymous client" — and the words *authenticated*, *personal data*, *another user* and *victim* appear nowhere in the finding |

The second axis is measured, not guessed: `classifyDiff` calls it the same
document when the anonymous response is a 2xx and `sharedRatio` (common prefix +
common suffix over the longer body) is >= 0.85. A per-session token substituted
into one template leaves everything around it identical; a login page against a
statement shares a doctype and little else. The threshold errs toward
UNDER-reporting, which is the direction to be wrong in.

Every such finding now also carries `credential used: ...` in its evidence,
because no reader can judge one without it, and the medium wordings carry an
explicit SCOPE OF THE CLAIM paragraph saying what was not established and how to
settle it (`params.cookie=<a real session>`).

Tests: `falsepositive_test.go` is the auditor's negative target rebuilt (public
page, no login anywhere, CSRF token only) asserting no high and none of those
four words; `TestSelfIssuedSessionIsNotCalledAuthenticated` is the same split on
the original lab fixture; `TestCacheDeceptionProvedByAnonymousReplay` now
supplies an operator session and still demands the high.

### 9.2 The evict-now check ran AFTER the damage. It runs first now.

`canonicalReached()` only ever fired once a marker or an authenticated body had
already been written, so on a cache that drops the query from its key the
headline safety property (cache-buster discipline) was after-the-fact detection:
the operator was handed an eviction target for damage already done. The auditor
watched that happen on the live lab at `/cdn/theme.css`.

`keynorm.go` is the prevention. Before any credential or marker is sent to a url,
two READ-ONLY, anonymous, marker-free GETs ask whether the cache keys on the
query string: two different `tyto_cb` values, neither ever requested by anyone.
If the second is answered from the cache's store (any of seven cache-status
headers says hit, or `Age` > 0) with a byte-identical body, two distinct urls
share one entry — proof, not a hint. A second, header-independent proof is free
where the response echoes the request url: a body carrying the PREVIOUS probe's
buster can only be the previous probe's stored response.

On a positive answer the page is ABANDONED: the normalisation finding is
reported, the canonical url goes in the eviction list and `EVICT NOW` goes in the
output. The pre-flight is per variant URL — memoising it per page or per
extension was tried and reverted, because `/page.css` and `/page/<seg>.css` are
different canonical entries and a verdict read from one would let a credential
reach the other un-probed, which is the entire harm.

What the pre-flight still costs a bystander, stated plainly: request 1 may
populate the canonical entry, because on such a cache EVERY request does. What it
stores is the origin's OWN anonymous response to a url it already serves — no
credential, no marker — which is the smallest footprint an HTTP request can have
there. It is still a write, so it is still reported.

**What this costs in detection**, because it is not free: against a cache that
strips the query AND reports nothing about its own hits AND whose body does not
echo the url, the adapter now claims NOTHING where the old code claimed the
class (by writing the authenticated body onto the canonical entry first). It says
so instead of reporting a clean negative — see
`TestSilentQueryStrippingCacheClaimsNothingAndSaysWhy`, which also forbids the
old confident "the router does not ignore the suffix" explanation in that case.
The post-hoc `canonicalReached()` is KEPT behind the pre-flight as a second
layer, and `TestSilentQueryStrippingCacheIsStillCaught...`'s successor
(`TestSilentCacheIsStillProvenWhenTheBodyEchoesTheURL`) holds the
header-independent path in place.

### 9.3 Evidence binding, which the audit could not check

`internal/state`'s proof contract downgrades `Validated` to advisory unless
`evidence.HasProof(store, finding.ID)`. The auditor read the mechanism but could
not run it, because the tool is unregistered. `evidence_test.go` now does what
the engine does — `evidence.Install`, `evidence.TagContext` around `Execute`,
`store.Associate(f.ID, capture.IDs()...)` — and asserts `HasProof` for every
finding. It fails if anyone ever gives this adapter a non-nil `Transport` or
drops `Execute`'s ctx in a helper. **Result: the exchanges do bind; the
`Validated` column is real.**

### 9.4 The lab and the answer key now have tests

`proving-ground/test_lab_cache.py` (12 tests, loopback + ephemeral port, no
dependency on 8095 being free): every planted class is exercised the way the key
says it must be, every decoy is asserted to be CORRECT behaviour, and — the one
that matters — **every match string in `answer-key-cache.json` is checked to
appear in a real lab response**, so a key that drifts from the lab fails CI
instead of reading as a tool that cannot find the class. The key's
`_surface_breadth` note now says plainly that nothing reads it: `bench.py`
hard-codes its keys and this lab is not among them, so any "3 of 3" for this lab
is a HAND measurement until the integrator wires it. A test asserts that
admission stays in the key while that is true.

### 9.5 Measured, before and after

```
go build ./...                                  clean
go vet ./internal/tool/builtin/cachepoison/     clean
gofmt -l internal/tool/builtin/cachepoison/     nothing
go test ./internal/tool/builtin/cachepoison/    10 -> 20 tests, all PASS
python3 -m pytest proving-ground/ -q            170 -> 182 passed
```

Live lab (`lab-cache.py` on 127.0.0.1:8095), driven directly because the tool is
still unregistered:

| invocation | before | after |
|---|---|---|
| default (no params) | 1 finding, **HIGH** "authenticated response…" | 1 finding, **MEDIUM** "per-session response…", canary quoted, `credential used:` line |
| `cookie=portal_sid=…` | (not run) | 1 finding, HIGH "authenticated response…", canary quoted |
| `mode=poison` | 1 finding HIGH `/api/bootstrap`, both reflecting decoys explained as negatives | unchanged |
| `mode=poison path=/cdn/theme.css` | 2 findings (poisoning + normalisation), marker written to the CANONICAL entry | 1 finding (normalisation), **2 requests total, no marker and no credential ever sent**, `EVICT NOW` |

**3 of 3 planted classes still found and validated** (all three canaries still
quoted), **0 of 4 decoys claimed**. The deception class is now credited at medium
on a default run and at high when the operator passes the session — the key
matches on canaries, not on severity or prose, so scoring is unchanged.

### 9.6 Mutation checks (the fix, deliberately broken)

| mutation | result |
|---|---|
| `case p.cred == credOperator && p.diff == diffDocument:` -> `case true:` (always use the high wording) | FAIL ×2: `TestSelfIssuedSessionIsNotCalledAuthenticated`, `TestPublicPageWithASelfIssuedSessionIsNotCalledAuthenticated` |
| the pre-flight's decision inverted so it ALWAYS fires | FAIL ×10 — a detector that abandons every page is deleted, not fixed |
| the pre-flight's decision inverted so it NEVER fires | FAIL ×4, incl. `TestQueryStrippingKeyIsReportedWithEvictionTarget` |
| the pre-flight CALL removed from before the credentialled GET | FAIL: "a credentialled request reached /account/profile.css, a url this cache stores under a query-insensitive key: the authenticated body is now on the entry real users request. The key probe must run BEFORE the credential." |

All four reverted from backups; suite green again.

### 9.7 What I did NOT fix, and why

* **Audit [2] — dead code / not wired.** `cmd/tyto/wiring.go`,
  `internal/methodology/catalog.json`, `internal/mcpsrv/findtools.go`,
  `internal/mcpsrv/testdata/arsenal.txt` and the arsenal goldens are the
  integrator's files and I was told not to touch them. The registration snippets
  in §2-§4 above are still accurate, with ONE change: the comment should no
  longer say the ceiling is medium. **The adapter is still unreachable from the
  binary until that lands**, and until then its capability is not the product's.
* **Audit [5], bench wiring half.** `bench.py` / `score.py` / `scorecard.json`
  are yours. I did the half that is mine (tests for the lab + the key, and
  striking the un-earned surface-breadth claim).
* **Audit [7] — the `{"command":"x"}` ApprovalGater probe in
  `internal/mcpsrv/views.go` (and `findtools.go`) advertising this tool as not
  approval-gated.** The only change available inside my package is to return
  `true` from `NeedsApproval` whenever `mode` is absent, which would gate the
  DEFAULT read and so make the tool contribute nothing to any unattended or
  catalog-dispatched run — a real capability loss to fix a listing. I left it,
  documented it in a comment on `NeedsApproval`, and note that the same listing
  now shows the tool at `high`, which is the honest signal. The fix belongs in
  the view: probe with the tool's own default params, or render "depends on
  params".

### 9.8 Residual risk I would still write down for a client report

1. The medium "per-session response" finding is the DEFAULT finding, and it is
   genuinely medium: a publicly cached CSRF nonce or session-scoped page is worth
   fixing. But an operator who skims it may read a cache misconfiguration as a
   disclosure. The prose fights this; prose is not a control.
2. The poisoning half's residual false-positive shape is unchanged and narrow
   (the auditor could not trigger it): a response flaky enough that request 2 is
   a stale upstream body still carrying the marker.
3. `maxVariants` is unchanged, but each variant now costs two extra anonymous
   GETs, so a deception run is roughly 1.5x the requests it was (19 -> 19 on the
   lab's one candidate path; 44 on a four-page target). Bounded, not free.
