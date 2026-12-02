# Playbook — secrets and exposure

Goal: find the credential, key or internal detail the target published by
accident. This class is cheap, passive and disproportionately high-impact: a
leaked key is not a "potential" vulnerability, it is access.

## Order of work

1. **Served source control.** `dotgit` for an exposed `.git` directory. A
   readable `.git` is the whole source tree plus its history, which usually means
   the secrets that were committed and later "removed".
2. **The JS bundles.** `jsmine` extracts endpoints, parameter names and embedded
   constants from JavaScript. Front-end bundles are where API keys go to die:
   analytics keys, map keys, cloud SDK keys, signing secrets that were only ever
   meant for the server.
3. **Sweep every response.** `secretscan` over crawled responses for key-shaped
   material: cloud access keys, bearer tokens, private-key headers, connection
   strings with inline passwords.
4. **Server chattiness.** `webcheck` for disclosure in headers and error pages —
   stack traces, internal paths, framework versions, backend hostnames. Each one
   is both a finding and an input to `cvematch`.
5. **Documents and defaults.** `apidocs` specs often embed example tokens that
   are real. Backup and editor leftovers (`.bak`, `.old`, `~`, `.swp`) found by
   `webdiscover` carry configuration.
6. **The DNS and mail surface.** `dnsenum` for records that name internal
   infrastructure; `emailsec` for SPF/DKIM/DMARC gaps that make the domain
   spoofable. Both are passive.
7. **Dependencies.** `trivyscan` where a repository, filesystem or container
   image is in scope: a vulnerable or secret-bearing dependency is the same class
   arriving through the supply chain.

## Handling what you find

- Record a secret as a `credential` node by its NON-SECRET label. The secret
  value belongs in the evidence store, never in a rationale, a title or a
  playbook note — and the credential view is redacted for exactly this reason.
- **Validate before escalating, within scope.** A key is a finding either way;
  whether it still works changes the severity, and testing it may be out of
  scope. If the service it authenticates is not in scope, report the exposure and
  stop. The guard will deny the test regardless, and that denial is correct.

## Done when

`.git`, the JS bundles, the crawled response corpus, the error pages and the DNS
records have all been swept, and every hit is recorded with its label, its
source and whether its validity was established or deliberately not tested.

## Notes

- This whole playbook is passive or low-risk. It is the right thing to run first
  on a new target: it costs almost nothing and sometimes ends the engagement.
- Do not report a public key, a CSP nonce or a versioned asset hash as a secret.
  A false positive here burns the report's credibility for the real ones.
