# Playbook — API recon

Goal: turn "there is an HTTP service here" into a list of concrete operations,
parameters and auth boundaries that the injection and authz playbooks can
attack. Recon that does not end in parameters is wasted work.

## Order of work

1. **Fingerprint the service.** `httpprobe` on the service asset: status, title,
   server header, redirect chain. Note the framework — it decides which template
   and injection payloads are plausible later.
2. **Ask for the spec before guessing.** `apidocs` looks for OpenAPI/Swagger
   documents (`/openapi.json`, `/swagger.json`, `/v2/api-docs`, the UI bundles).
   A found spec is the single highest-value artefact in the whole engagement: it
   enumerates every documented operation, its parameters and its auth
   requirement, with no guessing and no noise.
3. **GraphQL is its own door.** `graphqlcheck` tests introspection. An
   introspectable schema is the spec; a disabled one still leaks through field
   suggestions in error messages.
4. **Crawl for what is not documented.** `webcrawl` for links and forms,
   `jsmine` for endpoints and parameter names baked into JS bundles, and
   `spacrawl` where the app only builds its routes after render. Undocumented
   endpoints are where authz bugs live, because nobody reviewed them.
5. **Fill the gaps by fuzzing, last.** `webdiscover` or `dirfuzz` for content
   discovery; `ffuf`/`gobuster` when a bigger wordlist is justified. This is the
   loudest and least precise step — do it after steps 2-4 have been exhausted.
6. **Check what the verbs allow.** `httpmethods` per interesting path: a PUT or
   DELETE the UI never calls is a finding in waiting.
7. **Spend the credential you were given, or the one you recovered.**
   `httpfetch` GETs a path with headers you name as `header.<Name>` params
   (`header.Authorization`, `header.X-Api-Key`, a token a chain stage carried
   out of the stage below it). It issues a control request without your headers
   first, so what it reports is the pair — refused without, served with — and
   not just "I sent a token and got a 200". Header values that look like
   credentials are redacted in the result and in the report; the header name is
   shown, because the name is the observation. This is the only adapter that can
   test an authenticated API at all: everything above runs as an anonymous
   caller or on an engine-injected session cookie.

## What to record

- Every endpoint as an `endpoint` asset, every parameter as a `param` on it. A
  parameter that is not in the graph will not be tested by anything downstream.
- Which endpoints answered unauthenticated and which demanded a session. That
  split IS the authz test matrix.
- The framework and its version, for `cvematch` and `exploitdb`.

## Done when

Every documented operation from the spec is an endpoint in the graph with its
parameters attached, the unauthenticated/authenticated split is recorded, and
`tyto_state{scope:"frontier"}` shows open directions rather than an empty
frontier. If the frontier is empty after this playbook, recon failed — go back
to step 4, do not move on to exploitation.

## Notes

- Scope: a spec often documents hosts that are NOT in the engagement scope. The
  guard will deny them. Do not chase them; record them as out-of-scope leads.
- Everything here is read-only or low-risk. If a step wants approval, something
  about the target or the risk ceiling is not what you think it is — read the
  deny remediation rather than retrying with `approve:true`.
