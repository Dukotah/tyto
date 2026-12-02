# `tyto proxy` — scoped interception, request rewriting, named sessions

A scanner tests the surface it can guess at. A human — or a headless browser —
driving the real application walks the surface that *exists*: the XHR endpoints
an SPA builds at runtime, the parameters only a logged-in user reaches, the form
fields behind a wizard. `tyto proxy` puts tyto in the middle of that session so
it learns that surface, archives the traffic as evidence, and can carry a real
authenticated session into the scan that follows.

Interception archives in-scope exchanges and learns endpoints + parameters
(item E4); request rewriting is the declarative `match -> mutate` engine
(item E5); named sessions carry a real authenticated identity into the scan
with liveness detection and re-auth (item E6).

---

## 1. Browse the target, teach tyto its surface

```bash
tyto proxy -e proving-ground/lab-northwind.engagement.yaml \
  --addr 127.0.0.1:8099 \
  --state lab.state.json \
  --har-out lab-browse.har
```

Point a browser's HTTP *and* HTTPS proxy at `--addr` and use the application.
Every in-scope exchange is archived into the same HTTP archive a scan writes to
(same redaction, same 64 KiB body cap, same content hashing, same HAR 1.2
export) and learned into the asset graph:

```
200 GET    http://127.0.0.1:8080/item?id=1  [archived]
200 POST   http://127.0.0.1:8080/admin  [archived]

proxy summary
  exchanges archived        7
  new endpoints learned     6
  new parameters learned    6

surface now in the graph (6 endpoints):
  GET http://127.0.0.1:8080/item  params: id
  POST http://127.0.0.1:8080/admin  params: password, username
```

With `--state`, that surface is written as a snapshot, so the scan that follows
starts from what the browser walked:

```bash
tyto run -e lab.engagement.yaml --state lab.state.json --resume
```

### What is and is not recorded

- **Scope decides what gets written down, not what may happen.** Out-of-scope
  requests are forwarded so the browser keeps working, and are never archived
  and never learned. The proxy adds **no** denial: it issues no requests of its
  own, and anything tyto later *does* with the learned surface goes through the
  Scope Guard exactly as before.
- **Out-of-scope HTTPS is tunnelled blind** — relayed, never decrypted. tyto
  does not break TLS it is not authorized to record.
- **No engagement, nothing recorded.** A proxy started without a scope records
  zero exchanges rather than putting a stranger's traffic in a client's file.
- **Parameter names are learned; parameter values never are.** The graph needs
  to know that `/admin` takes `password`, not what the operator typed into it.

### Intercepting HTTPS

Interception needs a certificate the browser accepts. tyto generates a CA per
run, in memory, valid 30 days — there is no shipped private key that would let
anyone holding the binary impersonate a site to a machine that once trusted
tyto.

```bash
tyto proxy -e eng.yaml --ca-out tyto-ca.pem
```

Trust `tyto-ca.pem` in the browser you will drive (and only there). Use
`--no-tls-intercept` to tunnel every CONNECT blind.

---

## 2. Request-rewrite rules (`--rewrite rules.yaml`)

A small declarative engine: each rule has a `match` and a set of mutations.
Rules are applied in file order to in-scope requests only, and every firing is
traced.

```yaml
rules:
  - name: inject-bearer
    match:
      hosts: ["127.0.0.1:8080"]
      path_prefix: /api
    set_headers:
      Authorization: "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"

  - name: switch-tenant
    match:
      has_query: tenant
    set_query:
      tenant: "2"

  - name: pin-session
    match: {}
    set_headers:
      Cookie: "session=1a2b3c4d"
```

Match keys: `hosts`, `methods`, `path_prefix`, `path_regex`, `has_query`,
`has_header`, `header_equals`, `body_contains`. An empty `match` matches every
in-scope request. Mutations: `set_headers`, `remove_headers`, `set_query`,
`remove_query`, `set_form`, `remove_form`, `body_replace` (`from`/`to` pairs).

The trace names the rule and the fields it changed, never the values — a rule
that injects a bearer token must not print the token:

```
  rewrite rules fired       3
    GET http://127.0.0.1:8080/api/user -> inject-bearer
```

Validate a rule file without running anything:

```bash
tyto proxy --check-rewrite rules.yaml
```

---

## 3. Named sessions (`--sessions sessions.yaml`)

Authenticated scanning degrades silently: the session expires, every
authenticated route starts answering 302-to-login, and the scan reports a clean
bill of health for a surface it never saw. Named sessions make that failure
loud.

```yaml
sessions:
  - name: portal-admin
    host: 127.0.0.1:8080
    cookie: "session=1a2b3c4d"
    headers:
      X-Tenant: "1"
    liveness:
      url: http://127.0.0.1:8080/account
      expect_status: [200]
      dead_if_status: [401, 403, 302]
      dead_if_body_contains: "Sign in"
    reauth:
      url: http://127.0.0.1:8080/login
      method: POST
      form:
        username: admin
        password: Password123!
      cookie_name: session
```

- `tyto proxy -e eng.yaml --sessions f.yaml --session-check` probes every
  session once and prints `live` / `renewed` / `DEAD` with the reason:

  ```
  portal-api       127.0.0.1    LIVE — HTTP 200 and the probe's expectations hold
  portal-admin     127.0.0.1    DEAD — HTTP 200 but the body contains the dead marker "Admin Login"; no reauth configured
  ```

  That second line is the whole point: HTTP 200, no error, and the session is
  gone. `expect_status: [200]` alone would have called it live.
- `tyto proxy --sessions f.yaml --session <name>` pins a session's credential
  onto every in-scope request, so a browser (or a headless one) drives the app
  as that identity. Rewrite rules run after the pin, so a rule can override it.
- A session with a `reauth` block is renewed automatically when the probe says
  it is dead; if re-auth does not produce a fresh credential, the session is
  reported **dead** rather than quietly used.
- `tyto run --sessions f.yaml` probes every session before the loop starts
  (a credential that is already dead is reported at minute zero, not inferred
  from an empty report an hour later), injects a live session's cookie into
  in-scope actions, and annotates the result of any action whose host had NO
  live session:

  ```
  DONE  cookieaudit  http://127.0.0.1:8080  — SESSION DEAD (portal-admin @ 127.0.0.1):
    HTTP 200 but the body contains the dead marker "Admin Login" — UNAUTHENTICATED
    result; empty findings here prove nothing.
  ```

  The annotation is a warning, **not a gate**: the action still runs, is still
  scope-checked, and nothing new is denied or sent for approval. If several
  identities cover a host and any one of them is live, nothing is annotated.
- A liveness probe and a re-auth are requests **tyto** issues, so a session
  whose URLs the engagement scope does not contain has both disabled (reported
  `unknown`, credential still used) rather than being probed out of scope.
- A sessions file holds live credentials and is refused unless it is mode 600.

Session secrets are redacted everywhere they are printed or logged.
