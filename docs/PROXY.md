# `tyto proxy` — scoped interception

A scanner tests the surface it can guess at. A human — or a headless browser —
driving the real application walks the surface that *exists*: the XHR endpoints
an SPA builds at runtime, the parameters only a logged-in user reaches, the form
fields behind a wizard. `tyto proxy` puts tyto in the middle of that session so
it learns that surface, archives the traffic as evidence, and can carry a real
authenticated session into the scan that follows.

Interception archives in-scope exchanges and learns endpoints + parameters
(item E4). Request rewriting (E5) and named sessions (E6) are documented below
as they land.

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
