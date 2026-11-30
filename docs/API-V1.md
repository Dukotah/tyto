# tyto console API — v1

**Status:** implemented (ARMADA-100 item **J3**) · **Version:** `v1` ·
**Mount:** `/api/v1` · **Package:** [`internal/consoleapi`](../internal/consoleapi)
· **Projection:** [`internal/readmodel`](../internal/readmodel)

This is the versioned HTTP read API the operator console is built on. It exists so
the console never has to invent its own view of a run.

## The three rules this API is built to keep

1. **One source of truth.** Every payload comes from `internal/readmodel`, the
   single read-side projection over engagement + state + evidence + the pending
   approval set. The MCP read tools (`tyto_scope`, `tyto_findings`, `tyto_report`)
   describe the same data; the read model is where that data is shaped, once.
   `internal/consoleapi` imports **no** domain package — not `internal/state`,
   not `internal/engagement`, not `internal/evidence`, not `internal/guard` —
   and a test (`TestHandlerLayerHasNoDomainImports`) fails the build if that
   changes.
2. **No business logic in the handler layer.** A handler reads params, calls one
   `Source` method, and encodes the result. Filtering, ordering, derived fields
   and redaction live in the read model. `TestNoHandlerComputesDerivedState`
   fails a handler that loops over data.
3. **Read-only, deliberately.** Every route is a `GET`. There is **no** endpoint
   that approves a gated action, edits a finding or starts a run. Clearing an
   approval stays in the Scope Guard / approval-gate path (items A6, D1, J5);
   a second door on that gate would be a weaker door. A write verb on a real
   path returns `405` with `Allow: GET`.

## Endpoints

| Method | Path | Payload kind | Console view | Description |
| --- | --- | --- | --- | --- |
| `GET` | `/api/v1/` | `index` | boot | This index: API version and every route. |
| `GET` | `/api/v1/approvals` | `approval_list` | approval inbox (J5) | Gated actions waiting on a human. Read-only: clearing one is the approval gate's job. |
| `GET` | `/api/v1/approvals/{id}` | `approval` | approval detail (J5) | One pending approval request. |
| `GET` | `/api/v1/assets` | `asset_list` | asset graph + coverage (J6) | Asset graph nodes. Optional ?kind= filter. |
| `GET` | `/api/v1/assets/{id}` | `asset` | asset detail (J6) | One asset node (by the URL-safe `id` from the list) with its outbound edges and coverage anchors. |
| `GET` | `/api/v1/evidence/{id}` | `evidence` | evidence viewer (J7) | One captured request/response pair by evidence ID. |
| `GET` | `/api/v1/findings` | `finding_list` | findings workspace (J7) | Findings, severity-descending. Optional ?severity=, ?validated=, ?target= filters. |
| `GET` | `/api/v1/findings/{id}` | `finding` | finding detail (J7) | One finding with its evidence IDs. |
| `GET` | `/api/v1/findings/{id}/evidence` | `evidence_list` | evidence inline (J7) | Captured request/response pairs for one finding. |
| `GET` | `/api/v1/run` | `run` | run header / live run (J4) | Run header: engagement, authorization, scope, rules of engagement, counts. |

The table above is generated from `consoleapi.Routes()`, and
`TestDocsMatchRouteTable` compares this file against it — a new endpoint without
documentation fails the tests. `GET /api/v1/` returns the same table as JSON, so
a console can discover the surface at boot.

## Envelope

Every success response:

```json
{ "api_version": "v1", "kind": "finding_list", "count": 2, "data": [ ... ] }
```

`count` is present on list kinds only (`index`, `asset_list`, `finding_list`,
`evidence_list`, `approval_list`). Every response carries
`X-Tyto-Api-Version: v1` and `Cache-Control: no-store` (live run state; a cached
copy is a wrong copy).

Every error response:

```json
{ "api_version": "v1", "kind": "error", "error": "readmodel: not found", "status": 404 }
```

| Status | When |
| --- | --- |
| `200` | the projection answered |
| `400` | a malformed query parameter (e.g. `?validated=maybe`) |
| `404` | unknown id/key, or an unknown path under `/api/v1/` (JSON, never HTML) |
| `405` | a write verb on a real path — the API is read-only |
| `409` | no engagement is loaded yet, so there is no run to project. Collections still answer `200` with `count: 0`, so the console can boot before `engage`. |

## What the payloads deliberately do not contain

- **Credential secrets.** Credentials are counted in `run.counts.credentials`
  and projected nowhere else. No secret, hash, or username leaves through this
  API (`TestNoCredentialSecretIsProjected`).
- **Signed-grant key material.** The authorization block reports mode,
  attestation and a grant *count*, never the client public key or a signature.
- **A way to act.** No approve, no retest, no run control.

## Filters

| Endpoint | Query params |
| --- | --- |
| `/api/v1/assets` | `kind=` (one of the graph's asset kinds: `root_domain`, `subdomain`, `ip`, `service`, `endpoint`, `param`, `form`, `credential`, `identity`, `finding`) |
| `/api/v1/findings` | `severity=` (`info`…`critical`, case-insensitive), `validated=` (bool), `target=` |

Parsing happens in the handler; the filtering itself happens in
`readmodel.FindingQuery` / `readmodel.Source.Assets`, so every transport filters
identically.

## Mounting it

```go
mux.Handle(consoleapi.Prefix+"/", consoleapi.New(&readmodel.Source{
    Eng: eng, St: st, Ev: evidenceStore, Appr: pendingApprovals,
    Status: func() string { return status },
}))
```

`readmodel.Source` tolerates nil dependencies: no engagement yields `409` on
`/run`, a nil evidence store yields empty evidence lists, a nil `ApprovalReader`
yields no pending approvals. A half-configured server renders an empty console,
not an error banner.

## Known dependency: item J1

The front end is **not** in this pass (that is item J2). This API was built
without touching `site/index.html` or `server.json`, because ARMADA-100 item
**J1** records `origin/feat/dashboard-and-capabilities` as unreconciled — that
branch deleted `server.json` and gutted `site/index.html`. J1 has to land a
decision before any console markup is written on top of this API.

The legacy, unversioned `/api/*` handlers in `tyto serve` are untouched and still
serve the existing embedded page. New console work reads `v1` only.
