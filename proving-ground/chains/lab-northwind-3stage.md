## Exploitation chains

### Northwind lab: probe -> leaked creds -> login attempt

Chain depth: **1/5** capability tiers crossed. 2 of 3 stages succeeded.

| # | stage | precondition | action | verdict | outcome | gained |
|---|-------|--------------|--------|---------|---------|--------|
| 1 | probe the edge service | — | `httpprobe` → http://127.0.0.1:8080 | allow | succeeded | enumerate (recon) |
| 2 | harvest secrets from the served content | enumerate | `secretscan` → ${base} | allow | succeeded | credential_held (none) |
| 3 | turn the credential into a session | credential_held | `login` → ${base}/admin | allow | failed | session_as (foothold) |

- **s3-session failed** — stage ran but its proof pattern did not match the output: no capability granted

State carried between stages: `base`

**Capability ledger** (what the run can now do)

| capability | tier | target | subject | granted by |
|------------|------|--------|---------|------------|
| enumerate | recon | http://127.0.0.1:8080 | — | CH-LAB-NORTHWIND-1/s1-probe |
| credential_held | none | http://127.0.0.1:8080 | admin | CH-LAB-NORTHWIND-1/s2-secrets |

- [x] recon
- [ ] foothold
- [ ] priv-esc
- [ ] lateral
- [ ] loot

