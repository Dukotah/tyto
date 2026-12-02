# Playbook — Active Directory and identity enumeration

Goal: from one reachable Windows host or domain controller, learn the domain's
users, groups, shares and service accounts — read-only — and identify the
credential material that is obtainable without exploitation.

## Preconditions

A reachable host with identity-tier services: `portscan` showing 139/445 (SMB),
389/636 (LDAP), 88 (Kerberos), 3389 (RDP). Domain credentials, if you have them,
change everything: most of this is far more productive authenticated.

## Order of work

1. **Shares and sessions.** `smbenum` for share enumeration and null-session
   reach. A readable share is both a finding and a file corpus: run the secrets
   playbook over whatever you can read from it.
2. **The directory.** `ldapenum` for users, groups, computers and the domain
   policy. Anonymous or authenticated bind both answer useful questions; record
   each principal as an `identity` node so later steps have something to aim at.
3. **Service accounts.** `kerberoast` requests service tickets for accounts with
   an SPN and captures the encrypted blob. This is read-only against the KDC: it
   asks for a ticket the protocol is designed to hand out. The *cracking* of the
   captured material happens offline, outside the engagement's live surface.
4. **Password policy before any guessing.** Read the lockout policy from step 2
   FIRST. `hydra` and `defaultcreds` are `identity`-category and `RiskHigh`, and
   an unthrottled spray against a domain with lockout is an availability
   incident, not a test. One password, many users, respecting the window — never
   many passwords against one user.
5. **The path, not the inventory.** An enumeration dump is not a finding; the
   chain from what you own to Domain Admins is. `adpath` takes the collected
   dataset (BloodHound-shaped JSON, by URL or file), builds the control graph
   from the edges it declares, and computes the SHORTEST path from an owned
   principal to a domain-admin-equivalent group. It is offline analysis: no
   LDAP write, no Kerberos exchange, no credential. Report the hops with the
   edge type on each one, and treat containment edges as structure, not
   control. Fix the shortest path first.
6. **Exposure of what you learned.** Cross-reference discovered usernames against
   the web surface (the authz playbook): the same account names usually work
   there, and that path is quieter than the domain one.

## Evidence that holds up

Named principals, the exact share or directory object, how it was reached
(anonymous versus authenticated), and for roasting the SPN and the account —
never the captured hash material in a model-facing field. Credentials go to the
credential store by label; the store redacts them for a reason.

## Done when

Shares, directory principals and SPN-bearing accounts are enumerated and in the
graph, the password policy is recorded, and any guessing was bounded by that
policy or deliberately skipped with the reason written down.

## Notes

- Everything in steps 1-3 is read-only enumeration. Steps 4-5 are where a run
  can do real damage; the approval gate on them is the point, not friction to be
  engineered away.
- Domain work is extremely loud in event logs. If the engagement values stealth,
  say so in the rationale and prefer LDAP reads over SMB sessions.
