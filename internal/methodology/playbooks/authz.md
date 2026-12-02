# Playbook — authorization and access control

Goal: prove that the application enforces who may see and do what. Authz bugs
are the highest-value class in modern web targets because they are invisible to
signature scanners: the server answers 200 to a perfectly well-formed request.

## Preconditions

- An endpoint inventory with parameters (see the api-recon playbook).
- At least one identity. `login` establishes a session from supplied
  credentials; `defaultcreds` tries vendor defaults; a credential the operator
  provides is better than either. Record identities as `identity` nodes and
  secrets as `credential` nodes — never paste a secret into a rationale.

## Order of work

1. **Build the matrix.** For each interesting endpoint, you want the response
   for: anonymous, identity A, and (where it exists) identity B. The interesting
   endpoints are the ones that take an object identifier.
2. **Differential, not vibes.** `accesscontrol` runs the GET-only differential:
   authenticated versus anonymous, and object-id mutation across identities. It
   refutes by default — a difference in length alone is not a finding, a
   difference in *content ownership* is.
3. **Horizontal first (IDOR).** Mutate the identifier, keep the session.
   `idorprobe` is the one that does this properly: it takes an archived
   id-bearing endpoint, walks the identifier over a bounded adjacent range, and
   reports a 200 whose content belongs to someone else — plus how many ids were
   correctly refused. It matters because the only object you are ever handed is
   your own, so the cross-tenant record is always an id nothing linked.
   `authmatrix` is its complement: it varies the IDENTITY at a fixed object and
   also catches forced browsing and BFLA. Capture the evidence that proves
   ownership (a name, an email, a tenant that is not yours).
4. **Vertical next.** Reach an admin-only route with a non-admin session. The
   undocumented routes from `jsmine` are the best candidates: admin UIs are
   often protected in the front end only.
5. **Then the session itself.** `jwtcheck` for `alg:none`, a weak or absent
   signature, and claims the server trusts without verifying (role, tenant, sub).
   `cookieaudit` for missing `HttpOnly`/`Secure`/`SameSite`, which decides
   whether an XSS finding escalates to session theft.
6. **Watch the side doors.** `corscheck` for an origin policy that lets another
   site read authenticated responses; `redircheck` for a redirect that leaks a
   token in the `Referer`.

## Evidence that holds up

A report-grade authz finding names: the endpoint, the two identities, the exact
request difference, and the field that proves the data belonged to someone else.
Anything less gets refuted during triage, and rightly so.

## Done when

Every object-identifier endpoint has been tried across the identities you hold,
every admin-only route has been tried with a lesser session, and each result is
either a finding with ownership evidence or a recorded refutation. A silent
"nothing found" with no refutations means the matrix was never built.

## Notes

- `accesscontrol` is `RiskMedium` because reading another object is a real read.
  That is the intended cost of testing authz; it is not a reason to skip it.
- Never attempt a state-changing authz test (DELETE on another tenant's object)
  as a first move. Prove the read, report it, and let the owner decide.
