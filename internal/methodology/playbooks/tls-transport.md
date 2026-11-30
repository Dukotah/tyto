# Playbook — transport and TLS

Goal: establish whether the connection itself is trustworthy, and collect the
certificate facts that other playbooks depend on.

## Order of work

1. **The quick pass.** `tlscheck` on every TLS service: certificate subject and
   SANs, expiry, issuer, protocol versions and the negotiated cipher. Cheap,
   native, and it populates the certificate facts the rest of the run reuses.
2. **The SANs are recon.** Every name in the certificate is a hostname the
   operator may not have told you about. Feed them back into the cloud-enum
   playbook and check each against `tyto_scope` before touching it.
3. **The deep pass, when it matters.** `testssl` for the full protocol and cipher
   audit — legacy protocol support, renegotiation, downgrade exposure. It is a
   slow shell-out, so run it once on the services that matter rather than on
   everything.
4. **What TLS implies for the HTTP layer.** `webcheck` for HSTS; a site that
   redirects to HTTPS without HSTS is still downgradeable. `cookieaudit` for
   session cookies missing `Secure`, which makes the redirect moot.
5. **Mixed signals.** An expired or self-signed certificate on an internal name
   is usually a hygiene finding; on a public login page it is a credible
   interception path. Severity depends on what the endpoint does, so record what
   the endpoint does.

## Done when

Every TLS service has a certificate record with expiry and issuer, the SANs have
been harvested and scope-checked, HSTS and cookie flags are recorded, and any
legacy protocol support is a finding with the service it affects named.

## Notes

- All of this is passive or low-risk. There is no reason to skip it, and the SAN
  harvest alone frequently pays for the whole step.
- Do not report a valid certificate as a finding because the grade is not A+.
  Report what an attacker can actually do with it.
