# Playbook — cloud and external surface enumeration

Goal: map the target's footprint beyond the one host you were given — the
subdomains, the storage buckets, the metadata reachable from a server-side
request — and decide which of it is in scope.

**Read this first:** tyto has no dedicated cloud-provider adapters. This
playbook is deliberately explicit about which steps are covered by an armed tool
and which need `tyto_kali` (the whole Kali distro, contained to the Kali VM).
A playbook that pretends to coverage it does not have is worse than one that
says "do this part by hand".

## Order of work

1. **Expand the name surface.** `subfinder` for passive subdomain enumeration
   (no traffic to the target), then `dnsenum` for records on what it finds.
   `gobuster` in DNS mode when a brute-force pass is justified.
2. **Check for danglers.** `subtakeover` on every discovered `endpoint`: a CNAME
   pointing at a deprovisioned provider resource is a takeover, and it is a
   finding you can prove without touching the provider.
3. **Resolve and sort by scope.** Everything resolved goes into the graph as
   `subdomain` / `ip` nodes. Then check it against `tyto_scope`. Out-of-scope
   discoveries are recorded as leads and nothing else — the guard will deny them
   and that is the system working, not an obstacle.
4. **Fingerprint what is in scope.** `httpprobe` and `whatweb` across the live
   set to find the provider edge (storage endpoints, function URLs, load
   balancers) from headers and error bodies.
5. **Server-side request reach (SSRF).** This is the real cloud risk: if an
   in-scope application fetches a URL you control the value of, the provider
   metadata service may be reachable from it. Use `oobcheck` to prove the
   server-side fetch happens at all, via an out-of-band callback, BEFORE you
   theorize about what it can reach. A proven blind SSRF is already a finding.
6. **By hand, via `tyto_kali`.** Provider-specific enumeration — storage bucket
   listing, IAM or role reconnaissance, provider CLIs — has no adapter here. Run
   it through `tyto_kali` with a rationale, and expect the mutating parts to be
   approval-gated. Keep every target in scope.

## Done when

The name surface is enumerated and recorded, every endpoint has a takeover
check, the in-scope subset is fingerprinted, and SSRF reach is either proven
out-of-band or recorded as probed-and-negative.

## Notes

- Passive first, always: `subfinder` sends nothing to the target.
- Cloud work tempts scope drift harder than anything else in this playbook set,
  because provider infrastructure is shared. Out of scope is out of scope even
  when it is obviously the same owner. Ask through the proper channel instead of
  widening it yourself.
