# Playbook — injection

Goal: find places where input crosses into an interpreter — SQL, a template
engine, the shell, the browser — and prove it with a response the server could
not have produced otherwise.

## Preconditions

Parameters. Injection testing without a parameter inventory finds nothing: run
`webcrawl` and `jsmine` first (the methodology deliberately ranks them as
gateways for exactly this reason). `tyto_state{scope:"graph"}` should show
`param` nodes before you start.

## Order of work

1. **Reflection triage.** `webinject` sweeps the parameters for reflected
   injection and marks which sinks echo input, in what context (HTML body,
   attribute, JS string). Context decides every payload after this.
2. **Template engines.** `ssti` on reflecting parameters: the arithmetic probe
   (`{{7*7}}`, `${7*7}`, `#{7*7}`) distinguishes a template evaluation from a
   plain echo. A positive here is often RCE-adjacent, so it outranks a
   reflected-XSS finding on the same parameter.
3. **SQL.** Boolean and error-based differentials first; `sqlmap` when a
   parameter looks genuinely injectable and the engagement's risk ceiling allows
   it; `sqliexploit` to turn a confirmed injection into extracted evidence. Stop
   at the minimum extraction that proves impact — one row, one version string.
4. **Command execution.** `cmdexec` only on a parameter that already looks like
   it reaches a shell (file names, pings, converters, export features). This is
   `exploit`-category, `RiskHigh`: it needs a verified authorization grant for
   the target, and the guard will say so plainly if it does not have one.
5. **The blind half of every class.** Any injection that leaves no in-band
   response change needs an out-of-band witness: `oobcheck` registers a
   collaborator-style callback so blind SSRF, blind RCE, OOB SQLi and blind XSS
   become observable. Never record a blind class as "not present" without having
   run an OOB probe — absence of a response change is not absence of the bug.
6. **Signatures last.** `nucleiscan` and `nikto` catch the known-template cases
   you have not thought of. They are slow and noisy, so they confirm rather than
   lead.

## Evidence that holds up

The payload, the parameter, the response that proves interpretation (the
computed `49`, the error naming the engine, the extracted version string, the
callback hit with its correlation id), and the request that reproduces it.

## Done when

Every reflecting parameter has been tested for template and SQL contexts, every
plausible shell sink has been considered, each blind class has an OOB probe
recorded against it, and every positive carries reproducible evidence.

## Notes

- Payload volume is not progress. One correct context-aware payload beats fifty
  generic ones and leaves a far smaller footprint in the target's logs.
- `exploit`-tier tools are gated for a reason. If one is denied, read the
  remediation: it names what the guard wanted (usually a grant for that target),
  which is a decision for the human, not something to route around.
