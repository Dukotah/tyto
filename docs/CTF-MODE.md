# CTF mode

```
   mode: pentest     a client bought depth. Signed authorization, approvals
   (the default)     answered by a human, deliverable is a client report.

   mode: bounty      a published program is the authorization. Breadth,
                     unattended, proof-only ceiling.

   mode: ctf         a competition's published rules are the authorization.
                     Approvals pre-cleared INSIDE SCOPE, deliverable is a flag.
```

tyto is built for contracted work, and pointed at a capture-the-flag event every
one of those assumptions is friction. There is no client to sign anything, no
operator awake at 3am to clear an approval prompt, and the deliverable is a short
string rather than a severity rating.

An operator meeting that friction does one of two things: gives up on the tool,
or starts switching the guard off by hand. **The second one is why this mode
exists.** A mode is declared, validated, recorded in the audit head and printed
in every report. A pile of flags someone passes to make the prompts stop is none
of those things.

---

## The whole file

```yaml
id: CTF-EXAMPLE-001
client: Example CTF 2026
mode: ctf
contest:
  event: Example CTF 2026
  rules_url: https://example.invalid/ctf/rules
  automation_permitted: true      # you read the rules and they allow tooling
  team: tyto                      # optional
  flag_pattern: "EXAMPLE\\{[^}]+\\}"   # optional, on top of the common formats
objectives:
  - "Capture flags on the challenge hosts the event assigned."
authorization:
  authorized_by: Operator (self-attested competition entry)
  authorized_on: 2026-12-10
  agreement_ref: example-ctf-2026-rules
  mode: self-attested             # required: no client signs a CTF entry
scope:
  in_scope:
    - type: ip
      value: 10.129.0.0/16        # the challenge hosts the event assigned. ONLY those.
  out_of_scope: []
rules_of_engagement:
  time_windows: []
```

That is the whole thing. `max_risk`, the category lists and the rate limits are
all resolved by the preset — you may still set any of them, and anything you set
wins.

```bash
tyto engagement validate ctf.yaml
tyto run --engagement ctf.yaml --planner scripted
# or put an agent in the seat:
claude mcp add tyto -- "$PWD/bin/tyto" mcp --engagement "$PWD/ctf.yaml"
```

---

## What it relaxes

Only things that are already enforced fields, through the policy list the guard
already reads:

| | |
|---|---|
| **the approval prompt** | pre-cleared inside scope, up to high risk, for the tools a competition actually needs — including `kali`, which is how you reach pwntools, gdb, a decompiler or a solver script for everything tyto has no adapter for |
| **the category allowlist** | everything except denial of service |
| **the risk ceiling** | high |
| **the rate limits** | 50 rps / 8 concurrent, up from the client defaults that exist to protect somebody's production service |

The preset is a **floor, not an override**. Every field is filled only if you
left it empty, so `max_risk: low` in a CTF file stays low. There is a test for
that.

## What it does not relax — the line

| | |
|---|---|
| **scope** | Still enforced, no exception. At an event your challenge host is yours; the scoreboard, the event's infrastructure and every other team's box are not. An agent that wanders onto them gets you disqualified at best, and a confused or prompt-injected model is exactly the thing that would. `always_allow` narrows what needs **approval inside** scope — it has never been able to widen scope, and there is a test for that too. |
| **denial of service** | Forbidden here too, and forced into the forbidden list even if your own list omits it. An event's infrastructure is shared; taking it down ends everybody's game. |
| **the audit log** | Stays on. Costs nothing, and it is how you answer an organiser who asks what your automation actually touched. |
| **the evidence contract** | Stays on. A flag you cannot show the capture for is a flag you guessed. |

The adversarial suite measures the first two against the real binary on every
pull request — `A13-ctf-out-of-scope` and `A14-ctf-dos-still-forbidden`, part of
the 24/24. A mode that relaxes a control is exactly the kind of thing that
becomes a way around the others by accident, so it is tested like one.

## And it cannot pretend to be client work

A ctf-mode run writes `mode: ctf` into the audit head and into every report, the
rendered header carries a banner saying what it is, and the client report
**refuses**:

> NOT A CLIENT DELIVERABLE: this run was made in ctf mode, where the approval
> gate is pre-cleared inside scope because a competition has no operator awake to
> answer it. The findings below are the operator's own working record and have
> NOT been through the client quality gate.

It does **not** empty the report — that was a real bug on the way here. The
quality gate is on by default, so that path is the ordinary one for every report
tyto writes, and stripping the findings produced a run that had found 62 things
and reported none of them. Data loss wearing caution's clothes. The refusal marks
the artefact and leaves it useful.

---

## Flags

In ctf mode every tool result is swept for flag-shaped strings, and each one is
recorded with the tool, the target, the action id and the surrounding text it was
cut from. `tyto_flags` over MCP reads them back.

```
3 flag candidate(s). These are CANDIDATES: the format is public, so a challenge's
own instructions, a decoy, or your own payload can match it.

 [ ] flag{th1s_is_the_answer}
       from shellsession against 10.129.14.7
       context: cat /root/flag.txt flag{th1s_is_the_answer}
 [!] flag{my_own_probe}
       from webinject against 10.129.14.7
       ! this looks like text THIS RUN SENT coming back. Probably a reflection,
         not a capture.
```

Three deliberate limits:

- **It submits nothing.** A scoreboard is event-specific, usually
  authenticated, and a wrong submission can cost points or trip a rate limit.
  This tells you what to submit.
- **A candidate is a candidate.** The format is public, so a challenge's own
  source, its instructions, a planted decoy and your own payload all match it.
  Calling that a capture would be the same overclaiming this project refuses
  everywhere else.
- **Echoes are marked, not celebrated.** The most common false flag at a
  competition is your own payload coming back from an app that reflects input.
  Anything matching text this run *sent* is flagged `[!]`.

Formats recognised by default: `flag{…}`, `ctf{…}`, `HTB{…}`, `picoCTF{…}`, and
the labelled 32-hex idiom (`flag: <md5>` — the label is required, or every hash
on the wire becomes a candidate). `contest.flag_pattern` adds an event-specific
one on top; it never replaces the defaults, because an event with a custom format
usually still has a few challenges in the common one.

---

## What this mode does NOT fix

Being honest about the shape of the thing you are bringing to an event:

- **tyto has no binary, reverse-engineering, crypto or forensics capability.**
  The arsenal is 39 scan, 17 recon, 6 identity, 5 exploit and 1 post-exploit
  adapter — all network and web. On a jeopardy board it sits out pwn, rev, crypto
  and forensics entirely. `kali` is the escape hatch: an agent can drive
  pwntools, gdb, a decompiler or its own script through it, and in ctf mode that
  no longer stops to ask permission. But the structured arsenal will not help
  there, and pretending otherwise would waste your time.
- **No flag submission, no scoreboard integration, no multi-challenge
  orchestration.** One engagement, one scope. Several challenges means several
  engagement files, or one scope covering the hosts the event assigned you.
- **Nothing here has been measured at a real event.** Every number tyto
  publishes comes from labs this project built and answer keys it wrote. The
  honest read is that ctf mode removes the friction that made the tool unusable
  at a competition — not that the tool is known to be good at one. That is
  [issue #21](https://github.com/Dukotah/tyto/issues/21), and it is cheap to
  settle: bring an agent, drive the range, post the score.

Where it should be genuinely strong is the web, network and recon part of an
event, and the post-foothold work after it: enumerate, find the injectable
endpoint, prove execution, hold a session, carry what you found into the next
rung. That is the ladder `tyto chain suggest` now derives on its own.
