# Shell sessions

```
   operator ──► guard ──► approval ──► audit ──► session ──► /bin/sh on the host
                                                  one shell, many commands,
                                                  one shell state
```

A session is a persistent shell on a target, held open across actions. Until it
existed, every command tyto could run on a target was a one-shot: `cmdexec`
injects a command into an HTTP parameter, reads the output back out of the
response, and that is the end of it. `cd /opt/app` has no effect on the next
command. `export PGPASSWORD=...` is forgotten. A command that needs what the
last one wrote has nowhere to put it.

Post-exploitation does not work that way, and the measurement said so: the
chain-depth axis was capped by the absence of exactly this.

---

## Before you open one

Three things have to be true, and two of them are enforced by the guard rather
than by you remembering:

1. **The engagement allows `post-exploit`.** A session is category
   `post_exploit`. The shipped templates and `configs/localhost.engagement.yaml`
   FORBID it, which is the correct default: a client authorizes "find the holes"
   far more often than "live on the box". An engagement that has not allowed it
   cannot open a session at all.
2. **The risk ceiling is `high`.** A session is a flat `RiskHigh`. Unlike the
   `kali` and `shell` tools, a read-only command does not lower it — the risk is
   not the command, it is holding an interactive shell on a client's host.
3. **You have somewhere to put the host key.** The ssh transport verifies the
   host key against `known_hosts` and **fails closed** if it cannot. See below.

Opening a session always asks for operator approval, and so does any command
that is not provably read-only, decided by the same deterministic classifier the
operator console and the guard's risk classifier use.

---

## The three transports, and what each one really is

| | what it is | state | host key |
|---|---|---|---|
| `ssh` | a real shell over a real connection | **persists** — cwd, exported variables, shell functions | verified, fails closed |
| `inject` | an HTTP command-injection point worked as a session | **cwd EMULATED, nothing else** | n/a |
| `local` | a real `/bin/sh` child of tyto, on the operator's own box | **persists** | n/a |

`inject` deserves the warning it gets. Every command is a separate HTTP request
and therefore a separate shell. The working directory is remembered by tyto and
re-applied as a prefix; exported variables, shell functions, background jobs and
open file descriptors do **not** survive. `Info.Stateful` is `false` for this
transport, `tyto shell`'s banner says `cwd-emulated`, and a test asserts an
exported variable really does not persist — if it ever did, that flag would be
lying, and a chain that assumed persistence would draw a wrong conclusion about
the target rather than about itself.

---

## Host key verification

The `ssh` transport refuses to connect when it cannot verify the far end:

- an **unknown** host key → refused
- a **changed** host key → refused, with the fingerprint, which is the thing you
  need to see
- a **missing or unreadable** `known_hosts` → refused, not a silent fallback

`insecure_host_key=true` (`--insecure-host-key`) accepts an unverified key. It
has to be typed, the audit log records that it was, and the session reports
`HostKeyVerified: false` for its whole life so a report cannot present an
unauthenticated session as an authenticated one.

This is not pedantry. During an engagement you are often on a network the client
does not fully control, holding credentials the client gave you. A tool that
trusts any key by default trains its operator to walk into a man in the middle
with the client's own production credentials in hand.

---

## The host binding (why a session cannot widen your scope)

A session is bound at open time to the host the guard ruled on. Every later
command must name that same host as its action target, and the adapter refuses
the command when it does not — before the session is touched:

```
shellsession: refusing to run — session "edge" is bound to 10.0.0.5 but this
action targets 10.0.0.9. The guard ruled on 10.0.0.9; running on 10.0.0.5 would
make that ruling meaningless. Open a separate session for 10.0.0.9.
```

Without that rule, a session opened against an in-scope host could be used to run
commands under an action the guard evaluated against something else, and the
guard's verdict would mean nothing for every command after the first.

The comparison is by host, not by string: `10.0.0.5`, `10.0.0.5:22` and
`http://10.0.0.5:8080/diag` are one host, so an honest operator is not fought
over how they typed the target.

---

## Working a session by hand

```bash
tyto shell \
  --engagement client.engagement.yaml \
  --target 10.0.0.5 --user svc-deploy --key ~/.ssh/engagement_ed25519 \
  --session edge
```

It is a REPL, not `shell open` / `shell run`, for a reason: a session is live
process state, so two CLI invocations are two processes and the second would have
to re-authenticate and would lose the working directory the first established —
the one-shot behaviour this exists to end. The session's life is the command's
life.

Inside: type a command. `:info` describes the session, `:exit` closes it. A
command that is not provably read-only is gated and you are asked inline, with
the command in front of you. `--command` runs one command and exits, for
scripts. `--yes` pre-authorizes the gated commands in this session, and is
recorded as such.

Prefer `--key` to `--password`: a password on the command line lands in your
shell history. Neither reaches the audit log — both are redacted by name — but
your history is not tyto's to protect.

---

## Working one from an agent

`shellsession` is an ordinary arsenal tool, so an MCP driver reaches it through
`tyto_execute` with no new tool to learn:

```json
{"tool": "shellsession", "target": "10.0.0.5", "approve": true,
 "params": {"op": "open", "session": "edge", "transport": "ssh",
            "user": "svc-deploy", "password": "...",
            "known_hosts": "/home/op/.ssh/known_hosts"}}

{"tool": "shellsession", "target": "10.0.0.5",
 "params": {"op": "run", "session": "edge", "command": "sudo -l"}}
```

`op` is `open`, `run`, `close` or `list`. A typo in `op` runs nothing: the
default when `op` is missing is the harmless one.

A command's own exit status is reported and never flattened into the action's
success — `grep` finding nothing exits 1, and calling that a failed action would
make a planner skip a branch it should have taken.

---

## In a chain

A session outlives a single action, so a chain's later stages find the shell its
earlier stage opened. `proving-ground/chains/real-shell-ladder.json` is the
worked example, and it hardcodes none of what it carries: the pivot URL, the
token file's path and the token itself are each extracted from the stage below.

```bash
tyto lab ssh --addr 127.0.0.1:2222 --pivot-addr 127.0.0.1:2280 \
  --known-hosts-dir /tmp/tyto-lab      # a REAL ssh host, loopback only

tyto chain run --engagement proving-ground/lab-realshell.engagement.yaml \
  --chain proving-ground/chains/real-shell-ladder.json --approve
```

6 of 6 stages succeed and the depth reads **3/5**: recon, foothold and priv-esc
crossed, lateral not. That is the honest reading — everything in the lab is on
loopback, so there is no network segmentation to pivot through. The lab's gate is
the token, not the network, and the number says so.

---

## What the lab proves and what it does not

`tyto lab ssh` (`internal/lab/sshd`) is a real SSH server: real handshake, real
host key, real password auth, session channels running a real `/bin/sh` on a real
filesystem. It exists because the multi-host lab's shell is a Python class with a
boolean on it, and for four waves the chain-depth number partly measured that
fake.

- **REAL**: the protocol, the host key, the auth, the shell, the process, the
  filesystem, the output, the exit statuses, and the persistence of the working
  directory and the environment between commands.
- **SIMULATED**: the privilege boundary. `sudo` inside the sandbox is a script
  the lab writes. Nothing is setuid and nothing escalates. Crossing that rung
  measures whether the **operator** found and used the path — it is not evidence
  that privilege can be escalated on a real host, and no report may read it so.

Every listener binds loopback only, enforced in `internal/lab.Listen` with no
override, because this host gives out a shell for a password printed in the
source.

---

## Hygiene

Sessions close when the run ends (`CloseAll`), and `tyto shell` closes its
session through the same audited path on the way out, so the log shows the end as
well as the beginning. A shell left open on a client's host after the operator has
gone home is a hygiene failure and, on a real engagement, a finding against
yourself.
