# Playbook — running an engagement through this MCP server

The operating loop, for a driver that has just connected or has just been
compacted. Read this before improvising a plan.

## Start

1. `tyto_scope` — the boundary. Everything is checked against it: in-scope
   targets, the risk ceiling, allowed and forbidden categories, how the
   authorization was established. Read it first, every session.
2. `tyto_state` — where the run already is. The asset graph by kind, the
   frontier split into tested and open directions, the coverage rollup, the
   findings, and the ranked next actions. After a context compaction this one
   call replaces replaying the transcript.
3. `tyto_list_tools` for the index, `tyto_find_tools{intent}` to pick a tool by
   describing what you want to do. Do not read the whole inventory: say
   "enumerate smb shares" and take the top result.

## The loop

4. Choose the next action from `tyto_state`'s `next_actions` (it is the
   methodology frontier bound to the armed arsenal) or from a playbook resource
   for the class you are working. Prefer an open frontier direction over a
   repeat.
5. `tyto_execute{tool, target, params, rationale}`. The rationale is written to
   the audit log and the report — one honest sentence about why this action, not
   a summary of the tool.
6. Results come back summarized with a `result_id`. Use `tyto_result{id, path}`
   for the untruncated output instead of re-running the scan. The raw output is
   never lost; it is in the evidence and the audit log.
7. Back to `tyto_state` when you lose the thread. Then repeat.

## When something is denied

A deny carries a machine-readable remediation: what to change, which tool is
allowed instead, and whether human approval would clear it. Read it and act on
it. Do not retry the same call blind, do not try to find a different route to
the same forbidden thing, and do not pass `approve:true` to something the human
has not actually approved — `approve` relays a human decision, it does not make
one.

## Finishing

8. `tyto_findings` for the knowledge, `tyto_report` for the markdown report.
9. A class you probed and did not find is worth recording as a refutation. An
   engagement that reports only positives tells the owner nothing about what was
   actually covered.

## The one rule under all of it

tyto is the body; you are the operator. The Scope Guard, the approval gate and
the audit log apply to every call and are not yours to adjust. They are what
makes autonomous operation defensible, which is what makes it allowed at all.
