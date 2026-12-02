# Launch plan

## Where things actually stand

Checked 2026-11-30:

| | |
|---|---|
| Repository | **public** since 2026-11-17 |
| Stars / forks | **0 / 0** |
| Traffic | **7 views, 4 unique** in 14 days |
| Topics | **none set** |
| Homepage URL | **not set** |
| Social preview image | **not set** |
| Releases | **none**, though `.goreleaser.yaml` and the release workflow are ready |
| CI | **never run** — and it was pinned to Go 1.25 against a `go 1.26` module, so the first run would have failed |
| Discussions | off |
| `main` | **33 commits behind** the working integration branch |
| Landing page | written (`site/`), not served anywhere |
| MCP registry manifest | written (`server.json`), never submitted — it was blocked on the repo being public, which it now is |

So: there was no launch plan, only the raw materials for one, and the front door
was never opened. Nothing here is a crisis. Everything below is cheap.

**A dependency to know about before step 1.** The polish to `site/index.html`
(the range section, the new mark, the corrected tool counts) and to
`server.json` (the same counts, the missing `tyto_result`, the Pages
`websiteUrl`) is **held on a separate branch, `polish/site-and-manifest`**.
Those two files are exactly what ARMADA-100 item **J1** is still deciding, and
settling that unilaterally from here would moot a decision somebody else is
writing up. Steps 1.3 and 2.1 below depend on that branch landing. Everything
else in this plan does not.

**Do not start promoting before step 1 is done.** A repo that gets one wave of
attention and shows a red CI badge, no release, and a README that does not say
what to do in the first ten seconds spends that wave and does not get another.

---

## Step 0 — land the work (owner, local)

The front-door work lives on `polish/front-door`, off the wave12 integration
branch, and `main` is a long way behind. Review locally, then decide how the
integration branch gets to `main`. Nothing below works until `main` is the
branch people actually land on.

```bash
git checkout polish/front-door
make build && make eval
./scripts/range.sh both          # check the labs come up
```

---

## Step 1 — open the front door (30 minutes, all free)

In order. Each one is independently useful.

**1.1 Set the repo metadata.** Topics are how GitHub search finds anything.

```bash
gh repo edit Dukotah/tyto \
  --description "AI-orchestrated authorized penetration testing. Your agent plans; a deterministic scope guard it cannot override decides what runs; a hash-chained audit log proves what happened." \
  --homepage "https://dukotah.github.io/tyto/" \
  --add-topic mcp --add-topic mcp-server --add-topic model-context-protocol \
  --add-topic claude-code --add-topic ai-agents --add-topic agentic-ai \
  --add-topic penetration-testing --add-topic pentesting --add-topic offensive-security \
  --add-topic security-tools --add-topic infosec --add-topic golang \
  --enable-discussions
```

**1.2 Upload the social preview.** `.github/assets/social.png` is already the
right size (1280×640). GitHub has no API for this one, so:
Settings → General → Social preview → Upload. Every link posted anywhere else
renders as that card, so this is the highest-leverage two minutes on the list.

**1.3 Serve the landing page.** *(needs `polish/site-and-manifest`, see above.)*
`site/index.html` already exists and is good.
Settings → Pages → Deploy from a branch → `main` → `/site`. That gives
`https://dukotah.github.io/tyto/`, which is what `--homepage` above points at
and what `server.json` declares.

**1.4 Cut a release.** The workflow and GoReleaser config are ready; a tag is
the whole trigger. Release binaries turn "clone and build a Go project" into
"download and run", which is a large share of whether a casual visitor ever
starts it.

```bash
git tag -a v0.2.0 -m "v0.2.0 — MCP operator seat, 54-tool arsenal, the range"
git push origin v0.2.0
```

**1.5 Check CI is green.** It was pinned to Go 1.25 against a `go 1.26` module;
that is fixed on this branch. Confirm the badge is green before anyone sees it.

---

## Step 2 — be where the audience already is

The audience is not "pentesters". It is **people who just wired a CLI agent to
something and are looking for the next thing to wire it to.** That is a much
larger, much more active group, and tyto is unusually well positioned for it:
an MCP server with a real arsenal behind it and a safety story that survives
scrutiny.

**2.1 MCP registries and lists.** *(needs `polish/site-and-manifest`, see
above.)* This is the highest-signal, lowest-effort channel, and `server.json` is
already written for it.

- The official MCP registry — submit `server.json`.
- `punkpeye/awesome-mcp-servers`, `wong2/awesome-mcp-servers` — PR a one-line
  entry under security.
- `mcp.so`, `glama.ai/mcp/servers`, `pulsemcp.com`, `smithery.ai` — directory
  submissions, each a form.

Lead with the guard, every time. "An MCP pentest server" reads as reckless.
"An MCP pentest server whose every call is gated by a deterministic scope guard
the model cannot override, with a hash-chained audit log" reads as serious, and
it is also the truth.

**2.2 The range is the post.** Do not launch tyto. **Launch the benchmark.**

"I built a scored, local, legal lab for the question nobody can answer: how good
is your agent at a pentest? Mine gets 1 of 5 stages. Beat it." That post is
specific, it is falsifiable, it invites participation rather than applause, and
the thing being measured is exactly the thing people are curious about right
now. It also puts the honest number first, which buys more credibility than any
claim would.

Where, roughly in order of fit:

- **Hacker News**, `Show HN: A scored local range for AI pentest agents`. Post
  on a weekday morning US time. Expect the first comment to be about ethics —
  answer it with the guard, the audit log and `docs/ETHICS.md`, not defensively.
- **r/netsec** — strict rules, read them; the benchmark framing fits where a
  tool announcement would not.
- **r/AI_Agents**, **r/LocalLLaMA**, **r/ClaudeAI** — the "what should I plug my
  agent into" crowd.
- **lobste.rs** (`security`, `ai`).
- **X / Bluesky / Mastodon infosec** — the leaderboard screenshot is the post.
- **Claude Code and MCP community spaces** — a range run is a genuinely fun
  thing to show off in those rooms.

**2.3 Seed the leaderboard before posting.** An empty leaderboard reads as
abandoned. Run the range with a couple of different operators yourself, post
those rows honestly including the ones that did badly, and the table reads as a
live scoreboard rather than an invitation to nothing.

---

## Step 3 — what keeps the traffic

A launch spike decays in 72 hours. What converts a spike into a trickle:

- **Answer every range submission within a day**, especially the failures, and
  especially with a fix. A project that turns your failed run into a commit is a
  project people come back to.
- **Keep the frontier number honest and visible.** When something crosses
  priv-esc, write it up with credit. That write-up is the second post, and it
  will travel further than the first one because it has a protagonist who is not
  you.
- **Ship the release binaries on a cadence.** A repo whose latest release is
  four months old reads as dead regardless of commit activity.
- **`agent-friction` issues are the roadmap.** Every one of them is a real
  person's agent failing at a real task, which is better product input than any
  amount of speculation about what operators want.

---

## The one thing not to do

Do not let this become a tool that gets pointed at things it should not be.
`docs/ETHICS.md`, the guard, the approval gate and the audit log are the reason
this project can be promoted at all, in public, under a real name. A single
sloppy demo against someone else's infrastructure costs more than every star on
this list is worth.
