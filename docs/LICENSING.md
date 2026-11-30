# Licensing — the tyto decision, researched

**Written:** 2026-11-30 · **Status:** analysis for an owner decision. No change made.
**Current state:** tyto is **Apache-2.0**, sole copyright holder, no CLA, no outside
contributors. ARTEX is **AGPL-3.0**.

The question asked: *is it useful to move tyto off Apache, and if so why?* Researched
rather than asserted. The short answer flipped during the research, so the reasoning
matters more than the verdict.

> Not legal advice. Every source below is a secondary explainer or a project precedent,
> and the one question that actually decides this (does AGPL §13 bind a consultancy
> running a CLI tool internally?) **has never been tested in court**. Before acting on
> this, a lawyer reviews it.

---

## 1. What is mechanically possible

- **You can relicense forward.** Sole copyright holder, no CLA, no outside contributors
  — the easy case. No permission needed from anyone.
- **You cannot relicense backward.** Every version already published stays Apache-2.0
  for anyone who already has it, permanently. `3e39fb9` is Apache forever. So the
  deadline is not "soon", it is *"before the version a competitor would actually want."*
  Today nobody wants tyto badly enough for this to be urgent.
- **Contributors would make this hard later.** One real-world relicense had to abandon
  67 files it could not attribute. If you ever take outside PRs without a CLA, this
  option starts closing. **That is the only time-sensitive part of this whole document**
  (see §6).

---

## 2. The protection case for AGPL — and why it mostly fails here

The intuition: Apache-2.0 lets a funded competitor take tyto, wrap it in a SaaS, and owe
you nothing. AGPL's §13 network clause is supposed to stop that.

For tyto specifically, **it mostly doesn't**, and this is the finding that changed my
recommendation:

- **§13 triggers on *modification* + *remote user interaction*.** Running an unmodified
  AGPL program creates no §13 duty at all.
- **tyto's realistic competitor is a consultancy, not a SaaS.** A rival security firm
  that clones tyto, runs it from a laptop or a jump box during their own paid
  engagements, and never exposes it over a network to anyone, triggers **nothing**.
  No modification shipped, no remote users, no source obligation. AGPL would cost you
  adoption and buy you nothing against the most likely free-rider.
- **Purely internal use is the conventional safe case** under AGPL, and the clause has
  no explicit internal-use exemption to argue about either way. Unsettled, untested.
- **Distribution is the separate trigger that *would* bite** — shipping modified
  binaries or a Docker image to a client obliges source, network or no network. That
  catches a reseller, not an in-house user.

**The irony worth noticing:** the one tyto deployment shape that *is* squarely network-
interactive is **tyto-as-a-hosted-MCP-server** — exactly the direction lane A is taking
it. Under AGPL, that clause would land hardest on *your own clients* running tyto as a
hosted MCP endpoint for their teams, and on the ecosystem adoption the MCP-server play
depends on. You would be taxing your own distribution channel to fail to tax a
competitor who never uses it.

---

## 3. The "unlock ARTEX" case — and the trap inside it

Legally the move works: Apache-2.0 is one-way compatible *into* AGPL-3.0, so an AGPL
tyto could incorporate ARTEX's Postgres layer, MITM intercept plane and Next.js console
directly instead of clean-rooming them. That is the four-subsystem gap closing in weeks
instead of months, and it is the strongest argument for leaving Apache.

**It also forecloses the business, permanently.** Dual licensing — AGPL in public,
commercial exceptions sold to companies that can't take AGPL — works *only because you
own 100% of the copyright*. The moment ARTEX code is in the tree, you do not own that
part and **cannot grant an exception on it**. There is no buy-out path: upstream is a
fork-of-a-fork (`Autumn-27` → `BaaRai` → you) and you would need every holder's
agreement.

So the two AGPL strategies are **mutually exclusive**:

| | AGPL for protection | AGPL to port ARTEX |
| --- | --- | --- |
| Keeps dual-license / commercial sales | yes | **no, permanently** |
| Closes the ARTEX gap fast | no | yes |
| Actually deters a consultancy free-rider | **barely (§2)** | n/a |
| Costs corporate adoption | yes | yes |

Picking the fast one spends the business to save engineering time — on a gap that
[`ARMADA-100.md`](ARMADA-100.md) already decomposes into 100 items you can build and own
outright. That is a bad trade, and it is the trade I would have walked into before
doing the research.

---

## 4. If you want protection, AGPL is the wrong instrument anyway

The source-available licenses were built for exactly this and target it better:

| License | Restriction | Clock | OSI? |
| --- | --- | --- | --- |
| **FSL** (Sentry) | no "use as a competing product" | **2 yrs → Apache/MIT** | no |
| **BSL** (MariaDB/HashiCorp) | restricts *production use*; fill-in-the-blank Additional Use Grant | up to 4 yrs → open | no |
| **ELv2** (Elastic) | can't offer the product as a managed service; no license-key circumvention | **none** | no |
| **AGPL-3.0** | source to remote users of a *modified* version | n/a | yes |

- **FSL** is the cleanest fit if you want protection: it bans competing *products*, not
  internal use, and every release becomes Apache in two years, so it reads as a delay
  rather than a land grab. Sentry built it specifically because BSL's Additional Use
  Grant made "every BSL a different license."
- **ELv2** if you never want the restriction to expire; it aims squarely at
  managed-service resale.
- None of the three is OSI-approved — all are **source-available, not open source.**
  Expect to lose stars, contributions, distro packaging, and the "audit our guard
  yourself" credibility that is currently tyto's best marketing. For a *security* tool
  whose entire pitch is a guard you can verify, that credibility is load-bearing.

---

## 5. Recommendation

**Stay Apache-2.0. Revisit at first paying client, not before.**

1. **The threat isn't real yet.** tyto has no users to lose to a free-rider. Protection
   licenses solve a problem of success; you are solving a problem of capability.
2. **AGPL wouldn't stop the likely free-rider** (§2) and would tax the MCP-server
   distribution you are actively building.
3. **Porting ARTEX costs more than it saves** (§3) — it trades a sellable asset you own
   for a few months of engineering on a backlog you already have.
4. **Apache is the right license for the wedge.** The pitch is "a guard you can read,
   audit and embed." Apache maximizes exactly that, and the governance lead is the one
   axis where tyto is genuinely ahead of ARTEX.
5. **FSL is the fallback, not AGPL** — if a competitor ever does show up, FSL protects
   better and expires gracefully. Keep it in the drawer.

---

## 6. The one thing to do now

Relicensing stays available only while you hold 100% of the copyright. tyto is public,
and the moment you merge an outside PR without a CLA or DCO, part of the tree stops
being yours to relicense — and nobody notices until years later, as the 67-unattributable-
files precedent shows.

**So: add a CLA or DCO to the repo before accepting any outside contribution.** It costs
nothing, changes no license today, and is the only action here that is cheap now and
expensive later. Everything else in this document is a decision you should *defer*.

(Related: [`ARMADA-100.md`](ARMADA-100.md) §2.3 clean-room rule and item K10 stay in
force unchanged — they are what keep this option open at all.)

---

## Sources

- [GNU Affero General Public License (Wikipedia)](https://en.wikipedia.org/wiki/GNU_Affero_General_Public_License)
- [AGPL-3.0 explained: the network clause](https://depproof.com/licenses/agpl-3.0/)
- [AGPL-3.0-only: obligations for SaaS, distribution, and internal use](https://licenseguard.tenchorooms.com/license/AGPL-3.0-only)
- [AGPL commercial use and SaaS: what Section 13 asks](https://routly.app/blog/agpl-for-business/)
- [GNU AGPL v3.0: what it requires when you ship](https://sourcetrust.dev/licenses/agpl-3-0-only)
- [Introducing the Functional Source License (Sentry)](https://blog.sentry.io/introducing-the-functional-source-license-freedom-without-free-riding/)
- [Functional Source License 1.1 explained](https://faun.dev/toolbox/license/functional-source-license-1-1/)
- [FSL non-compete: what "open, except to compete with us" costs](https://bex.co/blog/2026/07/12/convex-fsl-source-available-non-compete)
- [Strategic Licensing for Your Open Source Startup](https://freeasinrevenue.org/p/strategic-licensing-for-your-open)
- [The 2026 BSL wave: Elastic, Redis, HashiCorp, Sentry, Valkey, OpenTofu](https://labhub.hopto.org/blog/culture/2026-05-16-open-source-license-shifts-2026-bsl-wave-elastic-redis-hashicorp-sentry-valkey-opentofu-deep-dive?lang=en)
- [Relicense precedent: Apache-2.0 → AGPL-3.0 by sole holder](https://github.com/JasonKyawLab/AskDesk/pull/11)
- [Relicense precedent: unattributable files blocking a relicense](https://gitlab.com/hpctoolkit/hpctoolkit/-/merge_requests/1238)
