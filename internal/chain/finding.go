package chain

// A GRANTED CAPABILITY IS A FINDING.
//
// The wave that made chains driveable also opened a split between the two things
// a report says about the same run. Measured on the segmented lab: eight of
// eight stages succeeded, the ledger ended holding `privileged_exec`, stage 4's
// output read `uid=0(root)` — and no finding in the report said root was
// obtained. Scored against the answer key the same report read FOUND+VALID on
// recon, foothold, lateral and loot, and MISS on priv-esc, the one rung it had
// demonstrably crossed.
//
// The cause is structural, not a bad regexp: a finding is only ever emitted by an
// ADAPTER, and an adapter speaks about its own invocation. `cmdexec` reports RCE
// the first time it confirms injection on a parameter and never again, so stages
// 3 through 6 each really ran, one of them escalated to root, and between them
// they produced not one finding. The capability ledger and the finding corpus
// then disagree about what the run proved. On a client engagement that is a chain
// table claiming a root shell that no finding in the same document supports.
//
// So the stage that granted the capability also contributes the finding. The two
// are derived from the SAME recorded fact — Stage.Granted, which the executor
// writes only for a capability the ledger actually accepted — so they cannot
// drift apart again. Everything here is a pure function over a finished chain:
// this package gains no dependency it did not already have (it has imported
// internal/state since the ledger could be seeded from it), stays unit-testable
// with no guard, no adapter and no archive, and mints nothing by itself. The
// driver folds these findings into the state, which is where the evidence
// contract is enforced — see internal/mcpsrv/chain.go.

import (
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/state"
)

// capabilityFindingPrefix marks the findings a chain stage's grant contributed,
// so they are identifiable in a report, a diff and a dedup key without parsing
// a title. The id is deterministic (prefix + chain id + stage id): re-running
// the same chain folds onto the same finding instead of appending a near-copy.
const capabilityFindingPrefix = "CHAIN-CAP-"

// CapabilityFindingID is the id of the finding stage stageID of chain chainID
// contributes. Exported because a consumer that wants to tie a finding back to
// the stage that proved it should not have to rebuild the string.
func CapabilityFindingID(chainID, stageID string) string {
	return capabilityFindingPrefix + chainID + "/" + stageID
}

// severityForTier maps a capability's rung onto a finding severity, because the
// severity has to follow the capability rather than the tool: the same `cmdexec`
// invocation is a foothold at one stage and a root shell at the next, and a
// report that graded both by the adapter would understate the second.
//
// Recon is LOW and not info: a disclosed internal topology is a real, reportable
// weakness, and the adapter that found it already grades it on its own merits.
// Everything from priv-esc up is critical, because by then the run holds a
// privilege, a network position or data the client did not intend to give it.
func severityForTier(t Tier) state.Severity {
	switch t {
	case TierRecon:
		return state.SeverityLow
	case TierFoothold:
		return state.SeverityHigh
	case TierPrivEsc, TierLateral, TierLoot:
		return state.SeverityCritical
	default:
		// TierNone: real, but it crosses no rung on its own (a credential in hand
		// is not a session). Reported, not alarmed about.
		return state.SeverityInfo
	}
}

// AdapterSpokeFreshly reports, per stage id, whether that stage's own adapter
// contributed a finding the chain had not already produced. It is the one
// definition of "the adapter spoke for this stage", shared by the mint rule here
// and by internal/report's gap check, because two copies of it would eventually
// disagree about the same stage — and the whole point of this file is that the
// report's two halves cannot disagree.
//
// It is walked in stage order on purpose: the question is about the corpus as it
// stood when the stage ran, not about the finished set.
func (c *Chain) AdapterSpokeFreshly() map[string]bool {
	out := make(map[string]bool, len(c.Stages))
	spoken := make(map[string]bool)
	for _, s := range c.Stages {
		if s == nil {
			continue
		}
		for _, af := range s.AdapterFindings {
			// A finding is new to the corpus only when NONE of its identities has
			// been seen, because any one shared key is enough for the state store to
			// merge it onto the row that is already there.
			seen := false
			for _, id := range af.Identities {
				if spoken[id] {
					seen = true
				}
			}
			for _, id := range af.Identities {
				spoken[id] = true
			}
			if !seen {
				out[s.ID] = true
			}
		}
	}
	return out
}

// CapabilityFindings returns the findings this finished chain's own grants
// contribute, in stage order. It is safe to call on a chain at any point in its
// life: a pending, part-run or wholly denied chain contributes nothing.
func (c *Chain) CapabilityFindings() []state.Finding {
	if c == nil {
		return nil
	}
	out := make([]state.Finding, 0, len(c.Stages))
	fresh := c.AdapterSpokeFreshly()
	for _, s := range c.Stages {
		if s == nil {
			continue
		}
		if f, ok := s.capabilityFinding(c.ID, fresh[s.ID]); ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// capabilityFinding derives the one finding a stage's grant contributes, and
// reports false when the stage contributes none.
//
// THE GATE, which is not negotiable: the finding and the grant are read off the
// same recorded list. Stage.Granted is written by the executor in exactly one
// place — after the stage SUCCEEDED, after its proof pattern matched, for each
// declared gain the ledger actually accepted. A skipped, denied, held or failed
// stage has an empty Granted and therefore contributes nothing; so does a stage
// that declared no gains, and so does a re-proof of a capability the run already
// held. There is no second condition here that could disagree with the first.
//
// THE NO-DOUBLE-COUNTING RULE, decided and written down: a stage whose own
// adapter contributed a finding the chain had not seen before (adapterWasFresh)
// contributes none of its own. The adapter's finding IS that stage's
// representation in the corpus, it carries evidence the adapter bound itself,
// and a second finding minted from the same stage output would be the duplicate.
//
// What the rule deliberately does NOT do is count emissions. `cmdexec` re-emits
// the same RCE finding on every stage that reuses the shell it already proved,
// and the state folds them onto one row — so "the adapter emitted something"
// was true of eight stages that between them added one finding, and the root
// shell was one of the seven that got nothing. Freshness is measured with the
// state's own finding identities (state.Finding.Identities), so this package and
// the corpus agree about what the same finding is.
//
// The cost of the rule, stated plainly: a stage whose adapter happens to report
// something genuinely new but unrelated to the capability hides that capability
// from the corpus. That is the conservative direction — it under-claims rather
// than double-counts — and internal/report.CapabilityGaps exists to make the
// residue visible instead of silent.
func (s *Stage) capabilityFinding(chainID string, adapterWasFresh bool) (state.Finding, bool) {
	if s == nil || s.Status != StatusSucceeded || len(s.Granted) == 0 {
		return state.Finding{}, false
	}
	if adapterWasFresh {
		return state.Finding{}, false
	}

	top := s.Granted[0]
	topTier, _ := TierOf(top.Kind)
	for _, g := range s.Granted[1:] {
		if t, _ := TierOf(g.Kind); t > topTier {
			top, topTier = g, t
		}
	}

	source := chainID + "/" + s.ID
	names := make([]string, 0, len(s.Granted))
	for _, g := range s.Granted {
		t, _ := TierOf(g.Kind)
		names = append(names, fmt.Sprintf("%s (%s)", g.Kind, t))
	}

	var desc strings.Builder
	fmt.Fprintf(&desc, "Chain %s stage %s", chainID, s.ID)
	if s.Name != "" {
		fmt.Fprintf(&desc, " (%s)", s.Name)
	}
	fmt.Fprintf(&desc, " ran against %s and the run gained %s.\n\n",
		top.Target, strings.Join(names, ", "))
	if len(s.Requires) > 0 {
		reqs := make([]string, 0, len(s.Requires))
		for _, r := range s.Requires {
			reqs = append(reqs, r.String())
		}
		fmt.Fprintf(&desc, "The stage could only run because the run already held %s, "+
			"so this capability sits on top of a crossing that was itself proven.\n\n",
			strings.Join(reqs, "; "))
	}
	if s.Proof != "" {
		fmt.Fprintf(&desc, "The grant is proof-gated: the stage's output had to match /%s/ "+
			"or nothing would have been granted and this finding would not exist.\n\n", s.Proof)
	}
	desc.WriteString("This finding exists because the capability ledger and the finding corpus " +
		"must not be able to disagree. The stage below it proved the capability; the evidence " +
		"is that stage's own recorded output.")

	impact := fmt.Sprintf("The run can now %s on %s. ", top.Kind, top.Target)
	switch topTier {
	case TierPrivEsc:
		impact += "Execution at a higher privilege than the entry point means every " +
			"file, credential and service on the host is reachable."
	case TierLateral:
		impact += "A network position the operator did not start with means the " +
			"segmentation the client relies on did not hold."
	case TierLoot:
		impact += "Read access to the data store is the end of the chain: client data left the boundary."
	case TierFoothold:
		impact += "A foothold is the rung every later escalation is launched from."
	default:
		impact += "Recorded as the surface the rest of the chain was launched from."
	}

	repro := fmt.Sprintf("Replay the chain: `tyto chain run --engagement <f> --chain <f.json>`. "+
		"Stage %s dispatches %s against %s", s.ID, s.Action.Tool, top.Target)
	if s.Proof != "" {
		repro += fmt.Sprintf(" and is only credited when its output matches /%s/", s.Proof)
	}
	repro += "."

	return state.Finding{
		ID:       CapabilityFindingID(chainID, s.ID),
		Title:    fmt.Sprintf("Capability proven by chain stage %s: %s on %s", s.ID, top.Kind, top.Target),
		Severity: severityForTier(topTier),
		Target:   top.Target,
		// The stage's own captured output, which is what the answer keys and a
		// human reader both read: the uid string, the disclosed policy, the token.
		// It is already bounded by the executor's OutputExcerpt.
		Evidence:    s.Output,
		Description: desc.String(),
		Repro:       repro,
		Impact:      impact,
		Tool:        s.Action.Tool,
		// Claimed, not asserted. The evidence contract in internal/state decides
		// whether the claim survives: the driver binds this stage's output as the
		// finding's proof BEFORE the finding enters the state, and a finding that
		// reaches the boundary with nothing bound is downgraded to advisory there.
		// Nothing in this package may route around that.
		Validated: true,
		FoundAt:   s.EndedAt,
		LastSeen:  s.EndedAt,
		// Attributed to the STAGE, not to the tool: that is what lets a reader —
		// and CapabilityGaps — tie the finding to the grant it came from.
		Prov: state.Provenance{Action: source, Tool: s.Action.Tool, Target: top.Target, At: s.EndedAt},
	}, true
}
