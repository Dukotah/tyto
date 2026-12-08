package mcpsrv

// The chain DRIVER. internal/chain was a complete stage engine — declared
// preconditions, a guard verdict per stage, proof regexps, carry rules,
// capability grants, depth, persistence, markdown — whose Execute method had no
// caller outside its own tests. A finished subsystem nothing can dispatch finds
// nothing and moves no number, and no test noticed, because every test was its
// own caller. cmd/tyto/chain_reachable_test.go now fails if that is true again.
//
// This file is the only driver, and both doors (the `tyto chain run` CLI and the
// tyto_chain_run MCP tool) come through it. That is deliberate: the chain
// executor needs a Runner, and a Runner is an adapter dispatch. Writing a second
// one for the CLI would have meant a second place that has to remember the guard
// call, the approval gate, the audit writes, the evidence tagging and the state
// fold. Instead the Runner is execActionResult — the same single-action path
// tyto_execute uses, so a chain stage is dispatched exactly as a hand-typed
// action is, and a stage cannot reach an adapter by a route the guard does not
// cover.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/tool"
)

// RunChain executes a chain through this session's guard, approval queue, audit
// log, evidence archive and state store, records it on the session, and returns
// it with its ledger, depth and rungs attached.
//
// approve is the human. A nil Approver means nobody is there to ask, and the
// executor HOLDS any stage the guard gated rather than running it — the same
// fail-closed answer tyto_execute gives when it is called without approve=true.
// Nothing here can clear a Deny: the executor halts the chain at a denied stage
// before this package is consulted.
func (s *Server) RunChain(ctx context.Context, c *chain.Chain, approve chain.Approver) (*chain.Chain, error) {
	if c == nil {
		return nil, fmt.Errorf("chain: nothing to run")
	}
	if s.guard == nil {
		return nil, fmt.Errorf("chain: no guard — a chain may not run unguarded")
	}
	// Unknown tool fails closed, and it fails closed BEFORE the first stage.
	// The guard refuses an unregistered tool anyway (DenyUnknownTool, its step
	// zero), but it refuses it at the stage that names it — which on a five-stage
	// chain means four stages have already run against the target before the
	// operator learns the chain was never going to finish. Refusing the whole
	// chain up front costs nothing and is the honest answer: a chain with a
	// stage nobody armed is not a chain.
	if s.reg != nil {
		var missing []string
		for _, st := range c.Stages {
			name := strings.TrimSpace(st.Action.Tool)
			if _, ok := s.reg.Get(name); !ok {
				missing = append(missing, st.ID+" names "+name)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("chain %s refused: no such tool (%s). `tyto tools` lists what is armed",
				c.ID, strings.Join(missing, "; "))
		}
	}
	if strings.TrimSpace(c.Engagement) == "" {
		c.Engagement = engagementID(s.eng)
	}
	if s.eng != nil && strings.TrimSpace(c.ScopeHash) == "" {
		// Bind the chain to the scope it was run under, so a chain file replayed
		// against a widened engagement is detectable against the record rather
		// than quietly re-admitted.
		c.ScopeHash = s.eng.ScopeHash()
	}

	// The exchanges each stage archived, keyed by the action id the executor
	// builds (chain/stage). A stage's capability finding is minted after the
	// chain finishes, so without this map the traffic that proved the stage was
	// bound only to the ADAPTER's findings and the capability finding — the one
	// the answer keys match on — cited nothing.
	stageExchanges := map[string][]string{}

	// Which stages the operator actually signed off, keyed by the action id the
	// executor builds (chain/stage). The approval the executor obtained has to
	// reach the dispatch, and the dispatch re-asks the guard: so this relays a
	// sign-off, exactly as the MCP driver's approve=true does, and it can only
	// ever turn a RequireApproval into a run — never a Deny.
	signed := map[string]bool{}

	ex := &chain.Executor{
		Guard: s.guard,
		// Seeded from everything this session already knows: the typed facts in
		// state plus the capabilities earlier chains gained. A stage's
		// preconditions are capabilities, so a chain that depends on a foothold
		// an earlier chain won must be able to see it.
		Ledger: s.Ledger(),
		Audit: func(kind string, fields map[string]any) error {
			if s.audit == nil {
				return nil
			}
			return s.audit.Record(kind, fields)
		},
		Run: func(ctx context.Context, a action.Action) (*action.Result, error) {
			text, _, res, exchangeIDs := s.execActionResult(ctx, a.Tool, a.Target, a.Params,
				a.Rationale, signed[a.ID])
			if len(exchangeIDs) > 0 {
				stageExchanges[a.ID] = exchangeIDs
			}
			if res == nil {
				// Nothing ran: an unknown tool, a second-look denial, a blocked
				// approval, or an adapter error. The stage must FAIL with that
				// reason recorded on it, not succeed on an empty result and
				// grant the capability it claimed.
				return nil, fmt.Errorf("%s", strings.TrimSpace(text))
			}
			return res, nil
		},
	}
	// The tool's own approval gate, surfaced to the executor so a gated stage is
	// ASKED rather than failing as an opaque dispatch error. The registry is
	// here and not there, so this is where the question can be answered.
	if s.reg != nil {
		ex.ToolGated = func(a chain.StageAction) bool {
			t, ok := s.reg.Get(strings.TrimSpace(a.Tool))
			if !ok {
				return false
			}
			g, ok := t.(tool.ApprovalGater)
			return ok && g.NeedsApproval(a.Params)
		}
	}
	if approve != nil {
		ex.Approve = func(ctx context.Context, st *chain.Stage, p chain.Preview) (bool, error) {
			ok, err := approve(ctx, st, p)
			if ok && err == nil {
				signed[c.ID+"/"+st.ID] = true
			}
			return ok, err
		}
	}

	done, err := ex.Execute(ctx, c)
	s.chainExchanges = stageExchanges
	if done != nil {
		// Before the chain is recorded, fold the findings its own grants
		// contributed into the state, so the report cannot hold a ledger that
		// claims a rung no finding supports.
		s.recordChainFindings(done)
		// Recorded even on an error path. A chain that was denied, held or blew
		// up mid-way is exactly the thing an operator has to be able to read,
		// and an unrecorded chain is one the report cannot show.
		s.RecordChain(done)
	}
	return done, err
}

// recordChainFindings folds the findings a finished chain's own grants
// contributed (internal/chain.CapabilityFindings) into this session's state.
//
// WHY HERE. internal/chain derives the findings as a pure function and mints
// nothing: it must stay testable with no guard, no adapter and no archive. This
// file is the driver — the one place that already knows the evidence archive, the
// event log and the state store — so it is the place that can bind a finding's
// proof and then hand it to the boundary that enforces the evidence contract.
// Putting the fold in internal/report instead would have meant writing findings
// into a deliverable that the state itself does not hold, which is the same split
// this change exists to close, one layer further out.
//
// The transcript is bound BEFORE the finding is added, because state.AddFinding
// is where "no proof, no Validated" is enforced: a capability finding that
// reaches that boundary with nothing bound is downgraded to advisory and carries
// a ProofGap saying so. That is the wanted behaviour, not something to be routed
// around — which is why nothing here touches Validated itself.
func (s *Server) recordChainFindings(c *chain.Chain) {
	for _, f := range c.CapabilityFindings() {
		if s.evidence != nil {
			// The traffic the stage actually issued is the best proof there is
			// for what the stage did, and it is strictly better than a
			// transcript of the same output. f.Prov.Action is the stage's action
			// id, which is the key the dispatch recorded under.
			if ids := s.chainExchanges[f.Prov.Action]; len(ids) > 0 {
				s.evidence.Associate(f.ID, ids...)
			}
			// The stage's own captured output is the proof. BindTranscriptProof
			// never overwrites better evidence, so a finding that already cites an
			// exchange keeps it.
			evidence.BindTranscriptProof(s.evidence, f.Tool, f.Target, f.Prov.Action,
				f.Evidence, []string{f.ID})
		}
		// Through core, exactly as the single-action path does: the event log is
		// the engagement's source of truth and the in-memory state its projection.
		// A refused write is recorded rather than swallowed — but it does not abort
		// the chain, which has already run and whose record must still be written.
		if _, err := s.core.ObserveFinding(s.state, f); err != nil && s.audit != nil {
			_ = s.audit.Record("chain_finding_refused", map[string]any{
				"chain": c.ID, "finding": f.ID, "error": err.Error()})
		}
	}
}

// A NOTE ON THE TWO APPROVAL GATES, because they are not the same gate and the
// difference decides what a chain stage's status says.
//
// The chain executor gates on the GUARD's verdict: VerdictRequireApproval sends
// the stage to the Approver, and with no Approver the stage is HELD. Measured on
// this tree, guard.Evaluate never returns that verdict — it allows or it denies
// with a typed code. The approval gate in practice comes from the TOOL
// (tool.ApprovalGater; kali for any mutating command), and that gate lives
// inside execActionResult, downstream of the executor.
//
// So a stage whose tool forces approval is reached, blocked there, and comes
// back as a nil result: the stage FAILS, the chain halts at it, and nothing is
// granted. Fails closed, which is the property that matters — but the status
// reads "failed", not "held", and a lane asserting "held" on that case will be
// asserting something this tree does not do.
//
// The operator's route through it is the durable approval queue, which is what
// the queue is for: the block leaves a persisted request, `tyto approvals
// approve <id>` clears it out of band, and re-running the chain finds the answer
// waiting. Nothing here auto-approves to paper over the gap.

// RelayApprover is the Approver for a driver that has already obtained the
// human's sign-off through its own client (the MCP client's permission prompt).
// It approves every gated stage and the relay is recorded as a relay in the
// audit log, so the trail never claims the owner typed it here. It is not an
// auto-approver: a caller passes it only when a human said yes.
func RelayApprover() chain.Approver {
	return func(context.Context, *chain.Stage, chain.Preview) (bool, error) { return true, nil }
}

// chainRunText is the tyto_chain_run handler body: load the chain the driver
// named (a path, or stages composed inline), run it, and render what happened.
func (s *Server) chainRunText(ctx context.Context, path, inline, id, name string, approve bool) (string, bool) {
	path, inline = strings.TrimSpace(path), strings.TrimSpace(inline)
	var (
		c   *chain.Chain
		err error
	)
	switch {
	case inline != "":
		if id == "" {
			id = fmt.Sprintf("CH-MCP-%03d", len(s.chains)+1)
		}
		c, err = chain.LoadBytes("inline", id, name, []byte(inline))
	case path != "":
		c, err = chain.Load(path)
	default:
		return "ERROR: pass either 'chain' (a path to a chain JSON file) or 'stages' (the stages inline).", true
	}
	if err != nil {
		// Fail closed on a malformed chain: an unknown tool, an unknown
		// capability kind or an uncompilable proof pattern is refused here
		// rather than discovered three stages in, after two have already run.
		return "chain refused: " + err.Error(), true
	}

	var approver chain.Approver
	if approve {
		approver = RelayApprover()
	}
	done, err := s.RunChain(ctx, c, approver)
	if err != nil {
		if done == nil {
			return "chain failed: " + err.Error(), true
		}
		return chain.Markdown([]*chain.Chain{done}) + "\nchain error: " + err.Error(), true
	}
	return chainOutcome(done) + "\n" + chain.Markdown([]*chain.Chain{done}), false
}

// chainShowText renders a chain WITHOUT running it: the one at path, or every
// chain recorded in this session when no path is given. Read-only — it changes
// no verdict and is not an action.
func (s *Server) chainShowText(path string) (string, bool) {
	if p := strings.TrimSpace(path); p != "" {
		c, err := chain.Load(p)
		if err != nil {
			return "cannot read chain: " + err.Error(), true
		}
		return chain.Markdown([]*chain.Chain{c}), false
	}
	if len(s.chains) == 0 {
		return "no chains have been run in this session. Run one with tyto_chain_run, or pass {chain: \"<path>\"} to read a chain file.", false
	}
	return chain.Markdown(s.chains), false
}

// chainOutcome is the one-line verdict above the rendered chain: what a driver
// (or an operator) needs to read first. It names the stage the chain stopped at,
// because "3 of 5 succeeded" without the boundary that stopped it is the half of
// the answer that cannot be acted on.
func chainOutcome(c *chain.Chain) string {
	var b strings.Builder
	fmt.Fprintf(&b, "chain %s: %d/%d stages succeeded, depth %d/%d capability tiers.\n",
		c.ID, c.Succeeded(), len(c.Stages), c.Depth, c.MaxDepth)
	for _, st := range c.Stages {
		switch st.Status {
		case chain.StatusDenied:
			fmt.Fprintf(&b, "STOPPED at stage %s — the guard DENIED it: %s\n", st.ID, st.Reason)
		case chain.StatusHeld:
			fmt.Fprintf(&b, "HELD at stage %s — %s\n", st.ID, st.Reason)
		case chain.StatusFailed:
			fmt.Fprintf(&b, "FAILED at stage %s — %s\n", st.ID, st.Reason)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// chainSuggestText is the tyto_chain_suggest handler: the ladder DERIVED from
// what this session has observed, rendered for a driver to read and then run.
//
// WHY AN AGENT NEEDS THIS AND NOT JUST THE CHAIN RUNNER. A driver holding
// tyto_chain_run has to compose the stage array itself: pick the tools, wire
// each stage's preconditions to the rung below it, write the regexp that
// decides whether a capability was proven, and name the values to carry
// forward. That is four chances to produce a chain that cannot grant anything,
// and the measured gap says it happens: driven by a hand-written ladder the
// engine crosses five tiers, unattended it stops at foothold. This hands the
// driver a ladder that is already wired, from facts it already has.
//
// It is READ-ONLY. Nothing is executed, nothing is granted, no finding is
// written. The reply is a proposal and says so.
func (s *Server) chainSuggestText(maxStages int) (string, bool) {
	proposal := chain.Suggest(chain.Facts{
		Assets:   s.state.Assets(),
		Findings: s.state.Findings(),
		Creds:    s.state.Credentials(),
		Held:     s.Ledger(),
		Armed:    s.armedTools(),
	}, chain.SuggestOptions{MaxStages: maxStages})

	if len(proposal.Stages) == 0 {
		return "NOTHING TO PROPOSE yet, which is an honest answer rather than an empty one.\n\n" +
			"Synthesis proposes a rung only where this arsenal has an adapter that can walk it, " +
			"and only from a class one of its own adapters has already reported. Right now this " +
			"session holds " + plural(len(s.state.Assets()), "asset") + " and " +
			plural(len(s.state.Findings()), "finding") + ", with no exploitable class among them.\n\n" +
			"Find more first: tyto_execute with webcrawl or webdiscover to turn pages into " +
			"parameterized endpoints, then webinject on those endpoints. Call this again once " +
			"something reports a class worth following.", false
	}

	var b strings.Builder
	fmt.Fprintf(&b, "PROPOSED CHAIN — %d stage(s), derived from %s and %s this session already holds.\n",
		len(proposal.Stages), plural(len(s.state.Assets()), "asset"),
		plural(len(s.state.Findings()), "finding"))
	b.WriteString("This is a PROPOSAL. Read it, edit what you disagree with, then pass the stages " +
		"to tyto_chain_run. The guard rules on every stage when it runs, a gated stage waits for a " +
		"human, and a stage whose output does not match its proof grants nothing — so a stage you " +
		"are unsure about is cheap to try and cannot inflate what the run claims.\n\n")
	for _, st := range proposal.Stages {
		fmt.Fprintf(&b, "  %s — %s\n", st.ID, st.Name)
		fmt.Fprintf(&b, "      %s -> %s", st.Action.Tool, st.Action.Target)
		if cmd := st.Action.Params["command"]; cmd != "" {
			fmt.Fprintf(&b, "   command: %s", cmd)
		}
		b.WriteString("\n")
		if len(st.Requires) > 0 {
			reqs := make([]string, 0, len(st.Requires))
			for _, r := range st.Requires {
				reqs = append(reqs, r.String())
			}
			fmt.Fprintf(&b, "      requires: %s\n", strings.Join(reqs, "; "))
		}
		if len(st.Gains) > 0 {
			gs := make([]string, 0, len(st.Gains))
			for _, g := range st.Gains {
				t, _ := chain.TierOf(g.Kind)
				gs = append(gs, fmt.Sprintf("%s (%s)", g.Kind, t))
			}
			fmt.Fprintf(&b, "      gains:    %s\n", strings.Join(gs, ", "))
		}
		if st.Proof != "" {
			fmt.Fprintf(&b, "      proof:    /%s/\n", st.Proof)
		}
		if st.Action.Rationale != "" {
			fmt.Fprintf(&b, "      why:      %s\n", st.Action.Rationale)
		}
		b.WriteString("\n")
	}

	blob, err := json.MarshalIndent(proposal.Stages, "", "  ")
	if err != nil {
		return "the proposal could not be rendered as JSON: " + err.Error(), true
	}
	b.WriteString("stages for tyto_chain_run:\n")
	b.Write(blob)
	b.WriteString("\n")
	return b.String(), false
}

// plural renders a count with its noun.
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// armedTools is the set of tools this build registered, so synthesis cannot
// propose one that is not there. The chain runner refuses a chain naming an
// unknown tool as a WHOLE, so a single unarmed stage would discard every other
// stage with it.
func (s *Server) armedTools() map[string]bool {
	if s.reg == nil {
		return nil
	}
	out := map[string]bool{}
	for _, t := range s.reg.All() {
		out[t.Name()] = true
	}
	return out
}
