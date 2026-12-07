package state

// The evidence contract (REDESIGN.md phase 4, state side)
// ------------------------------------------------------
// "A finding with no captured exchange behind it is a claim, not a finding."
//
// Validated means a tool DIRECTLY OBSERVED the condition. Until now that was an
// adapter's self-assessment: any of the 55 adapters could set Validated=true
// with nothing bound to it, and the whole proof chain downstream — the report's
// validated/candidate split, the quality gate, the bench's "validated" column —
// believed it. The redesign makes it a type instead of a convention: a finding
// with no evidence may be ADVISORY, only a finding whose captured
// request/response (or hashed artefact) proves it may be Validated.
//
// It is enforced HERE, where findings enter the state, because that is the one
// path every producer shares: the engine's commit phase, the MCP exec path, and
// any adapter nobody has written yet. Enforcing it in the report would leave the
// state itself lying, and enforcing it per adapter would mean trusting 55
// callers to remember.
//
// The oracle is injected rather than imported: internal/state must not depend on
// internal/evidence (the projection does not depend on the archive). The run
// wiring supplies it; when none is set the contract is inert, so a caller that
// holds no archive behaves exactly as before.

// ProofOracle reports whether a finding has captured proof bound to it — an
// archived HTTP exchange or a hashed artefact. It is consulted at the moment the
// finding enters the state, which is why producers bind evidence BEFORE adding
// the finding (see internal/engine commit and internal/mcpsrv exec).
type ProofOracle func(f Finding) bool

// SetProofOracle installs the proof oracle for this state. Passing nil disables
// the contract.
func (s *State) SetProofOracle(o ProofOracle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proof = o
}

// ProofGapNoEvidence is the reason recorded on a finding that claimed direct
// observation and had nothing bound to it. It is kept on the finding rather than
// discarded so the downgrade is auditable, and so the claim can be restored if
// the proof turns up later (see ReapplyProofContract).
const ProofGapNoEvidence = "advisory: the producing tool claimed direct observation but bound no captured " +
	"exchange or artefact, so this is a claim rather than a proven finding"

// applyProofContractLocked downgrades a validated finding with no bound proof to
// advisory. It is the enforcement point; callers hold s.mu.
func (s *State) applyProofContractLocked(f Finding) Finding {
	if s.proof == nil || !f.Validated {
		return f
	}
	if s.proof(f) {
		f.ProofGap = ""
		return f
	}
	f.Validated = false
	f.ProofGap = ProofGapNoEvidence
	return f
}

// ReapplyProofContract re-runs the contract over every recorded finding and
// reports how many claims it restored and how many it withdrew.
//
// It exists because proof can be bound AFTER a finding is recorded: the wrap-up
// pass attributes captured exchanges to findings that cited none, and a second
// sighting of the same issue can arrive with the evidence the first one lacked.
// A one-shot check at insertion would leave those findings permanently advisory,
// which understates a client's exposure — the worse of the two errors. The
// recorded ProofGap is what makes the restore possible: the original claim is
// remembered, never thrown away.
func (s *State) ReapplyProofContract() (restored, withdrawn int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proof == nil {
		return 0, 0
	}
	for i := range s.findings {
		f := &s.findings[i]
		switch {
		case f.ProofGap != "" && s.proof(*f):
			f.Validated = true
			f.ProofGap = ""
			restored++
		case f.Validated && !s.proof(*f):
			f.Validated = false
			f.ProofGap = ProofGapNoEvidence
			withdrawn++
		}
	}
	return restored, withdrawn
}
