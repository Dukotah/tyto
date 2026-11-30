package main

// Plumbing between the serve console and the versioned read API (item J3).
//
// The console's engagement and state pointers are swapped at runtime (engage,
// clear, a new run), so the API cannot capture a readmodel.Source once at boot —
// it would serve a stale run. consoleReadSource therefore builds a fresh
// projection per call, under the console's lock, and delegates every method to
// it. There is no logic here beyond that: shaping the data is the read model's
// job, serializing it is consoleapi's.

import (
	"github.com/dukotah/tyto/internal/readmodel"
)

// consoleReadSource adapts the live console to consoleapi.Source.
type consoleReadSource struct{ c *console }

// src snapshots the console's current pointers and returns the projection over
// them. Evidence is nil: the serve console does not own an evidence store today
// (the engine's store is per-run), so /api/v1/.../evidence answers empty rather
// than guessing. Wiring the run's evidence store through is follow-on work.
func (s consoleReadSource) src() *readmodel.Source {
	c := s.c
	c.mu.Lock()
	eng, st, running := c.eng, c.st, c.running
	c.mu.Unlock()
	status := "idle"
	if running {
		status = "running"
	}
	return &readmodel.Source{
		Eng:    eng,
		St:     st,
		Appr:   consoleApprovals{c: c},
		Status: func() string { return status },
	}
}

func (s consoleReadSource) Run() (readmodel.Run, error) { return s.src().Run() }

func (s consoleReadSource) Assets(kind string) []readmodel.Asset { return s.src().Assets(kind) }

func (s consoleReadSource) Asset(ref string) (readmodel.Asset, error) { return s.src().Asset(ref) }

func (s consoleReadSource) Findings(q readmodel.FindingQuery) []readmodel.Finding {
	return s.src().Findings(q)
}

func (s consoleReadSource) Finding(id string) (readmodel.Finding, error) {
	return s.src().Finding(id)
}

func (s consoleReadSource) FindingEvidence(id string) ([]readmodel.Evidence, error) {
	return s.src().FindingEvidence(id)
}

func (s consoleReadSource) Evidence(id string) (readmodel.Evidence, error) {
	return s.src().Evidence(id)
}

func (s consoleReadSource) Approvals() []readmodel.Approval { return s.src().Approvals() }

func (s consoleReadSource) Approval(id string) (readmodel.Approval, error) {
	return s.src().Approval(id)
}

// consoleApprovals is the read-only view of the console's pending-approval set.
// It can report what is waiting; it cannot clear anything. Approving stays on
// the existing POST /api/approve path, which hands the decision to the engine's
// Approver channel and leaves the Scope Guard's re-check in place.
type consoleApprovals struct{ c *console }

func (a consoleApprovals) PendingApprovals() []readmodel.ApprovalRecord {
	c := a.c
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]readmodel.ApprovalRecord, 0, len(c.pendingMeta))
	for id, rec := range c.pendingMeta {
		// Only report entries that still have a live channel: the authoritative
		// pending set is c.pending, not the read-side copy.
		if _, live := c.pending[id]; live {
			out = append(out, rec)
		}
	}
	return out
}
