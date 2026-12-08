package reqsmuggle

import (
	"context"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
)

// TestNoHTTPClientTrafficSoTheTranscriptIsTheProof pins the fix for a proof-
// binding bug that was worse than having no proof at all.
//
// internal/engine binds a finding's proof to the action's CAPTURED exchanges
// when there are any (engine.go: Associate), and only falls back to
// evidence.BindTranscriptProof when there are none. The probes here are raw
// sockets and can never be captured, so an earlier version issued one ordinary
// http.Client GET per run and described it as a compensation. It was not: that
// GET was captured, exchangeIDs became 1, the transcript branch was skipped, and
// the archived proof standing behind a high-severity smuggling claim was an
// unrelated 200 GET of the home page.
//
// This test replicates the engine's branch condition against a REAL desync pair:
// the adapter must capture ZERO exchanges, so the transcript — the raw probe
// bytes, both controls and the arithmetic that actually produced the finding —
// is what gets bound and hashed.
func TestNoHTTPClientTrafficSoTheTranscriptIsTheProof(t *testing.T) {
	store := evidence.NewMemStore()
	restore, already := evidence.Install(store)
	if already {
		t.Skip("a recorder is already installed in this process")
	}
	t.Cleanup(restore)

	target := startPair(t, policy{}, policy{te: strictTE})
	ctx, cap := evidence.TagContext(context.Background(), "reqsmuggle", "a1")
	res, err := New().Execute(ctx, action.Action{ID: "a1", Target: target, Params: fastParams(nil)})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	wantClasses(t, res, "CL.TE")

	if ids := cap.IDs(); len(ids) != 0 {
		t.Fatalf("the adapter captured %d HTTP exchange(s) %v; the engine would bind one of those as the proof "+
			"for a smuggling finding instead of the probe transcript that produced it", len(ids), ids)
	}

	// With no captured exchange, this is the branch the engine takes.
	ids := []string{res.Findings[0].ID}
	if n := evidence.BindTranscriptProof(store, "reqsmuggle", target, "a1", res.Output, ids); n != 1 {
		t.Fatalf("BindTranscriptProof bound %d proofs, want 1", n)
	}
	if !evidence.HasProof(store, res.Findings[0].ID) {
		t.Fatalf("finding %s still has no proof bound", res.Findings[0].ID)
	}
}
