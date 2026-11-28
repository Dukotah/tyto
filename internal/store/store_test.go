package store

import (
	"path/filepath"
	"testing"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

func TestSnapshotRoundTrip(t *testing.T) {
	st := state.New()
	st.AddAsset(&state.Asset{ID: "h", Type: "host", Value: "h"})
	st.AddAsset(&state.Asset{ID: "h:80", Type: "service", Value: "h:80", Attrs: map[string]string{"service": "http"}})
	st.AddFinding(state.Finding{Title: "open port", Severity: state.SeverityInfo, Target: "h", Tool: "portscan"})

	path := filepath.Join(t.TempDir(), "e.state.json")
	if err := Save(path, Capture(st, []string{"keyA", "keyB"})); err != nil {
		t.Fatal(err)
	}

	snap, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Assets) != 2 || len(snap.Findings) != 1 || len(snap.CompletedActions) != 2 {
		t.Fatalf("snapshot lost data: %d assets, %d findings, %d actions", len(snap.Assets), len(snap.Findings), len(snap.CompletedActions))
	}

	// Replaying into a fresh state restores it.
	restored := state.New()
	snap.Into(restored)
	if len(restored.Assets()) != 2 || len(restored.Findings()) != 1 {
		t.Fatalf("restore failed: %d assets, %d findings", len(restored.Assets()), len(restored.Findings()))
	}
}

func TestLoadMissingFileErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("loading a missing snapshot should error")
	}
}

// Evidence must survive a save/resume, or a resumed engagement's report would
// show findings from the earlier session with their proof missing.
func TestSnapshotCarriesEvidence(t *testing.T) {
	st := state.New()
	ev := evidence.NewMemStore()
	st.SetEvidence(ev)
	f := state.Finding{ID: "F-act-1", Title: "Exposed .env", Target: "http://h/.env", Severity: state.SeverityHigh}
	st.AddFinding(f)
	ev.Associate(f.Key(), ev.Put(evidence.Record{Method: "GET", URL: "http://h/.env", Status: 200, ResponseBody: "DB_PASSWORD=x"}))

	path := filepath.Join(t.TempDir(), "s.json")
	if err := Save(path, Capture(st, nil)); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	resumed := state.New()
	resumed.SetEvidence(evidence.NewMemStore())
	snap.Into(resumed)
	recs := resumed.Evidence().For(f.Key())
	if len(recs) != 1 || recs[0].ResponseBody != "DB_PASSWORD=x" {
		t.Fatalf("evidence lost across save/resume: %+v", recs)
	}

	// A state with capture off must load the same snapshot without panicking.
	snap.Into(state.New())
}
