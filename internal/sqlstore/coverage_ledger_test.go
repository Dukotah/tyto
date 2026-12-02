package sqlstore_test

import (
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/sqlstore"
	"github.com/dukotah/tyto/internal/state"
)

// TestCoverageLedgerRoundTrip is the persistence half of item C3: the ledger is
// a fact only if "checked by what tool, when" survives the store.
func TestCoverageLedgerRoundTrip(t *testing.T) {
	s, err := sqlstore.Open("file:" + t.Name() + "?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	st := state.New()
	st.AddCoverage(state.CoverageAnchor{AssetRef: "http://127.0.0.1:8080/login",
		Kind: state.CoverageAction, Ref: "sqliexploit", Tool: "sqliexploit",
		Direction: "sql injection", At: at})
	if err := s.SaveState("eng-1", st, nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Saving twice must not duplicate the row.
	if err := s.SaveState("eng-1", st, nil); err != nil {
		t.Fatalf("second save: %v", err)
	}

	fresh := state.New()
	if _, err := s.Into("eng-1", fresh); err != nil {
		t.Fatalf("into: %v", err)
	}
	anchors := fresh.Coverage()
	if len(anchors) != 1 {
		t.Fatalf("anchors = %d, want 1", len(anchors))
	}
	if anchors[0].Tool != "sqliexploit" {
		t.Errorf("tool = %q, want sqliexploit (migration 3 column)", anchors[0].Tool)
	}
	row, ok := fresh.CoverageOf("http://127.0.0.1:8080/login")
	if !ok {
		t.Fatal("replayed ledger lost the asset")
	}
	if len(row.Tools) != 1 || row.Tools[0] != "sqliexploit" {
		t.Errorf("rollup tools = %v, want [sqliexploit]", row.Tools)
	}
	if !row.Last.Equal(at) {
		t.Errorf("last checked = %v, want %v", row.Last, at)
	}
}
