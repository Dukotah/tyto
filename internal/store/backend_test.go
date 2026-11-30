package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// TestFileBackendRoundTripsGraphAndEdges keeps the file backend at parity with
// the SQL ones: the same State goes in and the same provenance comes out.
func TestFileBackendRoundTripsGraphAndEdges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eng.state.json")
	st := state.New()
	st.AddCoverage(state.CoverageAnchor{AssetRef: "127.0.0.1:8080", Kind: state.CoverageAction, Ref: "httpprobe"})
	st.AddAsset(&state.Asset{ID: "a1", Type: "url", Value: "http://127.0.0.1:8080/login"})
	st.ObserveParam("http://127.0.0.1:8080/search", "q", "query", state.Provenance{Action: "crawl"})

	b, err := Open(context.Background(), path, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer b.Close()
	if b.Kind() != "file" {
		t.Fatalf("Kind = %q, want file", b.Kind())
	}
	if err := b.SaveState("eng-1", st, []string{"k1"}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	restored := state.New()
	completed, err := b.Into("eng-1", restored)
	if err != nil {
		t.Fatalf("Into: %v", err)
	}
	if len(completed) != 1 || completed[0] != "k1" {
		t.Errorf("completed = %v, want [k1]", completed)
	}
	if bad := restored.UnattributedNodes(); len(bad) != 0 {
		for _, n := range bad {
			t.Errorf("node %s/%s lost its finder across the snapshot", n.Kind, n.Value)
		}
	}
	if got, want := len(restored.Edges()), len(st.Edges()); got != want {
		t.Errorf("edges restored = %d, want %d", got, want)
	}
}

// TestOpenResolvesSpec pins which spec picks which backend. The Postgres rows
// are not connected to — only the classification is under test.
func TestOpenResolvesSpec(t *testing.T) {
	for _, tc := range []struct {
		spec string
		want bool // is a Postgres DSN
	}{
		{"postgres://user:pw@localhost:5432/tyto", true},
		{"POSTGRESQL://localhost/tyto", true},
		{"host=localhost dbname=tyto user=tyto", true},
		{"dbname=tyto user=tyto", true},
		{"/var/lib/tyto/eng.db", false},
		{"eng.state.json", false},
		{"C:/Users/op/tyto=db/eng.db", false}, // one "=" in a path is not a DSN
		{"eng.db", false},
	} {
		if got := isPostgresDSN(tc.spec); got != tc.want {
			t.Errorf("isPostgresDSN(%q) = %v, want %v", tc.spec, got, tc.want)
		}
	}

	dir := t.TempDir()
	jsonBackend, err := Open(context.Background(), filepath.Join(dir, "x.JSON"), Options{})
	if err != nil {
		t.Fatalf("open json: %v", err)
	}
	defer jsonBackend.Close()
	if jsonBackend.Kind() != "file" {
		t.Errorf(".json spec picked %q, want file", jsonBackend.Kind())
	}

	dbBackend, err := Open(context.Background(), filepath.Join(dir, "x.db"), Options{AutoMigrate: true})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer dbBackend.Close()
	if dbBackend.Kind() != "sqlite" {
		t.Errorf("db spec picked %q, want sqlite", dbBackend.Kind())
	}

	if _, err := Open(context.Background(), "", Options{}); err == nil {
		t.Error("an empty spec must be an error, not a guess")
	}
}

// TestLegacySnapshotStillLoads: a snapshot written before the graph/edge fields
// existed must still replay.
func TestLegacySnapshotStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.state.json")
	const legacy = `{"assets":[{"ID":"a1","Type":"url","Value":"http://127.0.0.1:8080/"}],
	  "findings":[],"completed_actions":["k1"]}`
	if err := writeFile(path, legacy); err != nil {
		t.Fatalf("write: %v", err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(snap.Assets) != 1 || snap.Graph != nil || snap.Edges != nil {
		t.Fatalf("legacy snapshot parsed oddly: %+v", snap)
	}
	st := state.New()
	snap.Into(st)
	// The graph is re-derived from the assets, so the endpoint is still there —
	// unattributed, which the sentinel makes visible rather than silent.
	if len(st.Graph()) == 0 {
		t.Error("graph was not re-derived from a legacy snapshot")
	}
	if len(st.UnattributedNodes()) == 0 {
		t.Error("legacy nodes should surface as unattributed, not as fake attributions")
	}
}
