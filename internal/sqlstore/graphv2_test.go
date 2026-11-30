package sqlstore

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/dukotah/tyto/internal/migrate"
	"github.com/dukotah/tyto/internal/state"
)

// TestProvenanceAndEdgesRoundTrip is the persistence half of item C1: a graph
// whose nodes name their finder must come back naming the same finder, and the
// typed edges must survive too.
func TestProvenanceAndEdgesRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eng.db")
	st := state.New()
	st.AddCoverage(state.CoverageAnchor{AssetRef: "127.0.0.1:8080", Kind: state.CoverageAction, Ref: "httpprobe"})
	st.AddAsset(&state.Asset{ID: "a1", Type: "url", Value: "http://127.0.0.1:8080/login", FoundBy: "httpprobe"})
	form, _ := st.ObserveForm("http://127.0.0.1:8080/login", "POST", "http://127.0.0.1:8080/auth", state.Provenance{Action: "formcrawl"})
	st.ObserveFormParam(form.Value, "username", "body", state.Provenance{Action: "formcrawl"})
	st.ObserveCredential(state.Credential{Kind: state.CredPassword, Username: "admin",
		Secret: "never-persist-me-into-the-graph", Target: "127.0.0.1:8080"}, state.Provenance{Action: "bruteforce"})

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.SaveState("eng-1", st, []string{"httpprobe:127.0.0.1:8080"}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	// Saving twice must be idempotent, including for the new edge table.
	if err := s.SaveState("eng-1", st, []string{"httpprobe:127.0.0.1:8080"}); err != nil {
		t.Fatalf("second SaveState: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	restored := state.New()
	if _, err := s2.Into("eng-1", restored); err != nil {
		t.Fatalf("Into: %v", err)
	}

	if bad := restored.UnattributedNodes(); len(bad) != 0 {
		for _, n := range bad {
			t.Errorf("node %s/%s lost its finder across the round trip", n.Kind, n.Value)
		}
	}
	if got, want := len(restored.Edges()), len(st.Edges()); got != want {
		t.Errorf("edges restored = %d, want %d", got, want)
	}
	for _, want := range st.Edges() {
		found := false
		for _, got := range restored.Edges() {
			if got.FromKey == want.FromKey && got.Kind == want.Kind && got.ToKey == want.ToKey {
				found = true
				if got.Prov.Action != want.Prov.Action {
					t.Errorf("edge %s provenance = %q, want %q", got.Kind, got.Prov.Action, want.Prov.Action)
				}
			}
		}
		if !found {
			t.Errorf("edge %s %s->%s was not restored", want.Kind, want.FromKey, want.ToKey)
		}
	}
	for _, a := range restored.Assets() {
		if a.ID == "a1" && a.FoundBy != "httpprobe" {
			t.Errorf("asset FoundBy = %q, want httpprobe", a.FoundBy)
		}
	}
	// The credential's plaintext must not be anywhere in the database.
	var hits int
	if err := s2.DB().QueryRow(
		`SELECT count(*) FROM asset_graph WHERE value LIKE '%never-persist-me%' OR key LIKE '%never-persist-me%'`,
	).Scan(&hits); err != nil {
		t.Fatalf("scan for leaked secret: %v", err)
	}
	if hits != 0 {
		t.Errorf("found %d graph rows containing the plaintext secret", hits)
	}
}

// TestOpenAppliesMigrations checks the store really is on the migrated schema
// and reports it.
func TestOpenAppliesMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eng.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if s.Kind() != "sqlite" {
		t.Errorf("Kind = %q, want sqlite", s.Kind())
	}
	st, err := s.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := migrate.EngagementSchema()
	if st.Version != want[len(want)-1].Version {
		t.Errorf("version = %d, want %d", st.Version, want[len(want)-1].Version)
	}
	if st.Dirty {
		t.Error("a freshly opened store must not be dirty")
	}
}

// TestOpenWithoutAutoMigrateLeavesSchemaAlone proves the flag is real.
func TestOpenWithoutAutoMigrateLeavesSchemaAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eng.db")
	s, err := OpenWith(path, Options{AutoMigrate: false})
	if err != nil {
		t.Fatalf("OpenWith: %v", err)
	}
	defer s.Close()
	if st, err := s.Status(context.Background()); err != nil {
		t.Fatalf("Status: %v", err)
	} else if st.Version != 0 {
		t.Errorf("version = %d, want 0 — AutoMigrate was off", st.Version)
	}
	// And the store is honestly unusable until something migrates it.
	unmigrated := state.New()
	unmigrated.AddAsset(&state.Asset{ID: "a1", Type: "url", Value: "http://127.0.0.1:8080/"})
	if err := s.SaveState("eng", unmigrated, nil); err == nil {
		t.Error("SaveState should fail against an unmigrated schema")
	}
}
