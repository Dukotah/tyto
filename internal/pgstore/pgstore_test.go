package pgstore

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/migrate"
	"github.com/dukotah/tyto/internal/sqlstore"
	"github.com/dukotah/tyto/internal/state"
)

// requirePG skips when no Postgres is reachable. A developer box is not
// expected to run one: `make test-pg` sets TYTO_PG_DSN, and without it these
// tests report SKIP rather than passing vacuously.
func requirePG(t *testing.T) string {
	t.Helper()
	dsn := DSNFromEnv()
	if dsn == "" {
		t.Skipf("no %s set — Postgres backend not exercised", DSNEnv)
	}
	return dsn
}

// TestOpenWithoutDSNIsATypedError is the one Postgres test that runs everywhere:
// the no-DSN path must be a clear refusal, not a nil store or a hang.
func TestOpenWithoutDSNIsATypedError(t *testing.T) {
	s, err := Open(context.Background(), "   ", Options{})
	if !errors.Is(err, ErrNoDSN) {
		t.Fatalf("err = %v, want ErrNoDSN", err)
	}
	if s != nil {
		t.Fatal("a failed Open must not return a store")
	}
}

// TestPostgresRoundTrip runs the same assertions the SQLite backend gets, against
// a real server. Each run works in its own engagement ID so a shared database is
// not disturbed.
func TestPostgresRoundTrip(t *testing.T) {
	dsn := requirePG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn, Options{AutoMigrate: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if s.Kind() != "postgres" {
		t.Errorf("Kind = %q, want postgres", s.Kind())
	}

	st, err := s.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	want := migrate.EngagementSchema()
	if st.Version != want[len(want)-1].Version {
		t.Errorf("version = %d, want %d", st.Version, want[len(want)-1].Version)
	}
	if st.Dirty {
		t.Fatal("database is dirty — refusing to assert anything else")
	}

	// Registered as a defer, not t.Cleanup: defers run before the deferred
	// Close, so the rows go away while the handle is still open.
	eng := fmt.Sprintf("pgtest-%d", time.Now().UnixNano())
	defer cleanupEngagement(t, s, eng)
	live := state.New()
	live.AddCoverage(state.CoverageAnchor{AssetRef: "127.0.0.1:8080", Kind: state.CoverageAction, Ref: "httpprobe"})
	live.AddAsset(&state.Asset{ID: "a1", Type: "url", Value: "http://127.0.0.1:8080/login", FoundBy: "httpprobe"})
	live.AddFinding(state.Finding{ID: "f1", Title: "SQL injection", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080/search", Tool: "sqli", Validated: true})
	form, _ := live.ObserveForm("http://127.0.0.1:8080/login", "POST", "http://127.0.0.1:8080/auth",
		state.Provenance{Action: "formcrawl"})
	live.ObserveFormParam(form.Value, "username", "body", state.Provenance{Action: "formcrawl"})

	if err := s.SaveState(eng, live, []string{"httpprobe:127.0.0.1:8080"}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	// Idempotence on a real server, including the ON CONFLICT paths.
	if err := s.SaveState(eng, live, []string{"httpprobe:127.0.0.1:8080"}); err != nil {
		t.Fatalf("second SaveState: %v", err)
	}

	restored := state.New()
	completed, err := s.Into(eng, restored)
	if err != nil {
		t.Fatalf("Into: %v", err)
	}
	if len(completed) != 1 {
		t.Errorf("completed actions = %v, want 1", completed)
	}
	if got, want := len(restored.Findings()), len(live.Findings()); got != want {
		t.Errorf("findings = %d, want %d", got, want)
	}
	if got, want := len(restored.Graph()), len(live.Graph()); got != want {
		t.Errorf("graph nodes = %d, want %d", got, want)
	}
	if got, want := len(restored.Edges()), len(live.Edges()); got != want {
		t.Errorf("graph edges = %d, want %d", got, want)
	}
	if bad := restored.UnattributedNodes(); len(bad) != 0 {
		for _, n := range bad {
			t.Errorf("node %s/%s lost its finder across Postgres", n.Kind, n.Value)
		}
	}

}

// TestPostgresMigrationsFromEmptyAndPopulated is C2's done-when on the real
// backend: the set applies from nothing, and again onto a database that already
// holds engagement rows.
func TestPostgresMigrationsFromEmptyAndPopulated(t *testing.T) {
	dsn := requirePG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn, Options{AutoMigrate: false})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	before, err := s.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	// From wherever this database is now, forward to current.
	applied, err := Migrate(ctx, s)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	t.Logf("postgres migrate: version %d (dirty=%v) -> applied %v", before.Version, before.Dirty, applied)
	if before.Version == 0 && len(applied) != len(migrate.EngagementSchema()) {
		t.Errorf("empty database applied %v, want every migration", applied)
	}
	// Populate, then re-run: a no-op that must not disturb the rows.
	eng := fmt.Sprintf("pgmig-%d", time.Now().UnixNano())
	defer cleanupEngagement(t, s, eng)
	live := state.New()
	live.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "127.0.0.1", FoundBy: "seed"})
	if err := s.SaveState(eng, live, nil); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	reapplied, err := Migrate(ctx, s)
	if err != nil {
		t.Fatalf("Migrate onto a populated DB: %v", err)
	}
	if len(reapplied) != 0 {
		t.Errorf("applied = %v, want nothing (already current)", reapplied)
	}
	restored := state.New()
	if _, err := s.Into(eng, restored); err != nil {
		t.Fatalf("Into after re-migrate: %v", err)
	}
	if len(restored.Assets()) != 1 {
		t.Errorf("assets after re-migrate = %d, want 1", len(restored.Assets()))
	}

}

// cleanupEngagement removes a test engagement's rows so a shared database does
// not accumulate them.
func cleanupEngagement(t *testing.T, s *sqlstore.Store, eng string) {
	t.Helper()
	for _, table := range []string{"assets", "findings", "completed_actions",
		"asset_graph", "asset_graph_edges", "coverage"} {
		if _, err := s.DB().Exec(`DELETE FROM `+table+` WHERE engagement_id = $1`, eng); err != nil {
			t.Logf("cleanup %s: %v", table, err)
		}
	}
}
