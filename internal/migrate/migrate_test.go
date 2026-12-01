package migrate

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver" // registers the "sqlite3" driver
)

// openSQLite gives each test its own in-memory database.
func openSQLite(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+t.Name()+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestApplyFromEmpty(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)

	set := EngagementSchema()
	applied, err := Apply(ctx, db, SQLite, set)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Derived from the schema, never a hardcoded count: a migration added
	// without its history row recorded has to fail HERE, and a test that
	// pinned "2" would instead have to be edited every time, which is how a
	// skipped version slips through.
	want := make([]int, 0, len(set))
	for _, m := range set {
		want = append(want, m.Version)
	}
	if !reflect.DeepEqual(applied, want) {
		t.Fatalf("applied = %v, want every schema version %v", applied, want)
	}
	st, err := Current(ctx, db, SQLite)
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if st.Version != set[len(set)-1].Version || st.Dirty {
		t.Fatalf("status = %+v, want version %d clean", st, set[len(set)-1].Version)
	}
	// The migration-2 columns and table must really be there.
	if _, err := db.Exec(`INSERT INTO asset_graph
		(engagement_id, key, kind, value, parent_key, attrs, first_seen,
		 prov_action, prov_tool, prov_target, prov_at, prov_derived)
		VALUES ('e','k','endpoint','http://127.0.0.1/','', NULL, ?, 'httpprobe','httpx','127.0.0.1', ?, 0)`,
		time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatalf("migration 2 columns missing: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO asset_graph_edges
		(engagement_id, from_key, kind, to_key, first_seen, prov_action) VALUES ('e','a','contains','b', ?, 'x')`,
		time.Now().UTC()); err != nil {
		t.Fatalf("migration 2 table missing: %v", err)
	}

	// Re-applying is a no-op.
	again, err := Apply(ctx, db, SQLite, EngagementSchema())
	if err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if len(again) != 0 {
		t.Fatalf("second Apply applied %v, want nothing", again)
	}
}

// TestApplyFromPopulatedLegacyDB is the other half of C2's done-when: a database
// created by the pre-migrator code (bare CREATE TABLE IF NOT EXISTS, no history
// table) must be adopted in place, with its rows intact.
func TestApplyFromPopulatedLegacyDB(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)

	// Exactly what the old sqlstore.Open did, plus a row of real data.
	legacy := EngagementSchema()[0]
	for _, stmt := range legacy.Statements {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("legacy DDL: %v", err)
		}
	}
	if _, err := db.Exec(
		`INSERT INTO assets (engagement_id, id, type, value, attrs, first_seen) VALUES ('e','a1','url','http://127.0.0.1:8080/',NULL,?)`,
		time.Now().UTC()); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	applied, err := Apply(ctx, db, SQLite, EngagementSchema())
	if err != nil {
		t.Fatalf("Apply onto populated DB: %v", err)
	}
	if len(applied) != len(EngagementSchema()) {
		t.Fatalf("applied = %v, want every schema version recorded", applied)
	}
	var value string
	var foundBy sql.NullString
	if err := db.QueryRow(`SELECT value, found_by FROM assets WHERE id='a1'`).Scan(&value, &foundBy); err != nil {
		t.Fatalf("legacy row did not survive: %v", err)
	}
	if value != "http://127.0.0.1:8080/" {
		t.Errorf("value = %q, want the legacy value", value)
	}
	if foundBy.Valid {
		t.Errorf("found_by = %q, want NULL for a pre-migration row", foundBy.String)
	}
}

// TestDirtyGuardRefuses is the guard: a database left mid-migration is not
// touched again until an operator clears the mark.
func TestDirtyGuardRefuses(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)
	if _, err := Apply(ctx, db, SQLite, EngagementSchema()[:1]); err != nil {
		t.Fatalf("Apply v1: %v", err)
	}
	// Simulate a crash during version 2: the mark is set, the work is not done.
	if _, err := db.Exec(
		`INSERT INTO schema_migration_lock (id, dirty_version, started_at) VALUES (1, 2, ?)`,
		time.Now().UTC()); err != nil {
		t.Fatalf("seed dirty mark: %v", err)
	}

	st, err := Current(ctx, db, SQLite)
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if !st.Dirty || st.DirtyVersion != 2 {
		t.Fatalf("status = %+v, want dirty at 2", st)
	}
	if _, err := Apply(ctx, db, SQLite, EngagementSchema()); !errors.Is(err, ErrDirty) {
		t.Fatalf("Apply on a dirty DB: err = %v, want ErrDirty", err)
	}
	// The refusal must not have applied anything.
	if _, err := db.Exec(`SELECT prov_action FROM asset_graph`); err == nil {
		t.Error("a dirty database was migrated anyway")
	}

	// Explicit operator repair, then forward.
	if err := ClearDirty(ctx, db, SQLite, 2); err != nil {
		t.Fatalf("ClearDirty: %v", err)
	}
	// Everything from version 2 up is still pending after the repair.
	wantPending := len(EngagementSchema()) - 1
	if applied, err := Apply(ctx, db, SQLite, EngagementSchema()); err != nil || len(applied) != wantPending {
		t.Fatalf("Apply after repair: applied=%v err=%v, want %d migration(s)", applied, err, wantPending)
	}
}

// TestFailedMigrationRollsBackAndClears: when the rollback is confirmed, the
// schema is untouched, so leaving a dirty mark would be a lie.
func TestFailedMigrationRollsBackAndClears(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)
	set := []Migration{
		EngagementSchema()[0],
		{Version: 2, Name: "broken", Statements: []string{`CREATE TABLE ok_one (a TEXT)`, `THIS IS NOT SQL`}},
	}
	if _, err := Apply(ctx, db, SQLite, set); err == nil {
		t.Fatal("Apply should have failed on the broken statement")
	}
	st, err := Current(ctx, db, SQLite)
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if st.Dirty {
		t.Errorf("mark left dirty after a confirmed rollback: %+v", st)
	}
	if st.Version != 1 {
		t.Errorf("version = %d, want 1 (the broken migration must not be recorded)", st.Version)
	}
	if _, err := db.Exec(`SELECT 1 FROM ok_one`); err == nil {
		t.Error("the first statement of the failed migration was not rolled back")
	}
}

func TestChecksumGuard(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)
	if _, err := Apply(ctx, db, SQLite, EngagementSchema()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Editing an applied migration's body instead of adding a new one.
	tampered := EngagementSchema()
	tampered[0].Statements = append(tampered[0].Statements, `CREATE TABLE IF NOT EXISTS sneaky (a TEXT)`)
	if _, err := Apply(ctx, db, SQLite, tampered); !errors.Is(err, ErrChecksum) {
		t.Fatalf("err = %v, want ErrChecksum", err)
	}
}

func TestAheadGuard(t *testing.T) {
	ctx := context.Background()
	db := openSQLite(t)
	if _, err := Apply(ctx, db, SQLite, EngagementSchema()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// A binary that only knows version 1 must refuse a database at version 2.
	if _, err := Apply(ctx, db, SQLite, EngagementSchema()[:1]); !errors.Is(err, ErrAhead) {
		t.Fatalf("err = %v, want ErrAhead", err)
	}
}

func TestBadSetIsRejectedBeforeAnyWrite(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		set  []Migration
	}{
		{"non-ascending", []Migration{{Version: 2, Name: "b", Statements: []string{"SELECT 1"}}, {Version: 1, Name: "a", Statements: []string{"SELECT 1"}}}},
		{"duplicate", []Migration{{Version: 1, Name: "a", Statements: []string{"SELECT 1"}}, {Version: 1, Name: "b", Statements: []string{"SELECT 1"}}}},
		{"zero version", []Migration{{Version: 0, Name: "a", Statements: []string{"SELECT 1"}}}},
		{"empty body", []Migration{{Version: 1, Name: "a"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openSQLite(t)
			if _, err := Apply(ctx, db, SQLite, tc.set); !errors.Is(err, ErrBadSet) {
				t.Fatalf("err = %v, want ErrBadSet", err)
			}
		})
	}
}

// TestForwardOnly pins the design decision: no migration can carry a down step,
// because an engagement database holds evidence.
func TestForwardOnly(t *testing.T) {
	for _, name := range []string{"Down", "Rollback", "Revert"} {
		for _, m := range EngagementSchema() {
			_ = m
		}
		if hasField(Migration{}, name) {
			t.Errorf("Migration must not have a %s step — migrations are forward-only", name)
		}
	}
}

func TestPostgresRebind(t *testing.T) {
	got := Postgres.rebind(`INSERT INTO t (a, b) VALUES (?, ?)`)
	want := `INSERT INTO t (a, b) VALUES ($1, $2)`
	if got != want {
		t.Errorf("rebind = %q, want %q", got, want)
	}
	if s := SQLite.rebind(want); s != want {
		t.Errorf("SQLite rebind must be a no-op, got %q", s)
	}
	if Postgres.String() != "postgres" || SQLite.String() != "sqlite" {
		t.Error("dialect names regressed")
	}
}
