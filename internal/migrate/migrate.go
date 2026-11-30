// Package migrate is the engagement database's versioned, forward-only
// migration framework (item C2).
//
// Why forward-only: an engagement database holds evidence. A "down" migration
// is a scripted way to destroy evidence that an operator may have to produce
// later, so there isn't one. Schema mistakes are corrected by a NEW migration
// that moves forward, never by rolling back.
//
// Why a dirty-state guard: a migration that starts and does not finish leaves a
// database in a shape no version number describes. Writing engagement data into
// that shape risks silent corruption of the record. So the migrator marks the
// database dirty before it touches the schema and clears the mark only on a
// committed migration; finding a dirty mark at startup is a hard refusal, not a
// warning. Clearing it is an explicit operator act (ClearDirty), never
// automatic.
//
// The same migration set is applied to both backends (SQLite, the single-user
// default, and Postgres), so the DDL here stays to the portable intersection of
// the two. Only the bind-parameter spelling differs, which Dialect handles.
package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Dialect selects the bind-parameter spelling for the migrator's own
// bookkeeping statements. The migration DDL itself is portable.
type Dialect int

const (
	// SQLite binds with "?".
	SQLite Dialect = iota
	// Postgres binds with "$1", "$2", ...
	Postgres
)

func (d Dialect) String() string {
	if d == Postgres {
		return "postgres"
	}
	return "sqlite"
}

// rebind rewrites "?" placeholders to the dialect's spelling. It is only ever
// applied to this package's own constant SQL, never to caller text.
func (d Dialect) rebind(query string) string {
	if d != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Migration is one forward step of the schema. Statements are executed in order
// inside a single transaction. There is deliberately no Down.
type Migration struct {
	Version    int
	Name       string
	Statements []string
}

// checksum fingerprints a migration's identity and body, so editing an
// already-applied migration is detected instead of silently diverging.
func (m Migration) checksum() string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\n%s\n", m.Version, m.Name)
	for _, s := range m.Statements {
		h.Write([]byte(strings.TrimSpace(s)))
		h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Errors the migrator returns. Each one is a refusal to write into a database
// whose shape it cannot vouch for.
var (
	// ErrDirty means a previous migration did not finish. Repair is an explicit
	// operator act: inspect the schema, then ClearDirty.
	ErrDirty = errors.New("migrate: database is dirty — a previous migration did not finish")
	// ErrAhead means the database carries a migration this binary does not know,
	// i.e. it was migrated by a newer tyto. Forward-only means we must not touch it.
	ErrAhead = errors.New("migrate: database schema is newer than this binary")
	// ErrChecksum means an already-applied migration's body has changed since it
	// was applied — migration history was edited rather than extended.
	ErrChecksum = errors.New("migrate: applied migration has been modified")
	// ErrBadSet means the migration set itself is invalid (non-ascending,
	// duplicate or non-positive versions).
	ErrBadSet = errors.New("migrate: invalid migration set")
)

const bookkeeping = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	checksum   TEXT NOT NULL,
	applied_at TIMESTAMP NOT NULL
)`

// The dirty mark. A single row (id=1) whose presence means "migration
// dirty_version started and did not commit".
const bookkeepingLock = `
CREATE TABLE IF NOT EXISTS schema_migration_lock (
	id            INTEGER PRIMARY KEY,
	dirty_version INTEGER NOT NULL,
	started_at    TIMESTAMP NOT NULL
)`

// Applied is one row of migration history.
type Applied struct {
	Version   int
	Name      string
	Checksum  string
	AppliedAt time.Time
}

// Status is what the migrator knows about a database's schema.
type Status struct {
	// Version is the highest applied migration, or 0 for an empty database.
	Version int
	// Dirty is true when a migration started and did not finish; DirtyVersion
	// names it.
	Dirty        bool
	DirtyVersion int
	Applied      []Applied
}

// ensure creates the bookkeeping tables. It is idempotent and safe to run
// against a database that predates the migrator (the legacy
// CREATE TABLE IF NOT EXISTS path), which is how an existing engagement DB is
// adopted without a dump/restore.
func ensure(ctx context.Context, db *sql.DB) error {
	for _, ddl := range []string{bookkeeping, bookkeepingLock} {
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("migrate: create bookkeeping: %w", err)
		}
	}
	return nil
}

// Current reports the database's schema status, creating the bookkeeping tables
// if they are absent.
func Current(ctx context.Context, db *sql.DB, d Dialect) (Status, error) {
	var st Status
	if err := ensure(ctx, db); err != nil {
		return st, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		return st, fmt.Errorf("migrate: read history: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a Applied
		if err := rows.Scan(&a.Version, &a.Name, &a.Checksum, &a.AppliedAt); err != nil {
			return st, fmt.Errorf("migrate: scan history: %w", err)
		}
		st.Applied = append(st.Applied, a)
		if a.Version > st.Version {
			st.Version = a.Version
		}
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	err = db.QueryRowContext(ctx,
		d.rebind(`SELECT dirty_version FROM schema_migration_lock WHERE id = ?`), 1,
	).Scan(&st.DirtyVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Clean.
	case err != nil:
		return st, fmt.Errorf("migrate: read dirty mark: %w", err)
	default:
		st.Dirty = true
	}
	return st, nil
}

// validate checks the migration set is a forward-only, strictly ascending,
// positively versioned sequence before any of it is applied.
func validate(ms []Migration) error {
	prev := 0
	for i, m := range ms {
		if m.Version <= 0 {
			return fmt.Errorf("%w: migration %d has version %d", ErrBadSet, i, m.Version)
		}
		if m.Version <= prev {
			return fmt.Errorf("%w: version %d does not follow %d", ErrBadSet, m.Version, prev)
		}
		if len(m.Statements) == 0 {
			return fmt.Errorf("%w: migration %d (%s) has no statements", ErrBadSet, m.Version, m.Name)
		}
		prev = m.Version
	}
	return nil
}

// Apply brings the database up to the latest version in ms, applying only the
// migrations it has not already seen. It returns the versions it applied (empty
// when the database was already current).
//
// It refuses — without touching the schema — when the database is dirty, when
// it carries a version this binary does not know, or when an already-applied
// migration's body has changed.
func Apply(ctx context.Context, db *sql.DB, d Dialect, ms []Migration) ([]int, error) {
	if err := validate(ms); err != nil {
		return nil, err
	}
	st, err := Current(ctx, db, d)
	if err != nil {
		return nil, err
	}
	if st.Dirty {
		return nil, fmt.Errorf("%w: version %d. Inspect the schema, then clear the mark explicitly", ErrDirty, st.DirtyVersion)
	}

	known := make(map[int]Migration, len(ms))
	highest := 0
	for _, m := range ms {
		known[m.Version] = m
		if m.Version > highest {
			highest = m.Version
		}
	}
	for _, a := range st.Applied {
		m, ok := known[a.Version]
		if !ok {
			return nil, fmt.Errorf("%w: applied version %d (%s) is not in this binary's migration set", ErrAhead, a.Version, a.Name)
		}
		if m.checksum() != a.Checksum {
			return nil, fmt.Errorf("%w: version %d (%s)", ErrChecksum, a.Version, a.Name)
		}
	}
	if st.Version > highest {
		return nil, fmt.Errorf("%w: database at %d, binary knows %d", ErrAhead, st.Version, highest)
	}

	appliedAlready := make(map[int]bool, len(st.Applied))
	for _, a := range st.Applied {
		appliedAlready[a.Version] = true
	}

	var done []int
	for _, m := range ms {
		if appliedAlready[m.Version] {
			continue
		}
		if err := applyOne(ctx, db, d, m); err != nil {
			return done, err
		}
		done = append(done, m.Version)
	}
	return done, nil
}

// applyOne marks the database dirty, runs one migration's statements and its
// history row in a single transaction, then clears the mark. A failure leaves
// the mark in place unless the rollback is confirmed to have restored the
// schema, so an uncertain database is never silently reused.
func applyOne(ctx context.Context, db *sql.DB, d Dialect, m Migration) error {
	if _, err := db.ExecContext(ctx,
		d.rebind(`INSERT INTO schema_migration_lock (id, dirty_version, started_at) VALUES (?, ?, ?)`),
		1, m.Version, time.Now().UTC(),
	); err != nil {
		return fmt.Errorf("migrate: mark dirty for version %d: %w", m.Version, err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrate: begin version %d: %w", m.Version, err)
	}
	for i, stmt := range m.Statements {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			applyErr := fmt.Errorf("migrate: version %d (%s) statement %d: %w", m.Version, m.Name, i+1, err)
			// A confirmed rollback means the schema is untouched, so the database is
			// not actually in an unknown shape and the dirty mark would be a lie.
			if rbErr := tx.Rollback(); rbErr == nil {
				if clearErr := ClearDirty(ctx, db, d, m.Version); clearErr != nil {
					return fmt.Errorf("%w (and the dirty mark could not be cleared: %v)", applyErr, clearErr)
				}
				return applyErr
			}
			return fmt.Errorf("%w (rollback failed; database left dirty at version %d)", applyErr, m.Version)
		}
	}
	if _, err := tx.ExecContext(ctx,
		d.rebind(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`),
		m.Version, m.Name, m.checksum(), time.Now().UTC(),
	); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("migrate: record version %d: %w", m.Version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate: commit version %d: %w (database left dirty)", m.Version, err)
	}
	return ClearDirty(ctx, db, d, m.Version)
}

// ClearDirty removes the dirty mark for a version. It is the explicit operator
// repair step after inspecting a half-migrated schema; the migrator never calls
// it to work around a failure it could not account for.
func ClearDirty(ctx context.Context, db *sql.DB, d Dialect, version int) error {
	if _, err := db.ExecContext(ctx,
		d.rebind(`DELETE FROM schema_migration_lock WHERE id = ? AND dirty_version = ?`), 1, version,
	); err != nil {
		return fmt.Errorf("migrate: clear dirty mark for version %d: %w", version, err)
	}
	return nil
}
