// Package pgstore is the Postgres backend for an engagement store (item C2).
//
// It is a connection constructor, not a second implementation: the query layer
// lives in internal/sqlstore, written to the portable intersection of the two
// backends, and this package supplies a Postgres *sql.DB and the Postgres
// bind-parameter dialect. That is deliberate — two hand-maintained copies of
// the same engagement SQL is how the two backends would silently diverge, and a
// divergence in the store that holds the evidence is not a cosmetic bug.
//
// SQLite stays the single-user default. Postgres is for the shared case: more
// than one operator, a console and an engine reading the same engagement, or a
// retention/backup story the operator already has for Postgres.
//
// Schema changes go through internal/migrate, the same versioned forward-only
// set the SQLite backend applies. AutoMigrate defaults OFF here: on a shared
// database, schema changes usually belong to a deploy step rather than to
// whichever engagement happens to start first.
package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver

	"github.com/dukotah/tyto/internal/migrate"
	"github.com/dukotah/tyto/internal/sqlstore"
)

// DSNEnv is the environment variable the Postgres tests and the make target
// read. Unset means "no Postgres available here", which is a skip, not a
// failure.
const DSNEnv = "TYTO_PG_DSN"

// ErrNoDSN is returned when no connection string was supplied.
var ErrNoDSN = errors.New("pgstore: no Postgres DSN")

// DSNFromEnv returns the DSN from the environment, or "" when unset.
func DSNFromEnv() string { return strings.TrimSpace(os.Getenv(DSNEnv)) }

// Options mirrors sqlstore.Options for the Postgres backend.
type Options struct {
	// AutoMigrate applies pending migrations at open. Off by default: see the
	// package comment.
	AutoMigrate bool
	// MaxOpenConns bounds the pool. Zero leaves database/sql's default.
	MaxOpenConns int
}

// Open connects to Postgres and returns a Store over the shared query layer.
// The DSN is anything pgx accepts: a URL ("postgres://user:pass@host/db") or a
// keyword string ("host=... dbname=...").
//
// The connection is verified with a ping before the store is handed back, so a
// bad DSN fails here rather than at the first write of an engagement's results.
func Open(ctx context.Context, dsn string, opts Options) (*sqlstore.Store, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, fmt.Errorf("%w: set %s or pass one explicitly", ErrNoDSN, DSNEnv)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("pgstore: open: %w", err)
	}
	if opts.MaxOpenConns > 0 {
		db.SetMaxOpenConns(opts.MaxOpenConns)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		// The DSN can carry a password, so it is never echoed into the error.
		return nil, fmt.Errorf("pgstore: connect: %w", err)
	}
	s, err := sqlstore.Attach(ctx, db, migrate.Postgres, "postgres", sqlstore.Options{AutoMigrate: opts.AutoMigrate})
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	return s, nil
}

// Migrate applies any pending migrations to an already-open Postgres store. It
// is the explicit deploy-step counterpart to Options.AutoMigrate.
func Migrate(ctx context.Context, s *sqlstore.Store) ([]int, error) {
	return migrate.Apply(ctx, s.DB(), migrate.Postgres, migrate.EngagementSchema())
}
