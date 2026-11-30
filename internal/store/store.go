// Package store persists an engagement's progress so a run can be resumed after
// a restart, and defines the Backend interface the three persistence layers
// share (item C2).
//
// Three backends, one interface:
//
//	file      a dep-free JSON snapshot — this package. Zero setup, one file,
//	          one engagement per file. The fallback when no database is named.
//	sqlite    internal/sqlstore. The single-user DEFAULT: queryable, many
//	          engagements per file, no server to run.
//	postgres  internal/pgstore. The shared case — more than one operator, or a
//	          console and an engine reading the same engagement.
//
// Open picks one from a connection spec so a caller does not have to. SQLite
// and Postgres run the same versioned forward-only migrations
// (internal/migrate); the file backend has no schema to migrate and tolerates
// snapshots written before a field existed.
package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dukotah/tyto/internal/pgstore"
	"github.com/dukotah/tyto/internal/sqlstore"
	"github.com/dukotah/tyto/internal/state"
)

// Backend is an engagement store: it saves a run's progress and replays it.
// internal/sqlstore (SQLite and Postgres) and FileBackend implement it.
type Backend interface {
	// Kind names the backend for operator-facing output ("file", "sqlite",
	// "postgres").
	Kind() string
	// SaveState persists the engagement's state and completed-action keys.
	// Calling it repeatedly with the same state is idempotent.
	SaveState(engagementID string, st *state.State, completedActions []string) error
	// Into replays a persisted engagement into st and returns its
	// completed-action keys.
	Into(engagementID string, st *state.State) ([]string, error)
	// Close releases any underlying handle.
	Close() error
}

// Both persistence layers are Backends; a drift in either signature is a
// compile error, not a runtime surprise.
var (
	_ Backend = (*FileBackend)(nil)
	_ Backend = (*sqlstore.Store)(nil)
)

// Options are the open-time choices a backend may honour.
type Options struct {
	// AutoMigrate applies pending schema migrations at open. It is honoured by
	// the SQL backends and ignored by the file backend. Item C2 puts schema
	// changes behind this flag: on for the single-user SQLite default, a
	// deliberate choice for a shared Postgres.
	AutoMigrate bool
}

// Open resolves a connection spec to a backend:
//
//	""                      the file backend at the default snapshot path
//	postgres:// | postgresql://  Postgres  (also a "host=... dbname=..." keyword DSN)
//	*.json                  the file backend at that path
//	anything else           SQLite at that path
//
// It never guesses Postgres from a bare hostname: a spec that is not clearly a
// DSN is a file path, because silently reaching for the network from a
// mistyped path is the wrong failure.
func Open(ctx context.Context, spec string, opts Options) (Backend, error) {
	spec = strings.TrimSpace(spec)
	switch {
	case spec == "":
		return nil, fmt.Errorf("store: no connection spec")
	case isPostgresDSN(spec):
		return pgstore.Open(ctx, spec, pgstore.Options{AutoMigrate: opts.AutoMigrate})
	case strings.EqualFold(filepath.Ext(spec), ".json"):
		return &FileBackend{Path: spec}, nil
	default:
		return sqlstore.OpenWith(spec, sqlstore.Options{AutoMigrate: opts.AutoMigrate})
	}
}

// isPostgresDSN recognises the two spellings pgx accepts, and nothing else.
func isPostgresDSN(spec string) bool {
	lower := strings.ToLower(spec)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return true
	}
	// A keyword/value DSN. Require dbname= or host= AND a second keyword, so a
	// path that happens to contain "=" is not mistaken for a connection string.
	if !strings.Contains(lower, "=") {
		return false
	}
	keywords := 0
	for _, field := range strings.Fields(lower) {
		if strings.Contains(field, "=") {
			keywords++
		}
	}
	return keywords >= 2 && (strings.Contains(lower, "dbname=") || strings.Contains(lower, "host="))
}

// Snapshot is the serializable state of an engagement in progress. Fields added
// after the first release are omitempty, so a snapshot written by an older tyto
// still loads (the graph and coverage are re-derived from assets and findings
// when they are absent).
type Snapshot struct {
	Assets           []*state.Asset         `json:"assets"`
	Findings         []state.Finding        `json:"findings"`
	CompletedActions []string               `json:"completed_actions"`
	Graph            []*state.GraphNode     `json:"graph,omitempty"`
	Edges            []*state.GraphEdge     `json:"edges,omitempty"`
	Coverage         []state.CoverageAnchor `json:"coverage,omitempty"`
}

// Capture builds a snapshot from live state plus the engine's completed-action
// keys.
func Capture(st *state.State, completedActions []string) Snapshot {
	return Snapshot{
		Assets:           st.Assets(),
		Findings:         st.Findings(),
		CompletedActions: completedActions,
		Graph:            st.Graph(),
		Edges:            st.Edges(),
		Coverage:         st.Coverage(),
	}
}

// Into replays a snapshot into a State (dedup-safe). The order matches the SQL
// backends: assets and findings first, so the graph and coverage are re-derived
// from them, then the persisted graph nodes verbatim so program-computed links
// and provenance survive, then the edges that reference those keys.
func (s Snapshot) Into(st *state.State) {
	for _, a := range s.Assets {
		st.AddAsset(a)
	}
	for _, f := range s.Findings {
		st.AddFinding(f)
	}
	for _, n := range s.Graph {
		st.AddGraphNode(n)
	}
	for _, e := range s.Edges {
		st.AddEdge(e)
	}
	for _, c := range s.Coverage {
		st.AddCoverage(c)
	}
}

// Save writes the snapshot to path (0600 — it may reference sensitive targets).
func Save(path string, s Snapshot) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// Load reads a snapshot from path.
func Load(path string) (Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return Snapshot{}, fmt.Errorf("parse state snapshot %s: %w", path, err)
	}
	return s, nil
}

// FileBackend adapts the JSON snapshot to the Backend interface. One file holds
// ONE engagement, so the engagement ID is not part of the key; passing a
// different ID to the same path overwrites, which is why the SQL backends exist.
type FileBackend struct {
	Path string
}

// Kind implements Backend.
func (f *FileBackend) Kind() string { return "file" }

// SaveState implements Backend.
func (f *FileBackend) SaveState(_ string, st *state.State, completedActions []string) error {
	return Save(f.Path, Capture(st, completedActions))
}

// Into implements Backend.
func (f *FileBackend) Into(_ string, st *state.State) ([]string, error) {
	snap, err := Load(f.Path)
	if err != nil {
		return nil, err
	}
	snap.Into(st)
	return snap.CompletedActions, nil
}

// Close implements Backend. A snapshot holds no handle.
func (f *FileBackend) Close() error { return nil }
