// Package sqlstore is the relational, resumable persistence layer for an
// engagement. It is the SQL counterpart to the dep-free JSON snapshot in
// package store: same spirit (assets + findings + completed-action keys), but
// keyed by engagement and queryable, so host→service→vuln relationships and the
// AD attack-graph can be reconstructed with SQL when the planner needs them.
//
// One implementation, two backends. The query layer here is written to the
// portable intersection of SQLite and Postgres and carries a migrate.Dialect
// for the one thing that genuinely differs (bind-parameter spelling), so the
// Postgres backend in package pgstore is a connection constructor over this
// same code rather than a second copy of the SQL. SQLite stays the single-user
// default (ncruces/go-sqlite3, pure-Go, CGO-free, via database/sql).
//
// Schema changes go through internal/migrate — a versioned, forward-only set
// with a dirty-state guard. This package no longer owns DDL.
package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver" // registers the "sqlite3" driver

	"github.com/dukotah/tyto/internal/migrate"
	"github.com/dukotah/tyto/internal/state"
)

// Store is a SQL-backed engagement store. A single database can hold many
// engagements; every row is scoped by engagement_id.
type Store struct {
	db   *sql.DB
	d    migrate.Dialect
	kind string
}

// Options controls what happens when a store is opened.
type Options struct {
	// AutoMigrate applies any pending schema migrations at open. It is the flag
	// item C2 calls for: on for the single-user SQLite default (where the process
	// that opens the file is the only writer), and a deliberate choice for a
	// shared Postgres, where schema changes usually belong to a deploy step
	// rather than to whichever engagement starts first.
	AutoMigrate bool
	// MigrationSet overrides the migration set, for tests. Nil means the real
	// engagement schema.
	MigrationSet []migrate.Migration
}

// Open opens (creating if needed) the SQLite database at path and applies any
// pending migrations. Use "file::memory:" for an ephemeral in-memory DB.
func Open(path string) (*Store, error) {
	return OpenWith(path, Options{AutoMigrate: true})
}

// OpenWith opens the SQLite database at path with explicit options.
func OpenWith(path string, opts Options) (*Store, error) {
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	s, err := Attach(context.Background(), db, migrate.SQLite, "sqlite", opts)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite %s: %w", path, err)
	}
	return s, nil
}

// Attach wraps an already-open *sql.DB in a Store. It is how a second backend
// (package pgstore) reuses this query layer: supply the connection and the
// dialect, and the SQL is shared rather than duplicated.
func Attach(ctx context.Context, db *sql.DB, d migrate.Dialect, kind string, opts Options) (*Store, error) {
	s := &Store{db: db, d: d, kind: kind}
	if opts.AutoMigrate {
		set := opts.MigrationSet
		if set == nil {
			set = migrate.EngagementSchema()
		}
		if _, err := migrate.Apply(ctx, db, d, set); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Kind names the backend ("sqlite", "postgres") for operator-facing output.
func (s *Store) Kind() string { return s.kind }

// DB exposes the underlying handle for migration tooling and tests.
func (s *Store) DB() *sql.DB { return s.db }

// Status reports the database's migration state.
func (s *Store) Status(ctx context.Context) (migrate.Status, error) {
	return migrate.Current(ctx, s.db, s.d)
}

// Close releases the underlying database handle.
func (s *Store) Close() error { return s.db.Close() }

// q rewrites this package's own constant SQL into the backend's bind-parameter
// spelling. It is never applied to caller-supplied text.
func (s *Store) q(query string) string {
	if s.d != migrate.Postgres {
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

// SaveState persists the engagement's assets, findings, completed-action keys,
// normalized asset graph (with provenance), typed graph edges, and coverage
// anchors in a single transaction. Calling it repeatedly with the same state is
// idempotent.
func (s *Store) SaveState(engagementID string, st *state.State, completedActions []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once Commit succeeds

	for _, a := range st.Assets() {
		attrs, err := marshalAttrs(a.Attrs)
		if err != nil {
			return fmt.Errorf("marshal attrs for asset %s: %w", a.ID, err)
		}
		if _, err := tx.Exec(s.q(
			`INSERT INTO assets (engagement_id, id, type, value, attrs, first_seen, found_by)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(engagement_id, id) DO UPDATE SET
			   type=excluded.type, value=excluded.value,
			   attrs=excluded.attrs, first_seen=excluded.first_seen,
			   found_by=excluded.found_by`),
			engagementID, a.ID, a.Type, a.Value, attrs, a.FirstSeen, a.FoundBy,
		); err != nil {
			return fmt.Errorf("save asset %s: %w", a.ID, err)
		}
	}

	// findings are keyed by their C5 fingerprint, not by a row id: the same
	// logical issue seen again must UPDATE (last_seen, occurrences, and any
	// detail the later sighting adds) rather than append a second copy. The
	// table has no unique constraint — a row written before migration 4 has a
	// NULL fingerprint — so this is an explicit update-then-insert rather than
	// ON CONFLICT. Both statements are portable.
	for _, f := range st.Findings() {
		fp := f.Fingerprint
		if fp == "" {
			fp = f.ComputeFingerprint()
		}
		// Read what is stored before overwriting it: a second RUN starts from a
		// fresh state and knows nothing of the first sighting, so writing its
		// values straight over the row would move found_at forward (losing the
		// date the issue was FIRST seen, which is the one a client cares about)
		// and reset the occurrence count. The row keeps the earliest found_at,
		// the latest last_seen, and the highest occurrence count any run knew.
		//
		// Occurrences therefore accumulates ACROSS runs only when the state is
		// carried forward (--resume replays the stored count, and AddFinding
		// adds to it). A fresh run still bumps last_seen. Taking the max rather
		// than adding is what keeps repeated SaveState calls within one run
		// idempotent, which the engine relies on.
		var (
			storedFound sql.NullTime
			storedOcc   sql.NullInt64
		)
		known := true
		switch err := tx.QueryRow(s.q(
			`SELECT found_at, occurrences FROM findings WHERE engagement_id=? AND fingerprint=?`),
			engagementID, fp).Scan(&storedFound, &storedOcc); err {
		case nil:
		case sql.ErrNoRows:
			known = false
		default:
			return fmt.Errorf("read finding %s: %w", fp, err)
		}
		if known {
			foundAt := f.FoundAt
			if storedFound.Valid && !storedFound.Time.IsZero() && storedFound.Time.Before(foundAt) {
				foundAt = storedFound.Time
			}
			occ := f.Occurrences
			if n := int(storedOcc.Int64); n > occ {
				occ = n
			}
			if _, err := tx.Exec(s.q(
				`UPDATE findings SET
				   last_seen=?, occurrences=?, severity=?, validated=?, title=?,
				   target=?, description=?, evidence=?, tool=?, cvss=?, param=?, found_at=?,
				   prov_action=?, prov_tool=?, prov_target=?, prov_at=?, prov_derived=?
				 WHERE engagement_id=? AND fingerprint=?`),
				f.LastSeen, occ, int(f.Severity), f.Validated, f.Title,
				f.Target, f.Description, f.Evidence, f.Tool, f.CVSS, f.Param, foundAt,
				f.Prov.Action, f.Prov.Tool, f.Prov.Target, provAt(f.Prov.At), f.Prov.Derived,
				engagementID, fp,
			); err != nil {
				return fmt.Errorf("update finding %s: %w", fp, err)
			}
			continue
		}
		// No fingerprinted row. A row may still exist from before migration 4,
		// keyed only by its id; adopt it in place instead of duplicating it.
		var exists int
		err = tx.QueryRow(s.q(
			`SELECT 1 FROM findings WHERE engagement_id=? AND id=?`), engagementID, f.ID).Scan(&exists)
		if err == nil {
			if _, err := tx.Exec(s.q(
				`UPDATE findings SET fingerprint=?, param=?, last_seen=?, occurrences=?
				 WHERE engagement_id=? AND id=?`),
				fp, f.Param, f.LastSeen, f.Occurrences, engagementID, f.ID,
			); err != nil {
				return fmt.Errorf("adopt legacy finding %s: %w", f.ID, err)
			}
			continue
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("check finding %s: %w", f.ID, err)
		}
		if _, err := tx.Exec(s.q(
			`INSERT INTO findings
			 (engagement_id, id, title, severity, target, description, evidence, tool, cvss,
			  validated, found_at, fingerprint, param, last_seen, occurrences,
			  prov_action, prov_tool, prov_target, prov_at, prov_derived)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
			engagementID, f.ID, f.Title, int(f.Severity), f.Target,
			f.Description, f.Evidence, f.Tool, f.CVSS, f.Validated, f.FoundAt,
			fp, f.Param, f.LastSeen, f.Occurrences,
			f.Prov.Action, f.Prov.Tool, f.Prov.Target, provAt(f.Prov.At), f.Prov.Derived,
		); err != nil {
			return fmt.Errorf("save finding %s: %w", f.ID, err)
		}
	}

	for _, key := range completedActions {
		if _, err := tx.Exec(s.q(
			`INSERT INTO completed_actions (engagement_id, key) VALUES (?, ?)
			 ON CONFLICT DO NOTHING`),
			engagementID, key,
		); err != nil {
			return fmt.Errorf("save completed action %q: %w", key, err)
		}
	}

	for _, n := range st.Graph() {
		attrs, err := marshalAttrs(n.Attrs)
		if err != nil {
			return fmt.Errorf("marshal attrs for graph node %s: %w", n.Key, err)
		}
		if _, err := tx.Exec(s.q(
			`INSERT INTO asset_graph
			 (engagement_id, key, kind, value, parent_key, attrs, first_seen,
			  prov_action, prov_tool, prov_target, prov_at, prov_derived)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(engagement_id, key) DO UPDATE SET
			   kind=excluded.kind, value=excluded.value,
			   parent_key=excluded.parent_key, attrs=excluded.attrs,
			   first_seen=excluded.first_seen,
			   prov_action=excluded.prov_action, prov_tool=excluded.prov_tool,
			   prov_target=excluded.prov_target, prov_at=excluded.prov_at,
			   prov_derived=excluded.prov_derived`),
			engagementID, n.Key, string(n.Kind), n.Value, n.ParentKey, attrs, n.FirstSeen,
			n.Prov.Action, n.Prov.Tool, n.Prov.Target, provAt(n.Prov.At), n.Prov.Derived,
		); err != nil {
			return fmt.Errorf("save graph node %s: %w", n.Key, err)
		}
	}

	for _, e := range st.Edges() {
		if _, err := tx.Exec(s.q(
			`INSERT INTO asset_graph_edges
			 (engagement_id, from_key, kind, to_key, first_seen,
			  prov_action, prov_tool, prov_target, prov_at, prov_derived)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(engagement_id, from_key, kind, to_key) DO UPDATE SET
			   first_seen=excluded.first_seen,
			   prov_action=excluded.prov_action, prov_tool=excluded.prov_tool,
			   prov_target=excluded.prov_target, prov_at=excluded.prov_at,
			   prov_derived=excluded.prov_derived`),
			engagementID, e.FromKey, string(e.Kind), e.ToKey, e.FirstSeen,
			e.Prov.Action, e.Prov.Tool, e.Prov.Target, provAt(e.Prov.At), e.Prov.Derived,
		); err != nil {
			return fmt.Errorf("save graph edge %s->%s: %w", e.FromKey, e.ToKey, err)
		}
	}

	for _, c := range st.Coverage() {
		if _, err := tx.Exec(s.q(
			`INSERT INTO coverage
			 (engagement_id, asset_ref, kind, ref, direction, touched_at, tool)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (engagement_id, asset_ref, kind, ref, direction)
			 DO UPDATE SET tool=excluded.tool`),
			engagementID, c.AssetRef, string(c.Kind), c.Ref, c.Direction, c.At, c.Tool,
		); err != nil {
			return fmt.Errorf("save coverage anchor %q: %w", c.Ref, err)
		}
	}

	return tx.Commit()
}

// Loaded is everything a store can replay for one engagement.
type Loaded struct {
	Assets           []*state.Asset
	Findings         []state.Finding
	CompletedActions []string
	Graph            []*state.GraphNode
	Edges            []*state.GraphEdge
	Coverage         []state.CoverageAnchor
}

// Load reads back everything persisted for an engagement.
func (s *Store) Load(engagementID string) (Loaded, error) {
	var l Loaded
	var err error
	if l.Assets, err = s.loadAssets(engagementID); err != nil {
		return Loaded{}, err
	}
	if l.Findings, err = s.loadFindings(engagementID); err != nil {
		return Loaded{}, err
	}
	if l.CompletedActions, err = s.loadCompletedActions(engagementID); err != nil {
		return Loaded{}, err
	}
	if l.Graph, err = s.loadGraph(engagementID); err != nil {
		return Loaded{}, err
	}
	if l.Edges, err = s.loadEdges(engagementID); err != nil {
		return Loaded{}, err
	}
	if l.Coverage, err = s.loadCoverage(engagementID); err != nil {
		return Loaded{}, err
	}
	return l, nil
}

// LoadState is the positional form of Load, kept for existing callers.
func (s *Store) LoadState(engagementID string) (assets []*state.Asset, findings []state.Finding, completedActions []string, graph []*state.GraphNode, coverage []state.CoverageAnchor, err error) {
	l, err := s.Load(engagementID)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	return l.Assets, l.Findings, l.CompletedActions, l.Graph, l.Coverage, nil
}

func (s *Store) loadAssets(engagementID string) ([]*state.Asset, error) {
	rows, err := s.db.Query(s.q(
		`SELECT id, type, value, attrs, first_seen, found_by FROM assets
		 WHERE engagement_id=? ORDER BY id`), engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*state.Asset
	for rows.Next() {
		var (
			a       state.Asset
			attrs   sql.NullString
			foundBy sql.NullString
		)
		if err := rows.Scan(&a.ID, &a.Type, &a.Value, &attrs, &a.FirstSeen, &foundBy); err != nil {
			return nil, err
		}
		a.FoundBy = foundBy.String
		a.Attrs, err = unmarshalAttrs(attrs)
		if err != nil {
			return nil, fmt.Errorf("unmarshal attrs for asset %s: %w", a.ID, err)
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

func (s *Store) loadFindings(engagementID string) ([]state.Finding, error) {
	// Ordered by (found_at, id) rather than by SQLite's rowid: insertion order is
	// not a portable concept, and this ordering is deterministic on both backends.
	rows, err := s.db.Query(s.q(
		`SELECT id, title, severity, target, description, evidence, tool, cvss, validated, found_at,
		        fingerprint, param, last_seen, occurrences,
		        prov_action, prov_tool, prov_target, prov_at, prov_derived
		 FROM findings WHERE engagement_id=? ORDER BY found_at, id`), engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []state.Finding
	for rows.Next() {
		var (
			f   state.Finding
			sev int
			// NULL on a row written before migration 4 (item C5).
			fp    sql.NullString
			param sql.NullString
			last  sql.NullTime
			occ   sql.NullInt64
			// NULL on a row written before migration 5 (item C6).
			prov provColumns
		)
		if err := rows.Scan(&f.ID, &f.Title, &sev, &f.Target, &f.Description,
			&f.Evidence, &f.Tool, &f.CVSS, &f.Validated, &f.FoundAt,
			&fp, &param, &last, &occ,
			&prov.action, &prov.tool, &prov.target, &prov.at, &prov.derived); err != nil {
			return nil, err
		}
		f.Prov = prov.provenance()
		f.Severity = state.Severity(sev)
		f.Param = param.String
		f.LastSeen = last.Time
		f.Occurrences = int(occ.Int64)
		// A pre-C5 row gets its identity computed on read, so one replay is
		// enough to make an old engagement database fingerprinted.
		f.Fingerprint = fp.String
		if f.Fingerprint == "" {
			f.Fingerprint = f.ComputeFingerprint()
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) loadCompletedActions(engagementID string) ([]string, error) {
	rows, err := s.db.Query(s.q(
		`SELECT key FROM completed_actions WHERE engagement_id=? ORDER BY key`), engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

func (s *Store) loadGraph(engagementID string) ([]*state.GraphNode, error) {
	rows, err := s.db.Query(s.q(
		`SELECT key, kind, value, parent_key, attrs, first_seen,
		        prov_action, prov_tool, prov_target, prov_at, prov_derived
		 FROM asset_graph WHERE engagement_id=? ORDER BY key`), engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*state.GraphNode
	for rows.Next() {
		var (
			n     state.GraphNode
			kind  string
			attrs sql.NullString
			p     provColumns
		)
		if err := rows.Scan(&n.Key, &kind, &n.Value, &n.ParentKey, &attrs, &n.FirstSeen,
			&p.action, &p.tool, &p.target, &p.at, &p.derived); err != nil {
			return nil, err
		}
		n.Kind = state.AssetKind(kind)
		// Upgrade a key written with the pre-Postgres NUL separator, so a replayed
		// node and a recomputed one are the same string (see state.CanonicalKey).
		n.Key = state.CanonicalKey(n.Key)
		n.ParentKey = state.CanonicalKey(n.ParentKey)
		n.Prov = p.provenance()
		n.Attrs, err = unmarshalAttrs(attrs)
		if err != nil {
			return nil, fmt.Errorf("unmarshal attrs for graph node %s: %w", n.Key, err)
		}
		out = append(out, &n)
	}
	return out, rows.Err()
}

func (s *Store) loadEdges(engagementID string) ([]*state.GraphEdge, error) {
	rows, err := s.db.Query(s.q(
		`SELECT from_key, kind, to_key, first_seen,
		        prov_action, prov_tool, prov_target, prov_at, prov_derived
		 FROM asset_graph_edges WHERE engagement_id=? ORDER BY from_key, kind, to_key`), engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*state.GraphEdge
	for rows.Next() {
		var (
			e    state.GraphEdge
			kind string
			p    provColumns
		)
		if err := rows.Scan(&e.FromKey, &kind, &e.ToKey, &e.FirstSeen,
			&p.action, &p.tool, &p.target, &p.at, &p.derived); err != nil {
			return nil, err
		}
		e.Kind = state.EdgeKind(kind)
		e.FromKey = state.CanonicalKey(e.FromKey)
		e.ToKey = state.CanonicalKey(e.ToKey)
		e.Prov = p.provenance()
		out = append(out, &e)
	}
	return out, rows.Err()
}

func (s *Store) loadCoverage(engagementID string) ([]state.CoverageAnchor, error) {
	rows, err := s.db.Query(s.q(
		`SELECT asset_ref, kind, ref, direction, touched_at, tool FROM coverage
		 WHERE engagement_id=? ORDER BY touched_at, ref`), engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []state.CoverageAnchor
	for rows.Next() {
		var (
			c    state.CoverageAnchor
			kind string
			// NULL for a row written before migration 3.
			tool sql.NullString
		)
		if err := rows.Scan(&c.AssetRef, &kind, &c.Ref, &c.Direction, &c.At, &tool); err != nil {
			return nil, err
		}
		c.Kind = state.CoverageKind(kind)
		c.Tool = tool.String
		out = append(out, c)
	}
	return out, rows.Err()
}

// Into loads the engagement and replays its assets, findings, graph, edges and
// coverage into st, returning the completed-action keys.
//
// Order matters: assets and findings go through AddAsset/AddFinding so dedup
// rules apply (which re-derives graph nodes and coverage from them), and the
// persisted graph nodes are then applied verbatim via AddGraphNode so the
// program-computed links and the provenance survive the round trip. Edges are
// replayed last, since they reference node keys. It mirrors store.Snapshot.Into
// for the SQL stores.
func (s *Store) Into(engagementID string, st *state.State) ([]string, error) {
	l, err := s.Load(engagementID)
	if err != nil {
		return nil, err
	}
	for _, a := range l.Assets {
		st.AddAsset(a)
	}
	for _, f := range l.Findings {
		st.AddFinding(f)
	}
	for _, n := range l.Graph {
		st.AddGraphNode(n)
	}
	for _, e := range l.Edges {
		st.AddEdge(e)
	}
	for _, c := range l.Coverage {
		st.AddCoverage(c)
	}
	return l.CompletedActions, nil
}

// provColumns holds the nullable provenance columns as they come off the wire.
// They are nullable because version-1 rows predate them (item C1 / migration 2).
type provColumns struct {
	action  sql.NullString
	tool    sql.NullString
	target  sql.NullString
	at      sql.NullTime
	derived sql.NullBool
}

// provenance rebuilds a state.Provenance from the columns. A row written before
// migration 2 has no finder recorded, which surfaces as the ProvUnattributed
// sentinel rather than as an empty string pretending to be an attribution.
func (p provColumns) provenance() state.Provenance {
	action := p.action.String
	if action == "" {
		action = state.ProvUnattributed
	}
	return state.Provenance{
		Action:  action,
		Tool:    p.tool.String,
		Target:  p.target.String,
		At:      p.at.Time,
		Derived: p.derived.Bool,
	}
}

// provAt normalizes a zero provenance timestamp to NULL so it round-trips as a
// zero time rather than as year 1 on a backend with a stricter TIMESTAMP range.
func provAt(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// marshalAttrs encodes an asset's Attrs map to JSON text. A nil/empty map is
// stored as NULL so it round-trips back to nil.
func marshalAttrs(attrs map[string]string) (sql.NullString, error) {
	if len(attrs) == 0 {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(attrs)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

// unmarshalAttrs decodes the stored JSON text back into an Attrs map. NULL or
// empty decodes to nil (matching what marshalAttrs stored).
func unmarshalAttrs(attrs sql.NullString) (map[string]string, error) {
	if !attrs.Valid || attrs.String == "" {
		return nil, nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(attrs.String), &m); err != nil {
		return nil, err
	}
	return m, nil
}
