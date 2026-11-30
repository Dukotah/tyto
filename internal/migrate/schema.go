package migrate

// The engagement schema, as a forward-only sequence.
// -------------------------------------------------
// One list, applied to every backend. The DDL is restricted to the portable
// intersection of SQLite and Postgres so there is a single source of truth for
// the shape of an engagement database:
//
//   - CREATE TABLE IF NOT EXISTS / ALTER TABLE ... ADD COLUMN only
//   - no backend-specific types (TEXT / INTEGER / TIMESTAMP / BOOL)
//   - no rowid, no SERIAL, no AUTOINCREMENT: every table is keyed by data
//
// Version 1 is the baseline, written with IF NOT EXISTS so that an engagement
// database created by the pre-migrator code (which ran a bare
// CREATE TABLE IF NOT EXISTS schema at open) is ADOPTED in place: version 1
// applies as a no-op against the tables already there and the history row
// records it. No dump/restore, no evidence moved.
//
// Version 2 persists the graph v2 additions (item C1): provenance on every
// asset and graph node, and the typed edge set the host hierarchy cannot
// express. It is additive — new columns and one new table — so it applies to a
// populated database as cleanly as to an empty one.
//
// Version 3 is the coverage ledger (item C3): the tool that performed a check,
// recorded next to the asset it checked. Additive, one new column.
//
// Adding a migration: append a new version. Never edit an applied one; the
// migrator checksums history and refuses a body that changed under it.

// EngagementSchema returns the full ordered migration set for an engagement
// database. The returned slice is freshly built, so a caller cannot mutate the
// canonical set.
func EngagementSchema() []Migration {
	return []Migration{
		{
			Version: 1,
			Name:    "baseline engagement schema",
			Statements: []string{
				`CREATE TABLE IF NOT EXISTS assets (
					engagement_id TEXT NOT NULL,
					id            TEXT NOT NULL,
					type          TEXT,
					value         TEXT,
					attrs         TEXT,
					first_seen    TIMESTAMP,
					PRIMARY KEY (engagement_id, id)
				)`,
				`CREATE TABLE IF NOT EXISTS findings (
					engagement_id TEXT NOT NULL,
					id            TEXT NOT NULL,
					title         TEXT,
					severity      INTEGER,
					target        TEXT,
					description   TEXT,
					evidence      TEXT,
					tool          TEXT,
					cvss          TEXT,
					validated     BOOL,
					found_at      TIMESTAMP
				)`,
				`CREATE TABLE IF NOT EXISTS completed_actions (
					engagement_id TEXT NOT NULL,
					key           TEXT NOT NULL,
					PRIMARY KEY (engagement_id, key)
				)`,
				`CREATE TABLE IF NOT EXISTS asset_graph (
					engagement_id TEXT NOT NULL,
					key           TEXT NOT NULL,
					kind          TEXT,
					value         TEXT,
					parent_key    TEXT,
					attrs         TEXT,
					first_seen    TIMESTAMP,
					PRIMARY KEY (engagement_id, key)
				)`,
				`CREATE TABLE IF NOT EXISTS coverage (
					engagement_id TEXT NOT NULL,
					asset_ref     TEXT NOT NULL,
					kind          TEXT NOT NULL,
					ref           TEXT NOT NULL,
					direction     TEXT NOT NULL,
					touched_at    TIMESTAMP,
					PRIMARY KEY (engagement_id, asset_ref, kind, ref, direction)
				)`,
			},
		},
		{
			Version: 2,
			Name:    "graph v2 provenance and typed edges",
			Statements: []string{
				`ALTER TABLE assets ADD COLUMN found_by TEXT`,
				`ALTER TABLE asset_graph ADD COLUMN prov_action TEXT`,
				`ALTER TABLE asset_graph ADD COLUMN prov_tool TEXT`,
				`ALTER TABLE asset_graph ADD COLUMN prov_target TEXT`,
				`ALTER TABLE asset_graph ADD COLUMN prov_at TIMESTAMP`,
				`ALTER TABLE asset_graph ADD COLUMN prov_derived BOOL`,
				`CREATE TABLE IF NOT EXISTS asset_graph_edges (
					engagement_id TEXT NOT NULL,
					from_key      TEXT NOT NULL,
					kind          TEXT NOT NULL,
					to_key        TEXT NOT NULL,
					first_seen    TIMESTAMP,
					prov_action   TEXT,
					prov_tool     TEXT,
					prov_target   TEXT,
					prov_at       TIMESTAMP,
					prov_derived  BOOL,
					PRIMARY KEY (engagement_id, from_key, kind, to_key)
				)`,
			},
		},
		{
			Version: 3,
			Name:    "coverage ledger tool attribution",
			Statements: []string{
				`ALTER TABLE coverage ADD COLUMN tool TEXT`,
			},
		},
	}
}
