package state

import (
	"sort"
	"time"
)

// The coverage LEDGER (item C3)
// -----------------------------
// coverage_anchor.go records the raw "X touched asset Y" rows. This file is the
// query side of the same data: the rollup that answers, per asset, WHAT was
// checked on it, WITH WHICH TOOL, and WHEN — and, by subtraction, the question
// the ledger exists for: "we never tested that param".
//
// Why a rollup and not a stdout scrape: before C3, "what did we cover" was
// recoverable only by reading the run's console output, which is not a fact —
// it is a side effect that disappears. The anchors are persisted (assets,
// findings, graph and coverage all round-trip through internal/sqlstore and
// internal/store), so coverage is now a queryable property of the engagement
// database. The benchmark and tyto_state read THIS api; nothing re-derives
// coverage by parsing text.
//
// Quarantine: an AssetCoverage row carries the same classification as the
// anchors it summarizes — AssetRef/Tools/Refs are tool-controlled free text and
// are quarantined from the planner prompt; Kind and Directions are
// program-generated controlled vocabulary.

// AssetCoverage is the per-asset rollup of the coverage ledger.
//
// It is deliberately counts-and-sets rather than the anchor list: a consumer
// asking "has this been tested, by what, and when" should not have to walk and
// group the whole ledger, and a consumer that does want the rows still has
// Coverage().
type AssetCoverage struct {
	// AssetRef is the NORMALIZED asset reference (see normalizeRef), so it is
	// the same spelling a Covered() lookup uses.
	AssetRef string `planner:"quarantined"`
	// Actions and Findings count the anchors of each kind touching this asset.
	Actions  int
	Findings int
	// Tools are the distinct tools that checked the asset, sorted. An anchor
	// with no tool recorded (a finding anchor, or a row written before C3)
	// contributes nothing here rather than an empty-string tool.
	Tools []string `planner:"quarantined"`
	// Directions are the distinct technique directions covered, sorted.
	Directions []string `planner:"safe"`
	// First and Last are the first and most recent touch times.
	First time.Time
	Last  time.Time
}

// Checked reports whether anything at all touched the asset. It is always true
// for a row returned by CoverageByAsset; it exists so a zero AssetCoverage
// returned for an unknown ref reads correctly.
func (c AssetCoverage) Checked() bool { return c.Actions+c.Findings > 0 }

// CoverageOf returns the ledger rollup for one asset reference (matched after
// normalization) and whether anything has touched it.
func (s *State) CoverageOf(ref string) (AssetCoverage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.coverageOfLocked(normalizeRef(ref))
}

// CoverageByAsset returns the rollup for every asset the ledger has touched,
// sorted by normalized asset reference for determinism.
func (s *State) CoverageByAsset() []AssetCoverage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	refs := make([]string, 0, len(s.coveredRefs))
	for r := range s.coveredRefs {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	out := make([]AssetCoverage, 0, len(refs))
	for _, r := range refs {
		if row, ok := s.coverageOfLocked(r); ok {
			out = append(out, row)
		}
	}
	return out
}

// coverageOfLocked builds one rollup by scanning the anchor list. The ledger is
// small (one row per asset/tool/direction touch, deduplicated at write time),
// and scanning keeps ONE source of truth: a second incremental index would be a
// second thing to keep honest.
func (s *State) coverageOfLocked(ref string) (AssetCoverage, bool) {
	row := AssetCoverage{AssetRef: ref}
	tools := map[string]bool{}
	dirs := map[string]bool{}
	for _, c := range s.coverage {
		if normalizeRef(c.AssetRef) != ref {
			continue
		}
		switch c.Kind {
		case CoverageFinding:
			row.Findings++
		default:
			row.Actions++
		}
		if t := normalizeRef(c.Tool); t != "" {
			tools[t] = true
		}
		if d := normalizeRef(c.Direction); d != "" {
			dirs[d] = true
		}
		if !c.At.IsZero() {
			if row.First.IsZero() || c.At.Before(row.First) {
				row.First = c.At
			}
			if c.At.After(row.Last) {
				row.Last = c.At
			}
		}
	}
	if !row.Checked() {
		return AssetCoverage{}, false
	}
	row.Tools = sortedKeys(tools)
	row.Directions = sortedKeys(dirs)
	return row, true
}

// UntestedAssets returns the graph nodes nothing in the ledger has touched —
// the literal answer to "what did we never test", including the params and
// forms the flat asset list never knew about.
//
// Finding nodes are excluded: a finding is a result, not a surface, and a
// "never tested finding" is a category error. Nodes are returned in Graph()
// order (hierarchy rank, then key) so the answer is stable across runs.
func (s *State) UntestedAssets() []*GraphNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*GraphNode
	for _, n := range s.graphOrderedLocked() {
		if n.Kind == KindFinding {
			continue
		}
		if s.coveredLocked(n.Value) || s.coveredLocked(n.Key) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// CoverageStats is the engagement-level rollup of the ledger: how much of the
// known surface has been checked at all.
//
// GraphAssets/Checked/Untested are counted over the GRAPH (minus finding
// nodes), because the graph is the normalized surface — a param is an asset you
// can fail to test, and the flat asset list cannot express one. Anchors and
// Tools are counted over the ledger itself.
type CoverageStats struct {
	GraphAssets int // graph nodes that are a testable surface
	Checked     int // ...of which the ledger has touched
	Untested    int // ...of which nothing has touched
	Anchors     int // ledger rows
	Tools       int // distinct tools that checked anything
	// CheckedRefs counts every normalized reference in the ledger, including
	// ones that do not resolve to a graph node (a bare target string a tool was
	// pointed at). It is >= Checked and is reported separately rather than
	// folded in, so "coverage" can never read higher than the known surface.
	CheckedRefs int
}

// CoverageLedger reports the engagement-level coverage rollup.
func (s *State) CoverageLedger() CoverageStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := CoverageStats{Anchors: len(s.coverage), CheckedRefs: len(s.coveredRefs)}
	tools := map[string]bool{}
	for _, c := range s.coverage {
		if t := normalizeRef(c.Tool); t != "" {
			tools[t] = true
		}
	}
	st.Tools = len(tools)
	for _, n := range s.graph {
		if n.Kind == KindFinding {
			continue
		}
		st.GraphAssets++
		if s.coveredLocked(n.Value) || s.coveredLocked(n.Key) {
			st.Checked++
		} else {
			st.Untested++
		}
	}
	return st
}

// sortedKeys returns a set's keys, sorted.
func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
