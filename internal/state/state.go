// Package state is the engagement's memory: discovered assets and findings.
// The planner reads it every cycle to decide what to do next, which is what
// turns a sequence of tool runs into an adaptive engagement.
package state

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Asset is something discovered during the engagement (a host, service, URL...).
// planner tags classify each exported string field for the quarantine boundary
// (see quarantine.go): Attrs holds tool-controlled free text and is quarantined.
type Asset struct {
	ID    string            `planner:"quarantined"`
	Type  string            `planner:"safe"` // host | service | url
	Value string            `planner:"safe"`
	Attrs map[string]string // quarantined: not a string field; never enters Summary
	// FoundBy names the action (or tool key) that discovered this asset. It is
	// the submitter's explicit provenance; when it is empty the graph mirror falls
	// back to the State's current discovery context (see SetDiscoveryContext).
	FoundBy   string `planner:"quarantined"`
	FirstSeen time.Time
}

// State is the concurrent-safe knowledge store for one engagement.
type State struct {
	mu          sync.RWMutex
	assets      map[string]*Asset
	findings    []Finding
	findingKeys map[string]bool // dedup: one logical issue = one finding
	creds       credStore       // recovered credentials (see credential.go)

	// Normalized asset graph (see graph.go): the deduplicated root_domain ->
	// subdomain -> ip -> service -> endpoint hierarchy, mirrored from AddAsset,
	// widened in graph v2 to param/form/credential/identity/finding nodes.
	graph map[string]*GraphNode
	// Typed edges between graph nodes (see graph_edge.go), keyed by
	// (from, kind, to) so re-observing a relationship does not duplicate it.
	edges map[string]*GraphEdge
	// discovery is the action currently executing, used to attribute an
	// observation that did not carry its own provenance (see graph.go).
	discovery Provenance

	// Coverage anchors (see coverage.go): which actions/findings touched which
	// assets, plus the derived lookup indices.
	coverage     []CoverageAnchor
	coverageKeys map[string]bool            // dedup by (kind, ref, direction, asset)
	coveredRefs  map[string]bool            // normalized asset ref -> touched at all
	coveredDirs  map[string]map[string]bool // normalized asset ref -> covered directions
}

// New returns an empty State.
func New() *State {
	return &State{
		assets:       make(map[string]*Asset),
		findingKeys:  make(map[string]bool),
		graph:        make(map[string]*GraphNode),
		edges:        make(map[string]*GraphEdge),
		coverageKeys: make(map[string]bool),
		coveredRefs:  make(map[string]bool),
		coveredDirs:  make(map[string]map[string]bool),
	}
}

// AddAsset records (or replaces) an asset by ID. It returns true if the ID was
// not previously known (i.e. this is a newly discovered asset) — the engine uses
// that to detect progress for the termination contract.
func (s *State) AddAsset(a *Asset) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.FirstSeen.IsZero() {
		a.FirstSeen = time.Now().UTC()
	}
	_, existed := s.assets[a.ID]
	s.assets[a.ID] = a
	// Mirror into the normalized graph so the hierarchy is built by the existing
	// discovery path; the program (not the caller) computes keys and parent links.
	s.mirrorAssetLocked(a)
	return !existed
}

// Assets returns a snapshot of known assets.
func (s *State) Assets() []*Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Asset, 0, len(s.assets))
	for _, a := range s.assets {
		out = append(out, a)
	}
	return out
}

// AddFinding records a finding, deduplicated by (target, title) so re-running a
// check doesn't inflate the report ("one logical issue = one finding"). It
// returns true if the finding was new (used for progress detection).
func (s *State) AddFinding(f Finding) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.findingKeys == nil {
		s.findingKeys = make(map[string]bool)
	}
	key := strings.ToLower(f.Target) + "\x00" + strings.ToLower(f.Title)
	if s.findingKeys[key] {
		return false
	}
	s.findingKeys[key] = true
	if f.FoundAt.IsZero() {
		f.FoundAt = time.Now().UTC()
	}
	s.findings = append(s.findings, f)
	// Auto-anchor coverage: a finding is direct evidence its target was tested.
	s.addCoverageLocked(CoverageAnchor{AssetRef: f.Target, Kind: CoverageFinding, Ref: f.ID, Tool: f.Tool, At: f.FoundAt})
	return true
}

// Findings returns a snapshot of all findings.
func (s *State) Findings() []Finding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Finding, len(s.findings))
	copy(out, s.findings)
	return out
}

// Summary renders a compact view of current state for the planner prompt.
func (s *State) Summary() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.assets) == 0 && len(s.findings) == 0 {
		return "  (nothing discovered yet — this is the start of the engagement)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  assets: %d, findings: %d\n", len(s.assets), len(s.findings))
	// Only the closed, typed planner projections reach the prompt — never raw
	// tool output. See quarantine.go.
	for _, a := range s.assets {
		v := a.plannerView()
		fmt.Fprintf(&b, "  - asset %s %s\n", v.Type, v.Value)
	}
	for _, f := range s.findings {
		v := f.plannerView()
		fmt.Fprintf(&b, "  - finding [%s] %s (%s)\n", v.Severity, v.Title, v.Target)
	}
	return b.String()
}
