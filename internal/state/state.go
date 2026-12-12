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
	mu       sync.RWMutex
	assets   map[string]*Asset
	findings []Finding
	// findingIndex maps every identity key a finding answers to — its C5
	// fingerprint AND its legacy (target, title) key — onto its position in
	// findings. Two keys into one slot is deliberate: the fingerprint adds
	// identity without ever making dedup weaker than the key it replaced.
	findingIndex map[string]int
	creds        credStore // recovered credentials (see credential.go)
	// provenSessions are credentials DEMONSTRATED to open a session (item F3,
	// see provensession.go). Held apart from creds because holding a secret and
	// having used it are different facts, and only the second one is a session.
	provenSessions sessionStore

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

	// proof is the injected evidence contract (see proofcontract.go): it decides
	// whether a finding claiming direct observation actually has proof bound to
	// it. Nil means the contract is inert.
	proof ProofOracle
}

// New returns an empty State.
func New() *State {
	return &State{
		assets:       make(map[string]*Asset),
		findingIndex: make(map[string]int),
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

// AddFinding records a finding, identified by its C5 fingerprint (class, asset,
// param, evidence shape) and still deduplicated by the legacy (target, title)
// key, so re-running a check doesn't inflate the report ("one logical issue =
// one finding"). A finding that matches one already recorded UPDATES it — its
// LastSeen is bumped, its Occurrences counted, and anything the new sighting
// knows that the old one didn't is filled in — and returns false, so a re-run
// is an update, never a duplicate.
//
// It returns true only when the finding is new (used for progress detection).
func (s *State) AddFinding(f Finding) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.findingIndex == nil {
		s.findingIndex = make(map[string]int)
	}
	if f.FoundAt.IsZero() {
		f.FoundAt = time.Now().UTC()
	}
	if f.LastSeen.IsZero() {
		f.LastSeen = f.FoundAt
	}
	if f.Occurrences <= 0 {
		f.Occurrences = 1
	}
	if f.Fingerprint == "" {
		f.Fingerprint = f.ComputeFingerprint()
	}
	// Attribute the finding (item C6): an explicit Prov wins, then the action
	// currently executing, then the finding's own tool — a tool that reported a
	// condition is a real origin even when no action context was set. The
	// resolver stamps ProvUnattributed when there is nothing at all.
	if !f.Prov.Attributed() && !s.discovery.Attributed() && f.Tool != "" {
		f.Prov.Action, f.Prov.Tool = f.Tool, f.Tool
		if f.Prov.Target == "" {
			f.Prov.Target = f.Target
		}
	}
	f.Prov = s.resolveProvLocked(f.Prov, f.FoundAt)
	// The evidence contract (see proofcontract.go): a finding that claims direct
	// observation and binds no captured exchange or artefact enters as ADVISORY,
	// whatever the adapter said. This is the boundary, so no producer can bypass
	// it by accident.
	f = s.applyProofContractLocked(f)
	legacy := legacyFindingKey(f)
	idx, known := s.findingIndex[f.Fingerprint]
	if !known {
		idx, known = s.findingIndex[legacy]
	}
	if known {
		s.mergeFindingLocked(idx, f)
		// Both keys now resolve to the surviving finding, so the next sighting
		// spelled either way lands on the same row.
		s.findingIndex[f.Fingerprint] = idx
		s.findingIndex[legacy] = idx
		return false
	}
	s.findings = append(s.findings, f)
	i := len(s.findings) - 1
	s.findingIndex[f.Fingerprint] = i
	s.findingIndex[legacy] = i
	// Auto-anchor coverage: a finding is direct evidence its target was tested.
	s.addCoverageLocked(CoverageAnchor{AssetRef: f.Target, Kind: CoverageFinding, Ref: f.ID, Tool: f.Tool, At: f.FoundAt})
	return true
}

// mergeFindingLocked folds a repeat sighting into the finding already recorded.
// It is strictly additive: the stored finding never loses detail, a later
// sighting cannot downgrade Validated to false, and FoundAt keeps the EARLIEST
// observation while LastSeen tracks the most recent.
func (s *State) mergeFindingLocked(idx int, f Finding) {
	cur := &s.findings[idx]
	if f.FoundAt.Before(cur.FoundAt) {
		cur.FoundAt = f.FoundAt
	}
	if f.LastSeen.After(cur.LastSeen) {
		cur.LastSeen = f.LastSeen
	}
	cur.Occurrences += f.Occurrences
	if f.Validated {
		// This sighting passed the evidence contract, so the recorded proof gap
		// is closed: the issue IS proven, it just took a second observation to
		// bind the proof.
		cur.Validated, cur.ProofGap = true, ""
	}
	if f.Severity > cur.Severity {
		cur.Severity = f.Severity
	}
	// A later sighting that can name its origin beats one that could not.
	if !cur.Prov.Attributed() && f.Prov.Attributed() {
		cur.Prov = f.Prov
	}
	for _, fill := range []struct {
		dst *string
		src string
	}{
		{&cur.Description, f.Description},
		{&cur.Evidence, f.Evidence},
		{&cur.Tool, f.Tool},
		{&cur.Repro, f.Repro},
		{&cur.Impact, f.Impact},
		{&cur.CVSS, f.CVSS},
		{&cur.Param, f.Param},
		{&cur.ID, f.ID},
	} {
		if *fill.dst == "" {
			*fill.dst = fill.src
		}
	}
}

// FindingByFingerprint returns the recorded finding with that identity. It is
// the lookup a retest (H5) and the console read model use instead of scanning.
func (s *State) FindingByFingerprint(fp string) (Finding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.findingIndex[fp]
	if !ok || idx >= len(s.findings) {
		return Finding{}, false
	}
	return s.findings[idx], true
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
