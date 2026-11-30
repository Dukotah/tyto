package mcpsrv

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/methodology"
	"github.com/dukotah/tyto/internal/state"
)

// Structured state digest (item A3)
// ---------------------------------
// A driver's context gets compacted. When it does, everything the run knows —
// which hosts exist, which services were found, what has already been tested,
// what is still open — is gone unless the driver replays the whole transcript,
// which is exactly the thing it just ran out of room for. tyto already holds
// that knowledge in the state store; `tyto_state{scope}` hands it back as one
// compact JSON object so the driver re-orients in a single call.
//
// What it returns, by scope:
//
//	all       engagement boundary + counts + graph + frontier + coverage +
//	          findings + the ranked next actions (the default)
//	graph     the typed asset graph, grouped by kind, with edge-kind counts
//	frontier  the per-service technique frontier, split covered vs open
//	coverage  the coverage ledger rollup: what has been touched, what has not
//	findings  the findings list with severity and validation state
//	next      only the ranked next actions
//
// Two properties this deliberately keeps:
//
//   - QUARANTINE. GraphNode.Key / ParentKey are program-computed identities and
//     Attrs is tool-controlled free text; all three are quarantined from
//     model-facing surfaces, so none of them is in the digest. Kind and Value
//     are the planner-safe pair, and the frontier's own sanitized fields are
//     used as-is. A digest is a model-facing surface like any other prompt.
//   - READ-ONLY. The digest reads the state store and the methodology catalog.
//     It changes no verdict, admits nothing, and is not an action: re-orienting
//     after a compaction must never be the thing that widens what a run may do.

// StateScopes is the closed set of scopes tyto_state accepts, in the order the
// help text lists them.
var StateScopes = []string{"all", "graph", "frontier", "coverage", "findings", "next"}

// maxDigestValues caps how many values one graph kind contributes, so a crawl
// that found four thousand endpoints cannot blow the digest past the driver's
// budget. The count is always exact even when the value list is truncated.
const maxDigestValues = 25

// maxDigestNextActions caps the ranked next-action list.
const maxDigestNextActions = 8

// maxDigestFindings caps the findings list; counts stay exact.
const maxDigestFindings = 40

// StateDigest is the whole re-orientation payload. Every slice/map field is
// omitempty so a scoped call carries only its own section.
type StateDigest struct {
	Scope       string           `json:"scope"`
	Engagement  digestEngagement `json:"engagement"`
	Counts      map[string]int   `json:"counts"`
	Graph       *digestGraph     `json:"graph,omitempty"`
	Frontier    []digestFrontier `json:"frontier,omitempty"`
	Coverage    *digestCoverage  `json:"coverage,omitempty"`
	Findings    []digestFinding  `json:"findings,omitempty"`
	NextActions []digestNext     `json:"next_actions,omitempty"`
	Notes       []string         `json:"notes,omitempty"`
}

type digestEngagement struct {
	ID        string   `json:"id"`
	Client    string   `json:"client"`
	MaxRisk   string   `json:"max_risk"`
	InScope   []string `json:"in_scope"`
	Allowed   []string `json:"allowed_categories,omitempty"`
	Forbidden []string `json:"forbidden_categories,omitempty"`
}

type digestGraph struct {
	Nodes        int                   `json:"nodes"`
	Edges        int                   `json:"edges"`
	ByKind       map[string]digestKind `json:"by_kind,omitempty"`
	EdgeKinds    map[string]int        `json:"edge_kinds,omitempty"`
	Unattributed int                   `json:"unattributed_nodes,omitempty"`
}

type digestKind struct {
	Count     int      `json:"count"`
	Values    []string `json:"values,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

type digestFrontier struct {
	Asset   string   `json:"asset"`
	Service string   `json:"service,omitempty"`
	Port    string   `json:"port,omitempty"`
	Covered bool     `json:"covered"`
	Open    []string `json:"open,omitempty"`
	Done    []string `json:"done,omitempty"`
}

type digestCoverage struct {
	// Available is false when the state store carries no coverage ledger yet
	// (nothing has been recorded). The section is still returned, so the driver
	// learns "coverage is unknown" rather than "coverage is zero".
	Available      bool           `json:"available"`
	Anchors        int            `json:"anchors,omitempty"`
	ByKind         map[string]int `json:"by_kind,omitempty"`
	TouchedRefs    int            `json:"touched_refs,omitempty"`
	UntestedAssets []string       `json:"untested_assets,omitempty"`
	OpenDirections int            `json:"open_directions,omitempty"`
}

type digestFinding struct {
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Target    string `json:"target"`
	Validated bool   `json:"validated,omitempty"`
}

type digestNext struct {
	Tool      string `json:"tool,omitempty"`
	Target    string `json:"target"`
	Technique string `json:"technique"`
	Phase     string `json:"phase,omitempty"`
	Why       string `json:"why,omitempty"`
}

// Digest builds the state digest for a scope. An unrecognized scope yields
// (nil, error) naming the valid ones.
func (s *Server) Digest(scope string) (*StateDigest, error) {
	want := strings.ToLower(strings.TrimSpace(scope))
	if want == "" {
		want = "all"
	}
	ok := false
	for _, v := range StateScopes {
		if v == want {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("unknown scope %q — valid scopes: %s", scope, strings.Join(StateScopes, ", "))
	}

	st := s.state
	nodes := st.Graph()
	edges := st.Edges()
	frontier := st.Frontier()
	findings := st.Findings()
	assets := st.Assets()
	coverage := st.Coverage()

	d := &StateDigest{
		Scope: want,
		Engagement: digestEngagement{
			ID:        s.eng.ID,
			Client:    s.eng.Client,
			MaxRisk:   s.eng.RoE.MaxRisk,
			Allowed:   s.eng.RoE.AllowedCategories,
			Forbidden: s.eng.RoE.ForbiddenCategories,
		},
		Counts: map[string]int{
			"graph_nodes":      len(nodes),
			"graph_edges":      len(edges),
			"assets":           len(assets),
			"findings":         len(findings),
			"credentials":      len(st.Credentials()),
			"frontier":         len(frontier),
			"coverage_anchors": len(coverage),
		},
	}
	for _, t := range s.eng.Scope.InScope {
		d.Engagement.InScope = append(d.Engagement.InScope, t.Value)
	}

	all := want == "all"
	if all || want == "graph" {
		d.Graph = buildGraphDigest(nodes, edges, st.UnattributedNodes())
	}
	if all || want == "frontier" {
		for _, f := range frontier {
			d.Frontier = append(d.Frontier, digestFrontier{
				Asset: f.Value, Service: f.Service, Port: f.Port,
				Covered: f.Covered, Open: f.UncoveredDirections, Done: f.CoveredDirections,
			})
		}
	}
	if all || want == "coverage" {
		d.Coverage = buildCoverageDigest(coverage, st.CoverageSummary(), frontier)
	}
	if all || want == "findings" {
		for i, f := range findings {
			if i >= maxDigestFindings {
				d.Notes = append(d.Notes, fmt.Sprintf("findings truncated to %d of %d — tyto_findings for the rest", maxDigestFindings, len(findings)))
				break
			}
			d.Findings = append(d.Findings, digestFinding{
				Severity: f.Severity.String(), Title: f.Title, Target: f.Target, Validated: f.Validated,
			})
		}
	}
	if all || want == "next" {
		d.NextActions = s.nextActions(assets)
	}
	if len(nodes) == 0 && len(assets) == 0 {
		d.Notes = append(d.Notes, "nothing discovered yet — start from tyto_scope's in-scope targets")
	}
	return d, nil
}

// buildGraphDigest groups the typed graph by kind. Only Kind and Value cross the
// boundary: the computed keys and the tool-controlled Attrs stay behind.
func buildGraphDigest(nodes []*state.GraphNode, edges []*state.GraphEdge, unattributed []*state.GraphNode) *digestGraph {
	g := &digestGraph{Nodes: len(nodes), Edges: len(edges), Unattributed: len(unattributed)}
	if len(nodes) > 0 {
		g.ByKind = map[string]digestKind{}
		for _, n := range nodes {
			k := string(n.Kind)
			e := g.ByKind[k]
			e.Count++
			if len(e.Values) < maxDigestValues {
				e.Values = append(e.Values, n.Value)
			} else {
				e.Truncated = true
			}
			g.ByKind[k] = e
		}
	}
	if len(edges) > 0 {
		g.EdgeKinds = map[string]int{}
		for _, e := range edges {
			g.EdgeKinds[string(e.Kind)]++
		}
	}
	return g
}

// buildCoverageDigest rolls the coverage ledger up into "what is tested and what
// is not". It degrades gracefully: with no anchors recorded it reports
// Available=false rather than implying everything is untested.
func buildCoverageDigest(anchors []state.CoverageAnchor, refs []string, frontier []state.Frontier) *digestCoverage {
	c := &digestCoverage{Available: len(anchors) > 0, Anchors: len(anchors), TouchedRefs: len(refs)}
	if len(anchors) > 0 {
		c.ByKind = map[string]int{}
		for _, a := range anchors {
			c.ByKind[string(a.Kind)]++
		}
	}
	for _, f := range frontier {
		if !f.Covered {
			c.UntestedAssets = append(c.UntestedAssets, f.Value)
		}
		c.OpenDirections += len(f.UncoveredDirections)
	}
	sort.Strings(c.UntestedAssets)
	return c
}

// nextActions is the methodology frontier bound to the armed arsenal: the same
// ranked recommendation list the engine's planner selects from, so a driver that
// has lost its transcript picks the next action from tyto's methodology rather
// than from a guess.
func (s *Server) nextActions(assets []*state.Asset) []digestNext {
	available := map[string]bool{}
	for _, n := range s.reg.Names() {
		available[n] = true
	}
	recs := methodology.Recommend(assets, available)
	out := make([]digestNext, 0, len(recs))
	for i, r := range recs {
		if i >= maxDigestNextActions {
			break
		}
		out = append(out, digestNext{
			Tool: r.Technique.Tool, Target: r.Target,
			Technique: r.Technique.Name, Phase: r.Technique.Phase, Why: r.Technique.Why,
		})
	}
	return out
}

// stateText renders the digest as compact JSON for the MCP reply.
func (s *Server) stateText(scope string) (string, bool) {
	d, err := s.Digest(scope)
	if err != nil {
		return err.Error(), true
	}
	b, err := json.Marshal(d)
	if err != nil {
		return "state digest: " + err.Error(), true
	}
	return string(b), false
}
