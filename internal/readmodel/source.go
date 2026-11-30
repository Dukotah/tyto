package readmodel

import (
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// Source projects one live engagement into the read model. It is the only place
// that touches *engagement.Engagement, *state.State and the evidence store on
// the read path; every transport (HTTP, MCP) asks Source and serializes what it
// gets back.
//
// Every field is optional. A nil Eng makes the run-scoped projections return
// ErrNoRun; a nil St projects empty collections; a nil Ev projects no evidence;
// a nil Appr projects no pending approvals. A missing dependency is never a
// 500-class error — the console must be able to render a half-configured server.
type Source struct {
	Eng  *engagement.Engagement
	St   *state.State
	Ev   evidence.Store
	Appr ApprovalReader

	// Status, when set, names the run's lifecycle state ("idle", "running",
	// "stopped", ...). The host owns that word; the projection does not infer it.
	Status func() string
	// StartedAt, when set, reports when the current run started.
	StartedAt func() time.Time
	// Now, when set, overrides the observation clock (tests).
	Now func() time.Time
}

func (s *Source) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Source) status() string {
	if s != nil && s.Status != nil {
		if v := s.Status(); v != "" {
			return v
		}
	}
	return "unknown"
}

func (s *Source) pending() []ApprovalRecord {
	if s == nil || s.Appr == nil {
		return nil
	}
	recs := s.Appr.PendingApprovals()
	out := make([]ApprovalRecord, 0, len(recs))
	out = append(out, recs...)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].RequestedAt.Equal(out[j].RequestedAt) {
			return out[i].RequestedAt.Before(out[j].RequestedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Run projects the run header. It returns ErrNoRun when no engagement is loaded.
func (s *Source) Run() (Run, error) {
	if s == nil || s.Eng == nil {
		return Run{}, ErrNoRun
	}
	e := s.Eng
	r := Run{
		EngagementID: e.ID,
		Client:       e.Client,
		Description:  e.Description,
		Objectives:   append([]string(nil), e.Objectives...),
		Status:       s.status(),
		Authorization: Authorization{
			AuthorizedBy:     e.Authorization.AuthorizedBy,
			AuthorizedOn:     e.Authorization.AuthorizedOn,
			AgreementRef:     e.Authorization.AgreementRef,
			EmergencyContact: e.Authorization.EmergencyContact,
			Mode:             e.Authorization.Mode,
			SelfAttested:     e.Authorization.SelfAttested(),
			Grants:           len(e.Authorization.Grants),
		},
		Scope: Scope{
			Hash:       e.ScopeHash(),
			InScope:    projectTargets(e.Scope.InScope),
			OutOfScope: projectTargets(e.Scope.OutOfScope),
		},
		RoE: RoE{
			MaxRisk:             e.RoE.MaxRisk,
			AllowedCategories:   append([]string(nil), e.RoE.AllowedCategories...),
			ForbiddenCategories: append([]string(nil), e.RoE.ForbiddenCategories...),
			MaxRPS:              e.RoE.MaxRPS,
			MaxConcurrent:       e.RoE.MaxConcurrent,
		},
		Counts:     s.counts(),
		ObservedAt: s.now(),
	}
	if r.Objectives == nil {
		r.Objectives = []string{}
	}
	if r.RoE.AllowedCategories == nil {
		r.RoE.AllowedCategories = []string{}
	}
	if r.RoE.ForbiddenCategories == nil {
		r.RoE.ForbiddenCategories = []string{}
	}
	if s.StartedAt != nil {
		r.StartedAt = s.StartedAt()
	}
	return r, nil
}

func (s *Source) counts() Counts {
	c := Counts{PendingApprovals: len(s.pending())}
	if s == nil || s.St == nil {
		return c
	}
	st := s.St
	findings := st.Findings()
	c.Assets = len(st.Assets())
	c.GraphNodes = len(st.Graph())
	c.GraphEdges = len(st.Edges())
	c.Findings = len(findings)
	for _, f := range findings {
		if f.Validated {
			c.ValidatedFindings++
		}
	}
	c.Credentials = len(st.Credentials())
	c.CoverageAnchors = len(st.Coverage())
	for _, fr := range st.Frontier() {
		if !fr.Covered {
			c.FrontierOpen++
		}
	}
	return c
}

// Assets projects the asset graph. A non-empty kind keeps only nodes of that
// kind; the filter lives here so every transport filters identically.
func (s *Source) Assets(kind string) []Asset {
	if s == nil || s.St == nil {
		return []Asset{}
	}
	nodes := s.St.Graph()
	out := make([]Asset, 0, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if kind != "" && !strings.EqualFold(kind, string(n.Kind)) {
			continue
		}
		out = append(out, projectNode(n, s.St.Covered(n.Value)))
	}
	sortAssets(out)
	return out
}

// Asset projects one node by its URL-safe ID (see EncodeKey) or by its raw
// graph key, with its outbound edges and the coverage anchors that name it. It
// returns ErrNotFound for an unknown reference.
func (s *Source) Asset(ref string) (Asset, error) {
	if s == nil || s.St == nil || ref == "" {
		return Asset{}, ErrNotFound
	}
	key := DecodeKey(ref)
	var node *state.GraphNode
	for _, n := range s.St.Graph() {
		if n != nil && (n.Key == key || n.Key == ref) {
			node = n
			break
		}
	}
	if node == nil {
		return Asset{}, ErrNotFound
	}
	a := projectNode(node, s.St.Covered(node.Value))
	for _, e := range s.St.EdgesFrom(node.Key) {
		a.Edges = append(a.Edges, projectEdge(e))
	}
	for _, c := range s.St.Coverage() {
		if !strings.EqualFold(c.AssetRef, node.Value) && !strings.EqualFold(c.AssetRef, node.Key) {
			continue
		}
		a.Coverage = append(a.Coverage, Coverage{
			AssetRef:  c.AssetRef,
			Kind:      string(c.Kind),
			Ref:       c.Ref,
			Direction: c.Direction,
			At:        c.At,
		})
	}
	return a, nil
}

// Findings projects the finding list, newest first within equal severity, in
// severity-descending order, after applying q.
func (s *Source) Findings(q FindingQuery) []Finding {
	if s == nil || s.St == nil {
		return []Finding{}
	}
	raw := s.St.Findings()
	out := make([]Finding, 0, len(raw))
	for _, f := range raw {
		p := projectFinding(f, s.evidenceIDs(f.ID))
		if !q.matches(p) {
			continue
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].SeverityRank != out[j].SeverityRank {
			return out[i].SeverityRank > out[j].SeverityRank
		}
		return out[i].FoundAt.After(out[j].FoundAt)
	})
	return out
}

// Finding projects one finding by ID. It returns ErrNotFound when unknown.
func (s *Source) Finding(id string) (Finding, error) {
	if s == nil || s.St == nil || id == "" {
		return Finding{}, ErrNotFound
	}
	for _, f := range s.St.Findings() {
		if f.ID == id {
			return projectFinding(f, s.evidenceIDs(f.ID)), nil
		}
	}
	return Finding{}, ErrNotFound
}

func (s *Source) evidenceIDs(findingID string) []string {
	if s == nil || s.Ev == nil || findingID == "" {
		return nil
	}
	recs := s.Ev.For(findingID)
	if len(recs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		ids = append(ids, r.EvidenceID)
	}
	return ids
}

// FindingEvidence projects the evidence associated with a finding. An unknown
// finding is ErrNotFound; a known finding with no evidence is an empty list.
func (s *Source) FindingEvidence(findingID string) ([]Evidence, error) {
	if _, err := s.Finding(findingID); err != nil {
		return nil, err
	}
	out := []Evidence{}
	if s.Ev == nil {
		return out, nil
	}
	for _, rec := range s.Ev.For(findingID) {
		out = append(out, projectEvidence(rec))
	}
	return out, nil
}

// Evidence projects one captured request/response pair by evidence ID.
func (s *Source) Evidence(id string) (Evidence, error) {
	if s == nil || s.Ev == nil || id == "" {
		return Evidence{}, ErrNotFound
	}
	rec, ok := s.Ev.Get(id)
	if !ok {
		return Evidence{}, ErrNotFound
	}
	return projectEvidence(rec), nil
}

// Approvals projects the pending approval set, oldest request first.
func (s *Source) Approvals() []Approval {
	recs := s.pending()
	out := make([]Approval, 0, len(recs))
	for _, r := range recs {
		out = append(out, projectApproval(r))
	}
	return out
}

// Approval projects one pending approval by ID.
func (s *Source) Approval(id string) (Approval, error) {
	if id == "" {
		return Approval{}, ErrNotFound
	}
	for _, r := range s.pending() {
		if r.ID == id {
			return projectApproval(r), nil
		}
	}
	return Approval{}, ErrNotFound
}
