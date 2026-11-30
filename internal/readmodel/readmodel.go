// Package readmodel is the single read-side projection of engagement state:
// run, asset, finding, approval and evidence, rendered as stable, versioned DTOs.
//
// Why it exists (item J3): the console must not grow its own private view of the
// engagement. The MCP tool surface (`tyto_scope`, `tyto_findings`, `tyto_report`)
// and the versioned HTTP API must answer from the SAME data, so the projection
// lives here — once — and both transports serialize it. A transport never reaches
// into *state.State or *engagement.Engagement itself, and never computes a
// derived field of its own.
//
// Read-side only, deliberately:
//   - Nothing in this package mutates state, approves an action, or writes audit.
//   - There is no projection that can clear a guard verdict. Approvals are
//     exposed as pending requests to LOOK at; clearing one stays in the guard /
//     approval gate path (items A6/D1/J5), where the enforcement already lives.
//   - Credentials are not projected at all. The credential count appears in the
//     run counts; the secrets do not leave the process through this package.
package readmodel

import (
	"encoding/base64"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// Version is the read-model contract version. It is part of every API path
// (/api/v1/...) and is returned in every payload envelope, so a console built
// against v1 can detect that it is talking to a newer server.
const Version = "v1"

var (
	// ErrNotFound means the identifier does not exist in the projection.
	ErrNotFound = errors.New("readmodel: not found")
	// ErrNoRun means no engagement is loaded, so there is nothing to project.
	ErrNoRun = errors.New("readmodel: no engagement loaded")
)

// ---- DTOs -----------------------------------------------------------------

// Provenance is who/what observed a node or edge.
type Provenance struct {
	Action     string    `json:"action,omitempty"`
	Tool       string    `json:"tool,omitempty"`
	Target     string    `json:"target,omitempty"`
	At         time.Time `json:"at,omitzero"`
	Derived    bool      `json:"derived"`
	Attributed bool      `json:"attributed"`
}

// Target is one scope entry.
type Target struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Authorization is the audit-relevant part of the engagement's authorization
// record. Signed grants are reported as a count, never as key material.
type Authorization struct {
	AuthorizedBy     string `json:"authorized_by,omitempty"`
	AuthorizedOn     string `json:"authorized_on,omitempty"`
	AgreementRef     string `json:"agreement_ref,omitempty"`
	EmergencyContact string `json:"emergency_contact,omitempty"`
	Mode             string `json:"mode,omitempty"`
	SelfAttested     bool   `json:"self_attested"`
	Grants           int    `json:"grants"`
}

// Scope is the guard's scope, as the operator should see it.
type Scope struct {
	Hash       string   `json:"hash,omitempty"`
	InScope    []Target `json:"in_scope"`
	OutOfScope []Target `json:"out_of_scope"`
}

// RoE is the rules of engagement the Scope Guard enforces.
type RoE struct {
	MaxRisk             string   `json:"max_risk,omitempty"`
	AllowedCategories   []string `json:"allowed_categories"`
	ForbiddenCategories []string `json:"forbidden_categories"`
	MaxRPS              float64  `json:"max_requests_per_second,omitempty"`
	MaxConcurrent       int      `json:"max_concurrent_actions,omitempty"`
}

// Counts is the run's headline numbers, the same ones the MCP knowledge view
// reports in prose.
type Counts struct {
	Assets            int `json:"assets"`
	GraphNodes        int `json:"graph_nodes"`
	GraphEdges        int `json:"graph_edges"`
	Findings          int `json:"findings"`
	ValidatedFindings int `json:"validated_findings"`
	Credentials       int `json:"credentials"`
	CoverageAnchors   int `json:"coverage_anchors"`
	FrontierOpen      int `json:"frontier_open"`
	PendingApprovals  int `json:"pending_approvals"`
}

// Run is the engagement-scoped run header.
type Run struct {
	EngagementID  string        `json:"engagement_id"`
	Client        string        `json:"client,omitempty"`
	Description   string        `json:"description,omitempty"`
	Objectives    []string      `json:"objectives"`
	Status        string        `json:"status"`
	Authorization Authorization `json:"authorization"`
	Scope         Scope         `json:"scope"`
	RoE           RoE           `json:"rules_of_engagement"`
	Counts        Counts        `json:"counts"`
	StartedAt     time.Time     `json:"started_at,omitzero"`
	ObservedAt    time.Time     `json:"observed_at"`
}

// EncodeKey makes a graph key safe to carry in a URL path segment. Graph keys
// are program-computed and contain a non-printable separator, so the transport
// addresses a node by this opaque, stable, URL-safe form; the raw key stays in
// the payload for joins and display.
func EncodeKey(k string) string { return base64.RawURLEncoding.EncodeToString([]byte(k)) }

// DecodeKey reverses EncodeKey. A value that is not a valid encoding is
// returned unchanged, so a caller may pass a raw key instead.
func DecodeKey(id string) string {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return id
	}
	return string(raw)
}

// Edge is a typed relationship between two asset-graph nodes.
type Edge struct {
	FromKey    string     `json:"from_key"`
	FromID     string     `json:"from_id"`
	ToKey      string     `json:"to_key"`
	ToID       string     `json:"to_id"`
	Kind       string     `json:"kind"`
	FirstSeen  time.Time  `json:"first_seen,omitzero"`
	Provenance Provenance `json:"provenance"`
}

// Coverage is one anchor: an action or finding that touched an asset.
type Coverage struct {
	AssetRef  string    `json:"asset_ref"`
	Kind      string    `json:"kind"`
	Ref       string    `json:"ref"`
	Direction string    `json:"direction,omitempty"`
	At        time.Time `json:"at,omitzero"`
}

// Asset is one node of the normalized asset graph. Edges and Coverage are
// populated on the detail projection only.
type Asset struct {
	// ID is the URL-safe address of this node (see EncodeKey); Key is the raw
	// program-computed graph key.
	ID         string            `json:"id"`
	Key        string            `json:"key"`
	Kind       string            `json:"kind"`
	Value      string            `json:"value"`
	ParentKey  string            `json:"parent_key,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	FirstSeen  time.Time         `json:"first_seen,omitzero"`
	Provenance Provenance        `json:"provenance"`
	Covered    bool              `json:"covered"`
	Edges      []Edge            `json:"edges,omitempty"`
	Coverage   []Coverage        `json:"coverage,omitempty"`
}

// Finding is a reportable issue. Validated marks a DIRECTLY observed condition
// (tyto's confirm-before-you-report discipline); the console must not blur it.
type Finding struct {
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Severity     string    `json:"severity"`
	SeverityRank int       `json:"severity_rank"`
	Target       string    `json:"target"`
	Description  string    `json:"description,omitempty"`
	Tool         string    `json:"tool,omitempty"`
	Repro        string    `json:"repro,omitempty"`
	Impact       string    `json:"impact,omitempty"`
	CVSS         string    `json:"cvss,omitempty"`
	Output       string    `json:"output,omitempty"` // raw tool output kept with the finding
	Validated    bool      `json:"validated"`
	FoundAt      time.Time `json:"found_at,omitzero"`
	EvidenceIDs  []string  `json:"evidence_ids,omitempty"`
}

// Evidence is one captured request/response pair. Bodies and headers are
// already size-capped and secret-redacted by the capture path.
type Evidence struct {
	EvidenceID        string              `json:"evidence_id"`
	FindingID         string              `json:"finding_id,omitempty"`
	Method            string              `json:"method,omitempty"`
	URL               string              `json:"url,omitempty"`
	Status            int                 `json:"status,omitempty"`
	RequestHeaders    map[string][]string `json:"request_headers,omitempty"`
	RequestBody       string              `json:"request_body,omitempty"`
	RequestTruncated  bool                `json:"request_truncated,omitempty"`
	ResponseHeaders   map[string][]string `json:"response_headers,omitempty"`
	ResponseBody      string              `json:"response_body,omitempty"`
	ResponseTruncated bool                `json:"response_truncated,omitempty"`
	CapturedAt        time.Time           `json:"captured_at,omitzero"`
}

// Approval is a gated action waiting on a human. It is a VIEW: the projection
// carries no mechanism to clear it.
type Approval struct {
	ID          string    `json:"id"`
	Tool        string    `json:"tool,omitempty"`
	Target      string    `json:"target,omitempty"`
	Risk        string    `json:"risk,omitempty"`
	Category    string    `json:"category,omitempty"`
	Rationale   string    `json:"rationale,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	DenyCode    string    `json:"deny_code,omitempty"`
	RequestedAt time.Time `json:"requested_at,omitzero"`
}

// ---- inbound records ------------------------------------------------------

// ApprovalRecord is the raw pending-approval record a host (the serve console,
// the MCP server) hands the projection. Producing these is the approval gate's
// job; this package only renders them.
type ApprovalRecord struct {
	ID          string
	Tool        string
	Target      string
	Risk        string
	Category    string
	Rationale   string
	Reason      string
	DenyCode    string
	RequestedAt time.Time
}

// ApprovalReader is the read-only view of the pending-approval set. A nil
// ApprovalReader projects as "no pending approvals", never as an error.
type ApprovalReader interface {
	PendingApprovals() []ApprovalRecord
}

// FindingQuery narrows the finding list. Filtering lives here, not in a
// transport handler, so every transport filters identically.
type FindingQuery struct {
	// Severity, when non-empty, keeps only findings of that severity name.
	Severity string
	// Validated, when non-nil, keeps only findings with that Validated value.
	Validated *bool
	// Target, when non-empty, keeps only findings on that exact target.
	Target string
}

// ---- projections ----------------------------------------------------------

func projectProvenance(p state.Provenance) Provenance {
	return Provenance{
		Action:     p.Action,
		Tool:       p.Tool,
		Target:     p.Target,
		At:         p.At,
		Derived:    p.Derived,
		Attributed: p.Attributed(),
	}
}

func projectTargets(in []engagement.Target) []Target {
	out := make([]Target, 0, len(in))
	for _, t := range in {
		out = append(out, Target{Type: string(t.Type), Value: t.Value})
	}
	return out
}

func projectEdge(e *state.GraphEdge) Edge {
	if e == nil {
		return Edge{}
	}
	return Edge{
		FromKey:    e.FromKey,
		FromID:     EncodeKey(e.FromKey),
		ToKey:      e.ToKey,
		ToID:       EncodeKey(e.ToKey),
		Kind:       string(e.Kind),
		FirstSeen:  e.FirstSeen,
		Provenance: projectProvenance(e.Prov),
	}
}

func projectNode(n *state.GraphNode, covered bool) Asset {
	if n == nil {
		return Asset{}
	}
	var attrs map[string]string
	if len(n.Attrs) > 0 {
		attrs = make(map[string]string, len(n.Attrs))
		for k, v := range n.Attrs {
			attrs[k] = v
		}
	}
	return Asset{
		ID:         EncodeKey(n.Key),
		Key:        n.Key,
		Kind:       string(n.Kind),
		Value:      n.Value,
		ParentKey:  n.ParentKey,
		Attrs:      attrs,
		FirstSeen:  n.FirstSeen,
		Provenance: projectProvenance(n.Prov),
		Covered:    covered,
	}
}

func projectFinding(f state.Finding, evidenceIDs []string) Finding {
	return Finding{
		ID:           f.ID,
		Title:        f.Title,
		Severity:     f.Severity.String(),
		SeverityRank: int(f.Severity),
		Target:       f.Target,
		Description:  f.Description,
		Tool:         f.Tool,
		Repro:        f.Repro,
		Impact:       f.Impact,
		CVSS:         f.CVSS,
		Output:       f.Evidence,
		Validated:    f.Validated,
		FoundAt:      f.FoundAt,
		EvidenceIDs:  evidenceIDs,
	}
}

func projectEvidence(rec evidence.Record) Evidence {
	return Evidence{
		EvidenceID:        rec.EvidenceID,
		FindingID:         rec.FindingID,
		Method:            rec.Method,
		URL:               rec.URL,
		Status:            rec.Status,
		RequestHeaders:    rec.RequestHeaders,
		RequestBody:       rec.RequestBody,
		RequestTruncated:  rec.RequestTruncated,
		ResponseHeaders:   rec.ResponseHeaders,
		ResponseBody:      rec.ResponseBody,
		ResponseTruncated: rec.ResponseTruncated,
		CapturedAt:        rec.CapturedAt,
	}
}

func projectApproval(r ApprovalRecord) Approval {
	return Approval{
		ID:          r.ID,
		Tool:        r.Tool,
		Target:      r.Target,
		Risk:        r.Risk,
		Category:    r.Category,
		Rationale:   r.Rationale,
		Reason:      r.Reason,
		DenyCode:    r.DenyCode,
		RequestedAt: r.RequestedAt,
	}
}

func (q FindingQuery) matches(f Finding) bool {
	if q.Severity != "" && !strings.EqualFold(q.Severity, f.Severity) {
		return false
	}
	if q.Validated != nil && *q.Validated != f.Validated {
		return false
	}
	if q.Target != "" && !strings.EqualFold(q.Target, f.Target) {
		return false
	}
	return true
}

// sortAssets gives the list a stable order: graph rank, then value, then key.
func sortAssets(list []Asset) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return a.Key < b.Key
	})
}
