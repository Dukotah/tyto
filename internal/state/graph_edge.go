package state

import (
	"sort"
	"strings"
	"time"
)

// Typed edges in the asset graph (item C1)
// ----------------------------------------
// The host hierarchy is a tree, but the real engagement graph is not: a
// credential authenticates an identity, a finding affects an endpoint, a
// hostname resolves to several IPs. graph.go holds the nodes; this file holds
// the relationships between them, as explicit typed edges with the same
// provenance contract — every edge names the action that established it.
//
// Containment (parent -> child) is ALSO emitted as an edge, so a consumer
// walking edges never has to special-case GraphNode.ParentKey.
//
// Quarantine: EdgeKind is a closed, program-owned vocabulary and is
// planner-safe; the node keys are identity-only and quarantined, exactly as
// GraphNode.Key is.

// EdgeKind is the closed vocabulary of relationships the graph records.
type EdgeKind string

const (
	// EdgeContains is the hierarchy itself: parent -> child.
	EdgeContains EdgeKind = "contains"
	// EdgeHasParam links an endpoint or form to one of its parameters.
	EdgeHasParam EdgeKind = "has_param"
	// EdgeHasForm links an endpoint (the page) to a form found on it.
	EdgeHasForm EdgeKind = "has_form"
	// EdgeSubmitsTo links a form to the endpoint it posts to.
	EdgeSubmitsTo EdgeKind = "submits_to"
	// EdgeResolvesTo links a hostname to an address it resolves to.
	EdgeResolvesTo EdgeKind = "resolves_to"
	// EdgeAuthenticates links a credential to the identity it authenticates.
	EdgeAuthenticates EdgeKind = "authenticates"
	// EdgeCredentialOn links a credential to the asset it is valid on.
	EdgeCredentialOn EdgeKind = "credential_on"
	// EdgeAffects links a finding to the asset it was raised against.
	EdgeAffects EdgeKind = "affects"
	// EdgeEvidencedBy links a finding to the credential/identity that proves it.
	EdgeEvidencedBy EdgeKind = "evidenced_by"
)

// GraphEdge is one typed, provenanced relationship between two graph nodes.
type GraphEdge struct {
	FromKey   string   `planner:"quarantined"` // program-computed node key; identity only
	ToKey     string   `planner:"quarantined"` // program-computed node key; identity only
	Kind      EdgeKind `planner:"safe"`        // closed vocabulary
	FirstSeen time.Time
	// Prov names the action that established this relationship.
	Prov Provenance
}

// edgeKey is the dedup identity of an edge: the same relationship observed twice
// is one edge.
func edgeKey(from string, kind EdgeKind, to string) string {
	return from + "\x00" + string(kind) + "\x00" + to
}

// AddEdge records a typed edge between two existing-or-future node keys,
// deduplicated by (from, kind, to). It returns true if the edge was new.
func (s *State) AddEdge(e *GraphEdge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addEdgeLocked(e)
}

// addEdgeLocked is the already-locked body, shared with the observe path.
func (s *State) addEdgeLocked(e *GraphEdge) bool {
	if e == nil || e.FromKey == "" || e.ToKey == "" || e.Kind == "" {
		return false
	}
	if s.edges == nil {
		s.edges = make(map[string]*GraphEdge)
	}
	if e.FirstSeen.IsZero() {
		e.FirstSeen = time.Now().UTC()
	}
	e.Prov = s.resolveProvLocked(e.Prov, e.FirstSeen)
	k := edgeKey(e.FromKey, e.Kind, e.ToKey)
	existing, existed := s.edges[k]
	if !existed {
		s.edges[k] = e
		return true
	}
	if !existing.Prov.Attributed() && e.Prov.Attributed() {
		existing.Prov = e.Prov
	}
	if e.FirstSeen.Before(existing.FirstSeen) {
		existing.FirstSeen = e.FirstSeen
	}
	return false
}

// Edges returns a snapshot of all typed edges, ordered deterministically.
func (s *State) Edges() []*GraphEdge {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*GraphEdge, 0, len(s.edges))
	for _, e := range s.edges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FromKey != out[j].FromKey {
			return out[i].FromKey < out[j].FromKey
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ToKey < out[j].ToKey
	})
	return out
}

// EdgesFrom returns the edges leaving a node key.
func (s *State) EdgesFrom(key string) []*GraphEdge {
	var out []*GraphEdge
	for _, e := range s.Edges() {
		if e.FromKey == key {
			out = append(out, e)
		}
	}
	return out
}

// UnattributedEdges returns the edges whose provenance names no finder — the
// edge half of C1's done-when measurement.
func (s *State) UnattributedEdges() []*GraphEdge {
	var out []*GraphEdge
	for _, e := range s.Edges() {
		if !e.Prov.Attributed() {
			out = append(out, e)
		}
	}
	return out
}

// Typed submission helpers
// ------------------------
// Each helper takes the natural arguments for its node kind, builds the
// Observation the program needs (so no caller has to know the canonical value
// spelling), and wires the edges that kind implies.

// ObserveEndpointParam records a parameter on an endpoint. in is its location
// ("query", "body", "header", "cookie", "path"); it is recorded as an attribute,
// not as part of the identity.
func (s *State) ObserveParam(endpoint, name, in string, prov Provenance) (*GraphNode, bool) {
	if strings.TrimSpace(endpoint) == "" || strings.TrimSpace(name) == "" {
		return nil, false
	}
	attrs := map[string]string{"endpoint": endpoint}
	if in != "" {
		attrs["in"] = in
	}
	n, isNew := s.Observe(Observation{Kind: KindParam, Value: name, Attrs: attrs, Prov: prov})
	if n == nil {
		return nil, false
	}
	if owner := normalizeFor(KindEndpoint, endpoint, nil); owner != "" {
		s.AddEdge(&GraphEdge{FromKey: KindEndpoint.Key(owner), ToKey: n.Key, Kind: EdgeHasParam, Prov: prov, FirstSeen: n.FirstSeen})
	}
	return n, isNew
}

// ObserveFormParam records a parameter that belongs to a form rather than
// directly to an endpoint. form is the form value as ObserveForm spelled it.
func (s *State) ObserveFormParam(form, name, in string, prov Provenance) (*GraphNode, bool) {
	if strings.TrimSpace(form) == "" || strings.TrimSpace(name) == "" {
		return nil, false
	}
	attrs := map[string]string{"form": form}
	if in != "" {
		attrs["in"] = in
	}
	n, isNew := s.Observe(Observation{Kind: KindParam, Value: name, Attrs: attrs, Prov: prov})
	if n == nil {
		return nil, false
	}
	if owner := normalizeFor(KindForm, form, nil); owner != "" {
		s.AddEdge(&GraphEdge{FromKey: KindForm.Key(owner), ToKey: n.Key, Kind: EdgeHasParam, Prov: prov, FirstSeen: n.FirstSeen})
	}
	return n, isNew
}

// ObserveForm records an HTML form: the page it was found on, the method, and
// the action URL it submits to. It returns the form node, whose Value is the
// canonical "METHOD url" spelling that ObserveFormParam expects.
func (s *State) ObserveForm(page, method, action string, prov Provenance) (*GraphNode, bool) {
	if strings.TrimSpace(action) == "" {
		return nil, false
	}
	attrs := map[string]string{}
	if page != "" {
		attrs["endpoint"] = page
	}
	if method != "" {
		attrs["method"] = method
	}
	n, isNew := s.Observe(Observation{Kind: KindForm, Value: action, Attrs: attrs, Prov: prov})
	if n == nil {
		return nil, false
	}
	if p := normalizeFor(KindEndpoint, page, nil); p != "" {
		s.AddEdge(&GraphEdge{FromKey: KindEndpoint.Key(p), ToKey: n.Key, Kind: EdgeHasForm, Prov: prov, FirstSeen: n.FirstSeen})
	}
	if target, _ := s.Observe(Observation{Kind: KindEndpoint, Value: action, Prov: prov}); target != nil {
		s.AddEdge(&GraphEdge{FromKey: n.Key, ToKey: target.Key, Kind: EdgeSubmitsTo, Prov: prov, FirstSeen: n.FirstSeen})
	}
	return n, isNew
}

// ObserveIdentity records an account/role the target knows about. target names
// the asset it lives on, and may be empty.
func (s *State) ObserveIdentity(name, target string, prov Provenance) (*GraphNode, bool) {
	if strings.TrimSpace(name) == "" {
		return nil, false
	}
	attrs := map[string]string{}
	if target != "" {
		attrs["target"] = target
	}
	return s.Observe(Observation{Kind: KindIdentity, Value: name, Attrs: attrs, Prov: prov})
}

// ObserveCredential mirrors a recovered Credential into the graph by its
// NON-SECRET label only. The plaintext secret never becomes a node value, a key
// or an attribute — the graph is replayed into prompts and reports, and
// Credential.Redacted stays the only audit-safe projection. Encryption at rest
// for the credential store itself is item C4.
//
// It also wires the two edges a credential implies: credential -> identity (what
// it authenticates) and credential -> asset (where it is valid).
func (s *State) ObserveCredential(c Credential, prov Provenance) (*GraphNode, bool) {
	label := credentialLabel(c)
	if label == "" {
		return nil, false
	}
	attrs := map[string]string{"kind": string(c.Kind)}
	if c.Target != "" {
		attrs["target"] = c.Target
	}
	n, isNew := s.Observe(Observation{Kind: KindCredential, Value: label, Attrs: attrs, FirstSeen: c.FoundAt, Prov: prov})
	if n == nil {
		return nil, false
	}
	if c.Username != "" {
		if id, _ := s.ObserveIdentity(c.Username, c.Target, prov); id != nil {
			s.AddEdge(&GraphEdge{FromKey: n.Key, ToKey: id.Key, Kind: EdgeAuthenticates, Prov: prov, FirstSeen: n.FirstSeen})
		}
	}
	if k, v := assetNodeOf(c.Target); k != "" && v != "" {
		s.AddEdge(&GraphEdge{FromKey: n.Key, ToKey: k.Key(v), Kind: EdgeCredentialOn, Prov: prov, FirstSeen: n.FirstSeen})
	}
	return n, isNew
}

// credentialLabel builds the non-secret identity of a credential:
// "<kind> <username>@<target>", with the parts that are present. It must never
// include Credential.Secret.
func credentialLabel(c Credential) string {
	user := strings.TrimSpace(c.Username)
	target := strings.TrimSpace(c.Target)
	kind := strings.TrimSpace(string(c.Kind))
	switch {
	case user != "" && target != "":
		return strings.TrimSpace(kind + " " + user + "@" + target)
	case user != "":
		return strings.TrimSpace(kind + " " + user)
	case target != "":
		return strings.TrimSpace(kind + " @" + target)
	default:
		return ""
	}
}

// ObserveFinding mirrors a Finding into the graph and links it to the asset it
// affects. Only the planner-safe Title/Target reach the node; the finding's
// quarantined free text (Description, Evidence) does not enter the graph.
func (s *State) ObserveFinding(f Finding, prov Provenance) (*GraphNode, bool) {
	if strings.TrimSpace(f.Title) == "" {
		return nil, false
	}
	attrs := map[string]string{"severity": f.Severity.String()}
	if f.Target != "" {
		attrs["target"] = f.Target
	}
	if prov.Action == "" && f.Tool != "" {
		prov.Action, prov.Tool = f.Tool, f.Tool
	}
	n, isNew := s.Observe(Observation{Kind: KindFinding, Value: f.Title, Attrs: attrs, FirstSeen: f.FoundAt, Prov: prov})
	if n == nil {
		return nil, false
	}
	if k, v := assetNodeOf(f.Target); k != "" && v != "" {
		s.AddEdge(&GraphEdge{FromKey: n.Key, ToKey: k.Key(v), Kind: EdgeAffects, Prov: prov, FirstSeen: n.FirstSeen})
	}
	return n, isNew
}

// ObserveResolution records that a hostname resolves to an address, as a
// first-class edge rather than an attribute, so one hostname may fan out to
// several addresses.
func (s *State) ObserveResolution(host, ip string, prov Provenance) bool {
	hk, hv := hostNodeOf(strings.TrimSpace(host))
	if hk == "" || hv == "" || hk == KindIP {
		return false
	}
	hn, _ := s.Observe(Observation{Kind: hk, Value: hv, Prov: prov})
	in, _ := s.Observe(Observation{Kind: KindIP, Value: ip, Attrs: map[string]string{"host": hv}, Prov: prov})
	if hn == nil || in == nil {
		return false
	}
	return s.AddEdge(&GraphEdge{FromKey: hn.Key, ToKey: in.Key, Kind: EdgeResolvesTo, Prov: prov})
}
