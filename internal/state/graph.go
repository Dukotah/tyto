package state

import (
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The normalized asset graph
// --------------------------
// The flat asset list (state.go) records whatever a caller submits, keyed by the
// caller's own ID. The graph layer here is the NORMALIZED, deduplicated view of
// the same discoveries arranged as an explicit hierarchy:
//
//	root_domain -> subdomain -> ip -> service -> endpoint
//
// Agents and tools submit raw Observations; the PROGRAM (not the caller) computes
// the dedup key and the parent link, and auto-creates any missing ancestors so a
// lone endpoint still hangs off a real chain. Callers are never trusted to dedup.
//
// AddAsset mirrors each mappable flat asset into the graph (see state.go), so the
// hierarchy is populated by the existing discovery path with no caller change;
// Observe is the first-class entrypoint for code that wants to submit a typed
// observation directly.
//
// Graph v2 (item C1) widens the node vocabulary past the host hierarchy to the
// full typed graph the planner needs — host · service · endpoint · param · form
// · credential · identity · finding — with explicit typed EDGES (graph_edge.go)
// and PROVENANCE on every node: each node names the action that found it.
//
// "host" is not one kind but three refinements of one — root_domain, subdomain
// and ip — because the hierarchy needs to distinguish them and a single "host"
// kind would split the dedup key for the same machine. AssetKind.IsHost reports
// membership, so callers that only care about "is this a host" ask that.
//
// Quarantine: GraphNode.Value and Kind are planner-safe (sanitized on the way to
// any prompt, like every other safe field); the computed Key/ParentKey are
// identity-only and quarantined; Attrs is tool-controlled free text and never
// reaches Summary — exactly the boundary the flat Asset already enforces.

// AssetKind is a level in the normalized asset hierarchy.
type AssetKind string

const (
	KindRootDomain AssetKind = "root_domain"
	KindSubdomain  AssetKind = "subdomain"
	KindIP         AssetKind = "ip"
	KindService    AssetKind = "service"
	KindEndpoint   AssetKind = "endpoint"

	// Graph v2 kinds. These hang off the host hierarchy rather than extending it:
	// a param belongs to an endpoint or a form, a finding to whatever it affects.
	KindParam      AssetKind = "param"      // one request parameter on an endpoint/form
	KindForm       AssetKind = "form"       // an HTML form (method + action URL)
	KindCredential AssetKind = "credential" // a recovered secret, by NON-SECRET label
	KindIdentity   AssetKind = "identity"   // a user/role/account the target knows
	KindFinding    AssetKind = "finding"    // a reportable issue, linked to its asset
)

// IsHost reports whether the kind is one of the three host refinements. The C1
// vocabulary names a single "host" kind; the graph keeps root_domain/subdomain/ip
// apart so the hierarchy stays meaningful, and this is how callers ask the
// coarser question.
func (k AssetKind) IsHost() bool {
	switch k {
	case KindRootDomain, KindSubdomain, KindIP:
		return true
	}
	return false
}

// rank orders the kinds from the root of the hierarchy downward, for a
// deterministic Graph() ordering.
func (k AssetKind) rank() int {
	switch k {
	case KindRootDomain:
		return 0
	case KindSubdomain:
		return 1
	case KindIP:
		return 2
	case KindService:
		return 3
	case KindEndpoint:
		return 4
	case KindForm:
		return 5
	case KindParam:
		return 6
	case KindIdentity:
		return 7
	case KindCredential:
		return 8
	case KindFinding:
		return 9
	default:
		return 10
	}
}

// KeySep separates the parts of a program-computed graph key. It keeps kinds
// that share a value (e.g. a root_domain that is also observed as a subdomain)
// from colliding.
//
// It is ASCII US (unit separator), not NUL: a graph key is PERSISTED, and
// Postgres TEXT cannot hold a NUL byte — a live-server round trip fails with
// "invalid byte sequence for encoding UTF8: 0x00". US is as unlikely in a
// hostname or URL as NUL and is storable on both backends.
const KeySep = "\x1f"

// legacyKeySep is the NUL separator keys were built with before the Postgres
// backend existed. SQLite accepted it, so an engagement database written by an
// earlier tyto still holds keys spelled that way; CanonicalKey upgrades them on
// read so the recomputed and the replayed key are the same string and the node
// does not fork in two.
const legacyKeySep = "\x00"

// Key returns the program-computed dedup key for a (kind, normalized value) pair.
// Callers that already hold a normalized value (e.g. the report,
// cross-referencing a GraphNode) can use this to reconstruct a node's key.
func (k AssetKind) Key(value string) string { return string(k) + KeySep + value }

// CanonicalKey rewrites a persisted graph or edge key into the current
// separator. It is the read-side upgrade for a database written before KeySep
// changed; a key that is already canonical passes through untouched.
func CanonicalKey(key string) string {
	if !strings.Contains(key, legacyKeySep) {
		return key
	}
	return strings.ReplaceAll(key, legacyKeySep, KeySep)
}

// ProvUnattributed is the Provenance.Action placed on a node whose finder could
// not be determined. It is deliberately a visible sentinel rather than an empty
// string so "nothing attributed this" is a queryable fact (UnattributedNodes)
// instead of a silent gap.
const ProvUnattributed = "unattributed"

// Provenance records WHO found a fact. Item C1's contract is that every node in
// the graph names the action that found it; this is that name, plus the tool and
// the target the action was pointed at.
//
// Derived is set on a node the program auto-created as an ancestor of a real
// observation (e.g. the root_domain implied by an endpoint). It is still
// attributed to the same action — the action is what caused it to exist — but
// the flag keeps "observed directly" and "implied by the hierarchy" apart.
// Confidence scoring on top of this is item C6 and is not decided here.
//
// Every field is tool- or action-controlled free text, so all of it is
// quarantined from the planner prompt.
type Provenance struct {
	Action  string `planner:"quarantined"` // action id or tool key that found the node
	Tool    string `planner:"quarantined"` // tool that produced the observation
	Target  string `planner:"quarantined"` // what the action was pointed at
	At      time.Time
	Derived bool // auto-created ancestor rather than a direct observation
}

// Attributed reports whether the provenance names a real finder.
func (p Provenance) Attributed() bool {
	return p.Action != "" && p.Action != ProvUnattributed
}

// Observation is a raw, untrusted datum a tool or agent submits about the target.
// The program derives the dedup key and the parent link from it — callers supply
// neither. Attrs is tool-controlled free text and is quarantined like Asset.Attrs.
type Observation struct {
	Kind AssetKind
	// Value is the natural identifier for the kind:
	//  root_domain: "example.com"
	//  subdomain:   "api.example.com"
	//  ip:          "203.0.113.10"
	//  service:     "203.0.113.10:443" (host:port)
	//  endpoint:    "https://api.example.com/login"
	//  param:       parameter name; Attrs["endpoint"] or Attrs["form"] names its owner
	//  form:        action URL, or "METHOD url"; Attrs["method"] sets the method
	//  credential:  a NON-SECRET label (see ObserveCredential) — never the secret
	//  identity:    account/role name; Attrs["target"] names where it lives
	//  finding:     finding title; Attrs["target"] names the affected asset
	Value     string
	Attrs     map[string]string
	FirstSeen time.Time
	// Prov names the action that found this. An Observation submitted with an
	// empty Prov.Action inherits the State's current discovery context (see
	// SetDiscoveryContext) and falls back to ProvUnattributed.
	Prov Provenance
}

// GraphNode is one deduplicated node in the normalized asset hierarchy. Key and
// ParentKey are program-computed identities (never rendered to the model); Kind
// and Value are planner-safe; Attrs is quarantined free text.
type GraphNode struct {
	Key       string            `planner:"quarantined"` // computed dedup key; identity only
	Kind      AssetKind         `planner:"safe"`        // hierarchy level
	Value     string            `planner:"safe"`        // normalized natural identifier
	ParentKey string            `planner:"quarantined"` // computed parent key ("" = graph root)
	Attrs     map[string]string // quarantined: not a string field; never enters Summary
	FirstSeen time.Time
	// Prov names the action that found this node (item C1). It is never empty
	// after ingest: an unattributable node carries ProvUnattributed.
	Prov Provenance
}

// Observe records a raw observation into the normalized graph: the program
// normalizes the value, computes the dedup key and parent link, auto-creates any
// missing ancestor nodes, and merges Attrs into an existing node. It returns the
// resolved node and whether it was newly created. A value that cannot be
// normalized for its kind yields (nil, false).
func (s *State) Observe(obs Observation) (*GraphNode, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observeLocked(obs.Kind, obs.Value, obs.Attrs, obs.FirstSeen, obs.Prov)
}

// SetDiscoveryContext names the action currently executing, so observations
// submitted without their own Provenance are attributed to it. The engine's
// per-action coverage anchor already sets this implicitly (see
// addCoverageLocked); callers that know more — an action ID as well as a tool —
// set it explicitly here. Passing an empty action clears the context.
func (s *State) SetDiscoveryContext(action, tool, target string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setDiscoveryLocked(action, tool, target, time.Time{})
}

func (s *State) setDiscoveryLocked(action, tool, target string, at time.Time) {
	if action == "" {
		s.discovery = Provenance{}
		return
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	s.discovery = Provenance{Action: action, Tool: tool, Target: target, At: at}
}

// resolveProvLocked fills in a submitted Provenance: an explicit action wins,
// then the ambient discovery context, then the ProvUnattributed sentinel. The
// result always names something, which is what makes "every node names the
// action that found it" checkable rather than aspirational.
func (s *State) resolveProvLocked(p Provenance, at time.Time) Provenance {
	if !p.Attributed() && s.discovery.Attributed() {
		derived := p.Derived
		p = s.discovery
		p.Derived = derived
	}
	if p.Action == "" {
		p.Action = ProvUnattributed
	}
	if p.At.IsZero() {
		if at.IsZero() {
			at = time.Now().UTC()
		}
		p.At = at
	}
	return p
}

// UnattributedNodes returns the nodes whose provenance names no finder. It is
// the measurement behind C1's done-when: a lab run should leave this empty.
func (s *State) UnattributedNodes() []*GraphNode {
	var out []*GraphNode
	for _, n := range s.Graph() {
		if !n.Prov.Attributed() {
			out = append(out, n)
		}
	}
	return out
}

// observeLocked is the shared, already-locked ingest used by Observe and by
// AddAsset's mirror. It recurses up the parent chain to materialize ancestors.
func (s *State) observeLocked(kind AssetKind, value string, attrs map[string]string, firstSeen time.Time, prov Provenance) (*GraphNode, bool) {
	value = normalizeFor(kind, value, attrs)
	if value == "" {
		return nil, false
	}
	if firstSeen.IsZero() {
		firstSeen = time.Now().UTC()
	}
	if s.graph == nil {
		s.graph = make(map[string]*GraphNode)
	}
	prov = s.resolveProvLocked(prov, firstSeen)

	// Compute (and auto-create) the parent before linking, so the chain is always
	// complete regardless of discovery order. An auto-created ancestor is
	// attributed to the SAME action — that action is why it exists — but marked
	// Derived so "observed" and "implied" stay distinguishable.
	var parentKey string
	if pk, pv, pattrs := parentOf(kind, value, attrs); pk != "" && pv != "" {
		ancestorProv := prov
		ancestorProv.Derived = true
		if parent, _ := s.observeLocked(pk, pv, pattrs, firstSeen, ancestorProv); parent != nil {
			parentKey = parent.Key
		}
	}

	key := kind.Key(value)
	n, existed := s.graph[key]
	if !existed {
		n = &GraphNode{Key: key, Kind: kind, Value: value, ParentKey: parentKey, FirstSeen: firstSeen, Prov: prov}
		s.graph[key] = n
	} else {
		if parentKey != "" && n.ParentKey == "" {
			n.ParentKey = parentKey
		}
		if !firstSeen.IsZero() && (n.FirstSeen.IsZero() || firstSeen.Before(n.FirstSeen)) {
			n.FirstSeen = firstSeen
		}
		// First real attribution wins; an unattributed or derived-only node is
		// upgraded when a direct observation finally names its finder.
		if !n.Prov.Attributed() && prov.Attributed() {
			n.Prov = prov
		} else if n.Prov.Derived && !prov.Derived && prov.Attributed() {
			n.Prov = prov
		}
	}
	// Containment edge: the hierarchy is also an edge, so an edge-walking consumer
	// never has to special-case ParentKey.
	if parentKey != "" {
		s.addEdgeLocked(&GraphEdge{FromKey: parentKey, ToKey: n.Key, Kind: EdgeContains, Prov: prov, FirstSeen: firstSeen})
	}
	// Program-owned attr merge: first writer wins per key, callers never dedup.
	for k, v := range attrs {
		if n.Attrs == nil {
			n.Attrs = make(map[string]string)
		}
		if _, ok := n.Attrs[k]; !ok {
			n.Attrs[k] = v
		}
	}
	return n, !existed
}

// AddGraphNode inserts a pre-computed node verbatim, WITHOUT recomputing its key
// or parent link. It exists for replaying a persisted graph (see sqlstore); the
// discovery path uses Observe/AddAsset instead. Returns true if the key was new.
func (s *State) AddGraphNode(n *GraphNode) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.graph == nil {
		s.graph = make(map[string]*GraphNode)
	}
	_, existed := s.graph[n.Key]
	s.graph[n.Key] = n
	return !existed
}

// Graph returns a snapshot of the normalized hierarchy, ordered by hierarchy
// level then value for a deterministic prompt/report.
func (s *State) Graph() []*GraphNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.graphOrderedLocked()
}

// graphOrderedLocked is Graph's body with the lock already held, so a caller
// that is already reading state (the coverage ledger, item C3) walks the nodes
// in exactly the same deterministic order instead of re-inventing it.
func (s *State) graphOrderedLocked() []*GraphNode {
	out := make([]*GraphNode, 0, len(s.graph))
	for _, n := range s.graph {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if ri, rj := out[i].Kind.rank(), out[j].Kind.rank(); ri != rj {
			return ri < rj
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// mirrorAssetLocked folds a flat Asset into the graph on a best-effort basis. It
// is called by AddAsset while State.mu is already held. Asset types that do not
// map onto a hierarchy level (e.g. "cidr") are skipped — the asset still lives in
// the flat list, it just has no normalized node.
func (s *State) mirrorAssetLocked(a *Asset) {
	kind, ok := kindForAssetType(a.Type, a.Value)
	if !ok {
		return
	}
	// Asset.FoundBy, when the submitter set it, is the authoritative attribution;
	// otherwise the mirror falls back to the ambient discovery context.
	var prov Provenance
	if a.FoundBy != "" {
		prov = Provenance{Action: a.FoundBy, Tool: a.Attrs["tool"], Target: a.Value, At: a.FirstSeen}
	}
	s.observeLocked(kind, a.Value, a.Attrs, a.FirstSeen, prov)
}

// kindForAssetType maps a flat Asset.Type onto a hierarchy level. "host"/"domain"
// are resolved to ip/root_domain/subdomain by inspecting the value, since the
// flat vocabulary does not distinguish them.
func kindForAssetType(typ, value string) (AssetKind, bool) {
	switch typ {
	case "service":
		return KindService, true
	case "url", "endpoint":
		return KindEndpoint, true
	case "ip":
		return KindIP, true
	case "root_domain":
		return KindRootDomain, true
	case "subdomain":
		return KindSubdomain, true
	case "host":
		if net.ParseIP(strings.TrimSpace(value)) != nil {
			return KindIP, true
		}
		return domainKind(value), true
	case "domain":
		return domainKind(value), true
	default:
		return "", false
	}
}

// domainKind classifies a hostname as a root_domain or a subdomain by comparing
// it to its registrable domain.
func domainKind(host string) AssetKind {
	h := normalizeHost(host)
	if h == registrableDomain(h) {
		return KindRootDomain
	}
	return KindSubdomain
}

// parentOf returns the (kind, value) of a node's immediate parent, or ("","") if
// it sits at the root of the hierarchy. It is the single place the parent-linking
// rules live.
// It returns the parent's own attrs when the parent needs them to normalize
// (only the composite kinds do), nil otherwise.
func parentOf(kind AssetKind, value string, attrs map[string]string) (AssetKind, string, map[string]string) {
	switch kind {
	case KindRootDomain:
		return "", "", nil
	case KindSubdomain:
		if reg := registrableDomain(value); reg != "" && reg != value {
			return KindRootDomain, reg, nil
		}
		return "", "", nil
	case KindIP:
		// An IP hangs off a hostname only when a tool tells us which one.
		if h := normalizeHost(attrs["host"]); h != "" {
			k, v := domainKind(h), h
			return k, v, nil
		}
		return "", "", nil
	case KindService:
		host, _ := serviceHostPort(value)
		k, v := hostNodeOf(host)
		return k, v, nil
	case KindEndpoint:
		host, port := endpointHostPort(value)
		if host == "" {
			return "", "", nil
		}
		if port != "" {
			return KindService, host + ":" + port, nil
		}
		k, v := hostNodeOf(host)
		return k, v, nil
	case KindForm:
		// A form belongs to the page it was found on when a tool says which, else
		// to the endpoint it submits to.
		if ep := strings.TrimSpace(attrs["endpoint"]); ep != "" {
			if v := normalizeFor(KindEndpoint, ep, nil); v != "" {
				return KindEndpoint, v, nil
			}
		}
		if _, raw := splitFormValue(value); raw != "" {
			if action := resolveAction(raw, attrs["endpoint"]); action != "" {
				return KindEndpoint, action, nil
			}
		}
		return "", "", nil
	case KindParam:
		// A param belongs to its form if one was named, else to its endpoint.
		k, v := paramOwner(attrs)
		if k == KindForm {
			return k, v, map[string]string{"endpoint": strings.TrimSpace(attrs["endpoint"])}
		}
		return k, v, nil
	case KindCredential, KindIdentity, KindFinding:
		// These hang off whatever asset they are about, when the submitter says.
		k, v := assetNodeOf(attrs["target"])
		return k, v, nil
	default:
		return "", "", nil
	}
}

// assetNodeOf resolves a free-form asset reference (a target string: a URL, a
// host:port, or a bare host) onto the hierarchy node it denotes.
func assetNodeOf(ref string) (AssetKind, string) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", ""
	}
	if strings.Contains(ref, "://") {
		if v := normalizeFor(KindEndpoint, ref, nil); v != "" {
			return KindEndpoint, v
		}
		return "", ""
	}
	if host, port := splitHostPort(ref); host != "" && port != "" {
		return KindService, host + ":" + port
	}
	return hostNodeOf(ref)
}

// paramOwner resolves the (kind, normalized value) of the node a param hangs
// off: its form when the submitter named one, else its endpoint.
func paramOwner(attrs map[string]string) (AssetKind, string) {
	if f := strings.TrimSpace(attrs["form"]); f != "" {
		if v := normalizeFor(KindForm, f, attrs); v != "" {
			return KindForm, v
		}
	}
	if ep := strings.TrimSpace(attrs["endpoint"]); ep != "" {
		if v := normalizeFor(KindEndpoint, ep, nil); v != "" {
			return KindEndpoint, v
		}
	}
	return "", ""
}

// httpMethods is the closed set of leading tokens splitFormValue will accept as
// a method, so a URL that happens to contain a space is not mis-split.
var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true, "TRACE": true, "CONNECT": true,
}

// splitFormValue parses a form value in either accepted spelling — a bare action
// URL, or "METHOD url" — into its method (uppercased, "" if absent) and the
// still-raw action URL.
func splitFormValue(value string) (method, rawAction string) {
	v := strings.TrimSpace(value)
	if i := strings.IndexByte(v, ' '); i > 0 && httpMethods[strings.ToUpper(v[:i])] {
		method, v = strings.ToUpper(v[:i]), strings.TrimSpace(v[i+1:])
	}
	return method, v
}

// resolveAction turns a form's action URL into an absolute, normalized endpoint.
// A relative action ("/auth", "?q=") is resolved against the page it was found
// on, which is how a browser reads it; an action that is still hostless after
// that cannot be addressed and yields "" (the form is dropped rather than
// deduped onto a meaningless "/" key).
func resolveAction(rawAction, page string) string {
	rawAction = strings.TrimSpace(rawAction)
	if rawAction == "" {
		return ""
	}
	if u, err := url.Parse(rawAction); err == nil && u.Host != "" {
		return normalizeFor(KindEndpoint, rawAction, nil)
	}
	base, err := url.Parse(strings.TrimSpace(page))
	if err != nil || base.Host == "" {
		return ""
	}
	ref, err := url.Parse(rawAction)
	if err != nil {
		return ""
	}
	return normalizeFor(KindEndpoint, base.ResolveReference(ref).String(), nil)
}

// hostNodeOf returns the (kind, value) for a bare host string: an IP becomes an
// ip node, a hostname a root_domain or subdomain node.
func hostNodeOf(host string) (AssetKind, string) {
	if host == "" {
		return "", ""
	}
	if net.ParseIP(host) != nil {
		return KindIP, host
	}
	// FAIL CLOSED on something that is not a hostname. registrableDomain is a
	// naive last-two-labels split, so handing it a URL or a "host:port" string
	// does not error — it invents a plausible-looking parent out of fragments.
	// "http://127.0.0.1:8080" split that way yielded the root_domain
	// "0.1:8080", which then sat in the coverage ledger as an asset that was
	// never tested, because it does not exist. No parent is the honest answer:
	// a malformed value must not grow the asset graph.
	if !plausibleHostname(host) {
		return "", ""
	}
	return domainKind(host), normalizeHost(host)
}

// plausibleHostname rejects anything carrying the punctuation a hostname cannot
// have — a scheme separator, a port, userinfo, a path or whitespace. It is a
// guard against classifying a fragment, not a validator: a name that passes
// here may still not resolve.
func plausibleHostname(host string) bool {
	h := normalizeHost(host)
	if h == "" || strings.ContainsAny(h, ":/@ \t?#\\") {
		return false
	}
	// A bare label with no dot is a valid hostname ("localhost", "dc01").
	return !strings.HasPrefix(h, ".") && !strings.HasSuffix(h, ".")
}

// serviceHostPort splits a `service` asset value into host and port, tolerating
// the two shapes adapters actually emit: "host:port" (what most of them build
// with net.JoinHostPort) and a full URL (what an HTTP probe naturally has in
// hand). Without the URL case the whole URL was taken as the host, which is how
// a bogus root_domain parent was invented from it.
func serviceHostPort(value string) (host, port string) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", ""
	}
	if strings.Contains(v, "://") {
		if h, p := endpointHostPort(v); h != "" {
			return h, p
		}
	}
	return splitHostPort(v)
}

// normalizeFor canonicalizes a raw value for its kind so that equal assets dedup
// to one key regardless of how a tool spelled them.
func normalizeFor(kind AssetKind, value string, attrs map[string]string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	switch kind {
	case KindForm:
		// Canonical form: "METHOD action-url". The method comes from Attrs, or from
		// a "METHOD url" value, and defaults to GET — HTML's own default.
		method, raw := splitFormValue(value)
		if m := strings.ToUpper(strings.TrimSpace(attrs["method"])); m != "" && httpMethods[m] {
			method = m
		}
		action := resolveAction(raw, attrs["endpoint"])
		if action == "" {
			return ""
		}
		if method == "" {
			method = "GET"
		}
		return method + " " + action
	case KindParam:
		// Canonical form: "<owner>#<name>". Two locations of the same name on the
		// same owner (query and body) collapse to one node; the location lives in
		// Attrs["in"]. A param whose owner is unknown keys on its name alone.
		name := strings.Join(strings.Fields(value), "")
		if name == "" {
			return ""
		}
		if _, owner := paramOwner(attrs); owner != "" {
			return owner + "#" + name
		}
		return name
	case KindCredential, KindIdentity:
		// Credential nodes key on a NON-SECRET label (ObserveCredential builds it);
		// identities on the account name. Both are case-folded.
		return strings.ToLower(strings.Join(strings.Fields(value), " "))
	case KindFinding:
		// Canonical form: "<title> @ <target>". Stable finding fingerprints across
		// evidence shapes are item C5; this is the graph-local identity only.
		title := strings.Join(strings.Fields(value), " ")
		if title == "" {
			return ""
		}
		if t := normalizeRef(attrs["target"]); t != "" {
			return title + " @ " + t
		}
		return title
	case KindRootDomain, KindSubdomain:
		return normalizeHost(value)
	case KindIP:
		if ip := net.ParseIP(value); ip != nil {
			return ip.String()
		}
		return strings.ToLower(value)
	case KindService:
		host, port := serviceHostPort(value)
		if host == "" {
			return strings.ToLower(value)
		}
		if port == "" {
			return normalizeHost(host)
		}
		return normalizeHost(host) + ":" + port
	case KindEndpoint:
		if u, err := url.Parse(value); err == nil && u.Host != "" {
			u.Scheme = strings.ToLower(u.Scheme)
			u.Host = strings.ToLower(u.Host)
			return u.String()
		}
		return strings.ToLower(value)
	default:
		return strings.ToLower(value)
	}
}

// normalizeHost lowercases a hostname and strips a trailing dot (the FQDN root).
func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(h, ".")
}

// registrableDomain is a naive effective-TLD+1: the last two labels of the host.
// It does not consult the Public Suffix List, so multi-label suffixes (e.g.
// "co.uk") resolve to a two-label parent; that is acceptable for grouping and is
// documented as a known approximation.
func registrableDomain(host string) string {
	h := normalizeHost(host)
	if h == "" || net.ParseIP(h) != nil {
		return h
	}
	labels := strings.Split(h, ".")
	if len(labels) <= 2 {
		return h
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// splitHostPort splits a "host:port" service value, tolerating a bare host and
// bracketed IPv6. A missing port yields an empty port string.
func splitHostPort(value string) (host, port string) {
	value = strings.TrimSpace(value)
	if h, p, err := net.SplitHostPort(value); err == nil {
		return normalizeHost(h), p
	}
	// Bare host (no port) or an unparseable form: treat the whole thing as host.
	return normalizeHost(strings.Trim(value, "[]")), ""
}

// endpointHostPort extracts the host and effective port from an endpoint URL,
// defaulting the port from the scheme when it is implied.
func endpointHostPort(value string) (host, port string) {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Host == "" {
		return "", ""
	}
	host = normalizeHost(u.Hostname())
	port = u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return host, port
}
