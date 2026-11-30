package state

import (
	"reflect"
	"strings"
	"testing"
)

// edgeOf returns the first edge of the given kind between two node keys, or nil.
func edgeOf(s *State, from string, kind EdgeKind, to string) *GraphEdge {
	for _, e := range s.Edges() {
		if e.FromKey == from && e.Kind == kind && e.ToKey == to {
			return e
		}
	}
	return nil
}

// TestGraphV2KindVocabulary pins the C1 node vocabulary: host (as its three
// refinements) · service · endpoint · param · form · credential · identity ·
// finding, each with a distinct hierarchy rank so Graph() ordering is stable.
func TestGraphV2KindVocabulary(t *testing.T) {
	hosts := []AssetKind{KindRootDomain, KindSubdomain, KindIP}
	for _, k := range hosts {
		if !k.IsHost() {
			t.Errorf("%s should report IsHost", k)
		}
	}
	for _, k := range []AssetKind{KindService, KindEndpoint, KindParam, KindForm, KindCredential, KindIdentity, KindFinding} {
		if k.IsHost() {
			t.Errorf("%s should not report IsHost", k)
		}
	}
	seen := map[int]AssetKind{}
	all := append(hosts, KindService, KindEndpoint, KindForm, KindParam, KindIdentity, KindCredential, KindFinding)
	for _, k := range all {
		r := k.rank()
		if prev, dup := seen[r]; dup {
			t.Errorf("rank %d shared by %s and %s", r, prev, k)
		}
		seen[r] = k
	}
}

// TestEveryNodeNamesItsFinder is C1's done-when, enforced at the ingest contract:
// after a discovery sequence shaped like the engine's (an action coverage anchor,
// then the assets/findings/credentials that action produced), no node and no edge
// in the graph is unattributed.
func TestEveryNodeNamesItsFinder(t *testing.T) {
	s := New()

	// The engine anchors coverage for the executing action before ingesting its
	// results; that anchor is the ambient attribution.
	s.AddCoverage(CoverageAnchor{AssetRef: "127.0.0.1:8080", Kind: CoverageAction, Ref: "httpprobe"})
	s.AddAsset(&Asset{ID: "a1", Type: "url", Value: "http://127.0.0.1:8080/login"})

	s.AddCoverage(CoverageAnchor{AssetRef: "http://127.0.0.1:8080/login", Kind: CoverageAction, Ref: "formcrawl"})
	form, _ := s.ObserveForm("http://127.0.0.1:8080/login", "post", "http://127.0.0.1:8080/auth", Provenance{})
	if form == nil {
		t.Fatal("ObserveForm returned nil")
	}
	s.ObserveFormParam(form.Value, "username", "body", Provenance{})
	s.ObserveParam("http://127.0.0.1:8080/search", "q", "query", Provenance{})

	s.AddCoverage(CoverageAnchor{AssetRef: "127.0.0.1:8080", Kind: CoverageAction, Ref: "sqli"})
	s.ObserveCredential(Credential{Kind: CredPassword, Username: "admin", Secret: "hunter2", Target: "127.0.0.1:8080"}, Provenance{})
	s.ObserveFinding(Finding{ID: "f1", Title: "SQL injection", Severity: SeverityHigh,
		Target: "http://127.0.0.1:8080/search", Tool: "sqli"}, Provenance{})
	s.ObserveResolution("lab.example.com", "127.0.0.1", Provenance{})

	if bad := s.UnattributedNodes(); len(bad) != 0 {
		for _, n := range bad {
			t.Errorf("node %s/%s has no finder", n.Kind, n.Value)
		}
	}
	if bad := s.UnattributedEdges(); len(bad) != 0 {
		for _, e := range bad {
			t.Errorf("edge %s has no finder", e.Kind)
		}
	}
	// Spot-check that the attribution is the right action, not just non-empty.
	if n := nodeByKind(s, KindEndpoint, "http://127.0.0.1:8080/login"); n == nil {
		t.Fatal("login endpoint missing")
	} else if n.Prov.Action != "httpprobe" {
		t.Errorf("login endpoint attributed to %q, want httpprobe", n.Prov.Action)
	}
	if n := nodeByKind(s, KindParam, "http://127.0.0.1:8080/search#q"); n == nil {
		t.Fatal("search param missing")
	} else if n.Prov.Action != "formcrawl" {
		t.Errorf("search param attributed to %q, want formcrawl", n.Prov.Action)
	}
	// All eight kinds should be populated by that sequence.
	for _, k := range []AssetKind{KindRootDomain, KindIP, KindService, KindEndpoint,
		KindForm, KindParam, KindIdentity, KindCredential, KindFinding} {
		found := false
		for _, n := range s.Graph() {
			if n.Kind == k {
				found = true
			}
		}
		if !found {
			t.Errorf("no %s node produced by the discovery sequence", k)
		}
	}
}

// TestUnattributedIsVisibleNotSilent proves the sentinel path: with no ambient
// context and no explicit provenance, a node is still attributed to something
// queryable rather than carrying an empty finder.
func TestUnattributedIsVisibleNotSilent(t *testing.T) {
	s := New()
	n, _ := s.Observe(Observation{Kind: KindEndpoint, Value: "http://127.0.0.1:8080/x"})
	if n == nil {
		t.Fatal("nil node")
	}
	if n.Prov.Action != ProvUnattributed {
		t.Fatalf("Prov.Action = %q, want %q", n.Prov.Action, ProvUnattributed)
	}
	if n.Prov.Attributed() {
		t.Error("sentinel provenance must not report Attributed")
	}
	if got := len(s.UnattributedNodes()); got == 0 {
		t.Error("UnattributedNodes should surface the node")
	}
	// A later direct observation that DOES name its finder upgrades the node.
	s.Observe(Observation{Kind: KindEndpoint, Value: "http://127.0.0.1:8080/x", Prov: Provenance{Action: "dirb"}})
	if got := nodeByKind(s, KindEndpoint, "http://127.0.0.1:8080/x"); got.Prov.Action != "dirb" {
		t.Errorf("after attribution, Prov.Action = %q, want dirb", got.Prov.Action)
	}
	if got := len(s.UnattributedNodes()); got != 0 {
		t.Errorf("UnattributedNodes = %d after upgrade, want 0", got)
	}
}

// TestDerivedAncestorsShareTheAction checks that an auto-created ancestor names
// the same action but is flagged as implied rather than observed.
func TestDerivedAncestorsShareTheAction(t *testing.T) {
	s := New()
	s.Observe(Observation{Kind: KindEndpoint, Value: "https://api.example.com/v1/users",
		Prov: Provenance{Action: "crawl", Tool: "httpx"}})

	leaf := nodeByKind(s, KindEndpoint, "https://api.example.com/v1/users")
	if leaf == nil {
		t.Fatal("endpoint missing")
	}
	if leaf.Prov.Derived {
		t.Error("the directly observed endpoint must not be marked Derived")
	}
	for _, want := range []struct {
		kind  AssetKind
		value string
	}{
		{KindService, "api.example.com:443"},
		{KindSubdomain, "api.example.com"},
		{KindRootDomain, "example.com"},
	} {
		n := nodeByKind(s, want.kind, want.value)
		if n == nil {
			t.Fatalf("ancestor %s/%s was not materialized", want.kind, want.value)
		}
		if n.Prov.Action != "crawl" {
			t.Errorf("%s/%s attributed to %q, want crawl", want.kind, want.value, n.Prov.Action)
		}
		if !n.Prov.Derived {
			t.Errorf("%s/%s should be marked Derived", want.kind, want.value)
		}
	}
	// The hierarchy is also edges, so an edge-walking consumer needs no special
	// case for ParentKey.
	if e := edgeOf(s, KindService.Key("api.example.com:443"), EdgeContains, leaf.Key); e == nil {
		t.Error("containment edge service -> endpoint missing")
	}
}

// TestParamAndFormNormalization pins the composite canonical spellings and the
// edges they imply.
func TestParamAndFormNormalization(t *testing.T) {
	s := New()
	prov := Provenance{Action: "crawl"}
	// A relative action resolves against the page the form was found on, the way
	// a browser reads it — not onto a meaningless "/" key.
	rel, _ := s.ObserveForm("http://127.0.0.1:9000/login", "POST", "/", prov)
	if rel == nil || rel.Value != "POST http://127.0.0.1:9000/" {
		t.Fatalf("relative action resolved to %v, want POST http://127.0.0.1:9000/", rel)
	}
	// A relative action with no page to resolve against is not addressable.
	if orphan, _ := s.ObserveForm("", "POST", "/auth", prov); orphan != nil {
		t.Errorf("hostless form should be dropped, got %+v", orphan)
	}
	form, isNew := s.ObserveForm("http://127.0.0.1:9000/login", "post", "http://127.0.0.1:9000/auth", prov)
	if form == nil || !isNew {
		t.Fatalf("ObserveForm: node=%v isNew=%v", form, isNew)
	}
	if form.Value != "POST http://127.0.0.1:9000/auth" {
		t.Errorf("form value = %q, want %q", form.Value, "POST http://127.0.0.1:9000/auth")
	}
	// Method defaults to GET, HTML's own default, when nobody says otherwise.
	bare, _ := s.ObserveForm("", "", "http://127.0.0.1:9000/search", prov)
	if bare == nil || bare.Value != "GET http://127.0.0.1:9000/search" {
		t.Fatalf("defaulted form value = %v, want GET http://127.0.0.1:9000/search", bare)
	}
	// Re-observing the same form under its canonical "METHOD url" spelling dedups.
	again, isNew := s.ObserveForm("http://127.0.0.1:9000/login", "", form.Value, prov)
	if isNew || again == nil || again.Key != form.Key {
		t.Errorf("canonical re-observation did not dedup: isNew=%v key=%v", isNew, again)
	}

	p, _ := s.ObserveFormParam(form.Value, "user name", "body", prov)
	if p == nil {
		t.Fatal("ObserveFormParam returned nil")
	}
	if want := "POST http://127.0.0.1:9000/auth#username"; p.Value != want {
		t.Errorf("param value = %q, want %q", p.Value, want)
	}
	if e := edgeOf(s, form.Key, EdgeHasParam, p.Key); e == nil {
		t.Error("has_param edge form -> param missing")
	}
	if e := edgeOf(s, form.Key, EdgeSubmitsTo, KindEndpoint.Key("http://127.0.0.1:9000/auth")); e == nil {
		t.Error("submits_to edge form -> endpoint missing")
	}
	if e := edgeOf(s, KindEndpoint.Key("http://127.0.0.1:9000/login"), EdgeHasForm, form.Key); e == nil {
		t.Error("has_form edge page -> form missing")
	}
	// Query and body spellings of one param name on one owner are one node.
	q1, _ := s.ObserveParam("http://127.0.0.1:9000/search", "q", "query", prov)
	q2, isNew := s.ObserveParam("http://127.0.0.1:9000/search", "q", "body", prov)
	if q1 == nil || q2 == nil || q1.Key != q2.Key || isNew {
		t.Errorf("param dedup failed: %v / %v isNew=%v", q1, q2, isNew)
	}
}

// TestCredentialGraphNeverHoldsTheSecret is the load-bearing one: the graph is
// replayed into prompts and reports, so a recovered secret must not appear in
// any node value, key or attribute.
func TestCredentialGraphNeverHoldsTheSecret(t *testing.T) {
	s := New()
	const secret = "sup3rs3cr3t-passphrase"
	c := Credential{Kind: CredPassword, Username: "svc_backup", Secret: secret, Target: "127.0.0.1:445"}
	n, isNew := s.ObserveCredential(c, Provenance{Action: "smbshares"})
	if n == nil || !isNew {
		t.Fatalf("ObserveCredential: node=%v isNew=%v", n, isNew)
	}
	for _, g := range s.Graph() {
		if strings.Contains(g.Value, secret) || strings.Contains(g.Key, secret) {
			t.Fatalf("secret leaked into graph node %s/%s", g.Kind, g.Value)
		}
		for k, v := range g.Attrs {
			if strings.Contains(v, secret) || strings.Contains(k, secret) {
				t.Fatalf("secret leaked into attrs of %s/%s", g.Kind, g.Value)
			}
		}
	}
	// A credential implies an identity and an asset it is valid on.
	id := nodeByKind(s, KindIdentity, "svc_backup")
	if id == nil {
		t.Fatal("identity node missing")
	}
	if e := edgeOf(s, n.Key, EdgeAuthenticates, id.Key); e == nil {
		t.Error("authenticates edge credential -> identity missing")
	}
	if e := edgeOf(s, n.Key, EdgeCredentialOn, KindService.Key("127.0.0.1:445")); e == nil {
		t.Error("credential_on edge credential -> service missing")
	}
	// Two different secrets for the same account on the same host are one
	// credential node (the label is the identity) — the secrets themselves live in
	// the credential store, not the graph.
	if _, isNew := s.ObserveCredential(Credential{Kind: CredPassword, Username: "svc_backup",
		Secret: "a-different-one", Target: "127.0.0.1:445"}, Provenance{Action: "smbshares"}); isNew {
		t.Error("credential label should dedup regardless of secret")
	}
}

// TestFindingNodeLinksToItsAsset checks the finding kind and its affects edge,
// and that quarantined finding free text does not enter the graph.
func TestFindingNodeLinksToItsAsset(t *testing.T) {
	s := New()
	f := Finding{ID: "f9", Title: "Reflected XSS", Severity: SeverityMedium,
		Target: "http://127.0.0.1:9000/search", Tool: "xss",
		Description: "INJECTION-BAIT-DESCRIPTION", Evidence: "INJECTION-BAIT-EVIDENCE"}
	n, _ := s.ObserveFinding(f, Provenance{})
	if n == nil {
		t.Fatal("ObserveFinding returned nil")
	}
	if want := "Reflected XSS @ http://127.0.0.1:9000/search"; n.Value != want {
		t.Errorf("finding node value = %q, want %q", n.Value, want)
	}
	// With no ambient context, the finding's own tool is the finder.
	if n.Prov.Action != "xss" {
		t.Errorf("finding attributed to %q, want xss", n.Prov.Action)
	}
	if e := edgeOf(s, n.Key, EdgeAffects, KindEndpoint.Key("http://127.0.0.1:9000/search")); e == nil {
		t.Error("affects edge finding -> endpoint missing")
	}
	for _, g := range s.Graph() {
		if strings.Contains(g.Value, "INJECTION-BAIT") {
			t.Fatalf("quarantined finding text reached the graph: %q", g.Value)
		}
		for _, v := range g.Attrs {
			if strings.Contains(v, "INJECTION-BAIT") {
				t.Fatalf("quarantined finding text reached graph attrs: %q", v)
			}
		}
	}
}

// TestResolutionIsAnEdgeNotAnAttribute lets one hostname fan out to several
// addresses, which an attribute-valued parent link could not express.
func TestResolutionIsAnEdgeNotAnAttribute(t *testing.T) {
	s := New()
	prov := Provenance{Action: "dnsrecon"}
	if !s.ObserveResolution("lab.example.com", "127.0.0.1", prov) {
		t.Fatal("first resolution edge not recorded")
	}
	if !s.ObserveResolution("lab.example.com", "127.0.0.2", prov) {
		t.Fatal("second resolution edge not recorded")
	}
	if s.ObserveResolution("lab.example.com", "127.0.0.1", prov) {
		t.Error("duplicate resolution should not be recorded twice")
	}
	host := KindSubdomain.Key("lab.example.com")
	n := 0
	for _, e := range s.EdgesFrom(host) {
		if e.Kind == EdgeResolvesTo {
			n++
		}
	}
	if n != 2 {
		t.Errorf("resolves_to edges from host = %d, want 2", n)
	}
}

// TestGraphV2FieldsClassified extends the quarantine fail-closed check to the
// new graph types, so a string field added to an edge or to provenance cannot
// skip classification.
func TestGraphV2FieldsClassified(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(GraphEdge{}), reflect.TypeOf(Provenance{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Type.Kind() != reflect.String || f.PkgPath != "" {
				continue
			}
			tag, ok := f.Tag.Lookup("planner")
			if !ok {
				t.Errorf(`%s.%s: exported string field has no planner tag`, typ.Name(), f.Name)
				continue
			}
			if tag != "safe" && tag != "quarantined" {
				t.Errorf(`%s.%s: planner tag %q must be "safe" or "quarantined"`, typ.Name(), f.Name, tag)
			}
		}
	}
	// Provenance is a struct field on GraphNode, so the existing string-field walk
	// cannot see inside it; this test is what keeps that gap closed.
	if _, ok := reflect.TypeOf(GraphNode{}).FieldByName("Prov"); !ok {
		t.Fatal("GraphNode.Prov missing")
	}
}
