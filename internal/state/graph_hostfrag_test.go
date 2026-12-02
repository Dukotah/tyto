package state

import "testing"

// A `service` asset whose value is a full URL used to be taken whole as the
// host. registrableDomain's naive last-two-labels split then invented a parent
// out of its fragments: "http://127.0.0.1:8080" produced the root_domain
// "0.1:8080", which showed up in the coverage ledger as an asset that was never
// tested — because it does not exist.
func TestServiceAssetGivenAURLDoesNotInventARootDomain(t *testing.T) {
	for _, value := range []string{
		"http://127.0.0.1:8080",
		"http://127.0.0.1:8080/",
		"https://api.example.com/health",
	} {
		s := New()
		// Observe's second return is "newly created", not "accepted": a nil node
		// is the only rejection.
		if n, _ := s.Observe(Observation{Kind: KindService, Value: value}); n == nil {
			t.Fatalf("%s: service observation rejected", value)
		}
		for _, n := range s.Graph() {
			if n.Kind != KindRootDomain && n.Kind != KindSubdomain {
				continue
			}
			if !plausibleHostname(n.Value) {
				t.Fatalf("%s: invented %s node %q out of URL fragments",
					value, n.Kind, n.Value)
			}
		}
	}
}

// The same value must normalize to host:port whichever shape the adapter used,
// so a URL-shaped service and a host:port service are ONE node and not two.
func TestServiceNormalizesURLAndHostPortToTheSameNode(t *testing.T) {
	s := New()
	for _, v := range []string{"http://127.0.0.1:8080/", "127.0.0.1:8080"} {
		if n, _ := s.Observe(Observation{Kind: KindService, Value: v}); n == nil {
			t.Fatalf("%s rejected", v)
		}
	}
	var svcs []string
	for _, n := range s.Graph() {
		if n.Kind == KindService {
			svcs = append(svcs, n.Value)
		}
	}
	if len(svcs) != 1 || svcs[0] != "127.0.0.1:8080" {
		t.Fatalf("want exactly one service node 127.0.0.1:8080, got %v", svcs)
	}
}

// An https URL with no explicit port still has one implied, and the service node
// has to carry it or the methodology cannot gate on the port.
func TestServiceURLWithImpliedPort(t *testing.T) {
	s := New()
	if n, _ := s.Observe(Observation{Kind: KindService, Value: "https://api.example.com/x"}); n == nil {
		t.Fatal("rejected")
	}
	if n := nodeByKind(s, KindService, "api.example.com:443"); n == nil {
		t.Fatalf("want service api.example.com:443, graph has %v", graphValues(s))
	}
}

func TestPlausibleHostnameRejectsFragments(t *testing.T) {
	bad := []string{
		"", "http://example.com", "example.com:8080", "user@example.com",
		"example.com/path", "exa mple.com", ".example.com",
		"example.com?q=1", "example.com#frag", `example\com`,
	}
	for _, h := range bad {
		if plausibleHostname(h) {
			t.Errorf("plausibleHostname(%q) = true, want false", h)
		}
	}
	// A fully-qualified "example.com." normalizes its trailing dot away before
	// the check, so it is accepted; a bare label is a real hostname too.
	for _, h := range []string{"example.com", "api.example.com", "localhost", "dc01", "example.com."} {
		if !plausibleHostname(h) {
			t.Errorf("plausibleHostname(%q) = false, want true", h)
		}
	}
}

func TestServiceHostPortShapes(t *testing.T) {
	tests := []struct{ in, host, port string }{
		{"127.0.0.1:8080", "127.0.0.1", "8080"},
		{"http://127.0.0.1:8080/", "127.0.0.1", "8080"},
		{"https://api.example.com/x", "api.example.com", "443"},
		{"http://api.example.com", "api.example.com", "80"},
		{"[::1]:8080", "::1", "8080"},
		{"example.com", "example.com", ""},
	}
	for _, tc := range tests {
		h, p := serviceHostPort(tc.in)
		if h != tc.host || p != tc.port {
			t.Errorf("serviceHostPort(%q) = (%q,%q), want (%q,%q)",
				tc.in, h, p, tc.host, tc.port)
		}
	}
}

func graphValues(s *State) []string {
	var out []string
	for _, n := range s.Graph() {
		out = append(out, string(n.Kind)+" "+n.Value)
	}
	return out
}
