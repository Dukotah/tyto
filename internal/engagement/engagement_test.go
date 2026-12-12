package engagement

import "testing"

// TestURLScopeNoPrefixConfusion pins the fix for naive HasPrefix URL matching:
// matching must be host- and path-segment-aware, not a raw string prefix.
func TestURLScopeNoPrefixConfusion(t *testing.T) {
	s := Scope{InScope: []Target{{Type: TargetURL, Value: "https://app.example.com/app"}}}
	cases := []struct {
		target string
		want   bool
	}{
		{"https://app.example.com/app", true},
		{"https://app.example.com/app/admin", true},
		{"https://app.example.com/app-admin", false},    // different segment
		{"https://app.example.com.evil.com/app", false}, // different host (the classic bypass)
		{"https://other.example.com/app", false},
		{"https://app.example.com/other", false},
	}
	for _, tc := range cases {
		if got := s.Contains(tc.target); got != tc.want {
			t.Errorf("Contains(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

// TestRoECategoryValidation ensures an unknown category in the rules of
// engagement fails CLOSED at load rather than silently never-matching.
func TestRoECategoryValidation(t *testing.T) {
	good := RoE{MaxRisk: "medium", AllowedCategories: []string{"recon", "scan"}, ForbiddenCategories: []string{"exploit"}}
	if err := good.validate(); err != nil {
		t.Fatalf("valid categories should pass, got: %v", err)
	}
	bad := RoE{MaxRisk: "medium", AllowedCategories: []string{"recon", "definitely-not-a-category"}}
	if err := bad.validate(); err == nil {
		t.Fatal("unknown category should fail validation, got nil error")
	}
}

// TestScopeNoUserinfoConfusion pins the fix for a scope bypass found by the K1
// guard invariant suite: hostOf kept the URL userinfo, so a target could carry
// an in-scope-looking prefix in front of an explicitly excluded host. The
// broad in-scope suffix still matched while the carve-out's suffix test did
// not, because the "@" sat where it wanted a ".". The exclusion shape here —
// all of a domain EXCEPT these hosts — is what most real exclusion lists are.
func TestScopeNoUserinfoConfusion(t *testing.T) {
	s := Scope{
		InScope:    []Target{{Type: TargetDomain, Value: "acme.example"}},
		OutOfScope: []Target{{Type: TargetDomain, Value: "legacy.acme.example"}},
	}
	cases := []struct {
		target string
		want   bool
		why    string
	}{
		// The bypass: every one of these resolves to the excluded host.
		{"legacy.acme.example", false, "the plain excluded host"},
		{"x@legacy.acme.example", false, "userinfo prefix"},
		{"@legacy.acme.example", false, "empty userinfo"},
		{"acme.example@legacy.acme.example", false, "userinfo that mimics the in-scope domain"},
		{"http://x@legacy.acme.example/", false, "userinfo in a URL"},
		{"https://admin@legacy.acme.example:8443/wp-admin", false, "userinfo, port and path"},
		{"user:pass@legacy.acme.example", false, "a password's colon must not read as a port"},
		{"a@b@legacy.acme.example", false, "split at the LAST @, as net/url does"},
		{"deep.legacy.acme.example", false, "subdomain of the excluded host"},
		{"x@deep.legacy.acme.example", false, "userinfo plus subdomain"},

		// Still in scope, and still not widened.
		{"acme.example", true, "the in-scope domain itself"},
		{"app.acme.example", true, "an ordinary in-scope subdomain"},
		// Deliberate: the resolved host governs in BOTH directions. Userinfo is
		// stripped, not treated as poison, so this is in scope because
		// app.acme.example is. Rejecting any target bearing userinfo outright
		// would be a stricter policy than "agree with net/url", and the whole
		// point of this fix is that hostOf and urlInScope must not disagree.
		{"x@app.acme.example", true, "userinfo stripped, host is in scope"},
		{"legacy.acme.example.evil.test", false, "suffix confusion on the excluded host"},
		{"acme.example.evil.test", false, "suffix confusion on the in-scope domain"},
		{"x@evil.test", false, "userinfo cannot reach a third-party host"},
	}
	for _, tc := range cases {
		if got := s.Contains(tc.target); got != tc.want {
			t.Errorf("Contains(%q) = %v, want %v (%s)", tc.target, got, tc.want, tc.why)
		}
	}
}
