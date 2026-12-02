package main

import (
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/engagement"
)

// TestEngagementFixtureIsLoopbackOnly guards the committed test fixture itself.
// The fixture exists so a cold clone is green, but a scope entry is an
// authorization: if someone widens testdata/localhost.engagement.yaml to a real
// host, every test that loads it would be attesting to a target we do not own.
// The check derives the set of hosts from the fixture's own in_scope list, so it
// covers entries added later instead of a frozen count.
func TestEngagementFixtureIsLoopbackOnly(t *testing.T) {
	eng, err := engagement.Load(testEngagementPath)
	if err != nil {
		t.Fatalf("load fixture %s: %v", testEngagementPath, err)
	}
	if len(eng.Scope.InScope) == 0 {
		t.Fatalf("fixture has no in_scope entries")
	}
	for _, tgt := range eng.Scope.InScope {
		host, err := fixtureHost(tgt)
		if err != nil {
			t.Errorf("in_scope %s=%q: %v", tgt.Type, tgt.Value, err)
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			t.Errorf("in_scope %s=%q resolves to host %q, which is not a loopback address; "+
				"the test fixture must never authorize a target we do not own",
				tgt.Type, tgt.Value, host)
		}
	}
	// The fixture must also stay the weakest engagement that still loads: no
	// exploit-class category, so a test that accidentally drives a real action
	// cannot reach one through the fixture.
	for _, cat := range eng.RoE.AllowedCategories {
		switch strings.ToLower(cat) {
		case "recon", "scan":
		default:
			t.Errorf("fixture allows category %q; keep it to recon/scan", cat)
		}
	}
}

// fixtureHost reduces a scope entry to the host string it authorizes.
func fixtureHost(t engagement.Target) (string, error) {
	switch t.Type {
	case engagement.TargetIP:
		return t.Value, nil
	case engagement.TargetURL:
		u, err := url.Parse(t.Value)
		if err != nil {
			return "", err
		}
		return u.Hostname(), nil
	case engagement.TargetCIDR:
		ip, _, err := net.ParseCIDR(t.Value)
		if err != nil {
			return "", err
		}
		return ip.String(), nil
	default:
		// A domain entry cannot be proven loopback without resolving it, and
		// resolution is not the fixture's business. Reject it outright.
		return "", errNonLoopbackTargetType
	}
}

var errNonLoopbackTargetType = errTargetType("target type cannot be proven loopback in a fixture; use ip, cidr or a 127.0.0.1 url")

type errTargetType string

func (e errTargetType) Error() string { return string(e) }
