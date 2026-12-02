package chain

import (
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// Totality: every capability kind the package exports must be on the ladder, and
// the maximum depth must be DERIVED from the ladder, never written down twice. A
// hardcoded total is how a new kind slips in unnoticed.
func TestTierTotalityIsDerived(t *testing.T) {
	if got, want := MaxDepth(), len(Tiers()); got != want {
		t.Fatalf("MaxDepth %d != len(Tiers) %d", got, want)
	}
	for _, tr := range Tiers() {
		if tr == TierNone {
			t.Fatal("Tiers() must not include TierNone: it cannot be crossed")
		}
		if _, err := ParseTier(tr.String()); err != nil {
			t.Fatalf("tier %v does not round-trip: %v", tr, err)
		}
		if _, ok := tierRequires[tr]; !ok {
			t.Fatalf("tier %v has no entry in tierRequires: its prerequisite is undefined", tr)
		}
	}
	for _, k := range Kinds() {
		tr, ok := TierOf(k)
		if !ok {
			t.Fatalf("kind %q is not mapped to a tier", k)
		}
		if tr != TierNone {
			if _, err := ParseTier(tr.String()); err != nil {
				t.Fatalf("kind %q maps to unnameable tier %v", k, tr)
			}
		}
	}
	// Every countable rung must be reachable from an entry rung by walking
	// tierRequires; an orphan rung would make depth unachievable by construction.
	for _, tr := range Tiers() {
		seen := map[Tier]bool{}
		cur := tr
		for {
			need, ok := tierRequires[cur]
			if !ok {
				t.Fatalf("tier %v: prerequisite chain leaves the ladder at %v", tr, cur)
			}
			if need == TierNone {
				break
			}
			if seen[cur] {
				t.Fatalf("tier %v: prerequisite cycle", tr)
			}
			seen[cur] = true
			cur = need
		}
	}
}

func TestLedgerGrantDedupesAndTiers(t *testing.T) {
	l := NewLedger()
	if !l.Grant(Capability{Kind: KindCommandExec, Target: "127.0.0.1", Source: "s1"}) {
		t.Fatal("first grant should be new")
	}
	if l.Grant(Capability{Kind: KindCommandExec, Target: "127.0.0.1", Source: "s2"}) {
		t.Fatal("re-proving the same capability is not a new capability")
	}
	caps := l.Capabilities()
	if len(caps) != 1 || caps[0].Tier != TierFoothold.String() {
		t.Fatalf("want one foothold capability, got %+v", caps)
	}
	if caps[0].GainedAt.IsZero() {
		t.Fatal("Grant must stamp GainedAt")
	}
}

func TestLedgerRequirementMatching(t *testing.T) {
	l := NewLedger()
	l.Grant(Capability{Kind: KindSessionAs, Target: "127.0.0.2", Subject: "admin"})
	cases := []struct {
		name string
		req  Requirement
		want bool
	}{
		{"kind only", Requirement{Kind: KindSessionAs}, true},
		{"exact target", Requirement{Kind: KindSessionAs, Target: "127.0.0.2"}, true},
		{"case-insensitive subject", Requirement{Kind: KindSessionAs, Subject: "ADMIN"}, true},
		{"other target", Requirement{Kind: KindSessionAs, Target: "127.0.0.9"}, false},
		{"other subject", Requirement{Kind: KindSessionAs, Subject: "root"}, false},
		{"other kind", Requirement{Kind: KindCommandExec}, false},
	}
	for _, c := range cases {
		if got := l.Has(c.req); got != c.want {
			t.Errorf("%s: Has(%v) = %v, want %v", c.name, c.req, got, c.want)
		}
	}
	missing := l.Missing([]Requirement{{Kind: KindSessionAs}, {Kind: KindDBRead}})
	if len(missing) != 1 || missing[0].Kind != KindDBRead {
		t.Fatalf("Missing = %+v, want just db_read", missing)
	}
}

// Depth is dependency-aware: a rung held with nothing beneath it is reported but
// must not raise the number. This is the dishonesty the coarse proxy was retired
// for, so it gets its own test.
func TestDepthBlocksAnOrphanRung(t *testing.T) {
	l := NewLedger()
	l.Grant(Capability{Kind: KindEnumerate, Target: "h"})
	l.Grant(Capability{Kind: KindDBRead, Target: "h"}) // loot with no lateral under it
	depth, max, rungs := l.Depth()
	if depth != 1 {
		t.Fatalf("depth = %d, want 1 (recon counts, loot is blocked)", depth)
	}
	if max != MaxDepth() {
		t.Fatalf("max = %d, want %d", max, MaxDepth())
	}
	var loot Rung
	for _, r := range rungs {
		if r.Tier == TierLoot.String() {
			loot = r
		}
	}
	if !loot.Held || loot.Counted {
		t.Fatalf("loot rung = %+v, want held but not counted", loot)
	}
	if loot.Requires != TierLateral.String() {
		t.Fatalf("loot requires %q, want lateral", loot.Requires)
	}
}

func TestDepthFullLadder(t *testing.T) {
	l := NewLedger()
	for _, k := range []Kind{KindEnumerate, KindCommandExec, KindPrivilegedExec,
		KindNetworkPivot, KindDBRead} {
		l.Grant(Capability{Kind: k, Target: "h"})
	}
	depth, max, _ := l.Depth()
	if depth != max || depth != MaxDepth() {
		t.Fatalf("depth = %d/%d, want the full ladder %d", depth, max, MaxDepth())
	}
}

// A credential in hand is not a session. If this ever starts raising depth, the
// ledger has begun crediting possession as capability.
func TestCredentialHeldRaisesNothing(t *testing.T) {
	l := NewLedger()
	l.Grant(Capability{Kind: KindCredentialHeld, Target: "h", Subject: "admin"})
	if depth, _, _ := l.Depth(); depth != 0 {
		t.Fatalf("depth = %d, want 0: holding a credential crosses no rung", depth)
	}
}

// LedgerFromState derives ONLY from typed facts. A finding that claims command
// execution in its title must not become a command-exec capability.
func TestLedgerFromStateUsesTypedFactsOnly(t *testing.T) {
	st := state.New()
	st.AddAsset(&state.Asset{ID: "u1", Type: "url", Value: "http://127.0.0.1:8080/admin",
		FirstSeen: time.Now().UTC()})
	st.AddAsset(&state.Asset{ID: "u2", Type: "url", Value: "http://127.0.0.1:8080/item"})
	st.AddFinding(state.Finding{ID: "F1", Title: "Remote command execution via shell metacharacters",
		Target: "http://127.0.0.1:8080/ping", Validated: true,
		Description: "command exec proven", Evidence: "uid=0(root)"})
	st.AddCredential(state.Credential{ID: "C1", Kind: state.CredPassword,
		Username: "admin", Secret: "Password123!", Target: "127.0.0.1:8080", Source: "html comment"})

	l := LedgerFromState(st)
	if l.Has(Requirement{Kind: KindCommandExec}) {
		t.Fatal("a finding TITLE must never grant a capability")
	}
	if !l.Has(Requirement{Kind: KindEnumerate, Target: "127.0.0.1"}) {
		t.Fatalf("assets on a host should grant enumerate; got %+v", l.Capabilities())
	}
	if !l.Has(Requirement{Kind: KindCredentialHeld, Subject: "admin"}) {
		t.Fatal("a recovered credential should be recorded as held")
	}
	if depth, _, _ := l.Depth(); depth != 1 {
		t.Fatalf("depth = %d, want 1 (recon only) from this state", depth)
	}
	// One capability per host, not one per asset.
	n := 0
	for _, c := range l.Capabilities() {
		if c.Kind == KindEnumerate {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("enumerate granted %d times for one host, want 1", n)
	}
}

func TestLedgerFromStateNilSafe(t *testing.T) {
	if l := LedgerFromState(nil); len(l.Capabilities()) != 0 {
		t.Fatal("nil state should give an empty ledger")
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:8080/admin?x=1": "127.0.0.1",
		"https://EXAMPLE.test/":           "example.test",
		"127.0.0.3:8083":                  "127.0.0.3",
		"  ":                              "",
	}
	for in, want := range cases {
		if got := hostOf(&state.Asset{Value: in}); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}
