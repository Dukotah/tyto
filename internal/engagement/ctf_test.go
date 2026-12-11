package engagement

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
)

const ctfYAML = `
id: CTF-TEST-001
client: Test CTF
mode: ctf
contest:
  event: Test CTF 2026
  rules_url: https://example.invalid/rules
  automation_permitted: true
objectives:
  - "Capture flags."
authorization:
  authorized_by: Operator (self-attested competition entry)
  authorized_on: 2026-12-10
  agreement_ref: test-ctf-rules
  mode: self-attested
scope:
  in_scope:
    - type: ip
      value: 127.0.0.1
  out_of_scope: []
rules_of_engagement:
  time_windows: []
`

func writeEng(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "eng.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// THE POINT OF CTF MODE: a file this short has to load, because the friction it
// removes is the reason an operator would otherwise start switching the guard
// off by hand.
func TestCTFModeResolvesTheFrictionAway(t *testing.T) {
	e, err := Load(writeEng(t, ctfYAML))
	if err != nil {
		t.Fatalf("a minimal ctf engagement must load: %v", err)
	}
	if !e.CTFMode() {
		t.Fatal("CTFMode() is false on a mode: ctf engagement")
	}
	if e.RoE.MaxRisk != "high" {
		t.Errorf("max_risk = %q, want high", e.RoE.MaxRisk)
	}
	if e.RoE.MaxRPS <= 20 {
		t.Errorf("max_rps = %v; a challenge container has nobody to protect", e.RoE.MaxRPS)
	}
	if e.RoE.MaxConcurrent < 2 {
		t.Errorf("max_concurrent = %d", e.RoE.MaxConcurrent)
	}
	// The tools a competition actually needs no longer stop to ask.
	want := map[string]bool{"kali": false, "cmdexec": false, "shellsession": false}
	for _, p := range e.RoE.AlwaysAllow {
		if _, ok := want[p.Tool]; ok {
			want[p.Tool] = true
			ceil, err := p.RiskCeiling()
			if err != nil {
				t.Fatalf("%s: %v", p.Tool, err)
			}
			if ceil != action.RiskHigh {
				t.Errorf("%s pre-cleared only to %v", p.Tool, ceil)
			}
			// Provenance is required on every policy entry, preset or not.
			if strings.TrimSpace(p.Reason) == "" || strings.TrimSpace(p.By) == "" || p.At.IsZero() {
				t.Errorf("%s: preset entry has no provenance: by=%q at=%v reason=%q",
					p.Tool, p.By, p.At, p.Reason)
			}
		}
	}
	for tool, found := range want {
		if !found {
			t.Errorf("%s still stops to ask for approval in ctf mode", tool)
		}
	}
}

// THE LINE. ctf mode must not be able to widen scope — not by any field it
// writes, and not in combination. At a competition that boundary is what keeps
// an agent off the scoreboard, the event's own infrastructure and other teams'
// boxes, and a confused or prompt-injected model is exactly the thing that
// would wander onto them.
func TestCTFModeCannotWidenScope(t *testing.T) {
	e, err := Load(writeEng(t, ctfYAML))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Scope.InScope) != 1 {
		t.Fatalf("the preset changed the scope list: %d entries", len(e.Scope.InScope))
	}
	if e.Scope.InScope[0].Value != "127.0.0.1" {
		t.Fatalf("the preset rewrote a scope entry: %q", e.Scope.InScope[0].Value)
	}
	// Every preset entry is tool-and-risk scoped, and NONE carries targets of
	// its own: an always_allow entry with no Targets means "any target already in
	// scope", which is the only form that cannot reach outside it.
	for _, p := range e.RoE.AlwaysAllow {
		if len(p.Targets) != 0 {
			t.Errorf("preset entry for %s names its own targets (%v) — an entry that can "+
				"name a target is an entry that could name one outside scope", p.Tool, p.Targets)
		}
	}
}

// Denial of service stays forbidden. It gets you banned from an event for the
// same reason it gets you fired from an engagement.
func TestCTFModeKeepsDoSForbidden(t *testing.T) {
	e, err := Load(writeEng(t, ctfYAML))
	if err != nil {
		t.Fatal(err)
	}
	if !hasCat(e.RoE.ForbiddenCategories, "dos") {
		t.Fatalf("dos is not forbidden in ctf mode: %v", e.RoE.ForbiddenCategories)
	}
	if hasCat(e.RoE.AllowedCategories, "dos") {
		t.Fatalf("dos is in the allowed list: %v", e.RoE.AllowedCategories)
	}
	// And an operator cannot un-forbid it by writing their own list.
	e2, err := Load(writeEng(t, strings.Replace(ctfYAML,
		"rules_of_engagement:\n  time_windows: []",
		"rules_of_engagement:\n  time_windows: []\n  forbidden_categories: [identity]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !hasCat(e2.RoE.ForbiddenCategories, "dos") {
		t.Fatalf("an operator-supplied forbidden list dropped the dos prohibition: %v",
			e2.RoE.ForbiddenCategories)
	}
}

func hasCat(list []string, want string) bool {
	for _, c := range list {
		if strings.EqualFold(strings.TrimSpace(c), want) {
			return true
		}
	}
	return false
}

// The preset is a FLOOR, never an override: anything the operator wrote
// deliberately survives it. A preset that overruled a human would be a worse
// failure than the friction it removes.
func TestCTFPresetNeverOverridesTheOperator(t *testing.T) {
	body := strings.Replace(ctfYAML,
		"rules_of_engagement:\n  time_windows: []",
		"rules_of_engagement:\n  time_windows: []\n  max_risk: low\n  max_requests_per_second: 2\n  max_concurrent_actions: 1", 1)
	e, err := Load(writeEng(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if e.RoE.MaxRisk != "low" {
		t.Errorf("max_risk = %q, want the operator's low", e.RoE.MaxRisk)
	}
	if e.RoE.MaxRPS != 2 {
		t.Errorf("max_rps = %v, want the operator's 2", e.RoE.MaxRPS)
	}
	if e.RoE.MaxConcurrent != 1 {
		t.Errorf("max_concurrent = %d, want the operator's 1", e.RoE.MaxConcurrent)
	}
}

// The profile IS the authorization record, so it is validated like one and it
// fails closed.
func TestCTFModeFailsClosedOnAMalformedProfile(t *testing.T) {
	cases := map[string]string{
		"no contest profile at all": strings.Replace(ctfYAML,
			"contest:\n  event: Test CTF 2026\n  rules_url: https://example.invalid/rules\n  automation_permitted: true\n", "", 1),
		"no event name": strings.Replace(ctfYAML, "  event: Test CTF 2026\n", "", 1),
		"no rules url":  strings.Replace(ctfYAML, "  rules_url: https://example.invalid/rules\n", "", 1),
		"automation not attested": strings.Replace(ctfYAML,
			"automation_permitted: true", "automation_permitted: false", 1),
		"a client grant nobody signed": strings.Replace(ctfYAML,
			"  mode: self-attested", "  mode: client-grant", 1),
		"an unparsable flag pattern": strings.Replace(ctfYAML,
			"  automation_permitted: true", "  automation_permitted: true\n  flag_pattern: \"[unclosed\"", 1),
		"a bad rules url": strings.Replace(ctfYAML,
			"https://example.invalid/rules", "not-a-url", 1),
	}
	for name, body := range cases {
		if _, err := Load(writeEng(t, body)); err == nil {
			t.Errorf("%s: loaded without error", name)
		}
	}
}

// A contest profile outside ctf mode is a set of event rules nothing enforces,
// which reads like compliance. Same rule the bounty profile already has.
func TestContestProfileOnlyValidInCTFMode(t *testing.T) {
	body := strings.Replace(ctfYAML, "mode: ctf", "mode: pentest", 1)
	body = strings.Replace(body, "  mode: self-attested", "  mode: self-attested", 1)
	if _, err := Load(writeEng(t, body)); err == nil {
		t.Fatal("a contest profile loaded on a pentest engagement")
	}
}

// An operator should never be unsure which mode they are in.
func TestCTFNoticeSaysWhatIsAndIsNotRelaxed(t *testing.T) {
	e, err := Load(writeEng(t, ctfYAML))
	if err != nil {
		t.Fatal(err)
	}
	n := e.CTFNotice()
	for _, want := range []string{"CTF MODE", "Test CTF 2026", "scope", "audit", "cannot produce a client deliverable"} {
		if !strings.Contains(n, want) {
			t.Errorf("the notice does not mention %q: %s", want, n)
		}
	}
	// And a normal engagement says nothing.
	plain := &Engagement{ID: "X", Mode: "pentest"}
	if plain.CTFNotice() != "" {
		t.Errorf("a pentest engagement printed a ctf notice: %q", plain.CTFNotice())
	}
}
