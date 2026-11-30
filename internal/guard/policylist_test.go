package guard

import (
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
)

var policyAt = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

func allowEntry(tool string) engagement.PolicyEntry {
	return engagement.PolicyEntry{
		Tool: tool, By: "duke@copperbaytech.com", At: policyAt,
		Reason: "routine lab discovery, pre-authorised",
	}
}

func denyEntry(tool string) engagement.PolicyEntry {
	return engagement.PolicyEntry{
		Tool: tool, By: "duke@copperbaytech.com", At: policyAt,
		Reason: "never run this in this engagement",
	}
}

// TestHardDenyIsAbsolute is the D5 done-when: a hard-denied action cannot run
// even with approve:true. The guarantee is structural — the guard itself returns
// VerdictDeny, which is checked BEFORE any driver consults its approval gate, so
// there is no code path on which an approve flag is even read.
func TestHardDenyIsAbsolute(t *testing.T) {
	e := testEngagement()
	e.RoE.HardDeny = []engagement.PolicyEntry{denyEntry("portscan")}
	g := guardAt(e, "12:00")

	a := action.Action{Tool: "portscan", Target: "203.0.113.10"}
	dec := g.Evaluate(a)
	if dec.Verdict != VerdictDeny {
		t.Fatalf("hard-denied action: verdict = %v, want deny", dec.Verdict)
	}
	if dec.Code != DenyHardDenied {
		t.Fatalf("hard-denied action: code = %v, want hard_denied", dec.Code)
	}
	if !strings.Contains(dec.Reason, "no approval can clear it") {
		t.Errorf("reason should say approval cannot clear it, got %q", dec.Reason)
	}
	if !strings.Contains(dec.Reason, "duke@copperbaytech.com") {
		t.Errorf("reason should carry provenance, got %q", dec.Reason)
	}

	// The same action is simulated through the exact order every driver uses:
	//   deny? -> refuse   |  require-approval? -> consult approve flag
	// With approve=true forced on, the action must still be refused.
	if ran := simulateDriver(g, a, true); ran {
		t.Fatal("hard-denied action RAN with approve=true — the floor leaked")
	}

	// Control: the simulated driver is not vacuous — a merely-gated action DOES
	// run with approve=true. Only the hard-deny floor is unclearable.
	gated := guardAt(testEngagement(), "12:00")
	if !simulateDriver(gated, action.Action{Tool: "portscan", Target: "203.0.113.10"}, true) {
		t.Fatal("control failed: simulateDriver refuses everything, so the test above proves nothing")
	}

	// And an always-allow entry for the same shape cannot rescue it either: deny
	// beats allow, in both directions.
	e.RoE.AlwaysAllow = []engagement.PolicyEntry{allowEntry("portscan")}
	g2 := guardAt(e, "12:00")
	if _, ok := g2.AlwaysAllowed(a); ok {
		t.Fatal("always-allow matched a hard-denied action")
	}
	if simulateDriver(g2, a, true) {
		t.Fatal("hard-denied action RAN once also always-allowed")
	}
}

// simulateDriver mirrors the admit order shared by internal/engine.admit and the
// MCP execAction path: the guard's deny is terminal, the always-allow list can
// only satisfy an approval requirement, and only then is the approve flag read.
// It returns whether the action would execute.
func simulateDriver(g *Guard, a action.Action, approve bool) bool {
	dec := g.Evaluate(a)
	if dec.Verdict == VerdictDeny {
		return false
	}
	needApproval := dec.Verdict == VerdictRequireApproval
	if needApproval {
		if _, ok := g.AlwaysAllowed(a); ok {
			needApproval = false
		}
	}
	if needApproval && !approve {
		return false
	}
	return true
}

func TestHardDenyMatching(t *testing.T) {
	e := testEngagement()
	e.RoE.HardDeny = []engagement.PolicyEntry{{
		Tool: "portscan", By: "duke", At: policyAt, Reason: "no full-range sweeps",
		Targets:       []engagement.Target{{Type: engagement.TargetIP, Value: "203.0.113.10"}},
		ParamContains: map[string]string{"ports": "-"},
	}}
	g := guardAt(e, "12:00")

	cases := []struct {
		name     string
		act      action.Action
		wantDeny bool
	}{
		{"matching target + param substring", action.Action{Tool: "portscan", Target: "203.0.113.10", Params: map[string]string{"ports": "1-65535"}}, true},
		{"right target, param misses", action.Action{Tool: "portscan", Target: "203.0.113.10", Params: map[string]string{"ports": "443"}}, false},
		{"right param, other target", action.Action{Tool: "portscan", Target: "203.0.113.11", Params: map[string]string{"ports": "1-65535"}}, false},
		{"other tool entirely", action.Action{Tool: "recon-passive", Target: "203.0.113.10", Params: map[string]string{"ports": "1-65535"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dec := g.Evaluate(c.act)
			gotDeny := dec.Code == DenyHardDenied
			if gotDeny != c.wantDeny {
				t.Fatalf("hard-deny = %v (verdict %v, %s), want %v", gotDeny, dec.Verdict, dec.Reason, c.wantDeny)
			}
		})
	}
}

// TestAlwaysAllowNeverWidensEnforcement is the other half of D5: the allowlist
// removes friction, never a check. Each case is an action a human pre-authorised
// in the engagement file but that the guard denies for an independent reason.
func TestAlwaysAllowNeverWidensEnforcement(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*engagement.Engagement)
		act   action.Action
		at    string
	}{
		{
			name:  "out of scope",
			setup: func(e *engagement.Engagement) { e.RoE.AlwaysAllow = []engagement.PolicyEntry{allowEntry("portscan")} },
			act:   action.Action{Tool: "portscan", Target: "198.51.100.5"},
			at:    "12:00",
		},
		{
			name:  "explicitly out-of-scope inside an in-scope CIDR",
			setup: func(e *engagement.Engagement) { e.RoE.AlwaysAllow = []engagement.PolicyEntry{allowEntry("portscan")} },
			act:   action.Action{Tool: "portscan", Target: "203.0.113.201"},
			at:    "12:00",
		},
		{
			name: "above the engagement risk ceiling",
			setup: func(e *engagement.Engagement) {
				e.RoE.AllowedCategories = nil
				e.RoE.ForbiddenCategories = nil
				e.RoE.AlwaysAllow = []engagement.PolicyEntry{{
					Tool: "exploiter", MaxRisk: "high", By: "duke", At: policyAt, Reason: "signed off",
				}}
			},
			act: action.Action{Tool: "exploiter", Target: "203.0.113.10"},
			at:  "12:00",
		},
		{
			name: "forbidden category",
			setup: func(e *engagement.Engagement) {
				e.RoE.AlwaysAllow = []engagement.PolicyEntry{allowEntry("exploit-lite")}
			},
			act: action.Action{Tool: "exploit-lite", Target: "203.0.113.10"},
			at:  "12:00",
		},
		{
			name: "outside the operating window",
			setup: func(e *engagement.Engagement) {
				e.RoE.TimeWindows = []engagement.TimeWindow{{Start: "22:00", End: "23:00"}}
				e.RoE.AlwaysAllow = []engagement.PolicyEntry{allowEntry("portscan")}
			},
			act: action.Action{Tool: "portscan", Target: "203.0.113.10"},
			at:  "12:00",
		},
		{
			name:  "unregistered tool still fails closed",
			setup: func(e *engagement.Engagement) { e.RoE.AlwaysAllow = []engagement.PolicyEntry{allowEntry("ghost")} },
			act:   action.Action{Tool: "ghost", Target: "203.0.113.10"},
			at:    "12:00",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := testEngagement()
			c.setup(e)
			g := guardAt(e, c.at)
			if dec := g.Evaluate(c.act); dec.Verdict != VerdictDeny {
				t.Fatalf("precondition: guard did not deny (%v %s)", dec.Verdict, dec.Reason)
			}
			if entry, ok := g.AlwaysAllowed(c.act); ok {
				t.Fatalf("always-allow matched a guard-denied action (%s)", entry.Provenance())
			}
			if simulateDriver(g, c.act, true) {
				t.Fatal("guard-denied action RAN")
			}
		})
	}
}

// TestAlwaysAllowRemovesFriction: the intended win. A routine in-scope action a
// human pre-authorised is covered, so its driver skips the prompt — and the
// entry hands back the provenance the audit record needs.
func TestAlwaysAllowRemovesFriction(t *testing.T) {
	e := testEngagement()
	e.RoE.AlwaysAllow = []engagement.PolicyEntry{{
		Tool:    "portscan",
		Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}},
		By:      "duke@copperbaytech.com", At: policyAt,
		Reason: "lab sweep, noisy but harmless",
	}}
	g := guardAt(e, "12:00")

	a := action.Action{Tool: "portscan", Target: "203.0.113.10"}
	entry, ok := g.AlwaysAllowed(a)
	if !ok {
		t.Fatal("routine pre-authorised action was not covered by always-allow")
	}
	if entry.By != "duke@copperbaytech.com" || entry.At != policyAt || entry.Reason == "" {
		t.Errorf("entry lost its provenance: %+v", entry)
	}
	want := "by duke@copperbaytech.com on 2026-11-30T09:00:00Z: lab sweep, noisy but harmless"
	if got := entry.Provenance(); got != want {
		t.Errorf("Provenance() = %q, want %q", got, want)
	}
	// A target outside the entry's own narrowing is not covered, even though the
	// guard allows it.
	other := action.Action{Tool: "portscan", Target: "acme.example"}
	if g.Evaluate(other).Verdict == VerdictDeny {
		t.Fatal("precondition: acme.example should be allowed by the guard")
	}
	if _, ok := g.AlwaysAllowed(other); ok {
		t.Error("always-allow covered a target outside the entry's targets list")
	}
}

// TestAlwaysAllowRiskCeiling: an entry only covers up to its own declared
// ceiling, which defaults to medium — so pre-authorising something intrusive has
// to be written down explicitly.
func TestAlwaysAllowRiskCeiling(t *testing.T) {
	mk := func(entryRisk string) *Guard {
		e := testEngagement()
		e.RoE.MaxRisk = "high"
		e.RoE.AllowedCategories = nil
		e.RoE.ForbiddenCategories = nil
		e.RoE.AlwaysAllow = []engagement.PolicyEntry{{
			Tool: "exploiter", MaxRisk: entryRisk,
			By: "duke", At: policyAt, Reason: "pre-authorised exploit of the lab box",
		}}
		eng := e
		g := New(eng, testTools(), []engagement.VerifiedGrant{{
			Targets: eng.Scope.InScope, MaxTier: action.RiskHigh,
		}})
		g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
		return g
	}

	a := action.Action{Tool: "exploiter", Target: "203.0.113.10"} // authoritative risk: high

	// Default ceiling (medium) does NOT cover a high-risk action.
	if _, ok := mk("").AlwaysAllowed(a); ok {
		t.Error("an entry with no declared max_risk covered a high-risk action")
	}
	// Explicitly declared high does.
	g := mk("high")
	if dec := g.Evaluate(a); dec.Verdict == VerdictDeny {
		t.Fatalf("precondition: guard denied the authorised exploit (%s)", dec.Reason)
	}
	if _, ok := g.AlwaysAllowed(a); !ok {
		t.Error("an entry declaring max_risk: high did not cover a high-risk action")
	}
}

// TestAlwaysAllowHonoursRiskClassifier: the classifier raises effective risk, and
// the allowlist must be measured against the RAISED value, not the tool ceiling.
func TestAlwaysAllowHonoursRiskClassifier(t *testing.T) {
	e := testEngagement()
	e.RoE.MaxRisk = "high"
	e.RoE.AllowedCategories = nil
	e.RoE.AlwaysAllow = []engagement.PolicyEntry{{
		Tool: "portscan", MaxRisk: "medium", By: "duke", At: policyAt, Reason: "routine",
	}}
	g := New(e, testTools(), []engagement.VerifiedGrant{{Targets: e.Scope.InScope, MaxTier: action.RiskHigh}})
	g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	g = g.WithClassifier(func(tool string, params map[string]string) action.RiskLevel {
		if params["aggressive"] == "1" {
			return action.RiskHigh
		}
		return action.RiskPassive
	})

	plain := action.Action{Tool: "portscan", Target: "203.0.113.10"}
	if _, ok := g.AlwaysAllowed(plain); !ok {
		t.Error("routine scan not covered by its always-allow entry")
	}
	raised := action.Action{Tool: "portscan", Target: "203.0.113.10", Params: map[string]string{"aggressive": "1"}}
	if _, ok := g.AlwaysAllowed(raised); ok {
		t.Error("classifier-raised high-risk action was covered by a medium-ceiling entry")
	}
}

func TestPolicyEntryValidation(t *testing.T) {
	good := func() engagement.PolicyEntry { return allowEntry("portscan") }

	cases := []struct {
		name    string
		mutate  func(*engagement.PolicyEntry)
		hardDen bool
		wantErr string
	}{
		{"valid always-allow", func(*engagement.PolicyEntry) {}, false, ""},
		{"valid hard-deny", func(*engagement.PolicyEntry) {}, true, ""},
		{"no tool", func(p *engagement.PolicyEntry) { p.Tool = "" }, false, "tool is required"},
		{"no approver", func(p *engagement.PolicyEntry) { p.By = "" }, false, "by is required"},
		{"no timestamp", func(p *engagement.PolicyEntry) { p.At = time.Time{} }, false, "at is required"},
		{"no reason", func(p *engagement.PolicyEntry) { p.Reason = "" }, false, "reason is required"},
		{"bad max_risk", func(p *engagement.PolicyEntry) { p.MaxRisk = "nuclear" }, false, "unknown risk level"},
		{"max_risk on a hard-deny", func(p *engagement.PolicyEntry) { p.MaxRisk = "high" }, true, "not valid on a hard_deny"},
		{"bad target", func(p *engagement.PolicyEntry) {
			p.Targets = []engagement.Target{{Type: engagement.TargetIP, Value: "not-an-ip"}}
		}, false, "invalid ip"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := good()
			c.mutate(&p)
			e := testEngagement()
			if c.hardDen {
				e.RoE.HardDeny = []engagement.PolicyEntry{p}
			} else {
				e.RoE.AlwaysAllow = []engagement.PolicyEntry{p}
			}
			err := e.Validate()
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, c.wantErr)
			}
		})
	}
}
