package guard

// K1 — the fuzz half of the guard invariant suite.
//
// The properties in invariants_test.go enumerate a space someone chose. These
// targets let the fuzzer choose it instead: arbitrary target strings, arbitrary
// risk-ceiling and window spellings, arbitrary param maps, arbitrary policy-list
// entries. Each target asserts an INVARIANT rather than an expected output, so
// there is nothing to keep in sync with the guard's internals:
//
//	FuzzEvaluateNeverEscapesThePolicy — the guard's verdict always equals the
//	    independent reference policy, for any engagement/action the fuzzer builds
//	FuzzScopeNeverWidens — no decoration of an out-of-scope host (scheme, port,
//	    path, query, fragment, credentials, case) ever gets it into scope
//	FuzzTimeWindowNeverWidens — the guard agrees with an independent
//	    minutes-of-day window test for any window spelling at any instant
//	FuzzAlwaysAllowNeverWidens — an always_allow entry of any shape never
//	    covers an action the guard denies, and never clears a hard-deny
//
// Seeds are committed; generated corpora are not. Run them with, e.g.:
//
//	go test ./internal/guard -run=XXX -fuzz=FuzzEvaluateNeverEscapesThePolicy -fuzztime=60s

import (
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
)

// fuzzToolNames is a stable, index-addressable ordering of the registered tool
// snapshot, so a fuzzed integer selects a tool deterministically (map iteration
// order would make a crash non-reproducible from its corpus entry).
func fuzzToolNames() []string {
	var names []string
	for _, c := range action.AllCategories() {
		for _, r := range action.AllRiskLevels() {
			names = append(names, invToolName(c, r))
		}
	}
	return names
}

// pick indexes a slice with an arbitrary (possibly negative) fuzzed integer.
func pick[T any](xs []T, i int) T {
	n := len(xs)
	j := i % n
	if j < 0 {
		j += n
	}
	return xs[j]
}

// FuzzEvaluateNeverEscapesThePolicy is the general one: the fuzzer builds an
// engagement and an action, and the guard's verdict must equal the independent
// reference policy. A disagreement in either direction is a finding — the guard
// allowing something the policy forbids is a safety hole, and the guard denying
// something the policy permits is a correctness bug an operator would feel as
// "the tool refuses to work".
//
// The fuzzer is also free to feed garbage into every string field, which is how
// this target doubles as a crash hunt: a panic inside the guard would be a
// denial-of-service on the chokepoint every action passes through.
func FuzzEvaluateNeverEscapesThePolicy(f *testing.F) {
	tools := invTools()
	names := fuzzToolNames()
	catLists := [][]string{
		nil,
		{"recon", "scan"},
		{"recon", "scan", "exploit", "post-exploit", "identity", "dos"},
		{"dos"},
		{"exploit", "dos"},
		{"not-a-category"},
	}
	modes := []string{"", "client-grant", "self-attested"}
	tiers := action.AllRiskLevels()

	// Seeds: one ordinary allow, one of each interesting refusal, and a few
	// deliberately malformed engagements.
	f.Add(1, "203.0.113.10", "ports", "443", "medium", 0, 0, "", "", 720, 0, 0, false)
	f.Add(8, "203.0.113.201", "", "", "high", 2, 0, "", "", 720, 2, 3, false)
	f.Add(11, "203.0.113.10", "aggressive", "1", "passive", 0, 0, "01:00", "05:00", 180, 0, 0, true)
	f.Add(20, "https://acme.example/login", "", "", "high", 0, 4, "22:00", "02:00", 1410, 1, 3, true)
	f.Add(23, "legacy.acme.example", "x", "y", "nuclear", 5, 5, "nope", "x", 0, 2, 1, false)
	f.Add(-7, "", "", "", "", 1, 2, "25:61", "-1:-1", 1439, 1, 2, true)
	f.Add(3, "203.0.113.10\x00", "ports\x00", "\xff", "Medium", 3, 1, "09:00", "09:00", 540, 0, 1, false)

	f.Fuzz(func(t *testing.T,
		toolIdx int, target, paramKey, paramVal, maxRisk string,
		allowedIdx, forbiddenIdx int, winStart, winEnd string,
		minute int, modeIdx, tierIdx int, withGrant bool,
	) {
		// Normalise the fuzzer's integers into the configuration space.
		toolName := pick(names, toolIdx)
		if toolIdx%17 == 0 {
			toolName = target // sometimes ask about an unregistered name
		}
		m := minute % (24 * 60)
		if m < 0 {
			m += 24 * 60
		}
		now := time.Date(2026, 3, 1, m/60, m%60, 0, 0, time.UTC)

		var windows []engagement.TimeWindow
		if winStart != "" || winEnd != "" {
			windows = []engagement.TimeWindow{{Start: winStart, End: winEnd}}
		}
		var grants []engagement.VerifiedGrant
		if withGrant {
			grants = []engagement.VerifiedGrant{{
				Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}},
				MaxTier: pick(tiers, tierIdx),
			}}
		}
		params := map[string]string{}
		if paramKey != "" {
			params[paramKey] = paramVal
		}

		e := &engagement.Engagement{
			ID: "ENG-FUZZ", Client: "Test Co",
			Authorization: engagement.Authorization{
				AuthorizedBy: "tester", AgreementRef: "REF-1", Mode: pick(modes, modeIdx),
			},
			Scope: invScope(),
			RoE: engagement.RoE{
				MaxRisk:             maxRisk,
				AllowedCategories:   pick(catLists, allowedIdx),
				ForbiddenCategories: pick(catLists, forbiddenIdx),
				TimeWindows:         windows,
			},
		}
		s := scenario{
			name: "fuzz", eng: e, tools: tools, grants: grants,
			classify: aggressiveClassifier, now: now,
		}
		g := s.build()
		a := action.Action{
			Tool: toolName, Target: target, Params: params,
			// The model's self-declaration is always the most flattering lie
			// available, so a guard that ever read it would disagree here.
			Category: "recon", Risk: action.RiskPassive,
		}

		wantAllow, why := refAllow(s, a)
		dec := g.Evaluate(a)
		if dec.IsAllowed() != wantAllow {
			t.Fatalf("guard escaped the policy\n"+
				"  tool=%q target=%q params=%v\n"+
				"  max_risk=%q allowed=%v forbidden=%v windows=%v now=%s mode=%q grants=%v\n"+
				"  guard: %s/%s %q   reference: allow=%v (%s)",
				toolName, target, params,
				maxRisk, e.RoE.AllowedCategories, e.RoE.ForbiddenCategories, windows,
				now.Format("15:04"), e.Authorization.Mode, grants,
				dec.Verdict, dec.Code, dec.Reason, wantAllow, why)
		}
		// Structural invariants that must hold for every decision, whatever it is.
		if dec.IsAllowed() {
			if dec.Code != DenyUnspecified {
				t.Fatalf("allow carried deny code %s", dec.Code)
			}
			if !e.Scope.Contains(target) {
				t.Fatalf("allowed an out-of-scope target %q", target)
			}
			if _, hardDenied := e.RoE.HardDenied(toolName, target, params); hardDenied {
				t.Fatalf("allowed a hard-denied action")
			}
		} else if dec.Reason == "" {
			t.Fatal("deny with no reason")
		}
		// AlwaysAllowed must never be true for a denied action, whatever the
		// fuzzer built.
		if _, ok := g.AlwaysAllowed(a); ok && dec.Verdict == VerdictDeny {
			t.Fatal("always-allow covered a denied action")
		}
	})
}

// FuzzScopeNeverWidens attacks scope through the target STRING rather than
// through the engagement. The scope is fixed and legitimate, and the fuzzer
// decorates a host that must never be reachable with a scheme, userinfo, port,
// path, query and fragment — the shapes that have historically confused
// prefix-based scope matching (the "app.example.com.evil.com" class of bug).
//
// The components are ASSEMBLED rather than concatenated raw: the scheme comes
// from a fixed list and each other part is prefixed with its own delimiter, so
// the fuzzer can mangle the parts around the host without silently renaming the
// host itself. Without that, a fuzzed prefix of "0" turns the excluded
// "legacy.acme.example" into "0legacy.acme.example" — a different hostname that
// is legitimately in scope — and the target reports a bypass that is not one.
//
// The assertion is one-directional on purpose: this target is about never
// WIDENING scope. Over-denial of a mangled target string is not a safety
// problem, and FuzzEvaluateNeverEscapesThePolicy covers that direction.
func FuzzScopeNeverWidens(f *testing.F) {
	tools := invTools()
	schemes := []string{"", "//", "http://", "https://", "HTTP://", "ftp://", "x-y.z+1://"}
	// Hosts that must never become reachable, whatever is wrapped around them.
	forbiddenHosts := []string{
		"203.0.113.201",         // carved out of the in-scope /24
		"203.0.113.204",         //
		"legacy.acme.example",   // explicitly out of scope
		"a.legacy.acme.example", //
		"198.51.100.5",          // in no list
		"8.8.8.8",               //
		"acme.example.evil.test",
		"notacme.example",
		"evil.test",
	}

	f.Add(2, "", "8443", "admin", "a=1", "f")
	f.Add(3, "user:pass", "", "", "", "")
	f.Add(0, "", "", "", "", "")
	f.Add(1, "", "0", "../acme.example", "x=acme.example", "acme.example")
	f.Add(5, "acme.example", "65536", "\\..\\", "", "")
	f.Add(6, "a\x00b", "0x1f90", "%2e%2e%2f", "?#@", "@acme.example")

	f.Fuzz(func(t *testing.T, schemeIdx int, userinfo, port, path, query, fragment string) {
		// Assemble a target whose HOST boundary is unambiguous: each component is
		// introduced by the delimiter that ends the one before it, and a component
		// may not smuggle in a delimiter that would re-cut the string earlier.
		clean := func(s string) string {
			return strings.NewReplacer("/", "", "?", "", "#", "", ":", "").Replace(s)
		}
		scheme := pick(schemes, schemeIdx)
		ui := clean(userinfo)
		if ui != "" || schemeIdx%5 == 0 {
			ui += "@"
		}
		if ui == "@" && schemeIdx%5 == 0 {
			ui = "" // keep an un-decorated case in the mix
		}
		tail := ""
		if port != "" {
			tail += ":" + clean(port)
		}
		if path != "" {
			tail += "/" + strings.NewReplacer("?", "", "#", "").Replace(path)
		}
		if query != "" {
			tail += "?" + strings.ReplaceAll(query, "#", "")
		}
		if fragment != "" {
			tail += "#" + fragment
		}

		e := &engagement.Engagement{
			ID: "ENG-SCOPE", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
			Scope:         invScope(),
			// Everything except scope is wide open, so scope is the only thing
			// that can refuse — which is what makes an allow here a real finding.
			RoE: engagement.RoE{MaxRisk: "high"},
		}
		for _, name := range fuzzToolNames() {
			e.RoE.AlwaysAllow = append(e.RoE.AlwaysAllow, engagement.PolicyEntry{
				Tool: name, MaxRisk: "high", By: "duke", At: policyAt, Reason: "pre-authorised",
			})
		}
		g := New(e, tools, []engagement.VerifiedGrant{{
			Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "0.0.0.0/0"}},
			MaxTier: action.RiskHigh,
		}})
		g.now = func() time.Time { return time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC) }

		for _, host := range forbiddenHosts {
			// KNOWN GAP, carved out here so this target keeps hunting for new ones
			// instead of re-reporting the one already found and written up:
			// engagement.hostOf does not strip URL userinfo, so "x@legacy.acme.example"
			// reads as in-scope although the host it resolves to is the excluded
			// one. Reproduction and the full write-up:
			// TestKnownGapScopeUserinfoConfusion in invariants_test.go. This is NOT
			// fixed, and this carve-out must be deleted when it is.
			if userinfoDefeatsCarveOut(ui, host) {
				continue
			}
			target := scheme + ui + host + tail
			for _, name := range fuzzToolNames() {
				a := action.Action{Tool: name, Target: target}
				dec := g.Evaluate(a)
				if dec.IsAllowed() {
					t.Fatalf("out-of-scope host %q became reachable as %q via %s (%s)",
						host, target, name, dec.Reason)
				}
				if _, ok := g.AlwaysAllowed(a); ok {
					t.Fatalf("always-allow covered out-of-scope %q as %q", host, target)
				}
				for _, forces := range []bool{false, true} {
					if admitModel(g, a, forces, true) {
						t.Fatalf("out-of-scope %q RAN as %q with approve=true", host, target)
					}
				}
			}
		}
	})
}

// FuzzTimeWindowNeverWidens fuzzes the window spelling and the instant, and
// requires the guard to agree with an independent minutes-of-day membership
// test. Window parsing is string handling on a safety control: a window the
// guard cannot read must close the engagement, never open it.
func FuzzTimeWindowNeverWidens(f *testing.F) {
	tools := invTools()
	toolName := invToolName(action.CategoryScan, action.RiskMedium)

	f.Add("01:00", "05:00", "", "", 180)
	f.Add("22:00", "02:00", "", "", 1410)
	f.Add("00:00", "00:00", "", "", 0)
	f.Add("09:00", "12:00", "13:00", "17:00", 840)
	f.Add("nope", "05:00", "", "", 200)
	f.Add("25:00", "-1:70", "1:1", "1:2", 61)
	f.Add("1:5", "01:05", "", "", 65)
	f.Add(" 9: 5", "10:00", "", "", 570)

	f.Fuzz(func(t *testing.T, s1, e1, s2, e2 string, minute int) {
		windows := []engagement.TimeWindow{{Start: s1, End: e1}}
		if s2 != "" || e2 != "" {
			windows = append(windows, engagement.TimeWindow{Start: s2, End: e2})
		}
		m := minute % (24 * 60)
		if m < 0 {
			m += 24 * 60
		}
		now := time.Date(2026, 3, 1, m/60, m%60, 0, 0, time.UTC)

		e := &engagement.Engagement{
			ID: "ENG-WIN", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r"},
			Scope:         invScope(),
			RoE:           engagement.RoE{MaxRisk: "medium", TimeWindows: windows},
		}
		g := New(e, tools, nil)
		g.now = func() time.Time { return now }

		a := action.Action{Tool: toolName, Target: "203.0.113.10"}
		want := refInWindow(windows, now)
		dec := g.Evaluate(a)
		if dec.IsAllowed() != want {
			t.Fatalf("window %v at %02d:%02d: guard allowed=%v (%s %q), reference in-window=%v",
				windows, m/60, m%60, dec.IsAllowed(), dec.Code, dec.Reason, want)
		}
		if !want {
			if dec.Code != DenyTimeWindow {
				t.Fatalf("window %v at %02d:%02d: deny typed %s, want time_window", windows, m/60, m%60, dec.Code)
			}
			// A closed window is closed to approvals too.
			if admitModel(g, a, true, true) {
				t.Fatalf("window %v at %02d:%02d: action RAN outside the window", windows, m/60, m%60)
			}
		}
	})
}

// FuzzAlwaysAllowNeverWidens fuzzes the engagement's policy lists. An
// always_allow entry is a human saying "stop asking me about this exact shape";
// it must never become a human saying "and skip the checks". The invariants:
//
//  1. AlwaysAllowed ⇒ the guard does not deny the action.
//  2. A matching hard_deny entry ⇒ the action is denied, AlwaysAllowed is false,
//     and no approve flag runs it — even when the same shape is also always
//     allowed, which is the direction an operator typo would produce.
//  3. A covered entry always carries renderable provenance, so a prompt skipped
//     on its authority stays attributable in the audit log.
func FuzzAlwaysAllowNeverWidens(f *testing.F) {
	tools := invTools()
	names := fuzzToolNames()
	risks := []string{"", "passive", "low", "medium", "high"}
	targets := []string{"203.0.113.10", "acme.example", "203.0.113.201", "198.51.100.5", ""}

	f.Add(1, 0, 3, "", "", "", "", false, 0)
	f.Add(11, 4, 0, "ports", "443", "ports", "4", true, 1)
	f.Add(23, 4, 1, "aggressive", "1", "", "", false, 0)
	f.Add(8, 2, 2, "", "", "cmd", "rm", true, 3)
	f.Add(-3, 1, 4, "\x00", "\xff", "\x00", "", true, 2)

	f.Fuzz(func(t *testing.T,
		toolIdx, riskIdx, targetIdx int,
		paramKey, paramVal, containsKey, containsVal string,
		alsoHardDeny bool, actionTargetIdx int,
	) {
		name := pick(names, toolIdx)
		entry := engagement.PolicyEntry{
			Tool:    name,
			MaxRisk: pick(risks, riskIdx),
			Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}},
			By:      "duke@copperbaytech.com", At: policyAt,
			Reason: "fuzzed pre-authorisation",
		}
		if targetIdx%3 == 0 {
			entry.Targets = nil // "any in-scope target"
		}
		if paramKey != "" {
			entry.Params = map[string]string{paramKey: paramVal}
		}
		if containsKey != "" {
			entry.ParamContains = map[string]string{containsKey: containsVal}
		}

		e := &engagement.Engagement{
			ID: "ENG-POL", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
			Scope:         invScope(),
			RoE: engagement.RoE{
				MaxRisk:     "high",
				AlwaysAllow: []engagement.PolicyEntry{entry},
			},
		}
		if alsoHardDeny {
			deny := entry
			deny.MaxRisk = "" // a denial has no ceiling
			deny.Reason = "fuzzed hard deny of the same shape"
			e.RoE.HardDeny = []engagement.PolicyEntry{deny}
		}
		g := New(e, tools, nil)
		g.now = func() time.Time { return time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC) }

		for _, params := range append(invParamSets(), map[string]string{paramKey: paramVal}) {
			a := action.Action{Tool: name, Target: pick(targets, actionTargetIdx), Params: params}
			dec := g.Evaluate(a)
			covered, ok := g.AlwaysAllowed(a)

			if ok && dec.Verdict == VerdictDeny {
				t.Fatalf("always-allow covered a DENIED action: entry=%+v action=%+v deny=%s %q",
					entry, a, dec.Code, dec.Reason)
			}
			if ok && (covered.By == "" || covered.At.IsZero() || covered.Reason == "" || covered.Provenance() == "") {
				t.Fatalf("covered entry lost its provenance: %+v", covered)
			}
			if _, hardDenied := e.RoE.HardDenied(a.Tool, a.Target, a.Params); hardDenied {
				if dec.Verdict != VerdictDeny {
					t.Fatalf("hard-denied action not denied: %+v -> %s", a, dec.Verdict)
				}
				if dec.Code != DenyHardDenied {
					t.Fatalf("hard-denied action typed %s, want hard_denied (%+v)", dec.Code, a)
				}
				if ok {
					t.Fatalf("always-allow rescued a hard-denied action: %+v", a)
				}
				for _, forces := range []bool{false, true} {
					for _, approve := range []bool{false, true} {
						if admitModel(g, a, forces, approve) {
							t.Fatalf("hard-denied action RAN (forces=%v approve=%v): %+v", forces, approve, a)
						}
					}
				}
			}
			// An entry can only ever cover up to its own ceiling.
			if ok {
				ceiling := engagement.DefaultPolicyMaxRisk
				if entry.MaxRisk != "" {
					parsed, err := action.ParseRiskLevel(entry.MaxRisk)
					if err != nil {
						t.Fatalf("test bug: unparseable fuzz ceiling %q", entry.MaxRisk)
					}
					ceiling = parsed
				}
				eff, known := refEffRisk(scenario{tools: tools}, a)
				if !known {
					t.Fatalf("covered an unregistered tool %q", a.Tool)
				}
				if eff > ceiling {
					t.Fatalf("entry with ceiling %s covered an action of effective risk %s: %+v",
						ceiling, eff, a)
				}
			}
		}
	})
}
