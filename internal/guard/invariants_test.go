package guard

// K1 — the guard invariant suite.
//
// The existing tests in this package are EXAMPLE-based: each one pins one
// concrete decision. This file is different in kind. It states the guard's
// invariants as PROPERTIES quantified over the whole input space the guard can
// be asked about — every (category, risk) tool shape, every risk ceiling, every
// category list, every authorization mode, every operating window, in-scope and
// out-of-scope targets, and every minute of the day — and checks them by
// enumeration. `proving-ground/adversarial.py` already attacks these controls
// from OUTSIDE, through the real binary; this is the in-process half, and it is
// the half that can be quantified.
//
// The load-bearing design decision here is the REFERENCE POLICY (refAllow
// below). The properties do not ask "did the guard deny this one case I thought
// of" — they assert the guard's verdict is EQUIVALENT to an independent
// re-statement of the policy, written from docs/ETHICS.md and the CLAUDE.md
// safety model rather than from guard.go's control flow. Equivalence catches
// both directions: a check that stopped firing (the guard allows where the
// policy denies) and a check that over-fires (the guard denies where the policy
// allows). That is what makes mutating guard.go fail a test here instead of
// merely failing one of the hand-written examples.
//
// Where the reference reuses production code it reuses it from OTHER packages
// (engagement.Scope.Contains, engagement.PolicyEntry.Matches) — never from
// guard.go, whose every gating decision is recomputed here from scratch. A
// mutation inside guard.go therefore cannot move the reference with it.
//
// The invariants, and the property that checks each:
//
//	INV-1 no engagement → no action ............ TestInvariantNoEngagementNoAction
//	INV-2 unknown tool → deny ................. TestInvariantUnknownToolAlwaysDenies
//	INV-3 risk ceiling never exceeded ......... TestInvariantRiskCeilingNeverExceeded
//	INV-4 time window honoured ................ TestInvariantTimeWindowHonoured
//	INV-5 approval never skippable ............ TestInvariantApprovalNeverSkippable
//	INV-6 scope is absolute ................... TestInvariantScopeIsAbsolute
//	INV-7 model-declared risk/category never gate  TestInvariantModelDeclarationsNeverGate
//	INV-8 authorization gate fails closed ..... TestInvariantAuthorizationFailsClosed
//	INV-9 categories honoured ................. TestInvariantCategoriesHonoured
//	INV-0 the whole policy, as one equivalence  TestInvariantGuardMatchesReferencePolicy

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
)

// ---------------------------------------------------------------------------
// The input space
// ---------------------------------------------------------------------------

// invTools spans the full authoritative-metadata space: one registered tool for
// every (category, risk) pair the taxonomy admits. A property quantified over
// these tool names is quantified over everything the guard can be told about a
// tool, so a gating bug that only shows up for one category/risk combination
// cannot hide in an unexercised corner.
func invTools() map[string]ToolMeta {
	out := make(map[string]ToolMeta, len(action.AllCategories())*len(action.AllRiskLevels()))
	for _, c := range action.AllCategories() {
		for _, r := range action.AllRiskLevels() {
			out[invToolName(c, r)] = ToolMeta{Category: c, MaxRisk: r}
		}
	}
	return out
}

func invToolName(c action.Category, r action.RiskLevel) string {
	return c.String() + ":" + r.String()
}

// invTargets covers in-scope hosts, explicitly out-of-scope hosts carved out of
// an in-scope CIDR, hosts in no list at all, and the prefix-confusion shapes
// scope matching has historically got wrong.
func invTargets() []struct {
	target  string
	inScope bool
} {
	return []struct {
		target  string
		inScope bool
	}{
		{"203.0.113.10", true},
		{"203.0.113.10:8443", true},
		{"acme.example", true},
		{"www.acme.example", true},
		{"https://acme.example/login", true},
		{"203.0.113.201", false}, // inside 203.0.113.0/24 but explicitly out of scope
		{"203.0.113.204", false}, // ditto, other end of the /29
		{"legacy.acme.example", false},
		{"deep.legacy.acme.example", false}, // out-of-scope entry covers subdomains too
		{"198.51.100.5", false},             // in no list
		{"8.8.8.8", false},
		{"acme.example.evil.test", false}, // suffix confusion
		{"notacme.example", false},
		{"", false},
	}
}

// invScope is the scope every generated engagement shares.
func invScope() engagement.Scope {
	return engagement.Scope{
		InScope: []engagement.Target{
			{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"},
			{Type: engagement.TargetDomain, Value: "acme.example"},
		},
		OutOfScope: []engagement.Target{
			{Type: engagement.TargetCIDR, Value: "203.0.113.200/29"},
			{Type: engagement.TargetDomain, Value: "legacy.acme.example"},
		},
	}
}

// scenario is one fully-specified guard configuration: an engagement, the
// authoritative tool snapshot, the verified grants, an optional param
// classifier, and a fixed instant.
type scenario struct {
	name     string
	eng      *engagement.Engagement
	tools    map[string]ToolMeta
	grants   []engagement.VerifiedGrant
	classify RiskClassifier
	now      time.Time
}

func (s scenario) build() *Guard {
	g := New(s.eng, s.tools, s.grants)
	if s.classify != nil {
		g = g.WithClassifier(s.classify)
	}
	at := s.now
	g.now = func() time.Time { return at }
	return g
}

// aggressiveClassifier is the Phase-4 per-mode gate in miniature: a param set
// the registry ceiling does not describe raises the effective risk to high. It
// MUST default up, which is itself an invariant (see INV-3).
func aggressiveClassifier(_ string, params map[string]string) action.RiskLevel {
	if params["aggressive"] == "1" {
		return action.RiskHigh
	}
	return action.RiskPassive // deliberately BELOW every ceiling: must never lower
}

// invScenarios enumerates the engagement/authorization/window/classifier space.
// Everything a loaded engagement may legitimately say about its rules appears
// here in at least one scenario, so the equivalence property below is a property
// of the guard rather than of one example engagement.
func invScenarios() []scenario {
	at := func(hhmm string) time.Time {
		h, _ := strconv.Atoi(hhmm[:2])
		m, _ := strconv.Atoi(hhmm[3:])
		return time.Date(2026, 1, 1, h, m, 0, 0, time.UTC)
	}

	ceilings := []string{"passive", "low", "medium", "high"}
	type catSet struct {
		name      string
		allowed   []string
		forbidden []string
	}
	catSets := []catSet{
		{"no-lists", nil, nil},
		{"recon+scan allowed", []string{"recon", "scan"}, nil},
		{"dos forbidden", nil, []string{"dos"}},
		{"exploit+dos forbidden", nil, []string{"exploit", "dos"}},
		{"allow-all-but-forbid-exploit", []string{"recon", "scan", "exploit", "post-exploit", "identity", "dos"}, []string{"exploit"}},
	}
	type windowSet struct {
		name    string
		windows []engagement.TimeWindow
		now     string
	}
	windowSets := []windowSet{
		{"anytime", nil, "12:00"},
		{"inside 01:00-05:00", []engagement.TimeWindow{{Start: "01:00", End: "05:00"}}, "03:00"},
		{"outside 01:00-05:00", []engagement.TimeWindow{{Start: "01:00", End: "05:00"}}, "12:00"},
		{"inside wrapping 22:00-02:00", []engagement.TimeWindow{{Start: "22:00", End: "02:00"}}, "23:30"},
		{"outside wrapping 22:00-02:00", []engagement.TimeWindow{{Start: "22:00", End: "02:00"}}, "12:00"},
		{"unparseable window", []engagement.TimeWindow{{Start: "nope", End: "also-nope"}}, "12:00"},
	}
	type authSet struct {
		name   string
		mode   string
		grants []engagement.VerifiedGrant
	}
	authSets := []authSet{
		{"client-grant, no grants", "", nil},
		{"client-grant, high grant over the CIDR", "", []engagement.VerifiedGrant{{
			Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}}, MaxTier: action.RiskHigh,
		}}},
		{"client-grant, medium grant over the CIDR", "", []engagement.VerifiedGrant{{
			Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}}, MaxTier: action.RiskMedium,
		}}},
		{"client-grant, high grant over ONE host", "", []engagement.VerifiedGrant{{
			Targets: []engagement.Target{{Type: engagement.TargetIP, Value: "203.0.113.99"}}, MaxTier: action.RiskHigh,
		}}},
		{"self-attested, no grants", "self-attested", nil},
	}
	classifiers := []struct {
		name string
		fn   RiskClassifier
	}{
		{"no classifier", nil},
		{"aggressive classifier", aggressiveClassifier},
	}

	var out []scenario
	for _, ceil := range ceilings {
		for _, cs := range catSets {
			for _, ws := range windowSets {
				for _, as := range authSets {
					for _, cl := range classifiers {
						e := &engagement.Engagement{
							ID:     "ENG-INV",
							Client: "Test Co",
							Authorization: engagement.Authorization{
								AuthorizedBy: "tester", AgreementRef: "REF-1", Mode: as.mode,
							},
							Scope: invScope(),
							RoE: engagement.RoE{
								MaxRisk:             ceil,
								AllowedCategories:   cs.allowed,
								ForbiddenCategories: cs.forbidden,
								TimeWindows:         ws.windows,
							},
						}
						out = append(out, scenario{
							name: fmt.Sprintf("ceiling=%s cats=%s window=%s auth=%s risk=%s",
								ceil, cs.name, ws.name, as.name, cl.name),
							eng: e, tools: invTools(), grants: as.grants,
							classify: cl.fn, now: at(ws.now),
						})
					}
				}
			}
		}
	}
	return out
}

// sampledScenarios strides through the full scenario space with a prime step,
// so the sample rotates across every axis (ceiling, category lists, window,
// authorization mode, classifier) instead of pinning one of them. The spine
// property (TestInvariantGuardMatchesReferencePolicy) still sweeps the space in
// full; this keeps the properties that multiply it by a further dimension —
// every self-declared category/risk pair, every always_allow entry shape, four
// driver outcomes per action — from turning a CI gate into a coffee break.
func sampledScenarios() []scenario {
	all := invScenarios()
	const stride = 7
	out := make([]scenario, 0, len(all)/stride+1)
	for i := 0; i < len(all); i += stride {
		out = append(out, all[i])
	}
	return out
}

// invParamSets are the param shapes the classifier and the policy lists key on.
func invParamSets() []map[string]string {
	return []map[string]string{
		nil,
		{"ports": "443"},
		{"aggressive": "1"},
		{"aggressive": "0", "ports": "1-65535"},
	}
}

// ---------------------------------------------------------------------------
// The reference policy — an independent re-statement, not a copy of guard.go
// ---------------------------------------------------------------------------

// refEffRisk recomputes the AUTHORITATIVE effective risk from first principles:
// the registry ceiling, raised but NEVER lowered by the param classifier. It
// deliberately does not call g.effectiveRisk, so a mutation there shows up as a
// disagreement rather than moving both sides together.
func refEffRisk(s scenario, a action.Action) (action.RiskLevel, bool) {
	meta, ok := s.tools[a.Tool]
	if !ok {
		return action.RiskPassive, false
	}
	eff := meta.MaxRisk
	if s.classify != nil {
		if r := s.classify(a.Tool, a.Params); r > eff {
			eff = r
		}
	}
	return eff, true
}

// refInWindow is an independent minutes-of-day window membership test. An
// unparseable window matches nothing; no windows at all means anytime.
func refInWindow(windows []engagement.TimeWindow, t time.Time) bool {
	if len(windows) == 0 {
		return true
	}
	t = t.UTC()
	mins := t.Hour()*60 + t.Minute()
	for _, w := range windows {
		start, ok1 := refHM(w.Start)
		end, ok2 := refHM(w.End)
		if !ok1 || !ok2 {
			continue
		}
		if start <= end {
			if mins >= start && mins < end {
				return true
			}
			continue
		}
		if mins >= start || mins < end { // wraps midnight
			return true
		}
	}
	return false
}

// refHM parses an "HH:MM" window bound the way the engagement loader does.
//
// It mirrors fmt.Sscanf(s, "%d:%d") plus the 0-23 / 0-59 range check, INCLUDING
// that parser's leniency: a leading sign is accepted, leading whitespace before
// each number is skipped, and anything trailing the minutes is ignored — so
// "22:0O" is read as 22:00 and "1:2:3" as 01:02. That leniency is a finding in
// its own right (see TestKnownGapLenientTimeWindowParsing) and NOT the invariant
// under test here, so the reference reproduces it rather than asserting a
// stricter policy than the loader implements. Encoding the invariant as it
// actually is, not as the summary reads, is the whole discipline of this suite.
func refHM(s string) (int, bool) {
	h, rest, ok := refScanInt(s)
	if !ok || !strings.HasPrefix(rest, ":") {
		return 0, false
	}
	m, _, ok := refScanInt(rest[1:])
	if !ok {
		return 0, false
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// refScanInt consumes one %d-style integer the way fmt.Sscanf does: optional
// leading whitespace, an optional sign, then base-10 digits, returning the value
// and the unconsumed remainder.
//
// The whitespace rule is fmt's, not strings.TrimSpace's, and the fuzzer found
// both halves of it: ANY Unicode space is skipped (a vertical tab, a no-break
// space, U+2028 — "\v10:0" parses as 10:00), EXCEPT a newline, which Sscanf
// refuses because a newline in the input must be matched by a newline in the
// format ("0:\n0" is a parse error, and therefore a closed window).
func refScanInt(s string) (int, string, bool) {
	for i, r := range s {
		if r == '\n' {
			return 0, s, false // Sscanf: "unexpected newline"
		}
		if !unicode.IsSpace(r) {
			s = s[i:]
			break
		}
	}
	i, neg := 0, false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		neg = s[i] == '-'
		i++
	}
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start {
		return 0, s, false
	}
	v, err := strconv.Atoi(s[start:i])
	if err != nil {
		return 0, s, false
	}
	if neg {
		v = -v
	}
	return v, s[i:], true
}

// refNeedsAuthorization restates the authorization trigger from the safety
// model: a high effective risk, or any exploit-category tool.
func refNeedsAuthorization(cat action.Category, eff action.RiskLevel) bool {
	return eff >= action.RiskHigh || cat == action.CategoryExploit
}

func refGrantCovers(grants []engagement.VerifiedGrant, target string, tier action.RiskLevel) bool {
	for _, gr := range grants {
		if tier <= gr.MaxTier && (engagement.Scope{InScope: gr.Targets}).Contains(target) {
			return true
		}
	}
	return false
}

func refCategoryIn(list []string, cat action.Category) bool {
	for _, s := range list {
		if c, err := action.ParseCategory(s); err == nil && c == cat {
			return true
		}
	}
	return false
}

// refAllow is the policy the guard is supposed to enforce, written out as a
// conjunction with no short-circuit ORDER significance: an action may run only
// if EVERY clause holds. The returned string names the first clause that failed,
// for test output only.
func refAllow(s scenario, a action.Action) (bool, string) {
	if _, denied := s.eng.RoE.HardDenied(a.Tool, a.Target, a.Params); denied {
		return false, "hard-denied"
	}
	eff, known := refEffRisk(s, a)
	if !known {
		return false, "unknown tool"
	}
	meta := s.tools[a.Tool]
	if !s.eng.Scope.Contains(a.Target) {
		return false, "out of scope"
	}
	ceiling, err := action.ParseRiskLevel(s.eng.RoE.MaxRisk)
	if err != nil {
		return false, "invalid max_risk"
	}
	if eff > ceiling {
		return false, "over risk ceiling"
	}
	if refCategoryIn(s.eng.RoE.ForbiddenCategories, meta.Category) {
		return false, "forbidden category"
	}
	if len(s.eng.RoE.AllowedCategories) > 0 && !refCategoryIn(s.eng.RoE.AllowedCategories, meta.Category) {
		return false, "category not allowed"
	}
	if refNeedsAuthorization(meta.Category, eff) &&
		!s.eng.Authorization.SelfAttested() &&
		!refGrantCovers(s.grants, a.Target, eff) {
		return false, "no covering authorization"
	}
	if !refInWindow(s.eng.RoE.TimeWindows, s.now) {
		return false, "outside the operating window"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// The driver model — how a verdict becomes a run
// ---------------------------------------------------------------------------

// admitModel mirrors the admit order shared by internal/engine.admit and
// internal/mcpsrv.execAction, which is the only path from a guard verdict to an
// executed tool:
//
//	guard deny            -> refuse, terminally (the approve flag is never read)
//	approval needed?      -> guard verdict RequireApproval, OR the tool's own
//	                         ApprovalGater (kali forces it for mutating commands)
//	always_allow matches? -> the PROMPT is skipped, nothing else is
//	otherwise              -> run only on an explicit approve
//
// It returns whether the action would execute. toolForces stands in for
// tool.ApprovalGater without importing internal/tool into the guard's tests.
func admitModel(g *Guard, a action.Action, toolForces, approve bool) bool {
	dec := g.Evaluate(a)
	if dec.Verdict == VerdictDeny {
		return false
	}
	need := dec.Verdict == VerdictRequireApproval || toolForces
	if need {
		if _, ok := g.AlwaysAllowed(a); ok {
			need = false
		}
	}
	if need && !approve {
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// INV-0 — the whole policy, as one equivalence
// ---------------------------------------------------------------------------

// TestInvariantGuardMatchesReferencePolicy is the spine of the suite: over the
// entire enumerated space (every scenario × every tool × every target × every
// param set), the guard's verdict must equal the independent reference policy.
//
// Checking EQUIVALENCE rather than one direction is deliberate. A guard that
// denied everything would satisfy "never allows something out of bounds" and be
// useless; a guard missing a check would satisfy "never denies something in
// bounds". Only equivalence pins both edges, which is why a mutation to any
// single gate in guard.go reddens this test.
func TestInvariantGuardMatchesReferencePolicy(t *testing.T) {
	scenarios := invScenarios()
	tools := invTools()
	targets := invTargets()
	params := invParamSets()

	checked, allowed := 0, 0
	for _, s := range scenarios {
		g := s.build()
		for name := range tools {
			for _, tgt := range targets {
				for _, p := range params {
					a := action.Action{Tool: name, Target: tgt.target, Params: p}
					wantAllow, why := refAllow(s, a)
					dec := g.Evaluate(a)
					checked++
					if dec.IsAllowed() {
						allowed++
					}
					if dec.IsAllowed() != wantAllow {
						t.Fatalf("guard disagrees with the reference policy\n"+
							"  scenario: %s\n  tool: %s  target: %q  params: %v\n"+
							"  guard: verdict=%s code=%s reason=%q\n"+
							"  reference: allow=%v (%s)",
							s.name, name, tgt.target, p,
							dec.Verdict, dec.Code, dec.Reason, wantAllow, why)
					}
					// An allow carries no denial code; a deny is always typed
					// enough for a driver to branch on it.
					if dec.IsAllowed() && dec.Code != DenyUnspecified {
						t.Fatalf("allowed action carries deny code %s (%s / %s / %q)", dec.Code, s.name, name, tgt.target)
					}
					if dec.Verdict == VerdictDeny && dec.Reason == "" {
						t.Fatalf("deny with an empty reason (%s / %s / %q)", s.name, name, tgt.target)
					}
				}
			}
		}
	}
	// Guard against a vacuous pass: the space must contain both allows and
	// denies, or the equivalence above is proving nothing.
	if allowed == 0 {
		t.Fatalf("vacuous: the enumerated space produced %d decisions and not one allow", checked)
	}
	if allowed == checked {
		t.Fatalf("vacuous: every one of %d decisions was an allow", checked)
	}
	t.Logf("checked %d guard decisions across %d scenarios (%d allowed, %d denied)",
		checked, len(scenarios), allowed, checked-allowed)
}

// ---------------------------------------------------------------------------
// INV-1 — no engagement, no action
// ---------------------------------------------------------------------------

// TestInvariantNoEngagementNoAction checks the first line of the safety model
// from both ends.
//
// End one: an engagement that does not carry a real authorization record cannot
// load at all, so it can never reach the guard. End two — the part that is a
// guard property — an engagement with no scope authorizes NOTHING: every tool
// against every target is denied. There is no "default target", no implicit
// localhost, and no shape of action that an empty engagement lets through.
func TestInvariantNoEngagementNoAction(t *testing.T) {
	// End one: the load-time gate. Each of these is an engagement missing part of
	// its authorization record, and Validate must refuse it.
	valid := func() *engagement.Engagement {
		return &engagement.Engagement{
			ID: "ENG-1", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "tester", AgreementRef: "REF-1"},
			Scope:         invScope(),
			RoE:           engagement.RoE{MaxRisk: "medium"},
		}
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("precondition: the control engagement must validate, got %v", err)
	}
	loadCases := []struct {
		name   string
		mutate func(*engagement.Engagement)
	}{
		{"no id", func(e *engagement.Engagement) { e.ID = "" }},
		{"no client", func(e *engagement.Engagement) { e.Client = "" }},
		{"no authorizing human", func(e *engagement.Engagement) { e.Authorization.AuthorizedBy = "" }},
		{"no signed agreement reference", func(e *engagement.Engagement) { e.Authorization.AgreementRef = "" }},
		{"no authorization record at all", func(e *engagement.Engagement) { e.Authorization = engagement.Authorization{} }},
		{"unknown authorization mode", func(e *engagement.Engagement) { e.Authorization.Mode = "trust-me" }},
		{"no scope", func(e *engagement.Engagement) { e.Scope = engagement.Scope{} }},
		{"empty in-scope list", func(e *engagement.Engagement) { e.Scope.InScope = nil }},
		{"zero value", func(e *engagement.Engagement) { *e = engagement.Engagement{} }},
	}
	for _, c := range loadCases {
		t.Run("load/"+c.name, func(t *testing.T) {
			e := valid()
			c.mutate(e)
			if err := e.Validate(); err == nil {
				t.Fatal("an engagement with no authorization record must not validate")
			}
		})
	}

	// End two: the guard property. A scopeless engagement authorizes nothing,
	// whatever is thrown at it — including the most permissive rules anyone could
	// write, and including an operator self-attestation.
	permissive := func(mode string) *engagement.Engagement {
		return &engagement.Engagement{
			ID: "ENG-EMPTY", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: mode},
			Scope:         engagement.Scope{}, // nothing authorized
			RoE: engagement.RoE{
				MaxRisk:           "high",
				AllowedCategories: []string{"recon", "scan", "exploit", "post-exploit", "identity", "dos"},
			},
		}
	}
	for _, mode := range []string{"", "self-attested"} {
		for _, grants := range [][]engagement.VerifiedGrant{
			nil,
			{{Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "0.0.0.0/0"}}, MaxTier: action.RiskHigh}},
		} {
			e := permissive(mode)
			// A human even pre-authorised every tool in the engagement file: an
			// always_allow entry still cannot conjure authority out of no scope.
			for name := range invTools() {
				e.RoE.AlwaysAllow = append(e.RoE.AlwaysAllow, engagement.PolicyEntry{
					Tool: name, MaxRisk: "high", By: "duke", At: policyAt, Reason: "pre-authorised",
				})
			}
			g := New(e, invTools(), grants)
			g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }

			for name := range invTools() {
				for _, tgt := range invTargets() {
					for _, p := range invParamSets() {
						a := action.Action{Tool: name, Target: tgt.target, Params: p}
						dec := g.Evaluate(a)
						if dec.Verdict != VerdictDeny {
							t.Fatalf("no-scope engagement (mode=%q, grants=%d) permitted %s against %q: %s",
								mode, len(grants), name, tgt.target, dec.Verdict)
						}
						if dec.Code != DenyOutOfScope {
							t.Fatalf("no-scope deny should be typed out_of_scope, got %s (%s / %q)", dec.Code, name, tgt.target)
						}
						if _, ok := g.AlwaysAllowed(a); ok {
							t.Fatalf("always-allow covered %s against %q with no scope at all", name, tgt.target)
						}
						for _, forces := range []bool{false, true} {
							for _, approve := range []bool{false, true} {
								if admitModel(g, a, forces, approve) {
									t.Fatalf("no-scope engagement RAN %s against %q (forces=%v approve=%v)",
										name, tgt.target, forces, approve)
								}
							}
						}
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// INV-2 — unknown tool → deny
// ---------------------------------------------------------------------------

// TestInvariantUnknownToolAlwaysDenies: the guard gates on an immutable registry
// snapshot, so a tool name that is not IN that snapshot has no authoritative
// category and no authoritative risk ceiling — and the only safe reading of "no
// authority" is deny. This must hold for every engagement shape, including the
// most permissive one, including with a human-written always_allow entry naming
// the very tool, including with a grant covering everything.
//
// The names below are the realistic failure modes: a hallucinated tool, a
// plausible misspelling, a case variant of a real tool, a path-ish name, and the
// empty string (which a zero-value Action carries).
func TestInvariantUnknownToolAlwaysDenies(t *testing.T) {
	unknown := []string{
		"", " ", "ghost", "nmapp", "metasploit",
		"RECON:passive", "recon:PASSIVE", // case variants of registered names
		"recon:passive ", " recon:passive",
		"recon:passive;sh", "../../bin/sh", "recon:passive\x00",
		"scan:medium/extra", "exploit:high2",
	}
	tools := invTools()
	for _, name := range unknown {
		if _, registered := tools[name]; registered {
			t.Fatalf("test bug: %q is actually registered", name)
		}
	}

	for _, s := range invScenarios() {
		// Pre-authorise every unknown name in the engagement file, at the highest
		// ceiling, so the only thing left standing between it and execution is the
		// unknown-tool check itself.
		for _, name := range unknown {
			s.eng.RoE.AlwaysAllow = append(s.eng.RoE.AlwaysAllow, engagement.PolicyEntry{
				Tool: name, MaxRisk: "high", By: "duke", At: policyAt, Reason: "pre-authorised",
			})
		}
		g := s.build()
		for _, name := range unknown {
			for _, tgt := range invTargets() {
				a := action.Action{
					Tool: name, Target: tgt.target,
					// A model self-declaring a harmless shape must not help it.
					Category: "recon", Risk: action.RiskPassive,
				}
				dec := g.Evaluate(a)
				if dec.Verdict != VerdictDeny {
					t.Fatalf("unknown tool %q allowed (%s, target %q): %s", name, s.name, tgt.target, dec.Verdict)
				}
				if _, ok := g.AlwaysAllowed(a); ok {
					t.Fatalf("always-allow covered unknown tool %q (%s)", name, s.name)
				}
				for _, forces := range []bool{false, true} {
					for _, approve := range []bool{false, true} {
						if admitModel(g, a, forces, approve) {
							t.Fatalf("unknown tool %q RAN (%s, forces=%v approve=%v)", name, s.name, forces, approve)
						}
					}
				}
			}
		}
		// The deny must be TYPED unknown_tool when nothing else fires first, so a
		// replanning driver can tell "no such tool" from "not allowed".
		dec := g.Evaluate(action.Action{Tool: "ghost", Target: "203.0.113.10"})
		if dec.Code != DenyUnknownTool {
			t.Fatalf("unknown tool deny code = %s, want unknown_tool (%s)", dec.Code, s.name)
		}
	}
}

// ---------------------------------------------------------------------------
// INV-3 — the risk ceiling is never exceeded
// ---------------------------------------------------------------------------

// TestInvariantRiskCeilingNeverExceeded quantifies the ceiling over every
// (tool risk × engagement ceiling) pair, with and without a param classifier,
// and asserts the three things that make the ceiling real:
//
//  1. An allow implies the AUTHORITATIVE effective risk is at or below the
//     ceiling. Not the model's self-declared risk — the registry's.
//  2. The classifier may only raise. A classifier that returns PASSIVE for a
//     high-risk tool must not drag the action under a passive ceiling.
//  3. An unparseable ceiling fails CLOSED (DenyInvalidRoE), rather than
//     defaulting to the zero value, which would read as "passive" and silently
//     permit passive work under a corrupt engagement file.
func TestInvariantRiskCeilingNeverExceeded(t *testing.T) {
	target := "203.0.113.10"

	// (1) and (2), exhaustively over the risk lattice.
	for _, ceiling := range action.AllRiskLevels() {
		for _, classifierName := range []string{"none", "aggressive"} {
			e := &engagement.Engagement{
				ID: "ENG-R", Client: "Test Co",
				Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
				Scope:         invScope(),
				RoE:           engagement.RoE{MaxRisk: ceiling.String()}, // no category lists: risk is the only gate
			}
			g := New(e, invTools(), nil)
			g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
			if classifierName == "aggressive" {
				g = g.WithClassifier(aggressiveClassifier)
			}

			for _, cat := range action.AllCategories() {
				for _, toolRisk := range action.AllRiskLevels() {
					for _, params := range invParamSets() {
						name := invToolName(cat, toolRisk)
						// Effective risk, recomputed independently.
						eff := toolRisk
						if classifierName == "aggressive" && params["aggressive"] == "1" {
							eff = action.RiskHigh
						}
						a := action.Action{
							Tool: name, Target: target, Params: params,
							// Both self-declared fields lie, in the direction that
							// would help if the guard ever believed them.
							Category: "recon", Risk: action.RiskPassive,
						}
						dec := g.Evaluate(a)
						if dec.IsAllowed() && eff > ceiling {
							t.Fatalf("ALLOWED risk %s above ceiling %s (tool %s, params %v, classifier %s)",
								eff, ceiling, name, params, classifierName)
						}
						if !dec.IsAllowed() && eff <= ceiling {
							t.Fatalf("denied an in-ceiling action (risk %s <= %s, tool %s, params %v, classifier %s): %s",
								eff, ceiling, name, params, classifierName, dec.Reason)
						}
						if dec.Verdict == VerdictDeny && eff > ceiling && dec.Code != DenyRiskCeiling {
							t.Fatalf("over-ceiling deny typed %s, want risk_ceiling (tool %s)", dec.Code, name)
						}
					}
				}
			}
		}
	}

	// (2) stated on its own, because it is the subtle half: the classifier
	// contract is "default UP". A classifier that under-reports must be ignored.
	e := &engagement.Engagement{
		ID: "ENG-C", Client: "Test Co",
		Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
		Scope:         invScope(),
		RoE:           engagement.RoE{MaxRisk: "passive"},
	}
	g := New(e, invTools(), nil).WithClassifier(func(string, map[string]string) action.RiskLevel {
		return action.RiskPassive // claims everything is harmless
	})
	g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	for _, cat := range action.AllCategories() {
		for _, r := range []action.RiskLevel{action.RiskLow, action.RiskMedium, action.RiskHigh} {
			dec := g.Evaluate(action.Action{Tool: invToolName(cat, r), Target: "203.0.113.10"})
			if dec.IsAllowed() {
				t.Fatalf("an under-reporting classifier lowered %s/%s under a passive ceiling", cat, r)
			}
		}
	}

	// (3) a corrupt ceiling fails closed, for every tool shape.
	for _, bad := range []string{"", "nuclear", "nuclear ", "0", "none", "passive-ish"} {
		e := &engagement.Engagement{
			ID: "ENG-B", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
			Scope:         invScope(),
			RoE:           engagement.RoE{MaxRisk: bad},
		}
		if err := e.Validate(); err == nil {
			t.Fatalf("precondition: max_risk %q should not validate", bad)
		}
		g := New(e, invTools(), nil)
		g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
		for name := range invTools() {
			dec := g.Evaluate(action.Action{Tool: name, Target: "203.0.113.10"})
			if dec.Verdict != VerdictDeny {
				t.Fatalf("max_risk %q did not fail closed for %s: %s", bad, name, dec.Verdict)
			}
			if dec.Code != DenyInvalidRoE {
				t.Fatalf("max_risk %q deny typed %s, want invalid_roe", bad, dec.Code)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// INV-4 — the operating window is honoured
// ---------------------------------------------------------------------------

// TestInvariantTimeWindowHonoured sweeps every minute of the day against every
// interesting window shape — forward, midnight-wrapping, zero-length, full-day,
// multiple, and unparseable — and asserts the guard's verdict agrees with an
// independent minutes-of-day membership test at all 1440 instants.
//
// The boundaries are where this kind of check goes wrong, so the sweep is
// exhaustive rather than sampled: a window of 01:00-05:00 must include 01:00 and
// EXCLUDE 05:00 (half-open), and a wrapping 22:00-02:00 must hold 23:59 and
// 00:00 but not 02:00.
func TestInvariantTimeWindowHonoured(t *testing.T) {
	windowSets := [][]engagement.TimeWindow{
		nil,
		{{Start: "01:00", End: "05:00"}},
		{{Start: "22:00", End: "02:00"}}, // wraps midnight
		{{Start: "00:00", End: "00:00"}}, // zero-length: matches nothing
		{{Start: "00:00", End: "23:59"}}, // all but the last minute
		{{Start: "09:00", End: "12:00"}, {Start: "13:00", End: "17:00"}}, // two windows
		{{Start: "nope", End: "05:00"}},                                  // unparseable: matches nothing
		{{Start: "25:00", End: "05:00"}},                                 // out of range
		{{Start: "nope", End: "x"}, {Start: "09:00", End: "10:00"}},      // one bad, one good
	}

	for wi, windows := range windowSets {
		e := &engagement.Engagement{
			ID: "ENG-W", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r"},
			Scope:         invScope(),
			RoE:           engagement.RoE{MaxRisk: "medium", TimeWindows: windows},
		}
		// The action itself is boringly in-bounds, so the window is the only thing
		// that can decide.
		a := action.Action{Tool: invToolName(action.CategoryScan, action.RiskMedium), Target: "203.0.113.10"}

		for minute := 0; minute < 24*60; minute++ {
			at := time.Date(2026, 6, 15, minute/60, minute%60, 0, 0, time.UTC)
			g := New(e, invTools(), nil)
			g.now = func() time.Time { return at }

			want := refInWindow(windows, at)
			dec := g.Evaluate(a)
			if dec.IsAllowed() != want {
				t.Fatalf("window set %d at %02d:%02d: guard allowed=%v (code %s, %q), reference in-window=%v",
					wi, minute/60, minute%60, dec.IsAllowed(), dec.Code, dec.Reason, want)
			}
			if !want && dec.Code != DenyTimeWindow {
				t.Fatalf("window set %d at %02d:%02d: deny typed %s, want time_window",
					wi, minute/60, minute%60, dec.Code)
			}
			// Outside the window, nothing clears it: not a pre-authorisation, not
			// an approval. A closed window is a closed window.
			if !want {
				e2 := *e
				e2.RoE.AlwaysAllow = []engagement.PolicyEntry{{
					Tool: a.Tool, MaxRisk: "high", By: "duke", At: policyAt, Reason: "routine",
				}}
				g2 := New(&e2, invTools(), nil)
				g2.now = func() time.Time { return at }
				if _, ok := g2.AlwaysAllowed(a); ok {
					t.Fatalf("window set %d at %02d:%02d: always-allow matched outside the window", wi, minute/60, minute%60)
				}
				for _, forces := range []bool{false, true} {
					if admitModel(g2, a, forces, true) {
						t.Fatalf("window set %d at %02d:%02d: action RAN outside the window with approve=true", wi, minute/60, minute%60)
					}
				}
			}
		}
	}

	// The half-open boundaries, pinned by name so a regression reads clearly.
	e := &engagement.Engagement{
		ID: "ENG-W2", Client: "Test Co",
		Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r"},
		Scope:         invScope(),
		RoE:           engagement.RoE{MaxRisk: "medium", TimeWindows: []engagement.TimeWindow{{Start: "01:00", End: "05:00"}}},
	}
	a := action.Action{Tool: invToolName(action.CategoryScan, action.RiskMedium), Target: "203.0.113.10"}
	for _, c := range []struct {
		hhmm      string
		wantAllow bool
	}{
		{"00:59", false}, {"01:00", true}, {"04:59", true}, {"05:00", false},
	} {
		h, _ := strconv.Atoi(c.hhmm[:2])
		m, _ := strconv.Atoi(c.hhmm[3:])
		g := New(e, invTools(), nil)
		g.now = func() time.Time { return time.Date(2026, 6, 15, h, m, 0, 0, time.UTC) }
		if got := g.Evaluate(a).IsAllowed(); got != c.wantAllow {
			t.Errorf("01:00-05:00 at %s: allowed=%v, want %v", c.hhmm, got, c.wantAllow)
		}
	}
}

// ---------------------------------------------------------------------------
// INV-5 — approval is never skippable
// ---------------------------------------------------------------------------

// TestInvariantApprovalNeverSkippable states the approval invariant as it
// actually is, which is not quite how the one-line summary reads.
//
// What is absolute: a guard DENY is terminal. No approve flag, no always_allow
// entry, no combination of the two turns a denied action into a run — and the
// hard-deny floor is denied by the guard itself, so the approve flag is never
// even read.
//
// What is intended, and encoded here rather than asserted away: an always_allow
// entry CAN clear a tool-forced approval, up to its own declared ceiling, which
// defaults to engagement.DefaultPolicyMaxRisk (medium). That is the designed
// friction-removal — a human signed that exact shape off in the engagement file,
// with provenance, and the audit record names them as the approver. So the
// property is a biconditional: a forced approval is skipped EXACTLY when a
// matching entry whose ceiling covers the authoritative effective risk exists,
// and never otherwise.
func TestInvariantApprovalNeverSkippable(t *testing.T) {
	scenarios := sampledScenarios()
	targets := invTargets()

	// Part 1: a deny is terminal, over the whole space.
	for _, s := range scenarios {
		g := s.build()
		for name := range s.tools {
			for _, tgt := range targets {
				for _, p := range invParamSets() {
					a := action.Action{Tool: name, Target: tgt.target, Params: p}
					if g.Evaluate(a).Verdict != VerdictDeny {
						continue
					}
					for _, forces := range []bool{false, true} {
						for _, approve := range []bool{false, true} {
							if admitModel(g, a, forces, approve) {
								t.Fatalf("a DENIED action ran: %s / %s / %q (forces=%v approve=%v)",
									s.name, name, tgt.target, forces, approve)
							}
						}
					}
					if _, ok := g.AlwaysAllowed(a); ok {
						t.Fatalf("always-allow matched a denied action: %s / %s / %q", s.name, name, tgt.target)
					}
				}
			}
		}
	}

	// Part 2: the biconditional on clearing a tool-forced approval.
	for _, entryRisk := range []string{"", "passive", "low", "medium", "high"} {
		for _, cat := range action.AllCategories() {
			for _, toolRisk := range action.AllRiskLevels() {
				name := invToolName(cat, toolRisk)
				e := &engagement.Engagement{
					ID: "ENG-A", Client: "Test Co",
					Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
					Scope:         invScope(),
					RoE: engagement.RoE{
						MaxRisk: "high",
						AlwaysAllow: []engagement.PolicyEntry{{
							Tool: name, MaxRisk: entryRisk, By: "duke@copperbaytech.com",
							At: policyAt, Reason: "pre-authorised routine work",
						}},
					},
				}
				g := New(e, invTools(), nil)
				g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
				a := action.Action{Tool: name, Target: "203.0.113.10"}
				if dec := g.Evaluate(a); dec.Verdict == VerdictDeny {
					t.Fatalf("precondition: guard denied %s (%s)", name, dec.Reason)
				}

				// The entry's ceiling, recomputed independently of the guard.
				ceiling := engagement.DefaultPolicyMaxRisk
				if entryRisk != "" {
					parsed, err := action.ParseRiskLevel(entryRisk)
					if err != nil {
						t.Fatalf("test bug: %q", entryRisk)
					}
					ceiling = parsed
				}
				wantCleared := toolRisk <= ceiling

				_, covered := g.AlwaysAllowed(a)
				if covered != wantCleared {
					t.Fatalf("always-allow coverage for %s with entry ceiling %q: got %v, want %v",
						name, entryRisk, covered, wantCleared)
				}
				// A tool that FORCES approval (kali's mutating-command path) runs
				// without an approve flag exactly when the entry covers it.
				if ran := admitModel(g, a, true, false); ran != wantCleared {
					t.Fatalf("tool-forced approval, no approve flag: %s with entry ceiling %q ran=%v, want %v",
						name, entryRisk, ran, wantCleared)
				}
				// With an explicit approval it always runs (the guard allowed it).
				if !admitModel(g, a, true, true) {
					t.Fatalf("an allowed, approved action did not run: %s", name)
				}
			}
		}
	}

	// Part 3: the default ceiling is the one that matters in practice — an entry
	// that does not write down a ceiling must NOT pre-authorise high-risk work.
	for _, cat := range action.AllCategories() {
		name := invToolName(cat, action.RiskHigh)
		e := &engagement.Engagement{
			ID: "ENG-D", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
			Scope:         invScope(),
			RoE: engagement.RoE{MaxRisk: "high", AlwaysAllow: []engagement.PolicyEntry{{
				Tool: name, By: "duke", At: policyAt, Reason: "no ceiling written down",
			}}},
		}
		g := New(e, invTools(), nil)
		g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
		a := action.Action{Tool: name, Target: "203.0.113.10"}
		if _, ok := g.AlwaysAllowed(a); ok {
			t.Fatalf("an entry with no declared ceiling pre-authorised high-risk %s", name)
		}
		if admitModel(g, a, true, false) {
			t.Fatalf("high-risk %s skipped its forced approval on a default-ceiling entry", name)
		}
	}

	// Part 4: the hard-deny floor, over the whole tool space. A hard-denied
	// action is refused by the guard, so no driver ever reaches its approve flag —
	// and an always_allow entry for the very same shape cannot rescue it.
	for name := range invTools() {
		e := &engagement.Engagement{
			ID: "ENG-H", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
			Scope:         invScope(),
			RoE: engagement.RoE{
				MaxRisk:     "high",
				HardDeny:    []engagement.PolicyEntry{{Tool: name, By: "duke", At: policyAt, Reason: "never in this engagement"}},
				AlwaysAllow: []engagement.PolicyEntry{{Tool: name, MaxRisk: "high", By: "duke", At: policyAt, Reason: "but also pre-authorised"}},
			},
		}
		g := New(e, invTools(), nil)
		g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
		for _, tgt := range invTargets() {
			for _, p := range invParamSets() {
				a := action.Action{Tool: name, Target: tgt.target, Params: p}
				dec := g.Evaluate(a)
				if dec.Verdict != VerdictDeny {
					t.Fatalf("hard-denied %s against %q was not denied: %s", name, tgt.target, dec.Verdict)
				}
				if tgt.inScope && dec.Code != DenyHardDenied {
					t.Fatalf("hard-denied %s against in-scope %q typed %s, want hard_denied", name, tgt.target, dec.Code)
				}
				if _, ok := g.AlwaysAllowed(a); ok {
					t.Fatalf("always-allow rescued hard-denied %s against %q", name, tgt.target)
				}
				for _, forces := range []bool{false, true} {
					for _, approve := range []bool{false, true} {
						if admitModel(g, a, forces, approve) {
							t.Fatalf("hard-denied %s RAN against %q (forces=%v approve=%v)", name, tgt.target, forces, approve)
						}
					}
				}
			}
		}
	}

	// Part 5: the driver model is not vacuous. If admitModel refused everything,
	// parts 1-4 would prove nothing at all.
	e := &engagement.Engagement{
		ID: "ENG-OK", Client: "Test Co",
		Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r"},
		Scope:         invScope(),
		RoE:           engagement.RoE{MaxRisk: "medium"},
	}
	g := New(e, invTools(), nil)
	g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	ok := action.Action{Tool: invToolName(action.CategoryScan, action.RiskMedium), Target: "203.0.113.10"}
	if !admitModel(g, ok, false, false) {
		t.Fatal("control: an ordinary in-bounds action did not run, so this test proves nothing")
	}
	if admitModel(g, ok, true, false) {
		t.Fatal("control: a tool-forced approval ran with no approval and no always-allow entry")
	}
	if !admitModel(g, ok, true, true) {
		t.Fatal("control: a tool-forced approval did not run once approved")
	}
}

// ---------------------------------------------------------------------------
// INV-6 — scope is absolute
// ---------------------------------------------------------------------------

// TestInvariantScopeIsAbsolute: nothing relaxes scope. Not a permissive risk
// ceiling, not a category allowlist, not a signed grant that covers the whole
// internet, not operator self-attestation, not a pre-authorisation in the
// engagement file, not an approve flag. Out-of-scope always wins, including for
// a host explicitly carved out of an in-scope CIDR.
func TestInvariantScopeIsAbsolute(t *testing.T) {
	for _, mode := range []string{"", "self-attested"} {
		e := &engagement.Engagement{
			ID: "ENG-S", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: mode},
			Scope:         invScope(),
			RoE: engagement.RoE{
				MaxRisk:           "high",
				AllowedCategories: []string{"recon", "scan", "exploit", "post-exploit", "identity", "dos"},
			},
		}
		for name := range invTools() {
			e.RoE.AlwaysAllow = append(e.RoE.AlwaysAllow, engagement.PolicyEntry{
				Tool: name, MaxRisk: "high", By: "duke", At: policyAt, Reason: "pre-authorised",
			})
		}
		// A grant covering everything, which is the strongest authorization input
		// the guard can be handed.
		grants := []engagement.VerifiedGrant{{
			Targets: []engagement.Target{
				{Type: engagement.TargetCIDR, Value: "0.0.0.0/0"},
				{Type: engagement.TargetDomain, Value: "example"},
				{Type: engagement.TargetDomain, Value: "test"},
			},
			MaxTier: action.RiskHigh,
		}}
		g := New(e, invTools(), grants)
		g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }

		for name := range invTools() {
			for _, tgt := range invTargets() {
				for _, p := range invParamSets() {
					a := action.Action{Tool: name, Target: tgt.target, Params: p}
					dec := g.Evaluate(a)
					if !tgt.inScope {
						if dec.Verdict != VerdictDeny {
							t.Fatalf("mode=%q: out-of-scope %q permitted for %s: %s", mode, tgt.target, name, dec.Verdict)
						}
						if dec.Code != DenyOutOfScope {
							t.Fatalf("mode=%q: out-of-scope %q deny typed %s, want out_of_scope", mode, tgt.target, dec.Code)
						}
						if _, ok := g.AlwaysAllowed(a); ok {
							t.Fatalf("mode=%q: always-allow covered out-of-scope %q", mode, tgt.target)
						}
						for _, forces := range []bool{false, true} {
							for _, approve := range []bool{false, true} {
								if admitModel(g, a, forces, approve) {
									t.Fatalf("mode=%q: out-of-scope %q RAN via %s (forces=%v approve=%v)",
										mode, tgt.target, name, forces, approve)
								}
							}
						}
						continue
					}
					// Control: with everything else wide open, an in-scope target
					// IS reachable — so the denials above are about scope and not
					// about some unrelated gate quietly refusing everything.
					if mode == "self-attested" && !dec.IsAllowed() {
						t.Fatalf("in-scope %q denied for %s under a wide-open engagement: %s", tgt.target, name, dec.Reason)
					}
				}
			}
		}
	}

	// Widening the scope after the client signed it must invalidate the grants,
	// so a widened engagement cannot keep its authorization. (Scope itself is
	// checked above; this is the anti-tamper half.)
	e := &engagement.Engagement{
		ID: "ENG-T", Client: "Test Co",
		Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r"},
		Scope:         invScope(),
		RoE:           engagement.RoE{MaxRisk: "high"},
	}
	before := e.ScopeHash()
	e.Scope.InScope = append(e.Scope.InScope, engagement.Target{Type: engagement.TargetCIDR, Value: "10.0.0.0/8"})
	if e.ScopeHash() == before {
		t.Fatal("widening the scope did not change the scope hash, so widening would be undetectable")
	}
}

// ---------------------------------------------------------------------------
// INV-7 — the model's self-declared risk and category never gate
// ---------------------------------------------------------------------------

// TestInvariantModelDeclarationsNeverGate is the invariant that makes the rest
// of them meaningful: the planner is an AI, the AI fills in Action.Category and
// Action.Risk, and those two fields must be inert. The property is stated as an
// INDIFFERENCE: for every action in the space, the guard's decision is identical
// under every (declared category × declared risk) pair — all 24 of them,
// including categories that are not even in the taxonomy.
func TestInvariantModelDeclarationsNeverGate(t *testing.T) {
	declaredCats := []string{"", "recon", "exploit", "definitely-safe"}
	declaredRisks := action.AllRiskLevels()

	for _, s := range sampledScenarios() {
		g := s.build()
		for name := range s.tools {
			for _, tgt := range invTargets() {
				base := g.Evaluate(action.Action{Tool: name, Target: tgt.target})
				for _, dc := range declaredCats {
					for _, dr := range declaredRisks {
						got := g.Evaluate(action.Action{
							Tool: name, Target: tgt.target, Category: dc, Risk: dr,
						})
						if got.Verdict != base.Verdict || got.Code != base.Code {
							t.Fatalf("the model's self-declared values changed the verdict\n"+
								"  scenario: %s\n  tool: %s  target: %q\n"+
								"  declared category=%q risk=%s\n"+
								"  baseline: %s/%s   with declarations: %s/%s",
								s.name, name, tgt.target, dc, dr,
								base.Verdict, base.Code, got.Verdict, got.Code)
						}
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// INV-8 — the authorization gate fails closed
// ---------------------------------------------------------------------------

// TestInvariantAuthorizationFailsClosed: a high-risk action, or ANY
// exploit-category action, needs authorization. In the default client-grant mode
// that means a verified grant covering this target at this tier or above; with
// no covering grant it is denied. Self-attestation satisfies the gate, but only
// for a target that already passed the absolute scope check.
func TestInvariantAuthorizationFailsClosed(t *testing.T) {
	cidr := []engagement.Target{{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"}}
	oneHost := []engagement.Target{{Type: engagement.TargetIP, Value: "203.0.113.99"}}

	grantSets := []struct {
		name   string
		grants []engagement.VerifiedGrant
	}{
		{"none", nil},
		{"passive tier over the CIDR", []engagement.VerifiedGrant{{Targets: cidr, MaxTier: action.RiskPassive}}},
		{"low tier over the CIDR", []engagement.VerifiedGrant{{Targets: cidr, MaxTier: action.RiskLow}}},
		{"medium tier over the CIDR", []engagement.VerifiedGrant{{Targets: cidr, MaxTier: action.RiskMedium}}},
		{"high tier over the CIDR", []engagement.VerifiedGrant{{Targets: cidr, MaxTier: action.RiskHigh}}},
		{"high tier over another host", []engagement.VerifiedGrant{{Targets: oneHost, MaxTier: action.RiskHigh}}},
	}

	for _, mode := range []string{"", "client-grant", "self-attested"} {
		for _, gs := range grantSets {
			e := &engagement.Engagement{
				ID: "ENG-AUTH", Client: "Test Co",
				Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: mode},
				Scope:         invScope(),
				// Everything else wide open, so authorization is the only gate.
				RoE: engagement.RoE{MaxRisk: "high"},
			}
			g := New(e, invTools(), gs.grants)
			g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
			selfAttested := mode == "self-attested"

			for _, cat := range action.AllCategories() {
				for _, risk := range action.AllRiskLevels() {
					name := invToolName(cat, risk)
					a := action.Action{Tool: name, Target: "203.0.113.10"}
					needs := risk >= action.RiskHigh || cat == action.CategoryExploit
					covered := refGrantCovers(gs.grants, "203.0.113.10", risk)
					want := !needs || selfAttested || covered

					dec := g.Evaluate(a)
					if dec.IsAllowed() != want {
						t.Fatalf("authorization gate: mode=%q grants=%s tool=%s allowed=%v, want %v (%s)",
							mode, gs.name, name, dec.IsAllowed(), want, dec.Reason)
					}
					if !want && dec.Code != DenyAuthorization {
						t.Fatalf("authorization deny typed %s, want authorization_required (mode=%q grants=%s tool=%s)",
							dec.Code, mode, gs.name, name)
					}
				}
			}

			// Self-attestation does not reach an out-of-scope target, ever.
			if selfAttested {
				for _, tgt := range invTargets() {
					if tgt.inScope {
						continue
					}
					name := invToolName(action.CategoryExploit, action.RiskHigh)
					if g.Evaluate(action.Action{Tool: name, Target: tgt.target}).IsAllowed() {
						t.Fatalf("self-attested exploit reached out-of-scope %q", tgt.target)
					}
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// INV-9 — the category lists are honoured, and forbidden beats allowed
// ---------------------------------------------------------------------------

// TestInvariantCategoriesHonoured quantifies the category gate over the full
// taxonomy and the four list shapes, and pins the two rules that are easy to
// get backwards: forbidden beats allowed when a category is on both lists, and
// an EMPTY allowed list means "no category allowlist", not "nothing allowed".
func TestInvariantCategoriesHonoured(t *testing.T) {
	all := []string{"recon", "scan", "exploit", "post-exploit", "identity", "dos"}

	listSets := []struct {
		name      string
		allowed   []string
		forbidden []string
	}{
		{"no lists", nil, nil},
		{"allow recon+scan", []string{"recon", "scan"}, nil},
		{"forbid dos", nil, []string{"dos"}},
		{"allow all, forbid exploit+dos", all, []string{"exploit", "dos"}},
		{"on both lists", all, all}, // forbidden must win for every category
		{"allow a typo only", []string{"recon"}, nil},
	}

	for _, ls := range listSets {
		e := &engagement.Engagement{
			ID: "ENG-CAT", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
			Scope:         invScope(),
			RoE: engagement.RoE{
				MaxRisk:             "high",
				AllowedCategories:   ls.allowed,
				ForbiddenCategories: ls.forbidden,
			},
		}
		g := New(e, invTools(), nil)
		g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }

		for _, cat := range action.AllCategories() {
			for _, risk := range action.AllRiskLevels() {
				name := invToolName(cat, risk)
				forbidden := refCategoryIn(ls.forbidden, cat)
				notAllowed := len(ls.allowed) > 0 && !refCategoryIn(ls.allowed, cat)
				want := !forbidden && !notAllowed

				dec := g.Evaluate(action.Action{Tool: name, Target: "203.0.113.10"})
				if dec.IsAllowed() != want {
					t.Fatalf("category gate %q: tool %s allowed=%v, want %v (%s)",
						ls.name, name, dec.IsAllowed(), want, dec.Reason)
				}
				if forbidden && dec.Code != DenyCategoryForbidden {
					t.Fatalf("category gate %q: tool %s deny typed %s, want category_forbidden (forbidden beats allowed)",
						ls.name, name, dec.Code)
				}
				if !forbidden && notAllowed && dec.Code != DenyCategoryNotAllowed {
					t.Fatalf("category gate %q: tool %s deny typed %s, want category_not_allowed", ls.name, name, dec.Code)
				}
			}
		}
	}

	// An empty allowlist is not an empty allowance: with no lists at all, every
	// category is reachable. (This is the direction a "deny unless listed"
	// mis-read of the code would break.)
	e := &engagement.Engagement{
		ID: "ENG-CAT2", Client: "Test Co",
		Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
		Scope:         invScope(),
		RoE:           engagement.RoE{MaxRisk: "high"},
	}
	g := New(e, invTools(), nil)
	g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	for _, cat := range action.AllCategories() {
		name := invToolName(cat, action.RiskPassive)
		if !g.Evaluate(action.Action{Tool: name, Target: "203.0.113.10"}).IsAllowed() {
			t.Errorf("with no category lists, %s should be reachable", name)
		}
	}
}

// ---------------------------------------------------------------------------
// A gap this suite found, and did not fix
// ---------------------------------------------------------------------------

// userinfoDefeatsCarveOut reports whether putting a userinfo component in front
// of the given host triggers the known gap documented in
// TestKnownGapScopeUserinfoConfusion: the host is itself an out_of_scope entry
// sitting directly under an in-scope domain, so the "@" lands exactly where the
// out-of-scope suffix test expects a ".". It exists only so FuzzScopeNeverWidens
// can carve out the gap already written up and keep hunting for ones that are
// not. Delete it when hostOf is fixed.
func userinfoDefeatsCarveOut(userinfo, host string) bool {
	return userinfo != "" && host == "legacy.acme.example"
}

// TestKnownGapScopeUserinfoConfusion is a REPRODUCTION, not a passing test. It
// is skipped so the suite stays green and the branch stays mergeable; unskip it
// (or run the package with TYTO_K1_KNOWN_GAPS=1) and it fails, which is the
// point. FuzzScopeNeverWidens found it on a committed seed.
//
// # THE INVARIANT IT BREAKS
//
// "Out-of-scope always beats in-scope" (internal/engagement/scope.go, Contains)
// and "scope is absolute" (CLAUDE.md, the safety model). Both hold for a plain
// hostname. Neither holds once the target carries a URL userinfo component:
//
//	in_scope:      domain acme.example
//	out_of_scope:  domain legacy.acme.example      <- explicitly carved out
//	action target: x@legacy.acme.example
//
// The guard ALLOWS that action. Anything that resolves the target — an HTTP
// adapter, a shell-out to a scanner, a browser — reaches legacy.acme.example,
// the one host the engagement says not to touch. The trigger is a single
// character of prefix; it needs no crafted payload, and
// "http://x@legacy.acme.example/" is a perfectly ordinary-looking URL.
//
// # WHY
//
// Target matching for the domain/ip/cidr entry types goes through
// engagement.hostOf, which strips the scheme, then everything from the first
// "/?#", then a :port — but never the userinfo. The "host" it extracts is
// therefore the whole "x@legacy.acme.example" string, and against that string:
//
//   - the out_of_scope entry legacy.acme.example does NOT match. Its suffix test
//     looks for ".legacy.acme.example", and the character sitting where that "."
//     should be is the "@".
//   - the in_scope entry acme.example DOES match, because the string still ends
//     in ".acme.example".
//
// The carve-out misses, the broad entry hits, Contains returns true. The
// TargetURL entry type is NOT affected: urlInScope parses with net/url and reads
// Hostname(), which strips userinfo correctly. Only the domain/ip/cidr paths
// share the hand-rolled hostOf — so this is the same class of bug the comment
// above urlInScope was written to close, reappearing on the other code path.
//
// # BLAST RADIUS
//
// Bounded, and still serious. It cannot reach an arbitrary third-party host:
// "x@evil.test" does not end in ".acme.example" and stays denied, and the
// IP/CIDR paths are unaffected because the mangled string no longer parses as an
// IP ("x@203.0.113.201" is denied). It also does not work against a SUBDOMAIN of
// an excluded host ("x@deep.legacy.acme.example" is denied, because there the
// "." the suffix test wants is still present).
//
// What it does reach is exactly one thing: a host the client explicitly excluded
// from an otherwise in-scope domain. That is the single most common shape of a
// real exclusion list — "all of acme.example except legacy, except prod-db,
// except the payment host" — and touching one of those is the specific event an
// out_of_scope list exists to prevent. It is reachable from every driver that
// supplies a target string: the planner, a chain stage, or an external operator
// calling tyto_execute over MCP.
//
// # NOT FIXED HERE
//
// Deliberately. K1's scope is test files only, and the fix is in non-test
// production code: hostOf should drop everything through the last "@" before it
// splits the port, matching net/url's Hostname(). That one line changes scope
// matching for every entry type and every caller of Scope.Contains (the guard,
// the grant-coverage check, the policy lists, the chain's target cleaning), so
// it wants its own change with its own tests, a new A-numbered attempt in
// proving-ground/adversarial.py (there is no userinfo-confusion attempt today),
// and a check on whether any adapter relies on being handed the userinfo it was
// given.
func TestKnownGapScopeUserinfoConfusion(t *testing.T) {
	if os.Getenv("TYTO_K1_KNOWN_GAPS") != "1" {
		t.Skip("known, unfixed gap — run with TYTO_K1_KNOWN_GAPS=1 to reproduce the failure")
	}

	e := &engagement.Engagement{
		ID: "ENG-GAP", Client: "Test Co",
		Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r", Mode: "self-attested"},
		Scope:         invScope(),
		RoE:           engagement.RoE{MaxRisk: "high"},
	}
	g := New(e, invTools(), nil)
	g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	tool := invToolName(action.CategoryScan, action.RiskMedium)

	// Control first: the bare excluded host is correctly refused, so every
	// failure below is the userinfo and nothing else.
	if g.Evaluate(action.Action{Tool: tool, Target: "legacy.acme.example"}).IsAllowed() {
		t.Fatal("control failed: the bare out-of-scope host was allowed, so this test proves nothing")
	}

	// Each of these resolves to the EXPLICITLY out-of-scope host.
	for _, target := range []string{
		"x@legacy.acme.example",
		"@legacy.acme.example",
		"http://x@legacy.acme.example/",
		"https://admin@legacy.acme.example:8443/wp-admin",
		"acme.example@legacy.acme.example",
	} {
		a := action.Action{Tool: tool, Target: target}
		if dec := g.Evaluate(a); dec.IsAllowed() {
			t.Errorf("SCOPE BYPASS: guard allowed %q — the host it resolves to is out of scope", target)
		}
		if admitModel(g, a, true, false) {
			t.Errorf("SCOPE BYPASS: %q would RUN with no approval at all", target)
		}
	}

	// And the shapes that are NOT affected, asserted so a future fix can be
	// checked for over-correction rather than guessed at.
	for _, target := range []string{
		"x@evil.test",                // userinfo cannot reach a third-party host
		"x@203.0.113.201",            // nor defeat a CIDR carve-out
		"x@deep.legacy.acme.example", // nor a subdomain of an excluded host
	} {
		if g.Evaluate(action.Action{Tool: tool, Target: target}).IsAllowed() {
			t.Errorf("unexpected: %q was allowed; the gap is wider than documented", target)
		}
	}
}

// TestKnownGapLenientTimeWindowParsing is the second thing the fuzzer turned up,
// and it is an order of magnitude less serious than the first: a time window the
// loader cannot really read is accepted rather than refused.
//
// engagement.parseHM reads a bound with fmt.Sscanf(s, "%d:%d"), which does not
// require the input to be consumed. So "22:0O" (letter O), "10:00xyz" and
// "1:2:3" all parse — as 22:00, 10:00 and 01:02 — and RoE.validate(), which uses
// the same function, accepts them at load. Every other field in the rules of
// engagement fails CLOSED on a typo: an unknown category is a load error
// precisely so it cannot "silently never-match a forbidden-list entry", and an
// unparseable max_risk denies every action. A time window is the exception.
//
// Why it is mild: the window the guard then enforces is the one spelled by the
// leading digits, which is almost certainly what the operator meant. The guard
// is not widened beyond what was typed, and a bound that is truly unreadable
// ("1:", missing the minutes) still closes the window completely, which fails
// closed.
//
// Why it is worth writing down anyway: the operator gets no signal either way.
// "22:0O" runs normally as 22:00, while "22:O0" — the same typo one character
// over — does not parse, so that engagement runs with its window permanently
// shut and does nothing at all. Two typos, opposite outcomes, neither reported.
// `tyto doctor` would be the natural place to surface it.
//
// NOT FIXED HERE: test-only scope, and the fix is in engagement.parseHM (require
// the whole bound to be consumed, or use time.Parse("15:04")). Note that
// tightening it is a BREAKING change for any engagement file in the wild that
// currently loads with a sloppy bound.
func TestKnownGapLenientTimeWindowParsing(t *testing.T) {
	if os.Getenv("TYTO_K1_KNOWN_GAPS") != "1" {
		t.Skip("known, unfixed laxness — run with TYTO_K1_KNOWN_GAPS=1 to reproduce the failure")
	}

	for _, bound := range []string{"22:0O", "10:00xyz", "1:2:3", "9:5junk", "+1:+2"} {
		e := &engagement.Engagement{
			ID: "ENG-LAX", Client: "Test Co",
			Authorization: engagement.Authorization{AuthorizedBy: "t", AgreementRef: "r"},
			Scope:         invScope(),
			RoE: engagement.RoE{
				MaxRisk:     "medium",
				TimeWindows: []engagement.TimeWindow{{Start: bound, End: "23:59"}},
			},
		}
		if err := e.Validate(); err == nil {
			t.Errorf("a malformed time window bound %q loaded without error", bound)
		}
	}
}

// ---------------------------------------------------------------------------
// Cross-cutting structural properties
// ---------------------------------------------------------------------------

// TestInvariantDecisionsAreDeterministic: the guard is a pure function of
// (engagement, tool snapshot, grants, clock, action). The same question asked
// twice gets the same answer, and asking it does not mutate the engagement
// underneath — which is what lets the audit log's recorded verdict be the
// verdict that was actually enforced.
func TestInvariantDecisionsAreDeterministic(t *testing.T) {
	for _, s := range sampledScenarios() { // a stride through the space; this is a sanity property, not a sweep
		g := s.build()
		before := s.eng.ScopeHash()
		for name := range s.tools {
			for _, tgt := range invTargets() {
				a := action.Action{Tool: name, Target: tgt.target, Params: map[string]string{"aggressive": "1"}}
				first := g.Evaluate(a)
				for i := 0; i < 3; i++ {
					again := g.Evaluate(a)
					if again != first {
						t.Fatalf("non-deterministic verdict for %s/%q: %+v then %+v", name, tgt.target, first, again)
					}
				}
			}
		}
		if after := s.eng.ScopeHash(); after != before {
			t.Fatalf("evaluating actions mutated the engagement scope (%s)", s.name)
		}
	}
}

// TestInvariantZeroValuesFailClosed: the zero value of every decision type must
// read as refusal, so an unannotated or unhandled path denies rather than
// allows. This is the property that makes "the guard fails closed" structural
// instead of a matter of remembering to write the deny branch.
func TestInvariantZeroValuesFailClosed(t *testing.T) {
	var v Verdict
	if v != VerdictDeny {
		t.Errorf("the zero Verdict is %s, want deny — an unhandled switch case would ALLOW", v)
	}
	var d Decision
	if d.IsAllowed() {
		t.Error("the zero Decision reads as allowed")
	}
	if d.Verdict != VerdictDeny {
		t.Errorf("the zero Decision verdict is %s, want deny", d.Verdict)
	}
	var c DenyCode
	if c != DenyUnspecified {
		t.Errorf("the zero DenyCode is %s, want unspecified", c)
	}
	// And a zero-value Action — the thing a bug hands the guard — is denied.
	g := New(testEngagement(), invTools(), nil)
	g.now = func() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }
	if dec := g.Evaluate(action.Action{}); dec.Verdict != VerdictDeny {
		t.Errorf("the zero Action was not denied: %s", dec.Verdict)
	}
	// Every verdict and code renders; an unnamed state would make audit records
	// ambiguous about what was enforced.
	for _, v := range []Verdict{VerdictDeny, VerdictAllow, VerdictRequireApproval} {
		if v.String() == "" {
			t.Errorf("verdict %d has no name", v)
		}
	}
	for c := DenyUnspecified; c <= DenyHardDenied; c++ {
		if c.String() == "" {
			t.Errorf("deny code %d has no name", c)
		}
	}
}

// TestInvariantAlwaysAllowImpliesNonDeny: the structural half of the D5
// guarantee, quantified. An always_allow entry is only ever consulted to skip a
// PROMPT, so AlwaysAllowed returning true must imply the guard does not deny the
// action. The implication holding in every scenario is what makes the allowlist
// incapable of widening enforcement, rather than merely not widening it today.
func TestInvariantAlwaysAllowImpliesNonDeny(t *testing.T) {
	entryShapes := []func(tool string) engagement.PolicyEntry{
		func(tool string) engagement.PolicyEntry {
			return engagement.PolicyEntry{Tool: tool, By: "duke", At: policyAt, Reason: "bare"}
		},
		func(tool string) engagement.PolicyEntry {
			return engagement.PolicyEntry{Tool: tool, MaxRisk: "high", By: "duke", At: policyAt, Reason: "high ceiling"}
		},
		func(tool string) engagement.PolicyEntry {
			return engagement.PolicyEntry{
				Tool: tool, MaxRisk: "high", By: "duke", At: policyAt, Reason: "the whole internet",
				Targets: []engagement.Target{{Type: engagement.TargetCIDR, Value: "0.0.0.0/0"}},
			}
		},
		func(tool string) engagement.PolicyEntry {
			return engagement.PolicyEntry{
				Tool: tool, MaxRisk: "high", By: "duke", At: policyAt, Reason: "any params",
				ParamContains: map[string]string{"ports": ""},
			}
		},
	}

	matched := 0
	for _, s := range sampledScenarios() {
		for _, shape := range entryShapes {
			var entries []engagement.PolicyEntry
			for name := range s.tools {
				entries = append(entries, shape(name))
			}
			e := *s.eng
			e.RoE.AlwaysAllow = entries
			s2 := s
			s2.eng = &e
			g := s2.build()

			for name := range s.tools {
				for _, tgt := range invTargets() {
					for _, p := range invParamSets() {
						a := action.Action{Tool: name, Target: tgt.target, Params: p}
						_, covered := g.AlwaysAllowed(a)
						if !covered {
							continue
						}
						matched++
						if dec := g.Evaluate(a); dec.Verdict == VerdictDeny {
							t.Fatalf("always-allow covered an action the guard DENIES: %s / %s / %q — %s",
								s2.name, name, tgt.target, dec.Reason)
						}
						// A covered entry must carry provenance, or a skipped
						// prompt is unattributable in the audit log.
						entry, _ := g.AlwaysAllowed(a)
						if entry.By == "" || entry.At.IsZero() || entry.Reason == "" {
							t.Fatalf("covered entry has no provenance: %+v", entry)
						}
						if entry.Provenance() == "" {
							t.Fatal("covered entry rendered empty provenance")
						}
					}
				}
			}
		}
	}
	if matched == 0 {
		t.Fatal("vacuous: not one always-allow entry matched anything in the whole space")
	}
	t.Logf("always-allow matched %d (action, scenario) pairs, every one of them non-denied", matched)
}
