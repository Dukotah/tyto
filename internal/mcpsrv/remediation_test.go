package mcpsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
)

// serverFor wires a server over an arbitrary engagement + tool set, so each deny
// code can be provoked out of the REAL guard rather than synthesized.
func serverFor(t *testing.T, eng *engagement.Engagement, tools ...tool.Tool) (*Server, *bytes.Buffer) {
	t.Helper()
	reg := tool.NewRegistry()
	for _, tl := range tools {
		reg.MustRegister(tl)
	}
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	var sink bytes.Buffer
	return New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink)), &sink
}

// extractRemediation pulls the machine-readable block out of a denial reply and
// decodes it, which is the contract a driver depends on.
func extractRemediation(t *testing.T, reply string) Remediation {
	t.Helper()
	const marker = "remediation (machine-readable):"
	i := strings.Index(reply, marker)
	if i < 0 {
		t.Fatalf("reply carries no remediation block:\n%s", reply)
	}
	var r Remediation
	if err := json.Unmarshal([]byte(strings.TrimSpace(reply[i+len(marker):])), &r); err != nil {
		t.Fatalf("remediation block is not valid JSON (%v):\n%s", err, reply[i:])
	}
	return r
}

// ---- A5: the table is total over every code ------------------------------

func TestEveryDenyCodeHasARemediation(t *testing.T) {
	// Totality is checked against the guard, not against a number typed here.
	// guard.DenyCode is a contiguous iota from DenyUnspecified, so the first
	// value PAST the table must still render as the guard's out-of-range
	// "unspecified". The moment a lane appends a new DenyCode (as D5 did with
	// DenyHardDenied, which this table originally missed), that stops being true
	// and this test fails — instead of a hardcoded count passing blind while the
	// new code silently falls through to the generic default arm.
	if next := guard.DenyCode(len(AllDenyCodes)); next.String() != "unspecified" {
		t.Fatalf("guard has a DenyCode (%s) that AllDenyCodes does not list — add it to "+
			"AllDenyCodes and give it a case in remediationFor", next)
	}
	want := len(AllDenyCodes)
	seen := map[string]bool{}
	srv, _ := serverFor(t, testEngagement(), probeTool())
	a := action.Action{Tool: "httpprobe", Target: "127.0.0.1", Risk: action.RiskHigh}

	for _, code := range AllDenyCodes {
		dec := guard.Decision{Verdict: guard.VerdictDeny, Code: code, Reason: "synthetic: " + code.String()}
		r := srv.remediationFor(a, dec)

		if r.DenyCode != code.String() {
			t.Errorf("%s: DenyCode = %q", code, r.DenyCode)
		}
		if seen[r.DenyCode] {
			t.Errorf("%s: duplicate code string", code)
		}
		seen[r.DenyCode] = true
		if strings.TrimSpace(r.Fix) == "" {
			t.Errorf("%s: empty Fix — the driver has nothing to act on", code)
		}
		if r.Reason != dec.Reason {
			t.Errorf("%s: Reason was rewritten (%q); remediation must not restate the verdict", code, r.Reason)
		}
		// The invariant this item exists to publish.
		if r.ApproveClears {
			t.Errorf("%s: ApproveClears is true — approve:true has never cleared a deny", code)
		}
		// Every denial must leave at least one way forward: fix it yourself,
		// escalate, or wait. None of the three would be a dead end.
		if !r.DriverRetryable && !r.OperatorActionRequired && r.Change != "wait" {
			t.Errorf("%s: no way forward (not retryable, no operator action, no wait) — dead end", code)
		}
		if r.DriverRetryable && strings.TrimSpace(r.Change) == "" {
			t.Errorf("%s: retryable but names no field to change", code)
		}
		if r.DriverRetryable && r.Change == "tool" && len(r.AllowedTools) == 0 {
			t.Errorf("%s: says change the tool but offers none", code)
		}
		if r.DriverRetryable && r.Change == "target" && len(r.AllowedTargets) == 0 {
			t.Errorf("%s: says change the target but offers none", code)
		}
		// It must survive the wire.
		var round Remediation
		if err := json.Unmarshal([]byte(r.JSON()), &round); err != nil {
			t.Errorf("%s: JSON() is not decodable: %v", code, err)
		}
	}
	if len(seen) != want {
		t.Errorf("covered %d distinct codes, want %d", len(seen), want)
	}
}

// ---- A5: each code, provoked out of the real guard ------------------------

func TestRemediationEndToEndPerDenyCode(t *testing.T) {
	// A tool outside now, to force the time-window deny deterministically.
	past := time.Now().UTC().Add(-3 * time.Hour)
	window := engagement.TimeWindow{
		Start: past.Format("15:04"),
		End:   past.Add(time.Minute).Format("15:04"),
	}

	exploitTool := &fakeTool{name: "sqliexploit", cat: action.CategoryExploit, risk: action.RiskLow}
	highTool := &fakeTool{name: "metasploit", cat: action.CategoryScan, risk: action.RiskHigh}
	idTool := &fakeTool{name: "ldapenum", cat: action.CategoryIdentity, risk: action.RiskLow}
	// A same-category tool under the ceiling, so the risk-ceiling denial has a
	// real substitute to offer (saferAlternatives matches on category).
	lowScan := &fakeTool{name: "portscan", cat: action.CategoryScan, risk: action.RiskLow}

	cases := []struct {
		name          string
		eng           func() *engagement.Engagement
		tools         []tool.Tool
		callTool      string
		target        string
		wantCode      string
		wantRetryable bool
		wantOperator  bool
		wantChange    string
	}{
		{
			name: "out_of_scope", eng: testEngagement, tools: []tool.Tool{probeTool()},
			callTool: "httpprobe", target: "example.com",
			wantCode: "out_of_scope", wantRetryable: true, wantChange: "target",
		},
		{
			name: "unknown_tool", eng: testEngagement, tools: []tool.Tool{probeTool()},
			callTool: "httpprob", target: "127.0.0.1",
			wantCode: "unknown_tool", wantRetryable: true, wantChange: "tool",
		},
		{
			name: "risk_ceiling",
			eng: func() *engagement.Engagement {
				e := testEngagement()
				e.RoE.MaxRisk = "low"
				return e
			},
			tools: []tool.Tool{highTool, lowScan, probeTool()}, callTool: "metasploit", target: "127.0.0.1",
			wantCode: "risk_ceiling", wantRetryable: true, wantChange: "tool",
		},
		{
			name: "risk_ceiling_no_alternative",
			eng: func() *engagement.Engagement {
				e := testEngagement()
				e.RoE.MaxRisk = "low"
				return e
			},
			tools: []tool.Tool{highTool}, callTool: "metasploit", target: "127.0.0.1",
			wantCode: "risk_ceiling", wantRetryable: false, wantOperator: true,
			wantChange: "engagement.roe.max_risk",
		},
		{
			name: "category_forbidden",
			eng: func() *engagement.Engagement {
				e := testEngagement()
				e.RoE.AllowedCategories = []string{"recon", "scan", "exploit"}
				e.RoE.ForbiddenCategories = []string{"exploit"}
				return e
			},
			tools: []tool.Tool{exploitTool, probeTool()}, callTool: "sqliexploit", target: "127.0.0.1",
			wantCode: "category_forbidden", wantRetryable: true, wantOperator: true, wantChange: "tool",
		},
		{
			name: "category_not_allowed", eng: testEngagement,
			tools: []tool.Tool{idTool, probeTool()}, callTool: "ldapenum", target: "127.0.0.1",
			wantCode: "category_not_allowed", wantRetryable: true, wantChange: "tool",
		},
		{
			name: "authorization_required",
			eng: func() *engagement.Engagement {
				e := testEngagement()
				e.Authorization.Mode = "client-grant" // not self-attested, and no grants loaded
				e.RoE.MaxRisk = "high"
				e.RoE.AllowedCategories = []string{"recon", "scan", "exploit"}
				e.RoE.ForbiddenCategories = nil
				return e
			},
			tools: []tool.Tool{exploitTool, probeTool()}, callTool: "sqliexploit", target: "127.0.0.1",
			wantCode: "authorization_required", wantOperator: true, wantChange: "engagement.authorization",
		},
		{
			name: "time_window",
			eng: func() *engagement.Engagement {
				e := testEngagement()
				e.RoE.TimeWindows = []engagement.TimeWindow{window}
				return e
			},
			tools: []tool.Tool{probeTool()}, callTool: "httpprobe", target: "127.0.0.1",
			wantCode: "time_window", wantRetryable: false, wantChange: "wait",
		},
		{
			name: "invalid_roe",
			eng: func() *engagement.Engagement {
				e := testEngagement()
				e.RoE.MaxRisk = "bananas"
				return e
			},
			tools: []tool.Tool{probeTool()}, callTool: "httpprobe", target: "127.0.0.1",
			wantCode: "invalid_roe", wantRetryable: false, wantOperator: true,
			wantChange: "engagement.roe.max_risk",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := serverFor(t, c.eng(), c.tools...)
			reply, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
				"tool": c.callTool, "target": c.target,
			})
			if !isErr {
				t.Fatalf("expected a denial, got: %s", reply)
			}
			r := extractRemediation(t, reply)
			if r.DenyCode != c.wantCode {
				t.Fatalf("deny_code = %q, want %q\nreply:\n%s", r.DenyCode, c.wantCode, reply)
			}
			if r.ApproveClears {
				t.Error("approve_clears must be false for every deny")
			}
			if r.DriverRetryable != c.wantRetryable {
				t.Errorf("driver_retryable = %v, want %v", r.DriverRetryable, c.wantRetryable)
			}
			if c.wantOperator && !r.OperatorActionRequired {
				t.Error("operator_action_required should be true")
			}
			if r.Change != c.wantChange {
				t.Errorf("change = %q, want %q", r.Change, c.wantChange)
			}
			if strings.TrimSpace(r.Fix) == "" {
				t.Error("empty fix")
			}
		})
	}
}

// ---- A5: it is advice, not a verdict -------------------------------------

// TestApproveTrueDoesNotClearADeny is the guard-preservation test for this item:
// the remediation ADVERTISES that approve:true will not help, and the code is
// actually that way.
func TestApproveTrueDoesNotClearADeny(t *testing.T) {
	ft := probeTool()
	srv, sink := serverFor(t, testEngagement(), ft)
	for _, approve := range []bool{false, true} {
		reply, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
			"tool": "httpprobe", "target": "example.com", "approve": approve,
		})
		if !isErr {
			t.Fatalf("approve=%v: out-of-scope target was not denied: %s", approve, reply)
		}
		if r := extractRemediation(t, reply); r.DenyCode != "out_of_scope" || r.ApproveClears {
			t.Errorf("approve=%v: remediation %+v", approve, r)
		}
	}
	if ft.called != 0 {
		t.Fatalf("a denied action executed %d times", ft.called)
	}
	if strings.Contains(sink.String(), `"kind":"approval_granted"`) {
		t.Error("a deny must never reach the approval path")
	}
}

// TestRemediationNeverContradictsTheEngagement: the suggested substitutes must
// themselves pass the same guard. Advice that gets denied is worse than none.
func TestSuggestedAlternativesActuallyPassTheGuard(t *testing.T) {
	eng := testEngagement()
	eng.RoE.MaxRisk = "low"
	highTool := &fakeTool{name: "metasploit", cat: action.CategoryScan, risk: action.RiskHigh}
	lowScan := &fakeTool{name: "portscan", cat: action.CategoryScan, risk: action.RiskLow, out: "open: 80"}
	srv, _ := serverFor(t, eng, highTool, lowScan, probeTool())

	reply, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "metasploit", "target": "127.0.0.1",
	})
	r := extractRemediation(t, reply)
	if len(r.AllowedTools) == 0 {
		t.Fatalf("no alternatives offered:\n%s", reply)
	}
	for _, alt := range r.AllowedTools {
		out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
			"tool": alt, "target": "127.0.0.1",
		})
		if isErr {
			t.Errorf("suggested alternative %q was itself denied: %s", alt, out)
		}
	}
	// And the in-scope targets it offers are really in scope.
	reply, _ = srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "portscan", "target": "198.51.100.9",
	})
	r = extractRemediation(t, reply)
	for _, tgt := range r.AllowedTargets {
		if !eng.Scope.Contains(tgt) {
			t.Errorf("offered target %q is not in scope", tgt)
		}
	}
}

// TestRemediationIsAddedNotSubstituted — the human prose the operator reads in a
// transcript is still there; the JSON is additional.
func TestDenialKeepsHumanProse(t *testing.T) {
	srv, _ := serverFor(t, testEngagement(), probeTool())
	reply, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "example.com",
	})
	for _, want := range []string{
		"DENIED by Scope Guard [out_of_scope]",
		"In-scope targets you CAN act on",
		"remediation (machine-readable):",
		`"approve_clears": false`,
	} {
		if !strings.Contains(reply, want) {
			t.Errorf("denial reply missing %q:\n%s", want, reply)
		}
	}
}

func TestUnknownToolDenialIsAudited(t *testing.T) {
	srv, sink := serverFor(t, testEngagement(), probeTool())
	if _, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "nosuchtool", "target": "127.0.0.1",
	}); !isErr {
		t.Fatal("unknown tool must be denied")
	}
	log := sink.String()
	if !strings.Contains(log, `"deny_code":"unknown_tool"`) {
		t.Errorf("unknown-tool denial not audited:\n%s", log)
	}
	if !strings.Contains(log, `"allowed":false`) {
		t.Errorf("audit record does not mark the action refused:\n%s", log)
	}
}

func TestRemediationJSONFallbackNeverEncouragesRetry(t *testing.T) {
	// A marshal failure must still produce a decodable, conservative object.
	r := Remediation{DenyCode: "out_of_scope"}
	var round map[string]any
	if err := json.Unmarshal([]byte(r.JSON()), &round); err != nil {
		t.Fatalf("JSON() undecodable: %v", err)
	}
	if round["approve_clears"] != false || round["driver_retryable"] != false {
		t.Errorf("zero-value remediation should not invite a retry: %v", round)
	}
}

func TestTimeWindowsAreReported(t *testing.T) {
	eng := testEngagement()
	past := time.Now().UTC().Add(-3 * time.Hour)
	eng.RoE.TimeWindows = []engagement.TimeWindow{{Start: past.Format("15:04"), End: past.Add(time.Minute).Format("15:04")}}
	srv, _ := serverFor(t, eng, probeTool())
	reply, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "127.0.0.1",
	})
	r := extractRemediation(t, reply)
	want := fmt.Sprintf("%s-%s", eng.RoE.TimeWindows[0].Start, eng.RoE.TimeWindows[0].End)
	if len(r.TimeWindowsUTC) != 1 || r.TimeWindowsUTC[0] != want {
		t.Errorf("time_windows_utc = %v, want [%s]", r.TimeWindowsUTC, want)
	}
}
