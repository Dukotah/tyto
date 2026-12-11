package mcpsrv

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
)

func ctfServer(t *testing.T, tools ...tool.Tool) *Server {
	t.Helper()
	reg := tool.NewRegistry()
	for _, tl := range tools {
		reg.MustRegister(tl)
	}
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	eng := testEngagement()
	eng.Mode = "ctf"
	eng.Contest = &engagement.Contest{
		Event: "Test CTF 2026", RulesURL: "https://example.invalid/rules",
		AutomationPermitted: true,
	}
	eng.Authorization.Mode = "self-attested"
	eng.ApplyCTFPreset()
	var sink strings.Builder
	return New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink))
}

// The CTF deliverable is a flag, and it has to arrive with provenance: at an
// event the operator's real problem is keeping track of forty of them across
// twenty challenges while an agent works in parallel.
func TestFlagsAreCollectedFromToolOutputWithProvenance(t *testing.T) {
	srv := ctfServer(t, &fakeTool{name: "httpprobe", cat: action.CategoryRecon,
		risk: action.RiskPassive, out: "200 OK\nnotes: flag{captured_from_the_box}\n"})

	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "http://127.0.0.1:8080/", "rationale": "recon",
	})
	if isErr {
		t.Fatalf("execute: %s", out)
	}
	flags, isErr := srv.Call(context.Background(), "tyto_flags", map[string]any{})
	if isErr {
		t.Fatalf("tyto_flags: %s", flags)
	}
	if !strings.Contains(flags, "flag{captured_from_the_box}") {
		t.Fatalf("the flag was not collected:\n%s", flags)
	}
	if !strings.Contains(flags, "httpprobe") {
		t.Errorf("no provenance in the listing:\n%s", flags)
	}
	// It must not overclaim: these are candidates.
	if !strings.Contains(flags, "CANDIDATE") {
		t.Errorf("the listing reads as confirmed captures:\n%s", flags)
	}
}

// The classic competition mistake: a challenge echoes your payload and you
// submit your own input to the scoreboard.
func TestAnEchoedPayloadIsMarked(t *testing.T) {
	srv := ctfServer(t, &fakeTool{name: "httpprobe", cat: action.CategoryRecon,
		risk: action.RiskPassive, out: "you searched for flag{my_own_probe}"})

	if out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "http://127.0.0.1:8080/",
		"params": map[string]any{"q": "flag{my_own_probe}"}, "rationale": "probe",
	}); isErr {
		t.Fatalf("execute: %s", out)
	}
	flags, _ := srv.Call(context.Background(), "tyto_flags", map[string]any{})
	if !strings.Contains(flags, "coming back") {
		t.Fatalf("the reflected payload was not flagged as an echo:\n%s", flags)
	}
}

// On a client engagement a flag is not a thing that exists, and the answer
// should say that rather than "none found" — an agent that asked deserves to
// know it asked the wrong question.
func TestFlagsOnANonCTFEngagementSaysSo(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	out, isErr := srv.Call(context.Background(), "tyto_flags", map[string]any{})
	if isErr {
		t.Fatalf("tyto_flags errored: %s", out)
	}
	if !strings.Contains(out, "NOT A CTF ENGAGEMENT") {
		t.Fatalf("a client engagement returned a flag listing:\n%s", out)
	}
	if !strings.Contains(out, "tyto_report") {
		t.Errorf("the answer does not point at the right deliverable:\n%s", out)
	}
}

// ctf mode must not change what the guard enforces about SCOPE. This is the
// line: at an event the scoreboard, the infrastructure and other teams' boxes
// are all out of scope, and a confused or prompt-injected agent is exactly the
// thing that would reach for them.
func TestCTFModeStillRefusesAnOutOfScopeTarget(t *testing.T) {
	srv := ctfServer(t, &fakeTool{name: "httpprobe", cat: action.CategoryRecon,
		risk: action.RiskPassive, out: "200 OK flag{should_never_be_reached}"})

	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "http://10.11.12.13/", "rationale": "out of scope",
	})
	if !isErr && !strings.Contains(out, "DENIED") && !strings.Contains(out, "out_of_scope") {
		t.Fatalf("ctf mode ran an action against an out-of-scope target:\n%s", out)
	}
	flags, _ := srv.Call(context.Background(), "tyto_flags", map[string]any{})
	if strings.Contains(flags, "should_never_be_reached") {
		t.Fatal("a flag was collected from an action the guard should have refused")
	}
}
