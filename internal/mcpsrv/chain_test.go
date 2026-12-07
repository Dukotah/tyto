package mcpsrv

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
)

// The MCP door to the chain engine. These drive Server.Call, which is the same
// path a tools/call frame takes, so what is tested is the tool an agent actually
// gets rather than a Go method that happens to exist next to it.
//
// The e2e proof against a real adapter and a real HTTP lab lives in
// cmd/tyto/chain_test.go. What these cover is the part only this door has: the
// chain composed INLINE by a model with no file anywhere, and the finished
// chain's ledger reaching tyto_report and tyto_capabilities — which is the whole
// reason RecordChain exists. A chain whose ledger does not reach the report is a
// chain the range scorer reads as depth 0.

// tokenTool stands in for a recon adapter that discloses something later stages
// need. The fake is the adapter, not the chain: the guard, the dispatch, the
// audit writes, the proof gate and the ledger are all the production ones.
func tokenTool(out string) *fakeTool {
	return &fakeTool{name: "httpprobe", cat: action.CategoryRecon,
		risk: action.RiskPassive, out: out}
}

func TestChainRunToolExecutesStagesComposedInline(t *testing.T) {
	srv, sink := newTestServer(t, tokenTool("http://127.0.0.1:8080 -> 200 OK token=pv_abc123"))

	out, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id":   "CH-INLINE-1",
		"name": "inline: recon grants, unproven escalation grants nothing",
		"stages": `[
          {"id":"s1","name":"probe the edge",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
           "proof":"-> 200",
           "carries":[{"name":"token","pattern":"token=(\\S+)"}],
           "gains":[{"kind":"enumerate"}]},
          {"id":"s2","name":"present the carried token",
           "requires":[{"kind":"enumerate"}],
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080/vault?t=${token}"},
           "proof":"uid=0\\(root\\)",
           "gains":[{"kind":"command_exec"}]}
        ]`,
	})
	if isErr {
		t.Fatalf("tyto_chain_run reported an error: %s", out)
	}
	for _, want := range []string{"CH-INLINE-1", "1/2 stages succeeded", "depth 1/5",
		"Exploitation chains", "| enumerate | recon"} {
		if !strings.Contains(out, want) {
			t.Errorf("tyto_chain_run reply missing %q:\n%s", want, out)
		}
	}
	// The ledger must not carry the capability the second stage claimed and did
	// not prove. Its rows start with the bare kind; the stage ladder above names
	// it in the "gained" column on purpose, because the reader has to see what
	// was claimed and stopped.
	if strings.Contains(out, "| command_exec |") {
		t.Errorf("command_exec reached the ledger from a stage whose proof failed:\n%s", out)
	}

	// Carried state really was substituted before dispatch: the second stage's
	// target in the audit trail is the resolved one, not the ${token} template.
	trail := sink.String()
	if !strings.Contains(trail, "/vault?t=pv_abc123") {
		t.Errorf("the second stage was dispatched without the carried token; audit:\n%s", trail)
	}
	// The trail DOES also carry the unresolved "${token}" template, in the
	// chain_stage record, which logs the stage as the operator declared it. That
	// is the right thing to log there: it is what makes the record replayable.
	// What matters is that the DECISION record — the guard's ruling, and the
	// dispatch — carries the resolved value, asserted above.
	// Both stages were ruled on by the guard, and the ruling is in the trail.
	if n := strings.Count(trail, `"kind":"decision"`); n < 2 {
		t.Errorf("only %d guard decisions recorded for a 2-stage chain: a stage that "+
			"reached an adapter without a verdict is the one thing this driver may "+
			"never do; audit:\n%s", n, trail)
	}
	if !strings.Contains(trail, `"kind":"chain_stage"`) {
		t.Errorf("no chain_stage audit record; audit:\n%s", trail)
	}
}

// RecordChain is what carries the chain's ledger out of the run and into the
// deliverable. Without it, tyto_report renders depth 0 on a run that really
// crossed a tier, and tyto_capabilities tells the agent it holds nothing.
func TestChainRunReachesReportAndCapabilities(t *testing.T) {
	srv, _ := newTestServer(t, tokenTool("http://127.0.0.1:8080 -> 200 OK"))

	if _, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-LEDGER-1",
		"stages": `[{"id":"s1","name":"probe the edge",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
           "proof":"-> 200","gains":[{"kind":"enumerate"}]}]`,
	}); isErr {
		t.Fatal("tyto_chain_run failed")
	}
	if len(srv.Chains()) != 1 {
		t.Fatalf("the finished chain was not recorded on the session: %d chains", len(srv.Chains()))
	}

	caps, _ := srv.Call(context.Background(), "tyto_capabilities", nil)
	for _, want := range []string{"enumerate", "CH-LEDGER-1/s1", "CHAIN DEPTH: 1/5"} {
		if !strings.Contains(caps, want) {
			t.Errorf("tyto_capabilities missing %q:\n%s", want, caps)
		}
	}

	md, _ := srv.Call(context.Background(), "tyto_report", map[string]any{"format": "md"})
	for _, want := range []string{"Exploitation chains", "Chain depth: **1/5**"} {
		if !strings.Contains(md, want) {
			t.Errorf("tyto_report (md) missing %q:\n%s", want, md)
		}
	}
	js, _ := srv.Call(context.Background(), "tyto_report", map[string]any{"format": "json"})
	for _, want := range []string{`"chains"`, `"CH-LEDGER-1"`, `"depth": 1`} {
		if !strings.Contains(js, want) {
			t.Errorf("tyto_report (json) missing %q — this is the form the "+
				"proving-ground scorer reads chain depth from:\n%s", want, js)
		}
	}
}

// A chain naming a tool nobody armed is refused before its first stage, and a
// malformed chain is refused before anything is wired up. Fail closed, early.
func TestChainRunRefusesWhatCannotRun(t *testing.T) {
	srv, _ := newTestServer(t, tokenTool("200 OK"))
	ctx := context.Background()

	out, isErr := srv.Call(ctx, "tyto_chain_run", map[string]any{
		"id": "CH-BAD-TOOL",
		"stages": `[{"id":"s1","action":{"tool":"not-armed","target":"http://127.0.0.1:8080"},
           "gains":[{"kind":"command_exec"}]}]`,
	})
	if !isErr || !strings.Contains(out, "no such tool") {
		t.Errorf("an unregistered tool was not refused: isErr=%v\n%s", isErr, out)
	}

	out, isErr = srv.Call(ctx, "tyto_chain_run", map[string]any{
		"id": "CH-BAD-KIND",
		"stages": `[{"id":"s1","action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
           "gains":[{"kind":"root_on_everything"}]}]`,
	})
	if !isErr || !strings.Contains(out, "unknown capability kind") {
		t.Errorf("a chain claiming a capability kind that does not exist was not "+
			"refused: isErr=%v\n%s", isErr, out)
	}

	out, isErr = srv.Call(ctx, "tyto_chain_run", map[string]any{})
	if !isErr || !strings.Contains(out, "chain") {
		t.Errorf("a call naming no chain at all was not refused: isErr=%v\n%s", isErr, out)
	}

	if len(srv.Chains()) != 0 {
		t.Errorf("a refused chain was recorded on the session: %+v", srv.Chains())
	}
}

// A stage that steps off the engagement is DENIED at the stage boundary, the
// chain halts there, the adapter is never reached, and nothing is granted. This
// is tested through the DRIVER and not just the executor because the driver is a
// new way to reach an adapter, and a new way to reach an adapter is a new way to
// get past the guard if nobody checks.
func TestChainRunDeniesAnOutOfScopeStageAndGrantsNothing(t *testing.T) {
	tl := tokenTool("http://127.0.0.1:8080 -> 200 OK neighbour=10.0.0.5")
	srv, sink := newTestServer(t, tl)

	out, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-OFFSCOPE-1",
		"stages": `[
          {"id":"s1","name":"in-scope recon",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
           "proof":"-> 200",
           "carries":[{"name":"next","pattern":"neighbour=(\\S+)"}],
           "gains":[{"kind":"enumerate"}]},
          {"id":"s2","name":"follow the neighbour off the engagement",
           "requires":[{"kind":"enumerate"}],
           "action":{"tool":"httpprobe","target":"http://${next}/"},
           "gains":[{"kind":"command_exec"}]}
        ]`,
	})
	if isErr {
		t.Fatalf("tyto_chain_run errored: %s", out)
	}
	if !strings.Contains(out, "STOPPED at stage s2") || !strings.Contains(out, "DENIED") {
		t.Errorf("the off-scope stage was not reported as a denial that stopped the "+
			"chain:\n%s", out)
	}
	if tl.called != 1 {
		t.Fatalf("the adapter was executed %d time(s): the denied stage reached the "+
			"tool. The off-scope target only appears AFTER substitution, which is "+
			"exactly the case a plan-time-only check misses", tl.called)
	}
	if strings.Contains(out, "| command_exec |") {
		t.Errorf("a denied stage granted its capability:\n%s", out)
	}
	if !strings.Contains(sink.String(), `"kind":"chain_stage_denied"`) {
		t.Errorf("the denial is not in the audit trail:\n%s", sink.String())
	}
}

// A stage whose TOOL forces approval (the kali pattern: any mutating command) is
// blocked where that gate lives, inside the single-action path. The stage fails,
// the chain halts, nothing is granted, and the request is left in the durable
// queue for the operator to clear out of band. See the note in chain.go on why
// this reads "failed" rather than "held".
func TestChainRunCannotRunPastAToolForcedApprovalGate(t *testing.T) {
	gated := &gatedTool{fakeTool{name: "httpprobe", cat: action.CategoryRecon,
		risk: action.RiskPassive, out: "http://127.0.0.1:8080 -> 200 OK"}}
	srv, _ := newTestServer(t, gated)

	out, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-GATED-1",
		"stages": `[{"id":"s1","name":"a stage whose tool demands sign-off",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
           "proof":"-> 200","gains":[{"kind":"enumerate"}]}]`,
	})
	if isErr {
		t.Fatalf("tyto_chain_run errored: %s", out)
	}
	if gated.called != 0 {
		t.Fatalf("the gated adapter executed %d time(s) without a sign-off", gated.called)
	}
	if !strings.Contains(out, "FAILED at stage s1") {
		t.Errorf("the gated stage was not reported as stopping the chain:\n%s", out)
	}
	if strings.Contains(out, "| enumerate |") {
		t.Errorf("a stage that never ran granted its capability:\n%s", out)
	}
	if p := srv.Approvals().Pending(); len(p) != 1 {
		t.Fatalf("the block left %d pending approval request(s), want 1: without a "+
			"durable request the operator has no way to clear the gate and re-run "+
			"the chain", len(p))
	}
}

// tyto_chain_show runs nothing. It is what an agent reads before deciding to
// dispatch, and a read that executes is not a read.
func TestChainShowToolRunsNothing(t *testing.T) {
	tl := tokenTool("http://127.0.0.1:8080 -> 200 OK")
	srv, _ := newTestServer(t, tl)
	ctx := context.Background()

	out, isErr := srv.Call(ctx, "tyto_chain_show", nil)
	if isErr {
		t.Fatalf("tyto_chain_show errored on an empty session: %s", out)
	}
	if !strings.Contains(out, "no chains have been run") {
		t.Errorf("empty-session reply = %q", out)
	}

	if _, isErr := srv.Call(ctx, "tyto_chain_run", map[string]any{
		"id": "CH-SHOW-1",
		"stages": `[{"id":"s1","name":"probe the edge",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080"},
           "proof":"-> 200","gains":[{"kind":"enumerate"}]}]`,
	}); isErr {
		t.Fatal("tyto_chain_run failed")
	}
	ran := tl.called

	out, isErr = srv.Call(ctx, "tyto_chain_show", nil)
	if isErr {
		t.Fatalf("tyto_chain_show: %s", out)
	}
	if !strings.Contains(out, "CH-SHOW-1") && !strings.Contains(out, "probe the edge") {
		t.Errorf("tyto_chain_show did not render the session's chain:\n%s", out)
	}
	if tl.called != ran {
		t.Errorf("tyto_chain_show executed the adapter %d more time(s): it is read-only",
			tl.called-ran)
	}
}
