package mcpsrv

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
)

// The driver half of "a granted capability is a finding". internal/chain derives
// the findings and mints nothing; this file is what proves they actually reach
// the state, and therefore the report an operator or a scorer reads.
//
// The defect being covered: a stage whose adapter emits no finding — which is
// most of a ladder, because an adapter speaks about its own invocation and not
// about the rung — granted a capability that no finding in the report supported.

// quietTool succeeds and reports NOTHING. It is the shape that caused the split:
// cmdexec confirms injection on a parameter once and is silent for every later
// stage that uses the same shell.
func quietTool(out string) *fakeTool {
	return &fakeTool{name: "httpprobe", cat: action.CategoryRecon,
		risk: action.RiskPassive, out: out}
}

func TestChainGrantContributesAFindingToTheReport(t *testing.T) {
	srv, _ := newTestServer(t, quietTool("uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n"+
		"uid=0(root) gid=0(root) groups=0(root)"))

	out, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-GRANT-1", "name": "a rung whose adapter says nothing",
		"stages": `[
          {"id":"s1-privesc","name":"escalate",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080/diag"},
           "proof":"uid=0\\(root\\)",
           "gains":[{"kind":"enumerate"}]}
        ]`,
	})
	if isErr {
		t.Fatalf("tyto_chain_run reported an error: %s", out)
	}

	// The finding is in the state, so it is in the report and in tyto_findings.
	fs := srv.State().Findings()
	if len(fs) != 1 {
		t.Fatalf("state holds %d findings, want the 1 the grant contributed: a ledger\n"+
			"claim with no finding behind it is the split this exists to close", len(fs))
	}
	f := fs[0]
	if !strings.Contains(f.Evidence, "uid=0(root)") {
		t.Errorf("finding evidence = %q, want the stage's own output", f.Evidence)
	}
	if f.Prov.Action != "CH-GRANT-1/s1-privesc" {
		t.Errorf("Prov.Action = %q, want the stage that granted the capability", f.Prov.Action)
	}

	rep, isErr := srv.Call(context.Background(), "tyto_report", map[string]any{"format": "md"})
	if isErr {
		t.Fatalf("tyto_report errored: %s", rep)
	}
	if !strings.Contains(rep, "Capability proven by chain stage s1-privesc") {
		t.Errorf("the capability finding did not reach the report:\n%s", rep)
	}
	// And the report must not simultaneously report the claim as unsupported.
	if strings.Contains(rep, "Capabilities no finding supports") {
		t.Errorf("the report flags a gap it just closed:\n%s", rep)
	}
}

// A chain that granted nothing contributes nothing: no finding, and no gap
// section to read either.
func TestAnUnprovenChainContributesNoFinding(t *testing.T) {
	srv, _ := newTestServer(t, quietTool("uid=1001(svc-deploy)"))

	out, isErr := srv.Call(context.Background(), "tyto_chain_run", map[string]any{
		"id": "CH-GRANT-2", "name": "a rung that was not crossed",
		"stages": `[
          {"id":"s1","name":"escalate",
           "action":{"tool":"httpprobe","target":"http://127.0.0.1:8080/diag"},
           "proof":"uid=0\\(root\\)",
           "gains":[{"kind":"enumerate"}]}
        ]`,
	})
	if isErr {
		t.Fatalf("tyto_chain_run reported an error: %s", out)
	}
	if n := len(srv.State().Findings()); n != 0 {
		t.Fatalf("state holds %d findings after a stage that failed its proof, want 0", n)
	}
}
