package mcpsrv

import (
	"context"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/state"
)

// F2: the capability ledger has to be visible to the driver, because it is the
// vocabulary chain preconditions are written in.
func TestStateToolSurfacesTheCapabilityLedger(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	srv.State().AddAsset(&state.Asset{ID: "u", Type: "url", Value: "http://127.0.0.1:8080/"})
	srv.State().AddCredential(state.Credential{ID: "c1", Kind: state.CredPassword,
		Username: "admin", Secret: "Password123!", Target: "127.0.0.1:8080"})
	srv.State().AddFinding(state.Finding{ID: "f1", Title: "Remote command execution",
		Target: "http://127.0.0.1:8080/ping", Validated: true})

	out, isErr := srv.Call(context.Background(), "tyto_capabilities", nil)
	if isErr {
		t.Fatalf("tyto_capabilities errored: %s", out)
	}
	for _, want := range []string{"CAPABILITY LEDGER", "enumerate", "tier=recon",
		"credential_held", "CHAIN DEPTH: 1/5", "CHAINS RECORDED: 0"} {
		if !strings.Contains(out, want) {
			t.Errorf("tyto_capabilities missing %q:\n%s", want, out)
		}
	}
	// A finding that CLAIMS command execution grants no capability: only a chain
	// stage that actually ran can do that.
	if strings.Contains(out, "command_exec") {
		t.Errorf("a finding title became a capability:\n%s", out)
	}
}

// A recorded chain's gained capabilities join the ledger and show up in both
// tyto_capabilities and the report.
func TestRecordedChainJoinsLedgerAndReport(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	srv.State().AddAsset(&state.Asset{ID: "u", Type: "url", Value: "http://127.0.0.1:8080/"})
	c := chain.New("CH-1", "lab chain",
		&chain.Stage{ID: "s1", Action: chain.StageAction{Tool: "httpprobe", Target: "http://127.0.0.1:8080"}})
	c.Stages[0].Status = chain.StatusSucceeded
	c.LedgerCaps = []chain.Capability{{Kind: chain.KindCommandExec,
		Target: "http://127.0.0.1:8080/ping", Tier: "foothold", Source: "CH-1/s1"}}
	c.Depth, c.MaxDepth = 2, chain.MaxDepth()
	srv.RecordChain(c)

	out, _ := srv.Call(context.Background(), "tyto_capabilities", nil)
	for _, want := range []string{"command_exec", "CHAINS RECORDED: 1", "CH-1", "CHAIN DEPTH: 2/5"} {
		if !strings.Contains(out, want) {
			t.Errorf("tyto_capabilities missing %q:\n%s", want, out)
		}
	}
	rep, _ := srv.Call(context.Background(), "tyto_report", nil)
	if !strings.Contains(rep, "## Exploitation chains") || !strings.Contains(rep, "lab chain") {
		t.Errorf("the report does not render the recorded chain:\n%s", rep)
	}
}
