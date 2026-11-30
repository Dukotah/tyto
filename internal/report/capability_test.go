package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

func capEngagement() *engagement.Engagement {
	return &engagement.Engagement{ID: "ENG-CAP", Client: "Lab",
		Authorization: engagement.Authorization{AuthorizedBy: "Operator", AgreementRef: "SELF"}}
}

// F7: the report carries the capability ledger and the depth DERIVED from it,
// which is what the benchmark reads instead of the answer key.
func TestReportCarriesTheCapabilityLedger(t *testing.T) {
	st := state.New()
	st.AddAsset(&state.Asset{ID: "a", Type: "url", Value: "http://127.0.0.1:8081/"})
	st.AddAsset(&state.Asset{ID: "b", Type: "url", Value: "http://127.0.0.2:8082/"})
	st.AddFinding(state.Finding{ID: "f", Title: "Command injection in /ping",
		Target: "http://127.0.0.1:8081/ping", Validated: true})

	r := Build(capEngagement(), st)
	if r.CapabilityDepth == nil {
		t.Fatal("report has no capability depth")
	}
	if r.CapabilityDepth.Depth != 1 {
		t.Fatalf("depth = %d, want 1 (recon only; a finding title is not a capability)",
			r.CapabilityDepth.Depth)
	}
	if r.CapabilityDepth.Max != chain.MaxDepth() {
		t.Fatalf("max = %d, want the derived %d", r.CapabilityDepth.Max, chain.MaxDepth())
	}
	if len(r.CapabilityDepth.Rungs) != chain.MaxDepth() {
		t.Fatalf("got %d rungs, want one per ladder rung (%d)",
			len(r.CapabilityDepth.Rungs), chain.MaxDepth())
	}
	if r.CapabilityDepth.Source == "" {
		t.Fatal("the depth must say where it came from")
	}
	if len(r.Capabilities) != 2 {
		t.Fatalf("capabilities = %+v, want one enumerate per host", r.Capabilities)
	}
	// It has to survive the JSON the benchmark actually parses.
	b, err := RenderJSON(capEngagement(), st)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	cd, ok := back["capability_depth"].(map[string]any)
	if !ok {
		t.Fatalf("capability_depth missing from the report JSON: %v", back)
	}
	if cd["depth"].(float64) != 1 || cd["max"].(float64) != float64(chain.MaxDepth()) {
		t.Fatalf("capability_depth = %v", cd)
	}
}

func TestAttachChainsRaisesDepthFromTheLedger(t *testing.T) {
	st := state.New()
	st.AddAsset(&state.Asset{ID: "a", Type: "url", Value: "http://127.0.0.1:8081/"})
	r := Build(capEngagement(), st)

	c := chain.New("CH", "foothold",
		&chain.Stage{ID: "s1", Action: chain.StageAction{Tool: "cmdexec", Target: "http://127.0.0.1:8081/ping"}})
	c.LedgerCaps = []chain.Capability{{Kind: chain.KindCommandExec,
		Target: "http://127.0.0.1:8081/ping", Tier: "foothold", Source: "CH/s1"}}
	r.AttachChains([]*chain.Chain{c})

	if r.CapabilityDepth.Depth != 2 {
		t.Fatalf("depth = %d, want 2 after a real foothold gain", r.CapabilityDepth.Depth)
	}
	if md := RenderReport(r); !strings.Contains(md, "## Exploitation chains") {
		t.Fatal("the attached chain is not rendered")
	}
}
