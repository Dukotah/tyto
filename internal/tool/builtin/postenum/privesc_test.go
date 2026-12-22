package postenum

import (
	"context"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/remoteshell"
)

func TestPrivEscMetadataMatchesPostExploit(t *testing.T) {
	tl := NewPrivEsc()
	if tl.Name() != "privesc" {
		t.Fatalf("name: %q", tl.Name())
	}
	if tl.Category() != action.CategoryPostExploit {
		t.Fatalf("category must be post_exploit, got %v", tl.Category())
	}
	if tl.MaxRisk() != action.RiskHigh {
		t.Fatalf("risk must be high and flat, got %v", tl.MaxRisk())
	}
	// Always approval-gated, including — especially — a detection-only run: the
	// option to USE a disclosed path is what a human authorises.
	if !tl.NeedsApproval(nil) || !tl.NeedsApproval(map[string]string{"validate": "true"}) {
		t.Fatal("privesc must force approval for every invocation")
	}
}

// The host binding, reused from postenum: a session bound to one host refuses
// to be driven for an action that targets another.
func TestPrivEscHostBindingRefusesCrossHost(t *testing.T) {
	mgr := remoteshell.NewManager()
	mgr.Transports["local"] = remoteshell.LocalTransport{}
	if _, err := mgr.Open(context.Background(), remoteshell.Spec{
		Name: "edge", Transport: "local", Host: "127.0.0.1",
	}); err != nil {
		t.Skipf("local transport unavailable in this environment: %v", err)
	}
	tl := NewPrivEscWith(mgr)
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A1", Tool: "privesc", Target: "10.9.9.9",
		Params: map[string]string{"session": "edge"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Success {
		t.Fatal("running priv-esc on a host the session is not bound to must fail")
	}
	if res.Err != remoteshell.ErrHostMismatch.Error() {
		t.Fatalf("expected a host-mismatch refusal, got %q / %q", res.Err, res.Output)
	}
}

func TestPrivEscUnknownSessionRefused(t *testing.T) {
	tl := NewPrivEscWith(remoteshell.NewManager())
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A1", Tool: "privesc", Target: "127.0.0.1",
		Params: map[string]string{"session": "nope"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Success {
		t.Fatal("an unknown session must not run the playbook")
	}
}

func TestPrivEscNegativeParamsRefused(t *testing.T) {
	tl := NewPrivEscWith(remoteshell.NewManager())
	for _, p := range []map[string]string{
		{"session": "x", "max_probes": "-5"},
		{"session": "x", "max_validations": "-1"},
		{"session": "x", "checks": "sudo,bogus"},
	} {
		res, _ := tl.Execute(context.Background(), action.Action{
			ID: "A1", Tool: "privesc", Target: "127.0.0.1", Params: p,
		})
		if res.Success {
			t.Fatalf("a bad param set was accepted: %v", p)
		}
	}
}
