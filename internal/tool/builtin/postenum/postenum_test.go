package postenum

import (
	"context"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/remoteshell"
)

func TestMetadataMatchesShellsession(t *testing.T) {
	tl := New()
	if tl.Name() != "postenum" {
		t.Fatalf("name: %q", tl.Name())
	}
	if tl.Category() != action.CategoryPostExploit {
		t.Fatalf("category must be post_exploit, got %v", tl.Category())
	}
	if tl.MaxRisk() != action.RiskHigh {
		t.Fatalf("risk must be high and flat, got %v", tl.MaxRisk())
	}
	// Always approval-gated: a read-only sweep is still a decision.
	if !tl.NeedsApproval(nil) || !tl.NeedsApproval(map[string]string{"phases": "users"}) {
		t.Fatal("postenum must force approval for every invocation")
	}
}

// The host binding: a session opened against one host must refuse to be driven
// for an action that targets another. This is the invariant that keeps the
// guard's verdict meaningful for every command after the session opened.
func TestHostBindingRefusesCrossHost(t *testing.T) {
	mgr := remoteshell.NewManager()
	mgr.Transports["local"] = remoteshell.LocalTransport{}
	// Open a local session bound to 127.0.0.1.
	if _, err := mgr.Open(context.Background(), remoteshell.Spec{
		Name: "edge", Transport: "local", Host: "127.0.0.1",
	}); err != nil {
		t.Skipf("local transport unavailable in this environment: %v", err)
	}
	tl := NewWith(mgr)
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A1", Tool: "postenum", Target: "10.9.9.9",
		Params: map[string]string{"session": "edge"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Success {
		t.Fatal("enumerating a host the session is not bound to must fail, not succeed")
	}
	if res.Err != remoteshell.ErrHostMismatch.Error() {
		t.Fatalf("expected a host-mismatch refusal, got %q / %q", res.Err, res.Output)
	}
}

// A session named that was never opened is refused with guidance, not a panic
// and not a silent empty enumeration.
func TestUnknownSessionRefused(t *testing.T) {
	tl := NewWith(remoteshell.NewManager())
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A1", Tool: "postenum", Target: "127.0.0.1",
		Params: map[string]string{"session": "nope"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Success {
		t.Fatal("an unknown session must not enumerate")
	}
}

// A negative budget param is refused: there is no way to ask the adapter for an
// unbounded run.
func TestNegativeBudgetRefused(t *testing.T) {
	tl := NewWith(remoteshell.NewManager())
	res, _ := tl.Execute(context.Background(), action.Action{
		ID: "A1", Tool: "postenum", Target: "127.0.0.1",
		Params: map[string]string{"session": "x", "max_probes": "-5"},
	})
	if res.Success {
		t.Fatal("a negative budget must be refused")
	}
}
