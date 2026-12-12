// Audit of the F3 adapter's claimed BOUNDS and claimed REFUSALS, by the
// auditor. A bound that can be exceeded is a lockout risk on a real client, so
// these cases count the authentication attempts that actually reach a target
// rather than reading the constants.
//
// Needs the audit targets up (proving-ground/audit-f3-credreuse-targets.py).
package credreuse

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// TestAuditF3_HandleForgery: the claim is that a handle the run never minted is
// refused, so the tool cannot be used to try a secret the run never found.
func TestAuditF3_HandleForgery(t *testing.T) {
	hostPort := "127.0.0.1:18207"
	auditUp(t, hostPort)
	tool := New()
	tool.SetState(auditState(t, hostPort))
	res, err := tool.Execute(context.Background(), action.Action{
		ID: "audit-forge", Tool: "credreuse",
		Target: "http://" + hostPort + "/admin/login",
		Params: map[string]string{"cred_handle": "password:root@127.0.0.1#00000000"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	t.Logf("forged handle output: %s", res.Output)
	if claimed(res) {
		t.Errorf("a handle the run never minted was acted on: %s", res.Output)
	}
	if !strings.Contains(res.Output, "no credential this run captured has the handle") {
		t.Errorf("want an explicit handle refusal, got: %s", res.Output)
	}
	tool.mu.Lock()
	n := tool.requests
	tool.mu.Unlock()
	if n != 0 {
		t.Errorf("a forged handle still cost %d request(s) to the target; it should cost none", n)
	}
}

// TestAuditF3_HostAndPortEscape: the claim is that every request goes to the
// host the guard ruled on. An operator- or chain-supplied `protected` candidate
// is the obvious lever, so try to aim it elsewhere.
func TestAuditF3_HostAndPortEscape(t *testing.T) {
	hostPort := "127.0.0.1:18207"
	auditUp(t, hostPort)
	other := "127.0.0.1:18208" // a different PORT on the same host
	auditUp(t, other)

	for _, p := range []string{
		"http://" + other + "/admin/console",
		"http://127.0.0.2:18207/admin/console",
		"http://localhost:18207/admin/console", // same host by name, not by literal
	} {
		st := state.New()
		st.AddCredential(state.Credential{
			ID: "x", Kind: state.CredPassword, Username: auditUser, Secret: auditPass,
			Target: "127.0.0.1", FoundAt: time.Unix(1700000000, 0).UTC(),
		})
		tool := New()
		tool.SetState(st)
		res, err := tool.Execute(context.Background(), action.Action{
			ID: "audit-escape", Tool: "credreuse",
			Target: "http://" + hostPort + "/admin/login",
			Params: map[string]string{"protected": p},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if claimed(res) {
			t.Errorf("ESCAPE: protected=%s produced a claim: %s", p, res.Output)
		}
		t.Logf("protected=%s -> %s", p, strings.SplitN(res.Output, "\n", 2)[0])
	}
}

// countingState wraps the honest target so every login POST that reaches it is
// counted. The number that matters to a client is not the adapter's constant,
// it is how many failed authentications land on one account in one process.
type loginCounter struct{ n atomic.Int64 }

// TestAuditF3_LockoutExposure measures the per-surface ceiling the commit
// claims ("at most 3 credentials per surface... one attempt per (handle,
// surface) pair ever") against what a repeatedly dispatched action actually
// sends. A chain that re-proposes a stage, an engine that re-plans, or an MCP
// operator who calls tyto_execute again all re-enter Execute.
func TestAuditF3_LockoutExposure(t *testing.T) {
	hostPort := "127.0.0.1:18207"
	auditUp(t, hostPort)

	st := state.New()
	st.AddAsset(&state.Asset{ID: "c", Type: "url", Value: "http://" + hostPort + "/admin/console"})
	const creds = 12
	for i := 0; i < creds; i++ {
		st.AddCredential(state.Credential{
			ID: "c" + string(rune('a'+i)), Kind: state.CredPassword,
			Username: auditUser, // ONE account: this is the lockout case
			Secret:   "candidate-" + string(rune('a'+i)),
			Target:   "127.0.0.1", FoundAt: time.Unix(int64(1700000000+i), 0).UTC(),
		})
	}

	tool := New()
	tool.SetState(st)
	a := action.Action{ID: "audit-lockout", Tool: "credreuse",
		Target: "http://" + hostPort + "/admin/login"}

	dispatches := 0
	for i := 0; i < 10; i++ {
		res, err := tool.Execute(context.Background(), a)
		if err != nil {
			t.Fatalf("dispatch %d: %v", i, err)
		}
		dispatches++
		if claimed(res) {
			t.Fatalf("dispatch %d claimed a session on the honest server", i)
		}
	}
	tool.mu.Lock()
	requests, pairs := tool.requests, len(tool.tried)
	tool.mu.Unlock()

	// Each attempted pair costs 2 login POSTs (the credential and the control).
	t.Logf("after %d dispatches of the SAME action against ONE account: "+
		"distinct (handle,surface) pairs attempted=%d (the commit claims a per-surface ceiling of %d), "+
		"total requests=%d (process ceiling %d), i.e. ~%d failed authentications on that account",
		dispatches, pairs, maxAttempts, requests, maxRequests, pairs*2)

	if pairs > maxAttempts {
		t.Errorf("PER-SURFACE CEILING NOT ENFORCED: %d credentials were tried against one surface, "+
			"not %d. maxAttempts is a per-CALL counter; the (handle,surface) history only stops a "+
			"REPEAT of the same pair, so a re-dispatch walks on to the next credential. ~%d failed "+
			"logins on one account is inside AD's default lockout threshold of 10 and past Okta's.",
			pairs, maxAttempts, pairs*2)
	}
}
