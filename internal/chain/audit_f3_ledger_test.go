// Audit of the F3 ledger grant path, by the auditor.
//
// The author's claim is that chain.LedgerFromState grants KindSessionAs ONLY
// from the typed state.ProvenSession fact and never from a finding's title.
// This checks both halves, and then checks what a FALSE ProvenSession costs: if
// the adapter can be made to write one on a target where the credential does not
// work (it can - see internal/tool/builtin/credreuse/audit_f3_test.go, targets
// T1, T2 and T5), the question is whether anything downstream re-examines it.
package chain

import (
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// TestAuditF3_Ledger_FindingTitleGrantsNothing: a finding whose TITLE claims a
// session must grant no session capability.
func TestAuditF3_Ledger_FindingTitleGrantsNothing(t *testing.T) {
	st := state.New()
	for _, title := range []string{
		"Recovered credential opens an authenticated session on 127.0.0.1",
		"Authenticated session established as admin",
		"session_as admin on 127.0.0.1",
	} {
		st.AddFinding(state.Finding{
			ID: title, Title: title, Severity: state.SeverityHigh,
			Target: "http://127.0.0.1:18201/admin/login", Tool: "credreuse", Validated: true,
		})
	}
	l := LedgerFromState(st)
	for _, c := range l.Capabilities() {
		if c.Kind == KindSessionAs {
			t.Errorf("a finding TITLE granted %s (subject=%q target=%q source=%q)",
				c.Kind, c.Subject, c.Target, c.Source)
		}
	}
}

// TestAuditF3_Ledger_FalseProvenSessionIsGrantedUnexamined records the blast
// radius of an adapter-side false positive: the typed fact is accepted verbatim,
// so the adapter's verdict IS the ledger's verdict and the capability tier moves.
// There is no second gate between a wrong ProvenSession and a claimed foothold.
func TestAuditF3_Ledger_FalseProvenSessionIsGrantedUnexamined(t *testing.T) {
	st := state.New()
	// Exactly the record the adapter emitted against audit target T1, where the
	// cookie was an anti-automation clearance token and no account existed.
	st.AddProvenSession(state.ProvenSession{
		Username: "svc_deploy", Target: "127.0.0.1",
		Surface:   "http://127.0.0.1:18201/admin/login",
		Protected: "http://127.0.0.1:18201/admin/console",
		CredHandle: "password:svc_deploy@127.0.0.1#cbc022c4",
		Discriminator: "valid-cred login HTTP 401 (51 bytes), wrong-cred control HTTP 401 (51 bytes); " +
			"protected http://127.0.0.1:18201/admin/console: with the recovered credential's session " +
			"HTTP 200 (214 bytes), with a deliberately-wrong credential's session HTTP 403, with no " +
			"session HTTP 403",
		Tool: "credreuse", Action: "audit-18201", At: time.Unix(1700000000, 0).UTC(),
	})
	l := LedgerFromState(st)
	var got *Capability
	for _, c := range l.Capabilities() {
		if c.Kind == KindSessionAs {
			cc := c
			got = &cc
		}
	}
	if got == nil {
		t.Fatalf("no %s capability was granted from a ProvenSession; the grant path has changed",
			KindSessionAs)
	}
	tier, _ := TierOf(KindSessionAs)
	held, total, _ := l.Depth()
	t.Logf("granted %s subject=%q target=%q tier=%v source=%q; ledger depth now %d/%d",
		got.Kind, got.Subject, got.Target, tier, got.Source, held, total)
	t.Logf("NOTE FOR THE RECORD: the discriminator this capability cites says the surface answered "+
		"HTTP 401 to the credential. Nothing downstream rejects a session grant whose own evidence "+
		"shows the login was refused.")
}
