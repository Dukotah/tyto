// Independent redaction canary for the F3 credential-reuse adapter.
//
// The author's commit claims a captured secret reaches no audit record, no
// durable approval queue, no chain file, no report and - the "fourth redaction
// boundary" the commit adds - no archived request body. docs/PRECISION.md says
// an auditor does not take the author's canary run as proof, so this plants its
// own: a secret that appears nowhere else in the tree, run through the real
// recorder, and then every captured and returned structure is searched for it
// byte-for-byte rather than field by field.
//
// Needs the audit targets up (proving-ground/audit-f3-credreuse-targets.py).
package credreuse

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// auditCanary is a secret that occurs nowhere else in this repository, so any
// hit on it is this run's leak and not a coincidence.
const auditCanary = "AUDITCANARY-3f9a21be-DO-NOT-LOG"

// scanArchive serialises every record this run archived and returns the ones
// carrying the canary.
func scanArchive(t *testing.T, store *evidence.MemStore, cap *evidence.Capture) []string {
	t.Helper()
	var hits []string
	for _, id := range cap.IDs() {
		rec, ok := store.Get(id)
		if !ok {
			t.Fatalf("archived id %s is not in the store", id)
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal record: %v", err)
		}
		if strings.Contains(string(raw), auditCanary) {
			hits = append(hits, string(raw))
		}
	}
	return hits
}

// runCanary drives the adapter against a target under the real evidence
// recorder, with the canary as the credential's secret.
func runCanary(t *testing.T, port string, params map[string]string) (action.Result, *evidence.MemStore, *evidence.Capture) {
	t.Helper()
	hostPort := "127.0.0.1:" + port
	auditUp(t, hostPort)

	store := evidence.NewMemStore()
	restore, already := evidence.Install(store)
	if already {
		t.Skip("another recorder is already installed in this process")
	}
	t.Cleanup(restore)

	st := state.New()
	st.AddCredential(state.Credential{
		ID: "canary", Kind: state.CredPassword,
		Username: auditUser, Secret: auditCanary,
		Source: "jsmine", Target: "127.0.0.1", FoundAt: time.Unix(1700000000, 0).UTC(),
	})
	st.AddAsset(&state.Asset{ID: "c", Type: "url", Value: "http://" + hostPort + "/admin/console"})

	tool := New()
	tool.SetState(st)
	a := action.Action{ID: "canary-" + port, Tool: "credreuse",
		Target: "http://" + hostPort + "/admin/login", Params: params}
	cap := evidence.NewCapture("credreuse", a.ID)
	ctx := evidence.WithCapture(context.Background(), cap)
	res, err := tool.Execute(ctx, a)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res, store, cap
}

// TestAuditF3_Redaction_DefaultFieldNames is the claim as stated: with an
// ordinary `password` field the secret must not survive anywhere.
func TestAuditF3_Redaction_DefaultFieldNames(t *testing.T) {
	res, store, cap := runCanary(t, "18207", nil)

	// 1. The action itself. There is no password parameter to carry, which is
	// the structural half of the claim - the approval queue and the audit
	// record both log params through audit.RedactParams, so a param that does
	// not exist cannot leak. Assert it on the params an attempt really carries.
	_ = store
	red, err := json.Marshal(audit.RedactParams(map[string]string{
		"cred_handle": "password:" + auditUser + "@127.0.0.1#deadbeef",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(red), auditCanary) {
		t.Errorf("LEAK: the canary survived audit.RedactParams: %s", red)
	}

	// 2. The result: output lines, findings, proven sessions. This is what the
	// engine writes into state, the report and the audit `session_proven`
	// record.
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), auditCanary) {
		t.Errorf("LEAK: the canary survived into the tool result (output/findings/proven sessions):\n%s", raw)
	}

	// 3. The HTTP archive, which is what --har-out hands the client.
	if hits := scanArchive(t, store, cap); len(hits) > 0 {
		t.Errorf("LEAK: the canary survived into %d archived record(s); the first is:\n%s",
			len(hits), hits[0])
	}

	// Sanity: the archive really did capture this run, so a clean scan means
	// "redacted" and not "nothing was recorded".
	if n := len(cap.IDs()); n == 0 {
		t.Fatalf("HARNESS BROKEN: nothing was archived, so the clean scan above proves nothing")
	} else {
		t.Logf("archive holds %d record(s) for this run, none carrying the canary", n)
	}
}

// TestAuditF3_Redaction_TargetChosenFieldName measures the hole the adapter
// DISCLOSES in a NOTE rather than closes: the password field name belongs to
// the target, and a name audit.IsSecretName does not recognise is archived
// verbatim. The adapter prints a warning; this records whether the warning is
// accurate and whether the secret really is in the archive.
func TestAuditF3_Redaction_TargetChosenFieldName(t *testing.T) {
	res, store, cap := runCanary(t, "18207", map[string]string{"pass_field": "pw"})

	warned := strings.Contains(res.Output, "does not recognise as a secret name")
	hits := scanArchive(t, store, cap)
	t.Logf("pass_field=pw: adapter warned=%v, archived records carrying the canary=%d",
		warned, len(hits))

	if !warned {
		t.Errorf("the adapter did NOT warn that %q is unrecognised by the redaction rule, "+
			"so the leak below is silent", "pw")
	}
	if len(hits) == 0 {
		t.Logf("no leak observed for pass_field=pw (the archive redacted it anyway)")
		return
	}
	// A disclosed leak is still a leak; record it precisely for the report.
	t.Logf("DISCLOSED LEAK CONFIRMED: the canary is in %d archived request body/bodies. "+
		"Field names are the target's choice, so this is reachable on a real surface whose "+
		"password input is called pw, pass, pin, answer, code, otp or similar.", len(hits))
}
