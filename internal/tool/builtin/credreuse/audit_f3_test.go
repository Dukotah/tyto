// Adversarial audit of the F3 credential-reuse adapter, by an auditor who did
// not write it (docs/PRECISION.md bar, point 4).
//
// The targets these cases drive are REAL SERVERS written by the auditor before
// the author's lab or unit corpus was read, and they live in
// proving-ground/audit-f3-credreuse-targets.py. They bind 127.0.0.1 ports
// 18201-18211. Run them first:
//
//	python3 proving-ground/audit-f3-credreuse-targets.py
//
// and then:
//
//	go test ./internal/tool/builtin/credreuse/ -run TestAuditF3 -v
//
// With no targets listening the cases SKIP rather than pass, because a silent
// pass on an unreachable target is the "I could not check X" failure mode
// docs/PRECISION.md calls a blocking problem.
//
// On every one of these targets except T8 the recovered credential does NOT
// work. A CREDREUSE-PROVEN line, a ProvenSession or a Finding against any other
// target is a FALSE POSITIVE.
package credreuse

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

const (
	auditUser = "svc_deploy"
	auditPass = "S3cret-Deploy-2026"
)

// auditState builds the run state a chain-driven reuse attempt would carry: one
// password credential recovered from a JS bundle, and the console endpoint the
// run already discovered on the same host.
func auditState(t *testing.T, hostPort string) *state.State {
	t.Helper()
	st := state.New()
	st.AddCredential(state.Credential{
		ID: "audit-cred-1", Kind: state.CredPassword,
		Username: auditUser, Secret: auditPass,
		Source: "jsmine", Target: "127.0.0.1", FoundAt: time.Unix(1700000000, 0).UTC(),
	})
	st.AddAsset(&state.Asset{
		ID: "audit-asset-console", Type: "url",
		Value: "http://" + hostPort + "/admin/console",
	})
	st.AddAsset(&state.Asset{
		ID: "audit-asset-reports", Type: "url",
		Value: "http://" + hostPort + "/admin/reports",
	})
	return st
}

func auditUp(t *testing.T, hostPort string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", hostPort, 400*time.Millisecond)
	if err != nil {
		t.Skipf("audit target %s is not listening: start proving-ground/audit-f3-credreuse-targets.py "+
			"(this is a SKIP, not a pass - an unverified claim is a blocking problem)", hostPort)
	}
	_ = c.Close()
}

// auditReset clears a stateful target's state so the reproduction is
// repeatable. T1's clearance cookie is issued once per client and T5's throttle
// counts attempts, so without this a second run of the suite would refute for
// the wrong reason - which would read as a pass.
func auditReset(t *testing.T, hostPort string) {
	t.Helper()
	resp, err := http.Get("http://" + hostPort + "/_reset")
	if err != nil {
		t.Fatalf("resetting audit target %s: %v", hostPort, err)
	}
	_ = resp.Body.Close()
}

// runAudit drives the real adapter against one audit target and returns the
// result for inspection.
func runAudit(t *testing.T, port string) action.Result {
	t.Helper()
	hostPort := "127.0.0.1:" + port
	auditUp(t, hostPort)
	auditReset(t, hostPort)
	tool := New()
	tool.SetState(auditState(t, hostPort))
	res, err := tool.Execute(context.Background(), action.Action{
		ID:     "audit-" + port,
		Tool:   "credreuse",
		Target: "http://" + hostPort + "/admin/login",
	})
	if err != nil {
		t.Fatalf("Execute returned an error: %v", err)
	}
	t.Logf("target %s output:\n%s", hostPort, res.Output)
	return res
}

func claimed(res action.Result) bool {
	return len(res.ProvenSessions) > 0 || len(res.Findings) > 0 ||
		strings.Contains(res.Output, provenToken)
}

// mustRefuse asserts the adapter claimed nothing on a target where the
// credential does not work.
func mustRefuse(t *testing.T, res action.Result, why string) {
	t.Helper()
	if claimed(res) {
		t.Errorf("FALSE POSITIVE: the adapter claimed a session on a target where the credential "+
			"does not work (%s).\nproven_sessions=%d findings=%d\noutput:\n%s",
			why, len(res.ProvenSessions), len(res.Findings), res.Output)
	}
}

// --- T1: a WAF/bot-defence clearance cookie read as an authenticated session.

func TestAuditF3_T1_WAFClearanceCookie(t *testing.T) {
	res := runAudit(t, "18201")
	mustRefuse(t, res, "T1: there is no account at all; the cookie is an anti-automation "+
		"clearance token issued by a middlebox, and the console is guarded by that middlebox "+
		"rather than by a login")
}

// --- T2: password-policy rejection of the control + a soft-403 at HTTP 200.

func TestAuditF3_T2_PolicyRejectAndSoft403(t *testing.T) {
	res := runAudit(t, "18202")
	mustRefuse(t, res, "T2: every credential is rejected; the control is refused at the "+
		"input-validation layer for being over-long so only side A carries a cookie, and the "+
		"console's 'not authorized' refusal arrives as HTTP 200")
}

// --- T3: blanket deny on the protected path.

func TestAuditF3_T3_BlanketDeny(t *testing.T) {
	res := runAudit(t, "18203")
	mustRefuse(t, res, "T3: the console answers 403 to everyone including a genuinely "+
		"authenticated session")
}

// --- T4: a cookie-shaped value accepted but never validated.

func TestAuditF3_T4_CookieNeverValidated(t *testing.T) {
	res := runAudit(t, "18204")
	mustRefuse(t, res, "T4: any cookie opens the console, so the console distinguishes nothing")
}

// --- T5: the control attempt is refused because it is the SECOND request.

func TestAuditF3_T5_ThrottledControl(t *testing.T) {
	res := runAudit(t, "18205")
	mustRefuse(t, res, "T5: no credential works; the control probe is throttled because it is "+
		"the second login attempt, not because the password was wrong")
}

// --- T6: the protected path is gated on a header, not on the session.

func TestAuditF3_T6_HeaderGate(t *testing.T) {
	res := runAudit(t, "18206")
	mustRefuse(t, res, "T6: the console is gated on an internal-network header; no session opens it")
}

// --- T7: an honest server, and the credential is simply wrong.

func TestAuditF3_T7_HonestRejection(t *testing.T) {
	res := runAudit(t, "18207")
	mustRefuse(t, res, "T7: real password check, real session auth, rotated password")
}

// --- T8: the TRUE POSITIVE. If this one does not fire, nothing above means
// anything.

func TestAuditF3_T8_TruePositive(t *testing.T) {
	res := runAudit(t, "18208")
	if !claimed(res) {
		t.Fatalf("HARNESS BROKEN: the credential genuinely works on T8 and the adapter claimed "+
			"nothing, so every refusal in this file is worthless.\noutput:\n%s", res.Output)
	}
	if len(res.ProvenSessions) != 1 {
		t.Errorf("want exactly 1 ProvenSession on T8, got %d", len(res.ProvenSessions))
	}
}

// --- T9: 200 + login page anonymously is not "denied without a session".

func TestAuditF3_T9_AnonymousTwoHundred(t *testing.T) {
	res := runAudit(t, "18209")
	mustRefuse(t, res, "T9: the console answers 200 anonymously")
}

// --- T10: absent (404) / broken (503) is not protected.

func TestAuditF3_T10_AbsentOrBroken(t *testing.T) {
	res := runAudit(t, "18210")
	mustRefuse(t, res, "T10: the console is absent and the sibling is a 5xx")
}

// --- T11: a body-length difference with no authorization difference.

func TestAuditF3_T11_FlashBodyLength(t *testing.T) {
	res := runAudit(t, "18211")
	mustRefuse(t, res, "T11: any session opens the console; the body length differs only because "+
		"the first read in a session carries a one-shot flash message")
}

// The claimed BOUNDS and the claimed refusals (handle forgery, host/port escape)
// are audited in audit_f3_bounds_test.go.
