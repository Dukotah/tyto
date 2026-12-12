package credreuse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// THE CANARY. This is the secret the test plants, and nothing the tool emits —
// not its output, not a finding, not a proven-session record — may contain it.
const canary = "Gl1der-Harbor-88"

const (
	labUser    = "svc_report"
	labConsole = "<h1>Admin Console</h1><p>Nightly billing jobs and payout runs for every tenant.</p>"
)

// labTarget reproduces the lab's shape, INCLUDING its trap: every response
// carries a session cookie, and a REJECTED login answers 200 with one. Only the
// privileged cookie an accepted login sets opens the console.
//
// requests counts every request the tool makes, which is how the bound tests
// measure the ceiling rather than asserting it from the constant.
type labTarget struct {
	srv      *httptest.Server
	tokens   map[string]bool
	requests int
	logins   int
	// openConsole makes the console readable by ANYONE, which is the control
	// for "a resource open to the world cannot prove a session".
	openConsole bool
	// indifferent makes the login accept every credential, which is the control
	// for "a surface that cannot tell the two sides apart proves nothing".
	indifferent bool
	// drop makes the login hang up without answering: N7, the middlebox that
	// blackholes a request instead of refusing it.
	drop bool
}

func newLab(t *testing.T) *labTarget {
	t.Helper()
	lt := &labTarget{tokens: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/login", func(w http.ResponseWriter, r *http.Request) {
		lt.requests++
		w.Header().Add("Set-Cookie", "session=guest-7f31aa90; Path=/")
		if r.Method != http.MethodPost {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<h1>Admin sign-in</h1><form method=post></form>"))
			return
		}
		lt.logins++
		if lt.drop {
			// N7: no answer at all. A side that did not answer cannot be
			// compared, so nothing may be concluded from the other one.
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
			panic(http.ErrAbortHandler)
		}
		_ = r.ParseForm()
		ok := r.PostFormValue("username") == labUser && r.PostFormValue("password") == canary
		if lt.indifferent {
			ok = true
		}
		if ok {
			tok := "adm-" + r.PostFormValue("username")
			if lt.indifferent {
				tok = "adm-any"
			}
			lt.tokens[tok] = true
			w.Header().Add("Set-Cookie", "admin_session="+tok+"; Path=/")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<h1>Welcome back</h1><p>Signed in, continue to the console.</p>"))
			return
		}
		// The trap: 200, a session cookie, and a login form again.
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<h1>Invalid credentials</h1><form method=post></form>"))
	})
	mux.HandleFunc("/admin/console", func(w http.ResponseWriter, r *http.Request) {
		lt.requests++
		w.Header().Add("Set-Cookie", "session=guest-7f31aa90; Path=/")
		admin := false
		for _, c := range r.Cookies() {
			if c.Name == "admin_session" && lt.tokens[c.Value] {
				admin = true
			}
		}
		if !admin && !lt.openConsole {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"forbidden","detail":"admin session required"}`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(labConsole))
	})
	lt.srv = httptest.NewServer(mux)
	t.Cleanup(lt.srv.Close)
	return lt
}

// labState is the run's state as it would stand after jsmine mined the bundle:
// the credential pair, and the endpoints the bundle referenced.
func labState(lt *labTarget, creds ...state.Credential) *state.State {
	st := state.New()
	host := hostOf(lt.srv.URL)
	for _, c := range creds {
		if c.Target == "" {
			c.Target = host
		}
		st.AddCredential(c)
	}
	st.AddAsset(&state.Asset{ID: "e1", Type: "endpoint", Value: lt.srv.URL + "/admin/console",
		Attrs: map[string]string{"params": "password"}})
	st.AddAsset(&state.Asset{ID: "e2", Type: "endpoint", Value: lt.srv.URL + "/admin/login"})
	return st
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Hostname()
}

func run(t *testing.T, lt *labTarget, st *state.State, params map[string]string) (*Tool, action.Result) {
	t.Helper()
	tl := New()
	tl.SetState(st)
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A-1", Tool: "credreuse", Target: lt.srv.URL + "/admin/login", Params: params})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return tl, res
}

func validCred() state.Credential {
	return state.Credential{Kind: state.CredPassword, Username: labUser, Secret: canary,
		Source: "http://lab/static/portal.js"}
}

// THE DONE-WHEN, as a unit test: a credential the run captured elsewhere opens
// a resource that is denied without it, and the tool was never told which
// credential or which resource to use.
func TestValidCredentialProvesASession(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	_, res := run(t, lt, st, nil)

	if !res.Success {
		t.Fatalf("a valid credential did not prove a session.\noutput:\n%s", res.Output)
	}
	if len(res.ProvenSessions) != 1 {
		t.Fatalf("want 1 proven session, got %d:\n%s", len(res.ProvenSessions), res.Output)
	}
	ps := res.ProvenSessions[0]
	if ps.Username != labUser {
		t.Errorf("proven session names %q, want %q", ps.Username, labUser)
	}
	if !strings.Contains(ps.Protected, "/admin/console") {
		t.Errorf("the proof does not cite the protected resource: %q", ps.Protected)
	}
	if !strings.Contains(res.Output, provenToken) || !strings.Contains(res.Output, "control=rejected") {
		t.Errorf("output carries no two-sided proof token:\n%s", res.Output)
	}
	// Two sides really were run: at least two POSTs to the login.
	if lt.logins < 2 {
		t.Errorf("only %d login attempt(s) were made; a two-sided test needs the credential "+
			"AND a deliberately-wrong control", lt.logins)
	}
}

// THE NEGATIVE CONTROL. A wrong credential must grant nothing, and must say so
// as a refutation rather than as silence.
func TestWrongCredentialProvesNothing(t *testing.T) {
	lt := newLab(t)
	wrong := validCred()
	wrong.Secret = "Harbor-is-not-this-88"
	st := labState(lt, wrong)
	_, res := run(t, lt, st, nil)

	if res.Success || strings.Contains(res.Output, provenToken) {
		t.Fatalf("a WRONG credential was credited with a session:\n%s", res.Output)
	}
	if len(res.ProvenSessions) != 0 {
		t.Fatalf("a wrong credential produced %d proven session(s)", len(res.ProvenSessions))
	}
	if len(res.Findings) != 0 {
		t.Fatalf("a wrong credential produced %d finding(s); a failed attempt is not a finding "+
			"about the target", len(res.Findings))
	}
	if strings.Contains(res.Output, provenToken) {
		t.Errorf("the proof token appears for a failed attempt, so a chain's proof pattern "+
			"would match it:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, refutedToken) {
		t.Errorf("a failed attempt must be REPORTED as a refutation, not left silent:\n%s", res.Output)
	}
}

// The trap itself: a surface that accepts everything and plants a cookie on
// every response must not be read as a session. This is the F1 failure mode,
// and it is the one that has actually happened on this tree.
func TestSurfaceThatAcceptsEverythingProvesNothing(t *testing.T) {
	lt := newLab(t)
	lt.indifferent = true
	st := labState(lt, validCred())
	_, res := run(t, lt, st, nil)

	if res.Success || strings.Contains(res.Output, provenToken) {
		t.Fatalf("a surface that accepts a deliberately-wrong credential just as readily was "+
			"credited with a session:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "not distinguishing them") {
		t.Errorf("the refutation does not say WHY it refused:\n%s", res.Output)
	}
}

// A resource that is open to the world cannot prove anything about a
// credential, and the tool must notice BEFORE it claims a session.
func TestOpenResourceCannotProveASession(t *testing.T) {
	lt := newLab(t)
	lt.openConsole = true
	st := labState(lt, validCred())
	_, res := run(t, lt, st, nil)

	if len(res.ProvenSessions) != 0 || strings.Contains(res.Output, provenToken) {
		t.Fatalf("a world-readable resource was used as proof of a session:\n%s", res.Output)
	}
	if lt.logins != 0 {
		t.Errorf("%d credential(s) were sent before discovering there was nothing to prove them "+
			"with; the anonymous check must come first", lt.logins)
	}
}

// THE SECRET MUST NOT LEAK. Not into the output an operator reads, not into a
// finding, not into the proven-session record the ledger reads, and not into
// the control credential.
func TestSecretNeverAppearsInAnythingTheToolEmits(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	_, res := run(t, lt, st, nil)
	if !res.Success {
		t.Fatalf("setup: the attempt did not succeed:\n%s", res.Output)
	}

	if strings.Contains(res.Output, canary) {
		t.Error("the recovered password is in the tool's OUTPUT, which the audit log records verbatim")
	}
	for _, f := range res.Findings {
		blob := f.Title + "\x00" + f.Description + "\x00" + f.Evidence + "\x00" + f.Target
		if strings.Contains(blob, canary) {
			t.Errorf("the recovered password is in finding %q, which a client report renders", f.Title)
		}
	}
	for _, p := range res.ProvenSessions {
		blob := p.Discriminator + "\x00" + p.CredHandle + "\x00" + p.Surface + "\x00" + p.Protected
		if strings.Contains(blob, canary) {
			t.Error("the recovered password is in the proven-session record")
		}
	}
}

// The secret is not an input either: there is no password parameter, so a
// password cannot reach the audit record or the approval queue as a param.
func TestSecretIsNotAParameter(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	// Supplying a `password` param must do nothing: the tool resolves the
	// secret from the store, so a secret passed in is simply not consulted.
	_, res := run(t, lt, st, map[string]string{"password": "whatever", "cred_handle": validCred().Handle()})
	if !res.Success {
		t.Fatalf("the handle did not resolve to the stored credential:\n%s", res.Output)
	}
	if strings.Contains(res.Output, "whatever") {
		t.Error("a param-supplied secret was used; the store is the only source of a secret here")
	}
}

// A handle the run never minted cannot be tried. This is what stops the tool
// being a door for an arbitrary secret an operator or a model types in.
func TestUnknownHandleIsRefused(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	_, res := run(t, lt, st, map[string]string{"cred_handle": "password:root@127.0.0.1#deadbeef"})
	if len(res.ProvenSessions) != 0 {
		t.Fatal("an unknown credential handle was somehow tried")
	}
	if lt.logins != 0 {
		t.Errorf("%d login(s) were attempted for a handle no credential has", lt.logins)
	}
	if !strings.Contains(res.Output, "no credential this run captured") {
		t.Errorf("the refusal does not explain itself:\n%s", res.Output)
	}
}

// BOUNDED: one surface, at most maxAttempts credentials, however many the run
// holds. A lockout caused on a client's system is an incident.
func TestAttemptsPerSurfaceAreBounded(t *testing.T) {
	lt := newLab(t)
	var creds []state.Credential
	for i := 0; i < maxAttempts+4; i++ {
		creds = append(creds, state.Credential{Kind: state.CredPassword,
			Username: labUser, Secret: "candidate-number-" + string(rune('a'+i)), Source: "js"})
	}
	st := labState(lt, creds...)
	_, res := run(t, lt, st, nil)

	// Two logins per attempt (credential + control).
	if lt.logins > 2*maxAttempts {
		t.Errorf("%d login attempts for a %d-attempt ceiling", lt.logins, maxAttempts)
	}
	if !strings.Contains(res.Output, "bound reached") {
		t.Errorf("the bound was hit but not reported:\n%s", res.Output)
	}
}

// The same (credential, surface) pair is attempted ONCE per process: a
// re-dispatch is a no-op, not a second round of logins.
func TestRepeatedDispatchDoesNotRetry(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	tl, _ := run(t, lt, st, nil)
	first := lt.logins

	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A-2", Tool: "credreuse", Target: lt.srv.URL + "/admin/login"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if lt.logins != first {
		t.Errorf("a second dispatch sent %d more login(s); the reuse history must suppress it",
			lt.logins-first)
	}
	if !strings.Contains(res.Output, "already attempted") {
		t.Errorf("the suppression is silent:\n%s", res.Output)
	}
}

// ONE SURFACE PER ACTION. Every request must go to the host the guard ruled on,
// so an approval for one surface cannot cover another. The check is in `do`, and
// this test drives it directly because the only way to reach it otherwise would
// be to put an off-host asset in state — which the next test does.
func TestRequestToAnotherHostIsRefused(t *testing.T) {
	tl := New()
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.2:9/elsewhere", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tl.do(req, "127.0.0.1:8080"); err == nil {
		t.Fatal("a request to a host the action was not authorized for was allowed")
	}
}

// An asset on ANOTHER host must not become a protected-resource candidate: the
// surface decides the host, and the guard ruled on the surface.
func TestOffHostAssetsAreNotProbed(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	st.AddAsset(&state.Asset{ID: "far", Type: "endpoint", Value: "http://127.0.0.9:9999/admin/secret"})

	tl := New()
	tl.SetState(st)
	su, _ := url.Parse(lt.srv.URL + "/admin/login")
	got := tl.protectedCandidates(context.Background(), action.Action{ID: "A-1"}, su)
	for _, g := range got {
		if !strings.Contains(g, su.Host) {
			t.Errorf("protected candidate %q is not on the authorized surface's host %q", g, su.Host)
		}
	}
}

// With no state wired in, the tool reports that it had nothing to try. It never
// falls back to guessing a credential: that would make it a password sprayer.
func TestNoStateMeansNothingToTry(t *testing.T) {
	lt := newLab(t)
	tl := New()
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "A-1", Tool: "credreuse", Target: lt.srv.URL + "/admin/login"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if lt.logins != 0 || len(res.ProvenSessions) != 0 {
		t.Fatalf("something was tried with no credential store: %d login(s)", lt.logins)
	}
	if !strings.Contains(res.Output, "never guesses a credential") {
		t.Errorf("the honest answer is missing:\n%s", res.Output)
	}
}

// A token or a redacted secret cannot be posted to a login form, so it must not
// spend an attempt. secretscan stores REDACTED secrets, which is exactly the
// shape this has to skip.
func TestUnusableCredentialsAreNotAttempted(t *testing.T) {
	lt := newLab(t)
	st := labState(lt,
		state.Credential{Kind: state.CredToken, Username: "", Secret: "AKIAIOSFODNN7EXAMPLE", Source: "js"},
		state.Credential{Kind: state.CredPassword, Username: labUser, Secret: "AWS access key id: AKIA****LE", Source: "js"},
	)
	_, res := run(t, lt, st, nil)
	if lt.logins != 0 {
		t.Errorf("%d login(s) were attempted with a credential that cannot be submitted", lt.logins)
	}
	if !strings.Contains(res.Output, "no usable username/password credential") {
		t.Errorf("the skip is not explained:\n%s", res.Output)
	}
}

// A resource that does not exist cannot discriminate anything: both sides get
// the same 404, and a pair that can only ever be a draw is noise in the
// operator's log rather than a test.
func TestAbsentResourceIsNotAProtectedCandidate(t *testing.T) {
	lt := newLab(t)
	st := labState(lt, validCred())
	st.AddAsset(&state.Asset{ID: "gone", Type: "endpoint", Value: lt.srv.URL + "/does/not/exist"})

	tl := New()
	tl.SetState(st)
	su, _ := url.Parse(lt.srv.URL + "/admin/login")
	for _, got := range tl.protectedCandidates(context.Background(), action.Action{ID: "A-1"}, su) {
		if strings.Contains(got, "/does/not/exist") {
			t.Errorf("a 404 was accepted as a protected resource: %s", got)
		}
	}
}

// N7, the mitigation that drops: a login that hangs up without answering must
// refute, never prove. A side that did not answer cannot be compared with one
// that did.
func TestDroppedRequestProvesNothing(t *testing.T) {
	lt := newLab(t)
	lt.drop = true
	st := labState(lt, validCred())
	_, res := run(t, lt, st, nil)

	if len(res.ProvenSessions) != 0 || strings.Contains(res.Output, provenToken) {
		t.Fatalf("a surface that never answered was credited with a session:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, refutedToken) {
		t.Errorf("the drop was not reported as a refutation:\n%s", res.Output)
	}
}
