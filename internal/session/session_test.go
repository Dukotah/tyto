package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// app is a lab app with a real, expiring session: /account is the authenticated
// route, /login mints a token, and the operator's pasted cookie can be made
// stale at will — which is the condition E6 exists to detect.
type app struct {
	mu      sync.Mutex
	valid   map[string]bool
	logins  int
	probes  int
	counter int
	// loginBroken makes /login answer 200 with no credential, the way a login
	// behind a WAF or an MFA wall does.
	loginBroken bool
	// loginJSON returns a bearer token instead of a cookie.
	loginJSON bool
}

func newApp(initial string) (*app, *httptest.Server) {
	a := &app{valid: map[string]bool{initial: true}}
	mux := http.NewServeMux()
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.probes++
		a.mu.Unlock()
		token := bearerOf(r)
		cookie := ""
		if c, err := r.Cookie("session"); err == nil {
			cookie = c.Value
		}
		a.mu.Lock()
		ok := (cookie != "" && a.valid[cookie]) || (token != "" && a.valid[token])
		a.mu.Unlock()
		if !ok {
			// The sloppy-app shape: 200 with a login page, which "expect 200"
			// alone can never catch.
			fmt.Fprint(w, "<h1>Sign in</h1>")
			return
		}
		fmt.Fprint(w, "<h1>Welcome, admin</h1>")
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.logins++
		broken, asJSON := a.loginBroken, a.loginJSON
		a.counter++
		fresh := fmt.Sprintf("fresh-%d", a.counter)
		if !broken {
			a.valid[fresh] = true
		}
		a.mu.Unlock()
		_ = r.ParseForm()
		if r.PostForm.Get("password") != "Password123!" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<h1>Invalid credentials</h1>")
			return
		}
		if broken {
			fmt.Fprint(w, "<h1>Check your email</h1>")
			return
		}
		if asJSON {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"access_token":%q}`, fresh)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: fresh, Path: "/"})
		w.WriteHeader(http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	return a, srv
}

func bearerOf(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func (a *app) expire(token string) {
	a.mu.Lock()
	delete(a.valid, token)
	a.mu.Unlock()
}

func (a *app) counts() (logins, probes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.logins, a.probes
}

func liveProbe(base string) Probe {
	return Probe{
		URL:                base + "/account",
		ExpectStatus:       []int{200},
		DeadIfStatus:       []int{401, 403, 302},
		ExpectBodyContains: "Welcome",
		DeadIfBodyContains: "Sign in",
	}
}

// E6's done-when, part one: a live session reports live, and an expired one is
// detected and RENEWED rather than silently used.
func TestExpiredSessionIsDetectedAndRenewed(t *testing.T) {
	a, srv := newApp("stale-cookie")
	t.Cleanup(srv.Close)

	sess := &Session{
		Name: "portal-admin", Host: srv.URL, Cookie: "session=stale-cookie",
		Liveness: liveProbe(srv.URL),
		ReAuth: &ReAuth{
			URL: srv.URL + "/login", Form: map[string]string{"username": "admin", "password": "Password123!"},
			CookieName: "session",
		},
	}
	m, err := New(sess)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Alive to start with: no login, no renewal.
	_, st, err := m.Ensure(context.Background(), "portal-admin")
	if err != nil || st.State != StateLive {
		t.Fatalf("fresh session: state=%s err=%v", st.State, err)
	}
	if logins, _ := a.counts(); logins != 0 {
		t.Errorf("a live session triggered %d logins", logins)
	}

	// Now the app expires it, which is exactly the silent-degradation moment.
	a.expire("stale-cookie")

	got, st, err := m.Ensure(context.Background(), "portal-admin")
	if err != nil {
		t.Fatalf("expired session should be renewed, got error: %v", err)
	}
	if st.State != StateRenewed {
		t.Fatalf("state = %s (%s), want renewed", st.State, st.Reason)
	}
	if st.Renewals != 1 {
		t.Errorf("renewals = %d, want 1", st.Renewals)
	}
	if got.Cookie == "session=stale-cookie" {
		t.Error("the stale cookie is still installed after re-auth")
	}
	if !strings.HasPrefix(got.Cookie, "session=fresh-") {
		t.Errorf("cookie after re-auth = %q", got.Cookie)
	}
	if logins, _ := a.counts(); logins != 1 {
		t.Errorf("logins = %d, want exactly 1", logins)
	}

	// And the renewed session is usable: an authenticated request now works.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/account", nil)
	got.Apply(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authenticated request: %v", err)
	}
	defer resp.Body.Close()
	body := make([]byte, 64)
	n, _ := resp.Body.Read(body)
	if !strings.Contains(string(body[:n]), "Welcome") {
		t.Errorf("renewed session did not authenticate: %q", body[:n])
	}
}

// E6's done-when, part two: when re-auth cannot fix it, the verdict is DEAD and
// loud — an error that errors.Is(ErrDead), with a quotable reason.
func TestDeadSessionIsLoudNotSilent(t *testing.T) {
	a, srv := newApp("stale")
	t.Cleanup(srv.Close)
	a.mu.Lock()
	a.loginBroken = true
	a.mu.Unlock()
	a.expire("stale")

	m, err := New(&Session{
		Name: "portal-admin", Host: srv.URL, Cookie: "session=stale",
		Liveness: liveProbe(srv.URL),
		ReAuth: &ReAuth{URL: srv.URL + "/login", Form: map[string]string{"password": "Password123!"},
			CookieName: "session"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, st, err := m.Ensure(context.Background(), "portal-admin")
	if err == nil {
		t.Fatal("a dead session must return an error")
	}
	if !errors.Is(err, ErrDead) {
		t.Errorf("errors.Is(err, ErrDead) = false for %v", err)
	}
	var de *DeadError
	if !errors.As(err, &de) || de.Name != "portal-admin" {
		t.Errorf("error does not name the session: %v", err)
	}
	if st.State != StateDead || !st.Dead() {
		t.Fatalf("state = %s, want dead", st.State)
	}
	if !strings.Contains(st.Reason, "carried no new credential") {
		t.Errorf("reason is not diagnostic: %q", st.Reason)
	}
	// The reason is quoted into reports: it must not carry the credential.
	if strings.Contains(st.Reason, "Password123!") || strings.Contains(st.Reason, "stale") {
		t.Errorf("reason leaked a credential: %q", st.Reason)
	}
}

// Without re-auth configured, a dead session is still dead — not assumed live.
func TestDeadWithoutReauthIsStillDead(t *testing.T) {
	a, srv := newApp("stale")
	t.Cleanup(srv.Close)
	a.expire("stale")

	m, _ := New(&Session{Name: "s", Host: srv.URL, Cookie: "session=stale", Liveness: liveProbe(srv.URL)})
	_, st, err := m.Ensure(context.Background(), "s")
	if !errors.Is(err, ErrDead) || st.State != StateDead {
		t.Fatalf("state=%s err=%v, want dead", st.State, err)
	}
	if !strings.Contains(st.Reason, "no reauth configured") {
		t.Errorf("reason = %q", st.Reason)
	}
	// The sloppy-app case specifically: HTTP 200 with a login page.
	if !strings.Contains(st.Reason, "dead marker") {
		t.Errorf("a 200-with-login-page was not caught by the body marker: %q", st.Reason)
	}
}

// A JSON login that returns a bearer token is the API shape, and it must land
// on the session as a header.
func TestReauthCanHarvestABearerToken(t *testing.T) {
	a, srv := newApp("stale")
	t.Cleanup(srv.Close)
	a.mu.Lock()
	a.loginJSON = true
	a.mu.Unlock()
	a.expire("stale")

	m, err := New(&Session{
		Name: "api", Host: srv.URL, Cookie: "session=stale",
		Liveness: liveProbe(srv.URL),
		ReAuth: &ReAuth{
			URL: srv.URL + "/login", Form: map[string]string{"password": "Password123!"},
			TokenJSONField: "access_token",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sess, st, err := m.Ensure(context.Background(), "api")
	if err != nil {
		t.Fatalf("Ensure: %v (%s)", err, st.Reason)
	}
	if st.State != StateRenewed {
		t.Fatalf("state = %s (%s)", st.State, st.Reason)
	}
	if got := sess.Headers["Authorization"]; !strings.HasPrefix(got, "Bearer fresh-") {
		t.Errorf("Authorization = %q, want a harvested bearer", got)
	}
}

// No probe configured means no claim: the session is used as given and reported
// unknown, never asserted live.
func TestNoProbeMeansUnknownNotLive(t *testing.T) {
	m, err := New(&Session{Name: "s", Host: "127.0.0.1", Cookie: "session=x"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sess, st, err := m.Ensure(context.Background(), "s")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if st.State != StateUnknown {
		t.Errorf("state = %s, want unknown", st.State)
	}
	if sess.Cookie != "session=x" {
		t.Errorf("session was altered: %q", sess.Cookie)
	}
}

// An unreachable probe is dead, not live-by-default. Failing open here would
// re-create the exact silent degradation this package exists to end.
func TestUnreachableProbeIsDead(t *testing.T) {
	m, _ := New(&Session{
		Name: "s", Host: "127.0.0.1", Cookie: "session=x",
		Liveness: Probe{URL: "http://127.0.0.1:1/account", ExpectStatus: []int{200}},
	})
	_, st, err := m.Ensure(context.Background(), "s")
	if !errors.Is(err, ErrDead) {
		t.Fatalf("err = %v, want dead", err)
	}
	if !strings.Contains(st.Reason, "could not reach") {
		t.Errorf("reason = %q", st.Reason)
	}
}

func TestEnsureForHostMatchesPortInsensitively(t *testing.T) {
	m, err := New(&Session{Name: "s", Host: "http://127.0.0.1:8080/", Cookie: "session=x"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.1:8080", "http://127.0.0.1:9999/x?y=1", "127.0.0.1."} {
		_, _, ok, err := m.EnsureForHost(context.Background(), host)
		if err != nil || !ok {
			t.Errorf("%s: ok=%v err=%v, want a match", host, ok, err)
		}
	}
	if _, _, ok, _ := m.EnsureForHost(context.Background(), "10.0.0.1"); ok {
		t.Error("an unrelated host matched a session")
	}
	// A nil manager is the common case (no --sessions): it must be inert.
	var nilM *Manager
	if _, _, ok, err := nilM.EnsureForHost(context.Background(), "127.0.0.1"); ok || err != nil {
		t.Errorf("nil manager: ok=%v err=%v", ok, err)
	}
	if nilM.Len() != 0 || nilM.Names() != nil || nilM.Statuses() != nil {
		t.Error("nil manager is not inert")
	}
	if _, ok := nilM.DeadFor("127.0.0.1"); ok {
		t.Error("nil manager reported a dead session")
	}
}

func TestDeadForOnlyReportsAfterAProbe(t *testing.T) {
	a, srv := newApp("stale")
	t.Cleanup(srv.Close)
	a.expire("stale")
	m, _ := New(&Session{Name: "s", Host: srv.URL, Cookie: "session=stale", Liveness: liveProbe(srv.URL)})

	if _, ok := m.DeadFor(srv.URL); ok {
		t.Error("DeadFor reported dead before anything was probed")
	}
	_, _, _ = m.Ensure(context.Background(), "s")
	st, ok := m.DeadFor(srv.URL)
	if !ok || st.Name != "s" {
		t.Fatalf("DeadFor after a failed probe: %+v %v", st, ok)
	}
	if _, ok := m.DeadFor("10.0.0.1"); ok {
		t.Error("DeadFor matched the wrong host")
	}
}

func TestCheckAllProbesEverySession(t *testing.T) {
	a, srv := newApp("good")
	t.Cleanup(srv.Close)
	m, err := New(
		&Session{Name: "live", Host: srv.URL, Cookie: "session=good", Liveness: liveProbe(srv.URL)},
		&Session{Name: "dead", Host: srv.URL, Cookie: "session=nope", Liveness: liveProbe(srv.URL)},
		&Session{Name: "unknown", Host: srv.URL, Cookie: "session=whatever"},
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sts := m.CheckAll(context.Background())
	if len(sts) != 3 {
		t.Fatalf("got %d statuses", len(sts))
	}
	want := []State{StateLive, StateDead, StateUnknown}
	for i, st := range sts {
		if st.State != want[i] {
			t.Errorf("%s: state = %s, want %s (%s)", st.Name, st.State, want[i], st.Reason)
		}
	}
	if _, probes := a.counts(); probes != 2 {
		t.Errorf("probes = %d, want 2 (the session with no probe must not be probed)", probes)
	}
	// The printed line must be operator-readable and secret-free.
	line := sts[1].String()
	if !strings.Contains(line, "DEAD") || strings.Contains(line, "nope") {
		t.Errorf("status line = %q", line)
	}
}

func TestRedactedNeverCarriesCredentials(t *testing.T) {
	s := &Session{
		Name: "s", Host: "127.0.0.1", Cookie: "session=SUPERSECRET",
		Headers:  map[string]string{"Authorization": "Bearer TOKENVALUE", "x-tenant": "1"},
		Liveness: Probe{URL: "http://127.0.0.1/account"},
		ReAuth:   &ReAuth{URL: "http://127.0.0.1/login", Form: map[string]string{"password": "Password123!"}},
	}
	printed := fmt.Sprintf("%v", s.Redacted())
	for _, secret := range []string{"SUPERSECRET", "TOKENVALUE", "Password123!"} {
		if strings.Contains(printed, secret) {
			t.Errorf("Redacted leaked %q: %s", secret, printed)
		}
	}
	for _, want := range []string{"Authorization", "X-Tenant", "/account"} {
		if !strings.Contains(printed, want) {
			t.Errorf("Redacted dropped %q: %s", want, printed)
		}
	}
}

func TestAnnotateMakesACleanEmptyResultHonest(t *testing.T) {
	st := Status{Name: "portal-admin", Host: "127.0.0.1", State: StateDead, Reason: "HTTP 302 matches dead_if_status"}
	got := Annotate("", st)
	for _, want := range []string{"SESSION DEAD", "portal-admin", "UNAUTHENTICATED", "HTTP 302"} {
		if !strings.Contains(got, want) {
			t.Errorf("annotation missing %q: %s", want, got)
		}
	}
	withOutput := Annotate("no issues found", st)
	if !strings.HasPrefix(withOutput, "SESSION DEAD") || !strings.HasSuffix(withOutput, "no issues found") {
		t.Errorf("annotation did not prefix the original output: %s", withOutput)
	}
}

func TestNewRejectsUnusableSessions(t *testing.T) {
	cases := map[string][]*Session{
		"nil entry":        {nil},
		"no name":          {{Host: "h", Cookie: "c=1"}},
		"no host":          {{Name: "s", Cookie: "c=1"}},
		"duplicate name":   {{Name: "s", Host: "h", Cookie: "c=1"}, {Name: "s", Host: "h2", Cookie: "c=2"}},
		"no credential":    {{Name: "s", Host: "h"}},
		"reauth no url":    {{Name: "s", Host: "h", Cookie: "c=1", ReAuth: &ReAuth{Form: map[string]string{"a": "b"}}}},
		"probe no url":     {{Name: "s", Host: "h", Cookie: "c=1", Liveness: Probe{ExpectStatus: []int{200}}}},
		"markers no probe": {{Name: "s", Host: "h", Cookie: "c=1", Liveness: Probe{DeadIfBodyContains: "Sign in"}}},
	}
	for name, sessions := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(sessions...); err == nil {
				t.Error("New accepted an unusable session set")
			}
		})
	}
	if _, err := New(); err != nil {
		t.Errorf("an empty manager is legal: %v", err)
	}
	if _, _, err := (&Manager{byName: map[string]*entry{}}).Ensure(context.Background(), "nope"); err == nil {
		t.Error("Ensure on an unknown name must error")
	}
}

func TestParseAndLoad(t *testing.T) {
	src := `
sessions:
  - name: portal-admin
    host: 127.0.0.1:8080
    cookie: "session=1a2b3c4d"
    headers:
      X-Tenant: "1"
    liveness:
      url: http://127.0.0.1:8080/account
      expect_status: [200]
      dead_if_body_contains: "Sign in"
    reauth:
      url: http://127.0.0.1:8080/login
      form:
        username: admin
        password: Password123!
      cookie_name: session
`
	m, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if m.Len() != 1 || m.Names()[0] != "portal-admin" {
		t.Fatalf("parsed %d sessions: %v", m.Len(), m.Names())
	}

	for name, bad := range map[string]string{
		"empty":           "",
		"no sessions key": "- name: s\n",
		"empty list":      "sessions: []",
		"unknown key":     "sessions:\n  - name: s\n    host: h\n    cookiez: x\n",
		"invalid":         "sessions:\n  - name: s\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(bad)); err == nil {
				t.Error("Parse accepted an unusable file")
			}
		})
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.yaml")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	// A session file holds live credentials: a readable-by-others file is a
	// finding, not a convenience.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("Load accepted a world-readable credential file")
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("Load accepted a missing file")
	}
}

func TestRestrictToDisablesOutOfScopeProbes(t *testing.T) {
	inScope := func(u string) bool { return strings.Contains(u, "127.0.0.1") }
	m, err := New(
		&Session{Name: "local", Host: "127.0.0.1", Cookie: "c=1",
			Liveness: Probe{URL: "http://127.0.0.1/account", ExpectStatus: []int{200}}},
		&Session{Name: "elsewhere", Host: "example.com", Cookie: "c=2",
			Liveness: Probe{URL: "http://example.com/account", ExpectStatus: []int{200}}},
		&Session{Name: "sneaky-login", Host: "127.0.0.1", Cookie: "c=3",
			Liveness: Probe{URL: "http://127.0.0.1/account", ExpectStatus: []int{200}},
			ReAuth:   &ReAuth{URL: "http://evil.example/login", Form: map[string]string{"a": "b"}}},
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	dropped := m.RestrictTo(inScope)
	if len(dropped) != 2 || dropped[0] != "elsewhere" || dropped[1] != "sneaky-login" {
		t.Fatalf("dropped = %v, want elsewhere and sneaky-login", dropped)
	}
	// The out-of-scope session keeps its credential but is no longer probed, so
	// it can never make tyto touch a host the engagement does not cover.
	_, st, err := m.Ensure(context.Background(), "elsewhere")
	if err != nil || st.State != StateUnknown {
		t.Errorf("state = %s err = %v, want unknown with no error", st.State, err)
	}
	if !strings.Contains(st.Reason, "outside the engagement scope") {
		t.Errorf("reason = %q", st.Reason)
	}
	// The in-scope session is untouched.
	if len(m.RestrictTo(inScope)) != 0 {
		t.Error("RestrictTo is not idempotent")
	}
	var nilM *Manager
	if nilM.RestrictTo(inScope) != nil || m.RestrictTo(nil) != nil {
		t.Error("RestrictTo must be inert on nil inputs")
	}
}

func TestDeadForIsSilentWhenAnotherIdentityOnTheHostIsLive(t *testing.T) {
	a, srv := newApp("good")
	t.Cleanup(srv.Close)
	m, err := New(
		&Session{Name: "admin", Host: srv.URL, Cookie: "session=nope", Liveness: liveProbe(srv.URL)},
		&Session{Name: "tenant-a", Host: srv.URL, Cookie: "session=good", Liveness: liveProbe(srv.URL)},
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	m.CheckAll(context.Background())
	if st, ok := m.DeadFor(srv.URL); ok {
		t.Errorf("DeadFor cried wolf while %q was live: %+v", "tenant-a", st)
	}
	// Once every identity on the host is dead, it reports.
	a.expire("good")
	m.CheckAll(context.Background())
	st, ok := m.DeadFor(srv.URL)
	if !ok || st.Name != "admin" {
		t.Fatalf("DeadFor = %+v %v, want the first dead session", st, ok)
	}
}
