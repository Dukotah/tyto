// Package session is tyto's named authenticated-session manager (item E6).
//
// THE FAILURE THIS EXISTS TO KILL. Authenticated scanning degrades silently.
// The operator logs in, pastes a cookie into the config, starts a scan, and
// forty minutes later the session has expired. Every authenticated route now
// answers "302 to /login" — 200-with-a-login-page if the app is sloppy — and
// every adapter dutifully reports that it found nothing. The run ends clean.
// The report says the authenticated surface is healthy. Nobody tested it.
//
// A clean-but-empty result is indistinguishable from a safe application unless
// something is watching the session itself. That is this package:
//
//   - NAMED sessions, so an engagement can hold several identities (admin,
//     tenant-a, tenant-b) and a rule or an adapter can ask for one by name;
//   - a LIVENESS PROBE per session: a URL plus what a live answer looks like
//     (and what a dead one looks like, which is usually the louder signal);
//   - optional RE-AUTH: the credentials to log in again, and where to find the
//     fresh cookie or token in the response. A renewal is recorded, not hidden;
//   - a DEAD verdict that is loud. Ensure returns *DeadError (errors.Is
//     ErrDead) and the status carries the reason, so the caller reports
//     "session dead" instead of "nothing found".
//
// What this package does NOT do: gate anything. A dead session never blocks an
// action — the action still runs and is still scope-checked exactly as before;
// its result is ANNOTATED so a clean-but-empty answer cannot be read as a clean
// bill of health. tyto's friction budget goes on enforcement, not on guessing.
//
// Secrets (cookies, tokens, passwords) are redacted everywhere this package
// prints, logs or formats.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// State is a session's liveness verdict.
type State string

const (
	// StateUnknown means no liveness probe is configured: the session is used
	// as given and nothing is claimed about it.
	StateUnknown State = "unknown"
	// StateLive means the probe says the credential still authenticates.
	StateLive State = "live"
	// StateRenewed means the probe failed and re-auth produced a working one.
	StateRenewed State = "renewed"
	// StateDead means the probe failed and re-auth could not fix it. Results
	// gathered with this session are unauthenticated and must be read that way.
	StateDead State = "dead"
)

// ErrDead is the sentinel behind every dead-session error.
var ErrDead = errors.New("session dead")

// DeadError is returned when a session cannot be made live. It names the
// session, the host and WHY — never the credential.
type DeadError struct {
	Name   string
	Host   string
	Reason string
}

func (e *DeadError) Error() string {
	return fmt.Sprintf("session %q for %s is dead: %s", e.Name, e.Host, e.Reason)
}

// Is makes errors.Is(err, ErrDead) work.
func (e *DeadError) Is(target error) bool { return target == ErrDead }

// Probe describes how to tell a live session from a dead one.
//
// Both directions are supported on purpose. "Expect 200" is useless against an
// app that serves its login page with a 200; "dead if the body contains Sign
// in" catches exactly that. A probe with both set treats either signal as dead.
type Probe struct {
	URL    string `yaml:"url"`
	Method string `yaml:"method"`
	// ExpectStatus: anything outside this set is dead. Empty means any status
	// is acceptable unless DeadIfStatus says otherwise.
	ExpectStatus []int `yaml:"expect_status"`
	// DeadIfStatus: any of these means dead, whatever ExpectStatus says.
	DeadIfStatus []int `yaml:"dead_if_status"`
	// ExpectBodyContains: a live answer contains this (e.g. the account name).
	ExpectBodyContains string `yaml:"expect_body_contains"`
	// DeadIfBodyContains: a dead answer contains this (e.g. "Sign in").
	DeadIfBodyContains string `yaml:"dead_if_body_contains"`
}

func (p Probe) configured() bool { return strings.TrimSpace(p.URL) != "" }

// ReAuth describes how to log in again when the probe says the session died.
type ReAuth struct {
	URL    string            `yaml:"url"`
	Method string            `yaml:"method"`
	Form   map[string]string `yaml:"form"`
	// JSONBody is sent as-is with Content-Type: application/json when Form is
	// empty (for APIs that take a JSON login).
	JSONBody string `yaml:"json_body"`
	// Headers are sent with the re-auth request (e.g. an API key).
	Headers map[string]string `yaml:"headers"`
	// CookieName is the cookie to harvest from the response. Empty harvests
	// every Set-Cookie the login returned.
	CookieName string `yaml:"cookie_name"`
	// TokenJSONField is a top-level JSON field in the response holding a bearer
	// token (e.g. "access_token").
	TokenJSONField string `yaml:"token_json_field"`
	// TokenHeader / TokenPrefix say where the harvested token goes.
	// Defaults: "Authorization" and "Bearer ".
	TokenHeader string `yaml:"token_header"`
	TokenPrefix string `yaml:"token_prefix"`
}

// Session is one named authenticated identity.
type Session struct {
	Name string `yaml:"name"`
	// Host is the bare host (no port) this session authenticates to. Matching is
	// port-insensitive so one session covers :80 and :8080 of the same host,
	// which is how the engine already keys its own sessions.
	Host string `yaml:"host"`
	// Cookie is a Cookie-header value ("a=1; b=2").
	Cookie string `yaml:"cookie"`
	// Headers are extra request headers this identity needs (bearer, tenant id).
	Headers map[string]string `yaml:"headers"`

	Liveness Probe   `yaml:"liveness"`
	ReAuth   *ReAuth `yaml:"reauth"`
}

// Redacted returns a copy safe to print: credentials become "[redacted]".
func (s *Session) Redacted() map[string]any {
	out := map[string]any{"name": s.Name, "host": s.Host}
	if s.Cookie != "" {
		out["cookie"] = "[redacted]"
	}
	if len(s.Headers) > 0 {
		names := make([]string, 0, len(s.Headers))
		for k := range s.Headers {
			names = append(names, http.CanonicalHeaderKey(k))
		}
		sort.Strings(names)
		out["headers"] = names // names only: a bearer token is not a label
	}
	if s.Liveness.configured() {
		out["liveness"] = s.Liveness.URL
	}
	out["reauth"] = s.ReAuth != nil
	return out
}

// Status is the manager's verdict on one session.
type Status struct {
	Name      string
	Host      string
	State     State
	Reason    string
	CheckedAt time.Time
	// Renewals counts successful re-auths this run — a session renewing every
	// few minutes is a finding about the app, not noise.
	Renewals int
}

// Dead reports whether results gathered under this session must be treated as
// unauthenticated.
func (s Status) Dead() bool { return s.State == StateDead }

// String is the one-line operator form.
func (s Status) String() string {
	line := fmt.Sprintf("%-16s %-22s %s", s.Name, s.Host, strings.ToUpper(string(s.State)))
	if s.Reason != "" {
		line += " — " + s.Reason
	}
	if s.Renewals > 0 {
		line += fmt.Sprintf(" (renewed %dx)", s.Renewals)
	}
	return line
}

// Manager holds the engagement's named sessions and their liveness.
type Manager struct {
	mu      sync.Mutex
	order   []string
	byName  map[string]*entry
	client  *http.Client
	now     func() time.Time
	probing bool // guards against a probe of a probe
}

type entry struct {
	sess   *Session
	status Status
	// restricted records that RestrictTo removed this session's probe, so the
	// status keeps saying why instead of reverting to "no probe configured".
	restricted bool
}

// New builds a Manager. It rejects a session with no name, a duplicate name, no
// host, a re-auth block with no URL, or a probe with no URL but a configured
// expectation — all of which would silently never do what the operator meant.
func New(sessions ...*Session) (*Manager, error) {
	m := &Manager{byName: map[string]*entry{}, now: time.Now}
	m.client = &http.Client{
		Timeout: 15 * time.Second,
		// A login that 302s to the app is a SUCCESS, and following it would lose
		// the Set-Cookie we came for. Probes care about the status itself.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for i, s := range sessions {
		if s == nil {
			return nil, fmt.Errorf("sessions[%d]: empty entry", i)
		}
		if strings.TrimSpace(s.Name) == "" {
			return nil, fmt.Errorf("sessions[%d]: name is required", i)
		}
		if _, dup := m.byName[s.Name]; dup {
			return nil, fmt.Errorf("sessions[%d]: duplicate session name %q", i, s.Name)
		}
		if strings.TrimSpace(s.Host) == "" {
			return nil, fmt.Errorf("sessions[%d] (%s): host is required", i, s.Name)
		}
		if s.Cookie == "" && len(s.Headers) == 0 && s.ReAuth == nil {
			return nil, fmt.Errorf("sessions[%d] (%s): carries no credential and cannot re-authenticate", i, s.Name)
		}
		if s.ReAuth != nil && strings.TrimSpace(s.ReAuth.URL) == "" {
			return nil, fmt.Errorf("sessions[%d] (%s): reauth.url is required", i, s.Name)
		}
		if !s.Liveness.configured() && (len(s.Liveness.ExpectStatus) > 0 || len(s.Liveness.DeadIfStatus) > 0 ||
			s.Liveness.ExpectBodyContains != "" || s.Liveness.DeadIfBodyContains != "") {
			return nil, fmt.Errorf("sessions[%d] (%s): liveness expectations without liveness.url", i, s.Name)
		}
		m.order = append(m.order, s.Name)
		m.byName[s.Name] = &entry{sess: s, status: Status{
			Name: s.Name, Host: bareHost(s.Host), State: StateUnknown,
		}}
	}
	return m, nil
}

// SetClient swaps the HTTP client used for probes and re-auth (tests, or an
// operator-configured transport).
func (m *Manager) SetClient(c *http.Client) {
	if c == nil {
		return
	}
	m.mu.Lock()
	m.client = c
	m.mu.Unlock()
}

// Len is how many sessions are loaded.
func (m *Manager) Len() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.order)
}

// Names returns the session names in file order.
func (m *Manager) Names() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.order...)
}

// Statuses returns every session's current status, in file order.
func (m *Manager) Statuses() []Status {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.order))
	for _, n := range m.order {
		out = append(out, m.byName[n].status)
	}
	return out
}

// RestrictTo drops the liveness probe and the re-auth block of any session
// whose URLs the given scope does not contain. A probe and a login are requests
// TYTO issues, so a hand-written session file must not be able to make tyto
// send traffic to a host the engagement does not cover. It returns the names of
// the sessions affected, for the caller to report.
//
// This is not a gate on the operator: the credential is still used as given,
// the session is simply reported `unknown` instead of being probed. Call it
// once, after loading, before anything is probed.
func (m *Manager) RestrictTo(inScope func(string) bool) []string {
	if m == nil || inScope == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var dropped []string
	for _, n := range m.order {
		e := m.byName[n]
		bad := e.sess.Liveness.configured() && !inScope(e.sess.Liveness.URL)
		if e.sess.ReAuth != nil && !inScope(e.sess.ReAuth.URL) {
			bad = true
		}
		if !bad {
			continue
		}
		e.sess.Liveness = Probe{}
		e.sess.ReAuth = nil
		e.restricted = true
		e.status.State = StateUnknown
		e.status.Reason = "liveness probe and re-auth disabled: their URLs are outside the engagement scope"
		dropped = append(dropped, n)
	}
	return dropped
}

// Ensure returns a session that is live as far as we can tell, probing and
// re-authenticating as needed. A dead session yields *DeadError AND the session
// (so a caller that wants to proceed unauthenticated can, knowingly).
func (m *Manager) Ensure(ctx context.Context, name string) (*Session, Status, error) {
	m.mu.Lock()
	e, ok := m.byName[name]
	m.mu.Unlock()
	if !ok {
		return nil, Status{}, fmt.Errorf("no session named %q", name)
	}
	return m.ensure(ctx, e)
}

// EnsureForHost is Ensure by target host: the engine knows a target, not a
// session name. Returns ok=false when no session covers the host, which is not
// an error — most engagements are partly unauthenticated.
func (m *Manager) EnsureForHost(ctx context.Context, host string) (*Session, Status, bool, error) {
	if m == nil {
		return nil, Status{}, false, nil
	}
	want := bareHost(host)
	m.mu.Lock()
	var found *entry
	for _, n := range m.order {
		if bareHost(m.byName[n].sess.Host) == want {
			found = m.byName[n]
			break
		}
	}
	m.mu.Unlock()
	if found == nil {
		return nil, Status{}, false, nil
	}
	sess, st, err := m.ensure(ctx, found)
	return sess, st, true, err
}

// CheckAll probes every session once and returns the statuses. It is what
// `--session-check` runs and what a run should do before it starts, so a dead
// credential is discovered at minute zero rather than inferred from an empty
// report.
func (m *Manager) CheckAll(ctx context.Context) []Status {
	if m == nil {
		return nil
	}
	for _, name := range m.Names() {
		_, _, _ = m.Ensure(ctx, name)
	}
	return m.Statuses()
}

// DeadFor reports a dead session covering host, for a caller that wants to
// annotate a result it already has. It never probes.
//
// It answers only when EVERY session covering that host is dead. An engagement
// may hold several identities on one host (admin, tenant-a); if any of them is
// live, the scan had an authenticated view and annotating it would cry wolf.
func (m *Manager) DeadFor(host string) (Status, bool) {
	if m == nil {
		return Status{}, false
	}
	want := bareHost(host)
	m.mu.Lock()
	defer m.mu.Unlock()
	var dead *Status
	covering := 0
	for _, n := range m.order {
		e := m.byName[n]
		if bareHost(e.sess.Host) != want {
			continue
		}
		covering++
		if !e.status.Dead() {
			return Status{}, false
		}
		if dead == nil {
			st := e.status
			dead = &st
		}
	}
	if covering == 0 || dead == nil {
		return Status{}, false
	}
	return *dead, true
}

// ensure is the state machine: probe, re-auth if dead, re-probe once.
func (m *Manager) ensure(ctx context.Context, e *entry) (*Session, Status, error) {
	if !e.sess.Liveness.configured() {
		reason := "no liveness probe configured; session used as given"
		if e.restricted {
			reason = "liveness probe and re-auth disabled: their URLs are outside the engagement scope"
		}
		st := m.setStatus(e, StateUnknown, reason)
		return e.sess, st, nil
	}

	live, reason := m.probe(ctx, e.sess)
	if live {
		st := m.setStatus(e, StateLive, reason)
		return e.sess, st, nil
	}

	if e.sess.ReAuth == nil {
		st := m.setStatus(e, StateDead, reason+"; no reauth configured")
		return e.sess, st, &DeadError{Name: e.sess.Name, Host: st.Host, Reason: st.Reason}
	}

	if err := m.reauth(ctx, e.sess); err != nil {
		st := m.setStatus(e, StateDead, reason+"; reauth failed: "+err.Error())
		return e.sess, st, &DeadError{Name: e.sess.Name, Host: st.Host, Reason: st.Reason}
	}
	live, after := m.probe(ctx, e.sess)
	if !live {
		st := m.setStatus(e, StateDead, "reauth produced a credential that still does not authenticate: "+after)
		return e.sess, st, &DeadError{Name: e.sess.Name, Host: st.Host, Reason: st.Reason}
	}
	m.mu.Lock()
	e.status.Renewals++
	m.mu.Unlock()
	st := m.setStatus(e, StateRenewed, "re-authenticated; "+after)
	return e.sess, st, nil
}

// probe issues the liveness request and classifies the answer. The reason it
// returns is quotable in a report: status code, probe URL, and which signal
// decided it — never a credential.
func (m *Manager) probe(ctx context.Context, s *Session) (bool, string) {
	method := s.Liveness.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, s.Liveness.URL, nil)
	if err != nil {
		return false, "liveness probe could not be built: " + err.Error()
	}
	s.apply(req)
	resp, err := m.do(req)
	if err != nil {
		return false, "liveness probe could not reach " + s.Liveness.URL + ": " + err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))

	p := s.Liveness
	code := "HTTP " + strconv.Itoa(resp.StatusCode)
	if containsInt(p.DeadIfStatus, resp.StatusCode) {
		return false, code + " matches dead_if_status"
	}
	if p.DeadIfBodyContains != "" && strings.Contains(string(body), p.DeadIfBodyContains) {
		return false, code + " but the body contains the dead marker " + strconv.Quote(p.DeadIfBodyContains)
	}
	if len(p.ExpectStatus) > 0 && !containsInt(p.ExpectStatus, resp.StatusCode) {
		return false, code + " is outside expect_status"
	}
	if p.ExpectBodyContains != "" && !strings.Contains(string(body), p.ExpectBodyContains) {
		return false, code + " but the body is missing the live marker " + strconv.Quote(p.ExpectBodyContains)
	}
	return true, code + " and the probe's expectations hold"
}

// reauth logs in again and installs the fresh credential on the session.
func (m *Manager) reauth(ctx context.Context, s *Session) error {
	ra := s.ReAuth
	method := ra.Method
	if method == "" {
		method = http.MethodPost
	}
	var body io.Reader
	ctype := ""
	switch {
	case len(ra.Form) > 0:
		vals := url.Values{}
		for k, v := range ra.Form {
			vals.Set(k, v)
		}
		body = strings.NewReader(vals.Encode())
		ctype = "application/x-www-form-urlencoded"
	case ra.JSONBody != "":
		body = strings.NewReader(ra.JSONBody)
		ctype = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, ra.URL, body)
	if err != nil {
		return err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range ra.Headers {
		req.Header.Set(k, v)
	}
	resp, err := m.do(req)
	if err != nil {
		return fmt.Errorf("reaching %s: %w", ra.URL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	got := false
	if cookie := harvestCookie(resp, ra.CookieName); cookie != "" {
		s.Cookie = cookie
		got = true
	}
	if ra.TokenJSONField != "" {
		token, err := tokenFromJSON(raw, ra.TokenJSONField)
		if err != nil {
			return err
		}
		header := ra.TokenHeader
		if header == "" {
			header = "Authorization"
		}
		prefix := ra.TokenPrefix
		if prefix == "" && strings.EqualFold(header, "Authorization") {
			prefix = "Bearer "
		}
		if s.Headers == nil {
			s.Headers = map[string]string{}
		}
		s.Headers[header] = prefix + token
		got = true
	}
	if !got {
		return fmt.Errorf("HTTP %d from %s carried no new credential (no %s cookie, no %s field)",
			resp.StatusCode, ra.URL, orAny(ra.CookieName), orNone(ra.TokenJSONField))
	}
	return nil
}

// apply puts the session's credential on a request. It is the one place a
// credential is attached, so there is one place to audit.
func (s *Session) apply(req *http.Request) {
	if s.Cookie != "" {
		req.Header.Set("Cookie", s.Cookie)
	}
	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}
}

// Apply is apply, exported for callers that issue their own authenticated
// requests (the proxy, an adapter).
func (s *Session) Apply(req *http.Request) {
	if s == nil || req == nil {
		return
	}
	s.apply(req)
}

func (m *Manager) do(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	c := m.client
	m.mu.Unlock()
	return c.Do(req)
}

func (m *Manager) setStatus(e *entry, st State, reason string) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.status.State = st
	e.status.Reason = reason
	e.status.CheckedAt = m.now()
	return e.status
}

// harvestCookie builds a Cookie header from the login response. With a name it
// takes that cookie; without one it takes every cookie the login set, which is
// what a session made of several cookies needs.
func harvestCookie(resp *http.Response, name string) string {
	var parts []string
	for _, c := range resp.Cookies() {
		if name != "" && c.Name != name {
			continue
		}
		if c.Value == "" {
			continue // a deletion, not a credential
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

func tokenFromJSON(raw []byte, field string) (string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", fmt.Errorf("reauth response is not a JSON object, cannot read %q", field)
	}
	v, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("reauth response has no %q field", field)
	}
	var token string
	if err := json.Unmarshal(v, &token); err != nil {
		return "", fmt.Errorf("reauth field %q is not a string", field)
	}
	if token == "" {
		return "", fmt.Errorf("reauth field %q is empty", field)
	}
	return token, nil
}

// bareHost strips a scheme, a port and a path, so "http://h:8080/x", "h:8080"
// and "h" are one host.
func bareHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "]"); i >= 0 { // [::1]:8080
		h = h[:i+1]
	} else if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

func containsInt(set []int, v int) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func orAny(s string) string {
	if s == "" {
		return "(any)"
	}
	return strconv.Quote(s)
}

func orNone(s string) string {
	if s == "" {
		return "(none configured)"
	}
	return strconv.Quote(s)
}
