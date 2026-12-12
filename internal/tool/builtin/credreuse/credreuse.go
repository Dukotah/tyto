// Package credreuse is tyto's credential-reuse engine (armada item F3): every
// credential the run has captured is tried, scope-permitting and
// approval-gated, against the auth surfaces the run has discovered — without a
// human connecting the two.
//
// WHY THIS IS THE DIFFERENCE BETWEEN A SCANNER AND AN OPERATOR. A scanner
// reports "a credential is hard-coded in app.js" and stops, because the next
// step is a judgement a human makes. An operator tries it on the admin panel.
// Nothing in the arsenal did that: secretscan and jsmine captured secrets,
// `login` consumed credentials an OPERATOR typed, and nothing joined the two.
//
// FOUR THINGS KEEP IT FROM BEING A CREDENTIAL STUFFER
// ===================================================
//
//  1. THE SECRET IS NEVER A PARAMETER. An attempt names a credential by its
//     non-reversible HANDLE (state.Credential.Handle) and the tool resolves the
//     secret out of the run's own quarantined credential store. There is no
//     `password` param to supply, so there is no password in the audit record,
//     in the durable approval queue, in a chain file, in a report or in a
//     blast-radius preview. A handle that names no credential this run captured
//     is refused — the tool cannot be used to try a secret the run never found.
//
//  2. ONE SURFACE PER ACTION. The surface is the action's TARGET, which is what
//     the Scope Guard ruled on. Every request this tool issues goes to that
//     host and no other — asserted by test — so the guard's verdict covers
//     every request made under it. There is no internal walk across hosts, and
//     therefore no way for the tool to leave the surface an approval was given
//     for. Pairing across surfaces is the chain's job (chain.Suggest proposes
//     one stage per credential/surface pair), which means the guard rules, and
//     a human is asked, per pair.
//
//  3. HARD BOUNDS. At most maxAttempts credentials are tried against one
//     surface, at most maxRequests requests are issued in total, and a given
//     (handle, surface) pair is attempted ONCE per process. A lockout caused on
//     a client's system is an incident, so the ceiling is small, fixed, and
//     tested rather than configurable upward.
//
//  4. TWO-SIDED PROOF, ON A CHANNEL A REJECTION CANNOT IMITATE. This repo has
//     been burned here: the lab answers a rejected login with HTTP 200 and
//     plants a session cookie on every response, so "Set-Cookie came back" is
//     not evidence of anything, and a chain once credited "session as admin"
//     for a credential the app refused. So every attempt runs BOTH sides —
//     the credential, and a deliberately-wrong control credential for the same
//     username — and the discriminator is not the login response at all. It is
//     the state of a PROTECTED RESOURCE: substantive for the real credential's
//     session, denied for the control's session AND denied with no session.
//     Anything else is a REFUTATION, reported as such. A rejection cannot
//     imitate that, because it cannot produce a cookie that opens a door.
//
// THE NEGATIVE-TARGET SET (docs/PRECISION.md, N1-N8), because this IS a
// differential detector and that doc's bar is not optional. The reason it
// survives most of them is one structural choice: the discriminator is never the
// login response, it is the state of a protected resource under three distinct
// sessions (the credential's, a wrong credential's, and none).
//
//	N1 soft-200 refusal      a rejected login answering 200 with an error body is
//	                         the lab's own shape; the login response is not read
//	                         as a verdict at all. TESTED.
//	N2 name-keyed filter     no payload and no operator to filter on.
//	N3 quoting refusal       no response vocabulary is matched, ever.
//	N4 silent gate           the three sides differ only by the session cookie, so
//	                         a refusal with no vocabulary is still a refusal and
//	                         still refutes.
//	N5 two benign gates       a second gate denies the credential's session too,
//	                         which refutes rather than proves.
//	N6 shared canned object  one page served to everyone is reachable anonymously,
//	                         and an anonymously reachable resource is rejected as
//	                         a candidate BEFORE any credential is sent. TESTED.
//	N7 mitigation that drops a dropped request is an error on one side, and a side
//	                         that did not answer cannot be compared. TESTED.
//	N8 merely slow           no timing signal is used.
//
// WHAT IT DOES NOT CLAIM. A proven session says the credential was accepted and
// the resource opened. It does not say the account is privileged, that the
// resource is sensitive, or that the finding is the operator's whole story.
//
// Nothing here decides whether an action may run: the guard has already ruled
// on anything that reaches Execute, and this package contains no verdict logic.
package credreuse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/state"
)

const (
	// maxAttempts is how many credentials one surface is worth trying. Small on
	// purpose: this is the number that decides whether a mistake is a failed
	// login or an account lockout.
	maxAttempts = 3
	// maxRequests caps the whole process. Every request this tool makes is
	// counted against it, including the control probes.
	maxRequests = 60
	// maxProtected is how many protected-resource candidates are probed.
	maxProtected = 2
	// maxBody bounds a response read.
	maxBody = 64 << 10
	// minBody is how much body a "substantive" authenticated answer needs. A
	// 3-byte 200 proves nothing.
	minBody = 24
	// provenToken is the ONLY string this tool prints for a two-sided verified
	// session, and it is what a chain stage's proof pattern matches. A
	// refutation prints refutedToken instead, so a proof pattern cannot be
	// satisfied by a failed attempt.
	provenToken  = "CREDREUSE-PROVEN"
	refutedToken = "CREDREUSE-REFUTED"
)

// Tool implements the credential-reuse engine.
type Tool struct {
	http *http.Client
	// st is the run's own state: the credential store the secret is resolved
	// from, and the assets the protected-resource candidates come from. Without
	// it the tool reports honestly that it had nothing to try (it never guesses
	// a credential).
	st *state.State

	mu sync.Mutex
	// tried is the reuse history: (handle, surface) pairs already attempted in
	// this process, so a re-dispatch cannot turn a bounded attempt into an
	// unbounded retry loop.
	tried map[string]bool
	// requests is the process-wide request counter.
	requests int
}

// New returns a credreuse Tool.
func New() *Tool {
	return &Tool{
		http: &http.Client{
			Timeout: 10 * time.Second,
			// A redirect is a signal we read ourselves: following a redirect to
			// a login page would turn a refusal into a 200 that looks like
			// access, which is the exact inflation this tool exists to avoid.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		tried: map[string]bool{},
	}
}

// SetState gives the tool the run's credential store and assets. Wired by the
// driver (which owns the state), the same way authmatrix is given the
// engagement's named sessions.
func (t *Tool) SetState(st *state.State) { t.st = st }

func (t *Tool) Name() string { return "credreuse" }

// Category is identity: this authenticates as somebody. An engagement that has
// not allowed the identity category cannot reach this tool at all.
func (t *Tool) Category() action.Category { return action.CategoryIdentity }

// MaxRisk is medium, matching `login`: a single authentication attempt per
// credential against a surface the guard ruled on.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskMedium }

// Execute tries the run's captured credentials against one auth surface.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}

	surface := normalizeURL(a.Target)
	su, err := url.Parse(surface)
	if err != nil || su.Host == "" {
		return res.NothingToTest("credreuse: %q is not a URL a login can be posted to", a.Target), nil
	}
	host := su.Hostname()

	if t.st == nil {
		return res.NothingToTest("credreuse: no credential store is wired into this run, so there is "+
			"nothing to try against %s. This tool never guesses a credential: it only reuses what "+
			"the run itself captured.", surface), nil
	}

	cands := t.candidates(a.Params["cred_handle"])
	if len(cands) == 0 {
		if h := strings.TrimSpace(a.Params["cred_handle"]); h != "" {
			return res.NothingToTest("credreuse: no credential this run captured has the handle %q. "+
				"A handle is not a credential — the secret is resolved from the run's own store, so a "+
				"handle the run never minted cannot be tried.", h), nil
		}
		return res.NothingToTest("credreuse: the run holds no usable username/password credential "+
			"(a token or a redacted secret cannot be posted to a login form), so there is nothing "+
			"to try against %s", surface), nil
	}

	userField := param(a.Params, "user_field", "username")
	passField := param(a.Params, "pass_field", "password")
	// The archive redacts a form body's credential fields BY NAME, with the one
	// rule the audit record and the headers share (audit.IsSecretName). The
	// field name is the target's choice, not ours, so a login that calls its
	// password field something that rule does not recognise would be archived
	// with the secret in cleartext. We will not widen the shared rule privately
	// — that is how three boundaries came to disagree about what a secret is —
	// so this says so out loud instead of leaking quietly.
	var warn []string
	if !audit.IsSecretName(passField) {
		warn = append(warn, fmt.Sprintf("NOTE: this surface's password field is %q, which the "+
			"archive's redaction rule does not recognise as a secret name. The HTTP archive will "+
			"carry this attempt's body verbatim: strip it before exporting a HAR, or rename the "+
			"field with pass_field if the target accepts it.", passField))
	}

	protected := t.protectedCandidates(ctx, a, su)
	if len(protected) == 0 {
		return res.NothingToTest("credreuse: nothing on %s is denied without a session, so there is no "+
			"resource whose state could tell an accepted credential from a rejected one. Refusing to "+
			"guess: a login that answers 200 either way proves nothing, and this run would rather "+
			"report that than claim a session.", host), nil
	}

	lines := warn
	attempted := 0
	for _, c := range cands {
		if attempted >= maxAttempts {
			lines = append(lines, fmt.Sprintf("bound reached: %d attempt(s) is the per-surface ceiling; "+
				"%d further credential(s) not tried", maxAttempts, len(cands)-attempted))
			break
		}
		handle := c.Handle()
		if !t.claim(handle, surface) {
			lines = append(lines, fmt.Sprintf("already attempted this run: %s on %s (not retried)", handle, surface))
			continue
		}
		attempted++
		out, proven := t.attempt(ctx, a, c, surface, su.Host, host, userField, passField, protected)
		lines = append(lines, out...)
		if proven == nil {
			continue
		}
		res.ProvenSessions = append(res.ProvenSessions, *proven)
		res.Findings = append(res.Findings, state.Finding{
			ID:       fmt.Sprintf("CREDREUSE-%s-%d", a.ID, len(res.Findings)),
			Title:    "Recovered credential opens an authenticated session on " + host,
			Severity: state.SeverityHigh,
			Target:   surface,
			Tool:     t.Name(),
			Description: "A credential this engagement recovered elsewhere (" + proven.CredHandle +
				") was accepted by this authentication surface, and the session it returned reached a " +
				"resource that is denied without it. The credential was not supplied by the operator: " +
				"it was captured during the run and tried here automatically.",
			Evidence:  proven.Discriminator,
			Validated: true,
		})
		res.Success = true
	}

	res.Output = strings.Join(lines, "\n")
	res.FinishedAt = time.Now().UTC()
	if !res.Success {
		// Deliberately NOT an error and deliberately not success: the tool ran,
		// nothing was proven, and the refutations are the result.
		if res.Output == "" {
			res.Output = refutedToken + " nothing to report"
		}
		return res, nil
	}
	return res, nil
}

// attempt runs ONE credential against the surface, two-sidedly. It returns the
// per-attempt log lines and a ProvenSession only when the two sides differed in
// the direction a working credential predicts.
func (t *Tool) attempt(ctx context.Context, a action.Action, c state.Credential,
	surface, hostPort, host, userField, passField string, protected []string) ([]string, *state.ProvenSession) {

	handle := c.Handle()
	var lines []string

	// Side A: the credential the run captured.
	sideA, err := t.post(ctx, hostPort, surface, userField, c.Username, passField, c.Secret)
	if err != nil {
		return append(lines, fmt.Sprintf("%s %s on %s: no usable response (%v)",
			refutedToken, handle, surface, err)), nil
	}
	// Side B: the CONTROL. Same username, a password that cannot be right —
	// generated here, never recorded, never printed. If the surface treats both
	// the same, the surface tells us nothing and we say so.
	control, err := wrongPassword()
	if err != nil {
		return append(lines, fmt.Sprintf("%s %s on %s: could not build a control credential (%v)",
			refutedToken, handle, surface, err)), nil
	}
	sideB, err := t.post(ctx, hostPort, surface, userField, c.Username, passField, control)
	if err != nil {
		return append(lines, fmt.Sprintf("%s %s on %s: the control attempt got no usable response (%v), "+
			"so there is nothing to compare against", refutedToken, handle, surface, err)), nil
	}

	// The login RESPONSES are deliberately not the discriminator. They are
	// recorded because an operator reading the refutation needs to see that the
	// surface answered both sides the same way.
	shape := fmt.Sprintf("valid-cred login HTTP %d (%d bytes), wrong-cred control HTTP %d (%d bytes)",
		sideA.status, len(sideA.body), sideB.status, len(sideB.body))

	for _, p := range protected {
		withA, errA := t.get(ctx, hostPort, p, sideA.cookie)
		withB, errB := t.get(ctx, hostPort, p, sideB.cookie)
		anon, errN := t.get(ctx, hostPort, p, "")
		if errA != nil || errB != nil || errN != nil {
			lines = append(lines, fmt.Sprintf("%s %s: could not read %s on all three sides "+
				"(credential / control / anonymous), so no comparison was possible", refutedToken, handle, p))
			continue
		}
		okA := substantive(withA)
		okB := substantive(withB)
		okN := substantive(anon)
		disc := fmt.Sprintf("%s; protected %s: with the recovered credential's session HTTP %d (%d bytes), "+
			"with a deliberately-wrong credential's session HTTP %d, with no session HTTP %d",
			shape, p, withA.status, len(withA.body), withB.status, anon.status)

		switch {
		case okA && !okB && !okN:
			lines = append(lines, fmt.Sprintf("%s handle=%s subject=%s surface=%s protected=%s control=rejected — %s",
				provenToken, handle, c.Username, surface, p, disc))
			return lines, &state.ProvenSession{
				Username: c.Username, Target: host, Surface: surface, Protected: p,
				CredHandle: handle, Discriminator: disc, Tool: t.Name(), Action: a.ID,
			}
		case okA && okN:
			lines = append(lines, fmt.Sprintf("%s %s: %s is reachable with NO session, so reaching it with "+
				"this credential proves nothing about the credential (it may be an access-control "+
				"finding, but it is not a session) — %s", refutedToken, handle, p, disc))
		case okA && okB:
			lines = append(lines, fmt.Sprintf("%s %s: %s answers the same for this credential and for a "+
				"deliberately-wrong one, so the surface is not distinguishing them and no session is "+
				"claimed — %s", refutedToken, handle, p, disc))
		default:
			lines = append(lines, fmt.Sprintf("%s %s: the credential's session does not reach %s, so it was "+
				"not accepted here — %s", refutedToken, handle, p, disc))
		}
	}
	return lines, nil
}

// response is the bounded part of an HTTP answer this tool reasons over.
type response struct {
	status int
	body   []byte
	cookie string
}

// substantive reports whether a response is an authenticated-looking answer
// rather than a refusal. It is deliberately strict and structural: a status
// below 400, a body with something in it, and no redirect. A redirect is NOT
// treated as access, because a redirect to a login page is the single most
// common way an app says no.
func substantive(r response) bool {
	if r.status >= 400 || r.status >= 300 {
		return false
	}
	return len(r.body) >= minBody
}

// denied reports whether an ANONYMOUS answer is a refusal that a session could
// plausibly lift — a 401, a 403, or a redirect.
//
// IT IS DELIBERATELY NOT "not substantive". A 404 is not a protected resource,
// it is an absent one, and a resource that does not exist can never discriminate
// an accepted credential from a rejected one: both sides get the same 404 and
// the pair is noise in the operator's log. A 5xx is the same kind of nothing. So
// the candidate set is the resources that said "no, not you", which is the only
// answer a session can change.
//
// A target that answers 200 with a login page to an anonymous caller is
// therefore skipped rather than guessed at. That is conservative on purpose:
// deciding that a 200 was "really" a refusal means reading the body for a login
// form, and a body is the target's own text. Refusing to prove anything is the
// honest outcome when the only available signal is one the target writes.
func denied(r response) bool {
	if r.status == 401 || r.status == 403 {
		return true
	}
	return r.status >= 300 && r.status < 400
}

// post issues one authentication attempt. Every request passes through here and
// through the host check in do, so no attempt can leave the guarded surface.
func (t *Tool) post(ctx context.Context, wantHost, surface, userField, user, passField, pass string) (response, error) {
	form := url.Values{}
	form.Set(userField, user)
	form.Set(passField, pass)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, surface, strings.NewReader(form.Encode()))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return t.do(req, wantHost)
}

// get reads a resource, optionally under a session cookie.
func (t *Tool) get(ctx context.Context, wantHost, target, cookie string) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return response{}, err
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	return t.do(req, wantHost)
}

// do issues the request, after re-checking that it is still aimed at the host
// the guard ruled on. THIS CHECK IS WHY ONE ACTION CANNOT BECOME A SWEEP: the
// surface is the action's target, every request is compared against it, and a
// request anywhere else is refused here rather than sent. Without it an
// approval given for one surface would silently cover every host the run knows.
func (t *Tool) do(req *http.Request, wantHost string) (response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Host, wantHost) {
		return response{}, fmt.Errorf("credreuse: refusing a request to %q - this action was "+
			"authorized for %q and every request it makes must go there", reqHost(req), wantHost)
	}
	if !t.spend() {
		return response{}, fmt.Errorf("request ceiling reached (%d): this tool does not issue more "+
			"requests than that in one process, by design", maxRequests)
	}
	req.Header.Set("User-Agent", "tyto-credreuse")
	resp, err := t.http.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return response{status: resp.StatusCode, body: body, cookie: cookiePairs(resp.Cookies())}, nil
}

// reqHost names where a refused request was pointed, for the error message.
func reqHost(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return req.URL.Host
}

// spend accounts one request against the process ceiling.
func (t *Tool) spend() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.requests >= maxRequests {
		return false
	}
	t.requests++
	return true
}

// claim records a (handle, surface) pair as attempted, returning false if it
// already was. This is the reuse history, and it is what makes a re-dispatch of
// the same stage a no-op instead of a second round of logins.
func (t *Tool) claim(handle, surface string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := handle + "\x00" + strings.ToLower(surface)
	if t.tried[key] {
		return false
	}
	t.tried[key] = true
	return true
}

// candidates returns the credentials worth posting to a login form, in a
// deterministic order. Only a username+secret pair qualifies: a bare token, a
// hash, or a secretscan-style REDACTED secret cannot be submitted, and
// pretending otherwise would spend an attempt on something that cannot work.
func (t *Tool) candidates(handle string) []state.Credential {
	handle = strings.TrimSpace(handle)
	var out []state.Credential
	for _, c := range t.st.Credentials() {
		if c.Kind != state.CredPassword {
			continue
		}
		if strings.TrimSpace(c.Username) == "" || strings.TrimSpace(c.Secret) == "" {
			continue
		}
		if strings.Contains(c.Secret, "*") { // a redacted secret is not a secret
			continue
		}
		if handle != "" && c.Handle() != handle {
			continue
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].FoundAt.Equal(out[j].FoundAt) {
			return out[i].FoundAt.Before(out[j].FoundAt)
		}
		return out[i].Handle() < out[j].Handle()
	})
	return out
}

// protectedCandidates picks the resources whose state can discriminate an
// accepted credential from a rejected one: same-host resources the run already
// knows about that are DENIED with no session.
//
// The anonymous denial is verified here, before any credential is sent. That
// ordering matters: a resource that is open to everybody can never prove a
// session, and finding that out afterwards would mean having claimed one.
func (t *Tool) protectedCandidates(ctx context.Context, a action.Action, su *url.URL) []string {
	var cands []string
	if p := strings.TrimSpace(a.Params["protected"]); p != "" {
		// An operator-supplied candidate is still subject to the same-host rule
		// and the same anonymous-denial check as a discovered one.
		cands = append(cands, p)
	}
	cands = append(cands, t.discoveredPaths(su)...)

	var out []string
	seen := map[string]bool{}
	for _, c := range cands {
		if len(out) >= maxProtected {
			break
		}
		u, err := url.Parse(normalizeURL(c))
		if err != nil || !strings.EqualFold(u.Hostname(), su.Hostname()) {
			continue
		}
		if u.Port() != su.Port() {
			continue
		}
		full := u.String()
		if seen[full] || strings.EqualFold(full, su.String()) {
			continue
		}
		seen[full] = true
		anon, err := t.get(ctx, su.Host, full, "")
		if err != nil {
			continue
		}
		if !denied(anon) {
			continue
		}
		out = append(out, full)
	}
	return out
}

// discoveredPaths returns same-host endpoint candidates from the run's own
// assets, most-specific first, filtered to paths that are plausibly behind a
// login. It names nothing the run did not already discover.
func (t *Tool) discoveredPaths(su *url.URL) []string {
	var urls []string
	for _, as := range t.st.Assets() {
		if as == nil {
			continue
		}
		v := strings.TrimSpace(as.Value)
		if v == "" || !strings.Contains(v, "://") {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || !strings.EqualFold(u.Hostname(), su.Hostname()) || u.Port() != su.Port() {
			continue
		}
		if u.Path == "" || u.Path == "/" || strings.EqualFold(u.String(), su.String()) {
			continue
		}
		urls = append(urls, u.Scheme+"://"+u.Host+u.Path)
	}
	urls = dedup(urls)
	// Deterministic, and prefer the ones a human would try first: a path that
	// shares the surface's own directory ("/admin/login" -> "/admin/console")
	// is the likeliest thing the credential is for.
	dir := parentDir(su.Path)
	sort.SliceStable(urls, func(i, j int) bool {
		ii := dir != "" && strings.HasPrefix(pathOf(urls[i]), dir)
		jj := dir != "" && strings.HasPrefix(pathOf(urls[j]), dir)
		if ii != jj {
			return ii
		}
		return urls[i] < urls[j]
	})
	return urls
}

// wrongPassword builds the control credential: random, long, never recorded and
// never printed. It is not derived from the real secret, so it cannot leak it.
func wrongPassword() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tyto-control-" + hex.EncodeToString(b), nil
}

func cookiePairs(cookies []*http.Cookie) string {
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func param(p map[string]string, name, def string) string {
	if v := strings.TrimSpace(p[name]); v != "" {
		return v
	}
	return def
}

func pathOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Path
	}
	return raw
}

func parentDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return ""
	}
	return p[:i+1]
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// normalizeURL mirrors the rest of the HTTP arsenal: a bare target defaults to
// http, with https for the common TLS ports.
func normalizeURL(target string) string {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		return t
	}
	if strings.HasSuffix(t, ":443") || strings.HasSuffix(t, ":8443") {
		return "https://" + t
	}
	return "http://" + t
}
