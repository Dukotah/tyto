// Package authmatrix is tyto's authorization-matrix tester (item G3).
//
// THE FINDING CLASS THIS EXISTS FOR. Broken access control is the most common
// serious web vulnerability and the hardest one for a scanner to see, because
// nothing in a single response is wrong. `/api/account?id=1001` returns a
// perfectly well-formed 200 whether or not the caller is entitled to account
// 1001. There is no error string to regex, no payload to reflect, no banner to
// fingerprint. The vulnerability is not IN the response — it is in the
// DIFFERENCE between the response two identities receive, and a tool holding one
// identity cannot see a difference.
//
// So this tool is built around identities rather than payloads:
//
//  1. take the authenticated exchanges the run has already ARCHIVED (item E1):
//     real requests, with their real paths and parameters, that the app answered
//     under a credential. No guessing at URLs;
//  2. REPLAY each one under every other NAMED identity the engagement holds
//     (item E6), and under no identity at all;
//  3. DIFF the responses, and report only on a concrete differential signature.
//
// WHAT EACH DIFF PROVES. The replaying identity decides the class, and all three
// are what an operator actually writes up:
//
//	anonymous got the authenticated answer      → forced browsing / no auth
//	another USER got this user's object         → BOLA (IDOR)
//	a lower ROLE got the privileged answer      → BFLA (vertical priv-esc)
//
// REFUTE BY DEFAULT. A finding needs: a substantive baseline, the same status
// under both identities, no denial-or-login signature in the replay, and body
// similarity at or above the threshold. Anything else is recorded as a
// refutation and reported as such — the matrix summary says how many pairs were
// tested and how many were refuted, because "we tested 24 identity/endpoint
// pairs and 21 correctly denied" is the half of the result that tells the client
// their access control mostly works. A horizontal pair on a request that names
// no object is NOT reported at all: two users seeing the same product list is
// correct behaviour.
//
// DISCIPLINE. GET-only, so a replay cannot change state under another identity's
// name; the engagement's own credentials only, never a guessed or brute-forced
// one; bounded candidates, identities and body reads; and same-host only. The
// guard has already authorized anything that reaches Execute, and nothing in
// here decides whether an action may run.
package authmatrix

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/session"
	"github.com/dukotah/tyto/internal/state"
)

const (
	maxBody       = 256 << 10 // per-response read cap
	maxCandidates = 10        // endpoints replayed per run
	maxIdentities = 6         // named identities used (plus anonymous)
	minBodyBytes  = 16        // below this, a body proves nothing
	// simThreshold is how alike two bodies must be before a cross-identity hit
	// counts. Deliberately high: a timestamp or CSRF token differing is fine,
	// a different user's data is not.
	simThreshold = 0.95
	// anonName is the no-credential identity. It is always in the matrix.
	anonName = "anonymous"
)

// Tool implements the cross-identity authorization matrix.
type Tool struct {
	http     *http.Client
	sessions *session.Manager
	archive  func() evidence.Archive
}

// New returns an authmatrix Tool. Identities come from the engagement's named
// sessions (SetSessions) and/or from action params; candidate endpoints come
// from the run's HTTP archive and/or from the `paths` param.
func New() *Tool {
	return &Tool{
		http: &http.Client{
			Timeout: 10 * time.Second,
			// A redirect to a login page is a REFUTATION, and following it would
			// turn that refutation into a 200 that looks like access.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		archive: func() evidence.Archive { return evidence.Installed() },
	}
}

// SetSessions gives the tool the engagement's named identities. Without it the
// tool still runs, using identities passed as action params; with neither it
// reports honestly that it had nothing to compare instead of guessing.
func (t *Tool) SetSessions(m *session.Manager) { t.sessions = m }

func (t *Tool) Name() string              { return "authmatrix" }
func (t *Tool) Category() action.Category { return action.CategoryScan }

// MaxRisk is medium: a replay is a GET, but it may read another identity's
// record, which is exactly what it is for.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskMedium }

// identity is one caller the matrix tests with.
type identity struct {
	name       string
	cookie     string
	headers    map[string]string
	privileged bool
	anon       bool
	note       string // e.g. a dead-session warning, carried into the report
}

func (i identity) apply(req *http.Request) {
	if i.cookie != "" {
		req.Header.Set("Cookie", i.cookie)
	}
	for k, v := range i.headers {
		req.Header.Set(k, v)
	}
}

// Execute builds the identity set, picks candidate endpoints, replays each one
// under every identity and reports the proven authorization failures.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	target := normalizeURL(a.Target)
	host := hostOf(target)

	ids := t.identities(ctx, a, host)
	named := 0
	for _, id := range ids {
		if !id.anon {
			named++
		}
	}
	if named == 0 {
		// The honest answer, not a guess: with one identity there is no matrix.
		res.Success = true
		res.Output = fmt.Sprintf("%s: no named identity available (need >= 1 authenticated session for the host, "+
			"e.g. tyto run --sessions sessions.yaml, or an identity.<name> param); "+
			"cross-identity authorization was NOT tested", target)
		// The coverage gap is real and must stay visible, but it is a statement
		// about the engagement setup rather than an observation of the target,
		// so it belongs in the result status (and the coverage ledger, and the
		// audit log) and not in the client's finding table. It was the single
		// largest source of "I had nothing to test" rows in a range run.
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	candidates := t.candidates(a, target, host)
	if len(candidates) == 0 {
		res.Success = true
		res.Output = fmt.Sprintf("%s: no authenticated exchange archived for this host and no `paths` param; "+
			"nothing to replay", target)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	var findings []state.Finding
	tested, refuted := 0, 0
	var refutations []string

	for _, cand := range candidates {
		// One pass per identity, then diff every ordered pair.
		resp := make(map[string]response, len(ids))
		for _, id := range ids {
			r, err := t.fetch(ctx, cand, id)
			if err != nil {
				continue
			}
			resp[id.name] = r
		}
		reported := map[kind]bool{}

		// FORCED BROWSING TAKES PRECEDENCE. If the no-credential request already
		// received the authenticated answer, the resource is public: there is no
		// privilege boundary left to cross, so reporting the same endpoint again
		// as BFLA or BOLA would be three findings for one broken door. Check the
		// anonymous row first and stop there when it proves out.
		if anonResp, ok := resp[anonName]; ok {
			for _, owner := range ids {
				if owner.anon {
					continue
				}
				ownerResp, ok := resp[owner.name]
				if !ok || !substantive(ownerResp) {
					continue
				}
				tested++
				v := classify(cand, ownerResp, anonResp, owner.privileged, false, true)
				if v.Proven {
					findings = append(findings, buildFinding(cand, owner, identity{name: anonName, anon: true}, ownerResp, anonResp, v))
					reported[kindForcedBrowsing] = true
					break
				}
				refuted++
				if len(refutations) < 12 {
					refutations = append(refutations, fmt.Sprintf("%s: %s", shortPath(cand), v.Reason))
				}
			}
			if reported[kindForcedBrowsing] {
				continue
			}
		}

		for _, owner := range ids {
			if owner.anon {
				continue // the baseline must be an authenticated answer
			}
			ownerResp, ok := resp[owner.name]
			if !ok || !substantive(ownerResp) {
				continue
			}
			for _, replay := range ids {
				if replay.name == owner.name || replay.anon {
					continue // the anonymous row was diffed above
				}
				replayResp, ok := resp[replay.name]
				if !ok {
					continue
				}
				tested++
				v := classify(cand, ownerResp, replayResp, owner.privileged, replay.privileged, replay.anon)
				if !v.Proven {
					refuted++
					if len(refutations) < 12 {
						refutations = append(refutations, fmt.Sprintf("%s: %s", shortPath(cand), v.Reason))
					}
					continue
				}
				if reported[v.Kind] {
					continue // one finding per endpoint per class
				}
				reported[v.Kind] = true
				findings = append(findings, buildFinding(cand, owner, replay, ownerResp, replayResp, v))
			}
		}
	}

	findings = append(findings, matrixSummary(target, ids, candidates, tested, refuted, len(findings), refutations))

	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = fmt.Sprintf("AUTHMX-%s-%d", a.ID, i)
		}
		findings[i].Tool = t.Name()
		if findings[i].FoundAt.IsZero() {
			findings[i].FoundAt = time.Now().UTC()
		}
	}
	res.Findings = findings
	res.Success = true
	res.Output = fmt.Sprintf("%s: authorization matrix over %d identity/endpoint pair(s) across %d endpoint(s) "+
		"and %d identities — %d proven, %d refuted", target, tested, len(candidates), len(ids),
		len(findings)-1, refuted)
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// buildFinding renders one proven authorization failure. The evidence is the
// DIFF: both statuses, both lengths, both content hashes and the similarity —
// the numbers a reviewer can re-derive from the archived exchanges.
func buildFinding(target string, owner, replay identity, ownerResp, replayResp response, v verdict) state.Finding {
	var title, impact string
	sev := state.SeverityHigh
	switch v.Kind {
	case kindForcedBrowsing:
		title = "Forced browsing: authenticated resource served without any credential"
		impact = "Anyone on the network can read this resource with no account at all; authentication on the rest of the application is decorative for this path."
	case kindBOLA:
		title = "Broken object-level authorization (BOLA/IDOR) across identities"
		impact = "Any authenticated user can read any other user's record by changing the object reference — the classic mass-enumeration data breach."
		sev = state.SeverityCritical
	case kindBFLA:
		title = "Broken function-level authorization (BFLA): privileged function open to a lower role"
		impact = "A standard user can invoke a function reserved for administrators, collapsing the application's role model."
	}
	return state.Finding{
		Title:    title,
		Severity: sev,
		Target:   target,
		Description: fmt.Sprintf("Replaying the archived authenticated request for %s under a second identity and "+
			"diffing the responses: %s. Baseline identity %q: status %d, %d bytes, sha256 %s. Replay identity %q: "+
			"status %d, %d bytes, sha256 %s. Body similarity %.1f%%%s. The verdict rests on this response diff, "+
			"not on the path's name.",
			target, v.Reason, owner.name, ownerResp.status, ownerResp.length, short(ownerResp.hash),
			replay.name, replayResp.status, replayResp.length, short(replayResp.hash),
			v.Simil*100, identicalNote(v.Identic)),
		Evidence: fmt.Sprintf("GET %s\n  %-12s status=%d bytes=%d sha256=%s\n  %-12s status=%d bytes=%d sha256=%s\n"+
			"  diff: similarity=%.3f identical=%t\n  replay body head: %s",
			target, owner.name+":", ownerResp.status, ownerResp.length, short(ownerResp.hash),
			replay.name+":", replayResp.status, replayResp.length, short(replayResp.hash),
			v.Simil, v.Identic, excerpt(replayResp.body, 160)),
		Repro: fmt.Sprintf("# baseline (%s)\ncurl -si %q -H 'Cookie: <%s session>'\n# replay (%s)\ncurl -si %q%s\n"+
			"# the two responses are %.1f%% alike",
			owner.name, target, owner.name, replay.name, target, replayCurlAuth(replay), v.Simil*100),
		Impact:    impact,
		Validated: true, // proven by a recorded differential, not inferred
	}
}

// matrixSummary is the row-count finding. It exists so a report can state what
// was tested and what correctly denied, instead of only what broke.
func matrixSummary(target string, ids []identity, candidates []string, tested, refuted, proven int, refutations []string) state.Finding {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		n := id.name
		if id.privileged {
			n += " (privileged)"
		}
		if id.note != "" {
			n += " [" + id.note + "]"
		}
		names = append(names, n)
	}
	ev := fmt.Sprintf("identities: %s\nendpoints replayed (%d):\n  %s\npairs tested: %d; proven: %d; refuted: %d",
		strings.Join(names, ", "), len(candidates), strings.Join(candidates, "\n  "), tested, proven, refuted)
	if len(refutations) > 0 {
		ev += "\nrefutations:\n  " + strings.Join(refutations, "\n  ")
	}
	return state.Finding{
		Title:    "Authorization matrix tested",
		Severity: state.SeverityInfo,
		Target:   target,
		Description: fmt.Sprintf("Cross-identity authorization testing replayed %d archived authenticated request(s) "+
			"under %d identities (%d pairs): %d authorization failure(s) proven by response diff, %d pair(s) "+
			"correctly refused or correctly scoped. Every replay was a GET, under the engagement's own "+
			"credentials; no state-changing request was issued under another identity's name.",
			len(candidates), len(ids), tested, proven, refuted),
		Evidence:  ev,
		Validated: true,
	}
}

// identities assembles the matrix's callers: the engagement's named sessions for
// this host, plus any identity.<name> / bearer.<name> params, plus anonymous.
func (t *Tool) identities(ctx context.Context, a action.Action, host string) []identity {
	var out []identity
	seen := map[string]bool{}

	admins := map[string]bool{}
	for _, n := range splitList(a.Params["admins"]) {
		admins[strings.ToLower(n)] = true
	}
	priv := func(name string) bool {
		if len(admins) > 0 {
			return admins[strings.ToLower(name)]
		}
		return looksPrivileged(name)
	}

	if t.sessions != nil {
		for _, name := range t.sessions.Names() {
			if len(out) >= maxIdentities {
				break
			}
			s, st, err := t.sessions.Ensure(ctx, name)
			if err != nil || s == nil {
				continue
			}
			if !strings.EqualFold(bareHost(s.Host), bareHost(host)) {
				continue
			}
			note := ""
			if st.Dead() {
				// E6's point: a dead credential must never be read as "nothing
				// found". It still joins the matrix, labelled, so a 200 under it
				// is interpreted correctly.
				note = "session reported DEAD: results under it are unauthenticated"
			}
			id := identity{name: name, cookie: s.Cookie, privileged: priv(name), note: note}
			if len(s.Headers) > 0 {
				id.headers = map[string]string{}
				for k, v := range s.Headers {
					id.headers[k] = v
				}
			}
			out = append(out, id)
			seen[name] = true
		}
	}

	// Param identities: identity.<name>=<cookie header>, bearer.<name>=<token>.
	var pnames []string
	for k := range a.Params {
		if strings.HasPrefix(k, "identity.") || strings.HasPrefix(k, "bearer.") {
			pnames = append(pnames, k)
		}
	}
	sort.Strings(pnames)
	for _, k := range pnames {
		if len(out) >= maxIdentities {
			break
		}
		v := strings.TrimSpace(a.Params[k])
		if v == "" {
			continue
		}
		if name := strings.TrimPrefix(k, "identity."); strings.HasPrefix(k, "identity.") {
			if seen[name] {
				continue
			}
			out = append(out, identity{name: name, cookie: v, privileged: priv(name)})
			seen[name] = true
			continue
		}
		name := strings.TrimPrefix(k, "bearer.")
		if seen[name] {
			continue
		}
		out = append(out, identity{name: name, privileged: priv(name),
			headers: map[string]string{"Authorization": "Bearer " + v}})
		seen[name] = true
	}

	// The engine's own injected session cookie, if the engagement established
	// one and nothing else named it.
	if a.Cookie != "" && !seen["engagement"] {
		out = append(out, identity{name: "engagement", cookie: a.Cookie, privileged: priv("engagement")})
	}

	return append(out, identity{name: anonName, anon: true})
}

// candidates picks the endpoints to replay: archived authenticated GETs for this
// host (deduped by path+query, newest first), plus any explicit `paths` param.
func (t *Tool) candidates(a action.Action, target, host string) []string {
	var out []string
	seen := map[string]bool{}
	// byPath=true keys the candidate on its PATH alone. Archived traffic is used
	// that way, because cross-identity authorization is a property of the
	// endpoint and not of each query string: ten probe variants of
	// /api/graphql?... are one endpoint, and keying on path+query let them eat
	// the whole candidate budget and crowd out ten DIFFERENT endpoints (which is
	// how the authenticated admin paths stopped being replayed at all). The first
	// URL seen for a path still goes in whole, so an id-carrying query — what
	// BOLA needs — is preserved.
	add := func(raw string, byPath bool) {
		if len(out) >= maxCandidates {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		if !strings.EqualFold(bareHost(u.Host), bareHost(host)) {
			return // same host only
		}
		key := u.Path + "?" + u.RawQuery
		if seen[key] || (byPath && seen["path:"+u.Path]) {
			return
		}
		seen[key], seen["path:"+u.Path] = true, true
		out = append(out, raw)
	}

	// Explicit paths win: an operator naming an endpoint means it.
	for _, p := range splitList(a.Params["paths"]) {
		if strings.Contains(p, "://") {
			add(p, false)
			continue
		}
		add(strings.TrimRight(target, "/")+"/"+strings.TrimLeft(p, "/"), false)
	}

	if t.archive == nil {
		return out
	}
	arc := t.archive()
	if arc == nil {
		return out
	}
	recs := arc.Query(evidence.Query{Host: host, Method: http.MethodGet, StatusMin: 200, StatusMax: 299})
	// Prefer exchanges that actually carried a credential: those are the
	// authenticated surface, which is what a cross-identity replay is about.
	var authed, plain []evidence.Record
	for _, r := range recs {
		if hadCredential(r) {
			authed = append(authed, r)
		} else {
			plain = append(plain, r)
		}
	}
	for _, r := range append(authed, plain...) {
		add(r.URL, true)
	}
	return out
}

// hadCredential reports whether an archived request carried a session
// credential. Header VALUES are redacted at capture time; their presence is not,
// which is exactly what is needed here.
func hadCredential(r evidence.Record) bool {
	if r.RequestHeaders == nil {
		return false
	}
	for _, h := range []string{"Cookie", "Authorization", "X-Api-Key", "X-Auth-Token"} {
		if len(r.RequestHeaders.Values(h)) > 0 {
			return true
		}
	}
	return false
}

// fetch issues the replay under one identity and records the response.
func (t *Tool) fetch(ctx context.Context, rawURL string, id identity) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return response{}, err
	}
	req.Header.Set("User-Agent", "tyto-authmatrix")
	id.apply(req)

	resp, err := t.http.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil && len(body) == 0 {
		return response{}, err
	}
	r := newResponse(id.name, resp.StatusCode, body)
	// A redirect to a login page is a refusal; record it as the status it is so
	// classify() refutes on it rather than on an empty 200.
	if loc := resp.Header.Get("Location"); loc != "" && r.length < minBodyBytes {
		r.body = "redirect to " + loc
		r.length = len(r.body)
	}
	return r, nil
}

func replayCurlAuth(id identity) string {
	if id.anon {
		return "   # no credential at all"
	}
	return fmt.Sprintf(" -H 'Cookie: <%s session>'", id.name)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func shortPath(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		if u.RawQuery != "" {
			return u.Path + "?" + u.RawQuery
		}
		return u.Path
	}
	return raw
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

func bareHost(raw string) string {
	h := raw
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}

// normalizeURL ensures the target has a scheme; bare host:443/:8443 imply https.
func normalizeURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}
