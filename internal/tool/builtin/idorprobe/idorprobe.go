// Package idorprobe is tyto's object-id enumerator: the half of broken access
// control that needs no second identity.
//
// WHY IT EXISTS. tyto already had a cross-identity authorization matrix
// (internal/tool/builtin/authmatrix). It proves forced browsing and BFLA well,
// and it could never prove BOLA on either lab, for one structural reason: a
// matrix compares IDENTITIES at a fixed object, and the object the engagement
// knows about is always the caller's own. `/api/invoice?id=1001` is the id the
// application linked; the record that belongs to another tenant is `1002`, and
// nothing in the arsenal ever asked for 1002. Object-level authorization is the
// question "may THIS caller read THAT object", and you cannot ask it without
// naming an object the caller does not own.
//
// WHAT IT DOES. Given an endpoint that carries a numeric object identifier —
// discovered by the crawl and taken from the run's HTTP archive, or named by the
// operator with `paths` — it re-reads the caller's own record as a baseline,
// then varies that identifier over a BOUNDED adjacent range and diffs each
// answer against the baseline:
//
//	403 / 404 / 400 / a redirect to a login      → correctly refused
//	a not-found or denial body with a 200        → correctly refused
//	the caller's own record again                → not a second object
//	content sharing nothing with the baseline    → not a sibling record
//	a 200 with DIFFERENT, structurally similar content → the finding
//
// REFUTE BY DEFAULT, and say so out loud. Every probed id lands in one of those
// buckets and the counts go into the report, because "we enumerated 20 adjacent
// invoice ids and 19 were correctly refused" is the half of the result that
// makes the twentieth believable. An endpoint where MOST adjacent ids return a
// distinct record is an openly enumerable collection (a product catalogue, an
// article store), not an ownership boundary, and is reported as such rather than
// as twenty critical findings.
//
// DISCIPLINE. GET-only, so an enumerated id can never be mutated or deleted;
// tens of ids, never thousands, so this proves a missing check instead of
// exfiltrating a table; same host only; the engagement's own session, never a
// guessed credential; a bounded body read; and redirects are not followed, so a
// bounce to a login stays visible as the refusal it is. The guard has already
// authorized anything that reaches Execute, and nothing in here decides whether
// an action may run.
package idorprobe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// maxBody caps the per-response read.
const maxBody = 256 << 10

// Tool enumerates object ids on endpoints that carry one.
type Tool struct {
	http    *http.Client
	archive func() evidence.Archive
}

// New returns an idorprobe Tool reading its candidate endpoints from the run's
// HTTP archive (plus any `paths` the operator names).
func New() *Tool {
	return &Tool{
		http: &http.Client{
			Timeout: 10 * time.Second,
			// A redirect to a login page is a REFUSAL. Following it would turn
			// that refusal into a 200 that reads like access.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		archive: func() evidence.Archive { return evidence.Installed() },
	}
}

func (t *Tool) Name() string { return "idorprobe" }

// Category is Scan: this is differential enumeration of an endpoint's
// authorization behaviour, not an exploitation primitive. The guard enforces
// THIS category, never the planner's advisory one.
func (t *Tool) Category() action.Category { return action.CategoryScan }

// MaxRisk is Medium: every request is a GET, but a probed id may return another
// party's record, which is precisely what the tool is for.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskMedium }

// candidate is one endpoint to enumerate.
type candidate struct {
	url   string
	param string
	value string
}

// Execute enumerates adjacent object ids on each candidate endpoint and reports
// only the proven ownership failures, with the refusal count beside them.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	target := normalizeURL(a.Target)
	cookie := a.Cookie // local: the shared Tool is used concurrently across actions

	cands := t.candidates(a, target)
	if len(cands) == 0 {
		// Honest, and NOT a finding: a finding is a statement about the target,
		// and "I had no id-bearing endpoint to enumerate" is a statement about
		// this invocation. It belongs in the output.
		res.Success = true
		res.Output = fmt.Sprintf("%s: no endpoint carrying a numeric object identifier was archived for this host "+
			"and none was named (`paths` param); object-id enumeration did NOT run — crawl the app first, or pass "+
			"paths=/api/invoice?id=1001", target)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	budget := probeBudget(a.Params["ids"])
	var findings []state.Finding
	totalProbed, totalRefused := 0, 0
	var lines []string

	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		base, err := t.fetch(ctx, c.url, cookie)
		if err != nil {
			lines = append(lines, fmt.Sprintf("%s: baseline fetch failed (%v); not enumerated", shortPath(c.url), err))
			continue
		}
		baseline := newResponse(c.value, base.status, []byte(base.body))
		if !substantive(baseline) {
			lines = append(lines, fmt.Sprintf("%s: the caller's own record is not a substantive 200 (status %d, %d bytes); "+
				"there is no baseline to diff against, so no id was enumerated",
				shortPath(c.url), baseline.status, baseline.length))
			continue
		}

		ids := enumerate(c.value, budget)
		var probes []probe
		var hits []probe
		for _, id := range ids {
			if ctx.Err() != nil {
				break
			}
			u := withParam(c.url, c.param, id)
			got, ferr := t.fetch(ctx, u, cookie)
			if ferr != nil {
				continue
			}
			p := classify(baseline, newResponse(id, got.status, []byte(got.body)))
			probes = append(probes, p)
			if p.proven() {
				hits = append(hits, p)
			}
		}
		if len(probes) == 0 {
			lines = append(lines, fmt.Sprintf("%s: no id probe completed", shortPath(c.url)))
			continue
		}

		refused := 0
		for _, p := range probes {
			if !p.proven() {
				refused++
			}
		}
		totalProbed += len(probes)
		totalRefused += refused

		// FALSE-POSITIVE GUARD. If MOST adjacent ids return a distinct record
		// and not one of them names a different owner, the endpoint is an
		// openly enumerable collection rather than a per-owner store, and an
		// IDOR claim against it would not survive triage.
		ownerEvidence := false
		for _, p := range hits {
			if len(p.ownerDiff) > 0 {
				ownerEvidence = true
				break
			}
		}
		if len(hits)*2 > len(probes) && !ownerEvidence {
			lines = append(lines, fmt.Sprintf("%s: %d of %d adjacent ids returned a distinct record and none named a "+
				"different owner — an openly enumerable collection, not an ownership boundary; NOT reported",
				shortPath(c.url), len(hits), len(probes)))
			continue
		}

		if len(hits) == 0 {
			lines = append(lines, fmt.Sprintf("%s: %d adjacent id(s) enumerated, all %d correctly refused or scoped "+
				"— object-level authorization holds here", shortPath(c.url), len(probes), refused))
			continue
		}
		// One finding per endpoint: the strongest hit, with the rest counted.
		best := hits[0]
		for _, p := range hits[1:] {
			if len(p.ownerDiff) > len(best.ownerDiff) {
				best = p
			}
		}
		findings = append(findings, buildFinding(c, baseline, best, probes, hits, cookie != ""))
		lines = append(lines, fmt.Sprintf("%s: %d adjacent id(s) enumerated, %d correctly refused, %d returned "+
			"another record (reported)", shortPath(c.url), len(probes), refused, len(hits)))
	}

	if totalProbed > 0 {
		findings = append(findings, enumerationSummary(target, cands, totalProbed, totalRefused, len(findings), lines))
	}
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = fmt.Sprintf("IDOR-%s-%d", a.ID, i)
		}
		findings[i].Tool = t.Name()
		if findings[i].FoundAt.IsZero() {
			findings[i].FoundAt = time.Now().UTC()
		}
	}
	res.Findings = findings
	res.Success = true
	out := fmt.Sprintf("%s: %d id-bearing endpoint(s), %d id(s) probed, %d correctly refused", target,
		len(cands), totalProbed, totalRefused)
	if len(lines) > 0 {
		out += " | " + strings.Join(lines, "; ")
	}
	res.Output = out
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// buildFinding renders one proven object-level authorization failure. The
// evidence is the two responses SIDE BY SIDE — the id, the status, the length,
// the content hash and the distinguishing content — plus the refusal count, so a
// reviewer can re-derive the verdict without rerunning the tool.
func buildFinding(c candidate, baseline response, best probe, probes, hits []probe, authed bool) state.Finding {
	refused := len(probes) - len(hits)
	sev := state.SeverityHigh
	owner := ""
	if len(best.ownerDiff) > 0 {
		sev = state.SeverityCritical
		parts := make([]string, 0, len(best.ownerDiff))
		for _, d := range best.ownerDiff {
			parts = append(parts, d.String())
		}
		owner = strings.Join(parts, "; ")
	}

	probedURL := withParam(c.url, c.param, best.id)
	var refutations []string
	for _, p := range probes {
		if p.proven() || len(refutations) >= 8 {
			continue
		}
		refutations = append(refutations, fmt.Sprintf("%s=%s → %s", c.param, p.id, p.reason))
	}

	ev := fmt.Sprintf("GET %s\n  baseline  %s=%-10s status=%d bytes=%d sha256=%s\n"+
		"  probed    %s=%-10s status=%d bytes=%d sha256=%s\n"+
		"  diff: similarity=%.3f (same status, materially different content)\n",
		shortPath(c.url),
		c.param, baseline.id, baseline.status, baseline.length, short(baseline.hash),
		c.param, best.id, best.status, best.length, short(best.hash),
		best.sim)
	if owner != "" {
		ev += "  ownership fields differ: " + owner + "\n"
	}
	ev += fmt.Sprintf("  baseline body: %s\n  probed   body: %s\n"+
		"  enumeration: %d adjacent id(s) probed, %d correctly refused, %d returned another record\n",
		excerpt(baseline.body, 480), best.excerpt, len(probes), refused, len(hits))
	if len(refutations) > 0 {
		ev += "  refutations:\n    " + strings.Join(refutations, "\n    ") + "\n"
	}

	ownerSentence := "The two records are structurally alike and substantively different, which is what distinguishes a second object from the same object served twice."
	if owner != "" {
		ownerSentence = "The record returned for the probed id names a different party in its own fields (" + owner +
			"), which is the evidence that the data belonged to someone else rather than to the caller."
	}

	return state.Finding{
		Title:    "Broken object-level authorization (BOLA/IDOR): object-id enumeration returned another owner's record",
		Severity: sev,
		Target:   probedURL,
		Description: fmt.Sprintf("The endpoint %s treats the %q parameter as the authorization decision: it serves "+
			"whatever object the id names without checking that the object belongs to the caller. Re-reading the "+
			"caller's own record (%s=%s) and then varying the identifier over %d adjacent values under the SAME "+
			"session returned a second, different record at %s=%s — status %d for both, %.0f%% body similarity. %s "+
			"%d of the %d probed ids were correctly refused, so the refusal path exists and this id slipped past it.",
			shortPath(c.url), c.param, c.param, baseline.id, len(probes), c.param, best.id, best.status,
			best.sim*100, ownerSentence, refused, len(probes)),
		Evidence: ev,
		Repro: fmt.Sprintf("# the caller's own object\ncurl -si %q%s\n# an adjacent id the caller does not own\n"+
			"curl -si %q%s\n# the two answers are both HTTP %d and %.0f%% alike: a different record, one caller",
			c.url, curlAuth(authed), probedURL, curlAuth(authed), best.status, best.sim*100),
		Impact: "Any caller who can reach this endpoint can walk the identifier space and read every object in it, " +
			"including other customers' and other tenants' records. This is the mechanism behind most mass data " +
			"breaches of modern APIs: no credential is cracked and no payload is injected, the application simply " +
			"answers for objects it was never asked to share. The same missing check normally applies to the write " +
			"verbs on the same route, which this GET-only test deliberately did not exercise.\n\nRemediation: " +
			fmt.Sprintf("authorize the OBJECT, not just the caller: on every read of %s, load the record and verify "+
				"its owner/tenant field against the authenticated principal before serving it, and return 404 (not "+
				"403) when it does not match so the id space is not confirmable. Apply the same check to the write "+
				"verbs on this route, enforce it in a shared data-access layer rather than per handler, and add a "+
				"regression test asserting that a second account's id returns 404 under the first account's session. "+
				"Unguessable identifiers (UUIDv4) shrink the blast radius but are not the fix — the ownership check is.",
				shortPath(c.url)),
		Param: c.param,
		// Validated: the tool received both responses itself and the verdict
		// rests on their recorded diff, not on an inference about the path.
		Validated: true,
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
	}
}

// enumerationSummary is the row-count finding: what was enumerated and what
// correctly refused. It exists so a report can state the shape of the test
// instead of only its hits, and so a clean result is visible as a tested
// result rather than as silence.
func enumerationSummary(target string, cands []candidate, probed, refused, proven int, lines []string) state.Finding {
	eps := make([]string, 0, len(cands))
	for _, c := range cands {
		eps = append(eps, fmt.Sprintf("%s (object id: %s=%s)", shortPath(c.url), c.param, c.value))
	}
	ev := fmt.Sprintf("endpoints enumerated (%d):\n  %s\nids probed: %d; correctly refused or correctly scoped: %d; "+
		"ownership failures proven: %d", len(eps), strings.Join(eps, "\n  "), probed, refused, proven)
	if len(lines) > 0 {
		ev += "\nper endpoint:\n  " + strings.Join(lines, "\n  ")
	}
	return state.Finding{
		Title:    "Object-id enumeration tested",
		Severity: state.SeverityInfo,
		Target:   target,
		Description: fmt.Sprintf("Object-level authorization was tested by enumeration on %d endpoint(s) carrying a "+
			"numeric object identifier: %d adjacent ids were requested with GET under the engagement's own session, "+
			"%d were correctly refused or correctly scoped to the caller, and %d ownership failure(s) were proven by "+
			"a response diff. No identifier was mutated with a write verb and the enumeration was bounded to "+
			"adjacent values, so this measures the presence of the ownership check rather than extracting the "+
			"object store.", len(cands), probed, refused, proven),
		Evidence:  ev,
		Validated: true,
	}
}

// candidates picks the endpoints to enumerate: any `paths` the operator names,
// the target itself when it carries an id, then archived same-host GETs whose
// query string carries a numeric object identifier.
func (t *Tool) candidates(a action.Action, target string) []candidate {
	var out []candidate
	seen := map[string]bool{}
	host := bareHost(hostOf(target))

	add := func(raw string) {
		if len(out) >= maxCandidates {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		if !strings.EqualFold(bareHost(u.Host), host) {
			return // same host only
		}
		name, value, ok := objectIDParam(raw)
		if !ok {
			return
		}
		// Dedupe on the endpoint, not on the id: two archived reads of the same
		// route with different ids are one endpoint to enumerate.
		key := strings.ToLower(u.Path) + "#" + name
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, candidate{url: raw, param: name, value: value})
	}

	// Explicit paths win: an operator naming an endpoint means it.
	for _, p := range splitList(a.Params["paths"]) {
		if strings.Contains(p, "://") {
			add(p)
			continue
		}
		add(strings.TrimRight(target, "/") + "/" + strings.TrimLeft(p, "/"))
	}
	add(target)

	if t.archive == nil {
		return out
	}
	arc := t.archive()
	if arc == nil {
		return out
	}
	for _, r := range arc.Query(evidence.Query{Method: http.MethodGet, StatusMin: 200, StatusMax: 299}) {
		add(r.URL)
	}
	return out
}

// fetch issues one bounded GET and records the answer. A redirect body is
// replaced by its Location so the refusal is legible in evidence.
func (t *Tool) fetch(ctx context.Context, rawURL, cookie string) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return response{}, err
	}
	req.Header.Set("User-Agent", "tyto-idorprobe")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil && len(body) == 0 {
		return response{}, err
	}
	r := response{status: resp.StatusCode, body: string(body), length: len(body)}
	if loc := resp.Header.Get("Location"); loc != "" && len(body) < minBodyBytes {
		r.body = "redirect to " + loc
		r.length = len(r.body)
	}
	return r, nil
}

// withParam returns rawURL with one query parameter overridden.
func withParam(rawURL, name, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// curlAuth renders the repro's credential, or says plainly that there was none:
// an IDOR proven with no session at all is a bigger finding, not a smaller one,
// and a repro that implies a cookie that was never sent is not reproducible.
func curlAuth(authed bool) string {
	if authed {
		return " -H 'Cookie: <engagement session>'"
	}
	return "   # no credential at all"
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
