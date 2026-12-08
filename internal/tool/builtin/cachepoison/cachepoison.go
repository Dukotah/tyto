// Package cachepoison tests the CACHING LAYER in front of an application for
// two classes the rest of this arsenal cannot see, plus the cache-key
// normalisation flaw that makes both of them worse:
//
//   - WEB CACHE DECEPTION (CWE-524). A path that LOOKS static — it ends in
//     .css, .js, .jpg — is cached publicly by the edge, while the origin's
//     router ignores the suffix and serves the authenticated document behind
//     it. The victim's own browser warms the entry; the next anonymous caller
//     gets the victim's page. Nothing in tyto could report this: webdiscover
//     reads status codes, infoleak reads unauthenticated bodies, and neither
//     compares what a credentialled request puts INTO a cache with what an
//     anonymous request takes back OUT of it. That comparison is the whole
//     class.
//
//   - WEB CACHE POISONING through an UNKEYED INPUT. The application reflects a
//     request header (a forwarded-host / forwarded-scheme / overridden-URL
//     header, typically into an absolute asset URL or a redirect), the cache
//     stores the response, and the cache key does not include that header. One
//     request from the operator decides what every later visitor to that URL
//     receives.
//
//   - CACHE-KEY NORMALISATION. If the cache strips the query string from the
//     key (a common "assets have no query" CDN rule), a probe aimed at a
//     throwaway URL lands on the CANONICAL one. That is a finding in its own
//     right and it is also the one way this tool can affect a bystander, so it
//     is checked explicitly and reported with eviction steps rather than
//     discovered by the client later.
//
// # THE RISK QUESTION, WHICH IS SHARPER HERE THAN ANYWHERE ELSE IN THE ARSENAL
//
// Every other HTTP check in this repo affects the request that makes it.
// Poisoning a shared cache affects EVERY OTHER USER of the target and can
// outlive the engagement by the lifetime of the entry. Four rules hold the
// blast radius down, and they are properties of the code, not advice:
//
//  1. CACHE-BUSTER DISCIPLINE. Every probe carries a unique query parameter
//     (tyto_cb=<run id>-<n>), so the entry the probe creates is one nobody else
//     will ever request. A correctly-keyed cache therefore cannot serve a
//     tyto-written response to a real user at all. This is what makes the
//     deception half safe enough to run ungated.
//  2. THE MARKER IS NEVER A PAYLOAD. The injected value is
//     tyto-cache-probe-<hex>.invalid — a hostname in the RFC 2606 reserved
//     .invalid TLD, which can never resolve. If a poisoned entry does reach a
//     visitor, the worst case is a broken asset reference that names tyto. No
//     script, no redirect to anything that exists, nothing an attacker could
//     reuse.
//  3. APPROVAL. Any mode that writes a poisoning probe into the cache
//     implements tool.ApprovalGater and is refused without explicit operator
//     approval (see NeedsApproval). The default mode writes no poisoning probe.
//  4. EVICTION IS PART OF THE FINDING. Every result lists the exact URLs this
//     run caused the cache to store, and every poisoning or normalisation
//     finding carries the purge for the entry it created. A pentest tool that
//     leaves a poisoned entry behind and does not say so is a liability.
//
// # NO SIGNATURES, NO LAB TOKENS
//
// Nothing in this package knows a path, a parameter or a body of any particular
// application. The candidate paths are the ones the target itself links, or the
// one the operator aimed the action at. The "private" content is whatever
// tokens appear in a credentialled response and are ABSENT from the anonymous
// response for the same URL — computed per target, never matched against a
// list. The static suffixes and the forwarded-header names are generic protocol
// vocabulary from public research, not fingerprints of a target. A detector
// that carried the lab's strings would score on the range and find nothing for
// a client.
//
// The client is built with a nil Transport like every other HTTP adapter here,
// so internal/evidence archives every exchange behind these findings for free.
package cachepoison

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool implements cache-deception and cache-poisoning detection.
type Tool struct{ http *http.Client }

// New returns a cachepoison Tool.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 8 * time.Second,
		// Never follow a redirect. A 302 to a login page is the target REFUSING
		// to serve the private document, and following it would compare login
		// pages instead. It also matters for poisoning: the classic poisoned
		// response IS a redirect, and the Location header has to be readable.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (t *Tool) Name() string { return "cachepoison" }

// Category is scan: this probes an existing surface for a defect. It is not an
// exploit — nothing is injected but a hostname that cannot resolve.
func (t *Tool) Category() action.Category { return action.CategoryScan }

// MaxRisk is HIGH, and it is high for the whole tool rather than for the
// poisoning modes alone. It was medium on the first cut of this adapter and that
// was wrong, for a reason that is a property of the guard and not a matter of
// taste:
//
//   - internal/guard.AlwaysAllowed matches an engagement's always-allow entry
//     against the tool's DECLARED risk (effectiveRisk = max(MaxRisk, the
//     per-param classifier)). An entry written at max_risk=medium for this tool
//     would therefore have auto-approved mode=poison — a WRITE into a cache
//     every other user of the target reads — with no operator click, because
//     always-allow cancels the ApprovalGater's forced prompt.
//   - guard.requiresAuthorization only demands a signed client grant at
//     RiskHigh or CategoryExploit, so at medium a shared-cache write needed no
//     signed grant at all.
//
// MaxRisk cannot see params, so there is no honest way to express "the read is
// medium, the write is high" from inside the adapter: the only thing a declared
// ceiling can do is be true of the worst thing the tool can do. It is, now. The
// cost is real and the integrator should know it: the deception READ is also
// gated at high, so an engagement with a medium ceiling cannot reach this tool
// at all, and a high-risk action needs an authorization record.
//
// If the integrator wants the ungated medium deception read back, the ONLY safe
// route is a guard.RiskClassifier at registration that raises mode=poison|both
// to RiskHigh, lowering this floor to medium in the SAME commit. A classifier
// can only raise, so adding it without lowering the floor changes nothing, and
// lowering the floor without adding it reopens both holes above.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskHigh }

// NeedsApproval forces explicit operator approval for any invocation that will
// write a poisoning probe into the cache — i.e. every mode but the default.
// Implements tool.ApprovalGater, so this holds regardless of the run's global
// approval setting, and with no approver wired the action is denied.
//
// Reading what the cache hands an ANONYMOUS client (mode=deception, the
// default) is not state-changing in the sense that matters: the only entry it
// creates is at a cache-busted URL nobody else requests, and it contains the
// operator's own response. That is why the default is not gated.
// KNOWN DISPLAY INACCURACY, deliberately not "fixed" here. internal/mcpsrv's
// tool views probe every ApprovalGater with the fixed param map
// {"command":"x"}; mode() resolves that to the default, so this returns false
// and the tool is LISTED as not approval-gated even though its poisoning modes
// are. The only change available inside this package would be to return true
// whenever `mode` is absent — which would gate the default read, i.e. make the
// tool contribute nothing to any unattended or catalog-dispatched run, in order
// to fix a listing. That trade is not worth it: the real execution path
// re-checks with the REAL params (engine.go, mcpsrv/exec.go, mcpsrv/chain.go),
// and since MaxRisk is now high the same listing shows the tool at its true
// risk. The listing is the integrator's file; the honest fix there is to probe
// with the tool's own default params, or to render "depends on params".
func (t *Tool) NeedsApproval(params map[string]string) bool {
	return mode(params) != modeDeception
}

const (
	modeDeception = "deception"
	modePoison    = "poison"
	modeBoth      = "both"
)

// mode reads the requested mode, defaulting to the ungated one. An unrecognised
// value falls back to the SAFEST interpretation, never to the widest.
func mode(params map[string]string) string {
	switch strings.ToLower(strings.TrimSpace(params["mode"])) {
	case modePoison:
		return modePoison
	case modeBoth:
		return modeBoth
	default:
		return modeDeception
	}
}

const (
	maxBody     = 256 << 10
	maxPaths    = 4  // candidate pages examined per run
	maxVariants = 12 // static-looking variants tried per candidate page
	maxHeaders  = 12 // unkeyed-input headers tried per candidate page
	maxLinks    = 12 // links harvested from the index when discovering pages
	quoteLen    = 180
)

// busterParam is the cache-buster query parameter. Its NAME is deliberately
// tyto's own so that an operator reading the target's cache or access log can
// tell instantly which entries this tool created.
const busterParam = "tyto_cb"

// Execute runs the requested mode against the target.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}

	base, err := url.Parse(normalizeURL(a.Target))
	if err != nil || base.Host == "" {
		res.Err = "unparseable target: " + a.Target
		res.Output = res.Err
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	run := &probe{t: t, id: runID(), base: base, mode: mode(a.Params), keyed: map[string]bool{}}

	// A credential is what makes the deception half a proof rather than a guess:
	// without one there is no "authenticated response" to find in the cache.
	// Three sources, in order of how explicit they are.
	run.cookie = strings.TrimSpace(a.Params["cookie"])
	if run.cookie == "" {
		run.cookie = strings.TrimSpace(a.Cookie)
	}
	if run.cookie != "" {
		run.cred = credOperator
	}

	root, err := run.get(ctx, base.String(), "", nil)
	if err != nil {
		res.Err = err.Error()
		res.Output = fmt.Sprintf("%s: no HTTP response (%v)", base, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	if run.cookie == "" {
		// Last resort: reuse the session the target itself handed us, the way
		// any browser would. An application that issues a session on first
		// contact has given us a credential; one that does not leaves the
		// deception half unprovable, which the output says plainly.
		run.cookie = sessionFrom(root)
	}

	paths := run.candidates(ctx, a.Params, root)
	if len(paths) == 0 {
		return res.NothingToTest("%s: no candidate page to test (the target links none and the "+
			"action names none); aim the action at a page, or pass params.path", base), nil
	}

	switch run.mode {
	case modeDeception:
		run.deception(ctx, paths, &res)
	case modePoison:
		run.poison(ctx, paths, &res)
	default:
		run.deception(ctx, paths, &res)
		run.poison(ctx, paths, &res)
	}

	for i := range res.Findings {
		res.Findings[i].FoundAt = time.Now().UTC()
	}

	if len(res.Findings) == 0 {
		why := run.summary()
		if why == "" {
			why = "no cache defect observed"
		}
		return res.NothingToTest("%s: mode=%s over %d page(s): %s%s", base, run.mode,
			len(paths), why, run.evictionNote()), nil
	}
	res.Success = true
	res.Output = fmt.Sprintf("%s: mode=%s over %d page(s), %d cache finding(s). %s%s",
		base, run.mode, len(paths), len(res.Findings),
		strings.TrimSuffix(run.summary()+". ", ". "), run.evictionNote())
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// probe is one Execute's state: the run identity, the credential, and the
// ledger of what the run wrote into the target's cache.
type probe struct {
	t      *Tool
	id     string
	base   *url.URL
	mode   string
	cookie string
	// cred is WHERE the credential came from, and it decides what this run is
	// entitled to call the response it compares. See credKind.
	cred credKind
	// diff is WHAT the credentialled response actually differs by, for the page
	// currently under test. See diffKind.
	diff diffKind
	// keyed memoises the read-only cache-key probe per (page, extension), so the
	// pre-flight costs two GETs per url SHAPE rather than per variant.
	keyed map[string]bool
	// pre holds the pre-flight's first response per url shape, so that a later
	// credentialled request answered with a byte-identical response can be
	// recognised as "a cache answered this" rather than reported as "the router
	// does not confuse the suffix".
	pre map[string]resp

	n     int      // probes issued, which also makes every buster unique
	notes []string // why a candidate earned nothing, for res.Output
	// wrote is every URL this run caused the cache to store, in order. It is
	// reported whether or not anything was found, because the operator needs it
	// either way.
	wrote []string
	// canonical holds URLs where a tyto probe reached the CANONICAL (un-busted)
	// cache entry — the one real users request. Non-empty means the run has
	// affected bystanders and the operator must purge.
	canonical []string
}

// marker is the value injected into candidate unkeyed headers. A hostname in
// the reserved .invalid TLD: unmistakably tyto, traceable to this run, and
// incapable of resolving anywhere.
func (p *probe) marker() string { return "tyto-cache-probe-" + p.id + ".invalid" }

// busterValue is the nth cache-buster value this run issued. Needed because a
// response that echoes the request url lets a later probe prove, from the body
// alone, that a cache replayed an EARLIER probe's entry.
func (p *probe) busterValue(n int) string { return fmt.Sprintf("%s-%d", p.id, n) }

// bust returns u with a unique cache-buster, so the entry this probe creates is
// one no real user will request. It also records the URL in the write ledger.
func (p *probe) bust(u string) string {
	p.n++
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	q := parsed.Query()
	q.Set(busterParam, fmt.Sprintf("%s-%d", p.id, p.n))
	parsed.RawQuery = q.Encode()
	out := parsed.String()
	if len(p.wrote) < 8 {
		p.wrote = append(p.wrote, out)
	}
	return out
}

type resp struct {
	url    string
	status int
	hdr    http.Header
	body   string
}

// has reports whether s appears anywhere the cache would replay it: the body or
// any response header. The header half matters because the classic poisoned
// response is a redirect whose Location carries the injected host.
func (r resp) has(s string) bool {
	if s == "" {
		return false
	}
	if strings.Contains(r.body, s) {
		return true
	}
	for _, vs := range r.hdr {
		for _, v := range vs {
			if strings.Contains(v, s) {
				return true
			}
		}
	}
	return false
}

// cacheHints quotes the response's own account of its cacheability. It is
// evidence, never the decision: whether an entry persists is decided by asking
// the cache for it again, which is what the two-request confirmation does.
func (r resp) cacheHints() string {
	var out []string
	for _, h := range []string{"Cache-Control", "Pragma", "Expires", "Vary", "Age",
		"X-Cache", "Cf-Cache-Status", "X-Cache-Status", "Surrogate-Control"} {
		if v := r.hdr.Get(h); v != "" {
			out = append(out, h+": "+v)
		}
	}
	if len(out) == 0 {
		return "(no cache headers)"
	}
	return strings.Join(out, " | ")
}

// storable reports whether the response FORBIDS storage outright. Used only to
// explain a negative result honestly — "it reflected but it said no-store" is a
// different sentence from "it reflected and the cache dropped it anyway".
func (r resp) noStore() bool {
	cc := strings.ToLower(r.hdr.Get("Cache-Control") + " " + r.hdr.Get("Pragma"))
	return strings.Contains(cc, "no-store") || strings.Contains(cc, "private") ||
		strings.Contains(cc, "no-cache")
}

func (p *probe) get(ctx context.Context, u, cookie string, extra map[string]string) (resp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return resp{}, err
	}
	req.Header.Set("User-Agent", "tyto-cachepoison")
	req.Header.Set("Accept", "text/html,application/json,text/css;q=0.8,*/*;q=0.5")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	r, err := p.t.http.Do(req)
	if err != nil {
		return resp{}, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	return resp{url: u, status: r.StatusCode, hdr: r.Header.Clone(), body: string(b)}, nil
}

// noted records why something earned nothing. Every negative path writes one, so
// res.Output explains a zero instead of leaving the operator to guess.
func (p *probe) noted(format string, args ...any) {
	if len(p.notes) < 24 {
		p.notes = append(p.notes, fmt.Sprintf(format, args...))
	}
}

// summary is why the negatives were negative. It is empty when every candidate
// produced a finding, because there is then nothing to explain.
func (p *probe) summary() string { return strings.Join(p.notes, "; ") }

// evictionNote is appended to EVERY result. The operator is told what this run
// put in the target's cache even when the run found nothing, because the entries
// exist either way.
func (p *probe) evictionNote() string {
	if len(p.wrote) == 0 {
		return ""
	}
	s := fmt.Sprintf("\nCACHE ENTRIES THIS RUN MAY HAVE CREATED: %d request(s), every one at a "+
		"throwaway %s=%s-* URL no real user requests (e.g. %s). They expire on their own; purge "+
		"that prefix if you would rather not wait.", p.n, busterParam, p.id,
		strings.Join(p.wrote, ", "))
	if len(p.canonical) > 0 {
		s += fmt.Sprintf("\nEVICT NOW — this cache ignores the query string in its key, so the "+
			"probe reached the CANONICAL entry real users request: %s. Purge these paths at the "+
			"cache/CDN before leaving the engagement.", strings.Join(p.canonical, ", "))
	}
	return s
}

// ---------------------------------------------------------------- discovery

// staticSuffixes are the extensions an edge cache is commonly configured to
// treat as "a static asset, cache it publicly". Generic protocol vocabulary:
// the deception class exists precisely because this rule is applied to a path
// by its spelling rather than to a response by its headers.
var staticSuffixes = []string{".css", ".js", ".jpg", ".png", ".svg", ".ico", ".gif", ".woff2", ".txt"}

func hasStaticSuffix(path string) bool {
	low := strings.ToLower(path)
	for _, s := range staticSuffixes {
		if strings.HasSuffix(low, s) {
			return true
		}
	}
	return false
}

var linkRe = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'#\s]+)["']`)

// candidates picks the pages to test. In order of how explicit the instruction
// is: an operator/chain-supplied path list, then the path the action itself
// names, then the links the target publishes on the page it was aimed at.
// Nothing here is a guessed path list — the pages come from the target.
func (p *probe) candidates(ctx context.Context, params map[string]string, root resp) []string {
	if list := pathList(params); len(list) > 0 {
		out := make([]string, 0, len(list))
		for _, pa := range list {
			out = append(out, p.abs(pa))
		}
		return cap4(out)
	}
	if pa := p.base.EscapedPath(); pa != "" && pa != "/" {
		return []string{p.base.String()}
	}

	seen := map[string]bool{}
	var out []string
	for _, m := range linkRe.FindAllStringSubmatch(root.body, -1) {
		if len(out) >= maxLinks {
			break
		}
		ref, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		abs := p.base.ResolveReference(ref)
		if abs.Host != p.base.Host || abs.Scheme != p.base.Scheme {
			continue // same-origin only: the engagement authorised this host
		}
		if abs.EscapedPath() == "" || abs.EscapedPath() == "/" {
			continue
		}
		if hasStaticSuffix(abs.EscapedPath()) {
			continue // a real asset. The class is a DYNAMIC page wearing an asset's name.
		}
		abs.Fragment, abs.RawQuery = "", ""
		if seen[abs.String()] {
			continue
		}
		seen[abs.String()] = true
		out = append(out, abs.String())
	}
	_ = ctx
	return cap4(out)
}

func cap4(in []string) []string {
	if len(in) > maxPaths {
		return in[:maxPaths]
	}
	return in
}

func pathList(params map[string]string) []string {
	raw := params["path"]
	if raw == "" {
		raw = params["paths"]
	}
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (p *probe) abs(path string) string {
	if strings.Contains(path, "://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := *p.base
	u.Path, u.RawQuery, u.Fragment = path, "", ""
	return u.String()
}

// sessionFrom reuses whatever session cookie the target handed out on first
// contact. Name-agnostic on purpose: there is no list of known session cookie
// names here, because the point is to work against an application this tool has
// never seen.
func sessionFrom(r resp) string {
	var parts []string
	for _, raw := range r.hdr.Values("Set-Cookie") {
		if nv := strings.SplitN(raw, ";", 2)[0]; strings.Contains(nv, "=") {
			parts = append(parts, strings.TrimSpace(nv))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// ---------------------------------------------------------------- helpers

// credKind is WHERE this run's credential came from, and it is the first half of
// the only question that matters for how a deception finding may be worded.
//
// The adapter does not log in. When the operator supplies a cookie
// (params.cookie, or action.Cookie from a session the login tool established),
// the credentialled response really is an AUTHENTICATED response and a cache
// that replays it to a stranger really is disclosing one user's page to another.
// When nobody supplies one, the adapter falls back to reusing whatever
// Set-Cookie the target handed out on first contact — which is a session, but
// nobody is logged into it. Calling that "the authenticated response" is the
// false positive this split exists to stop: it turns a CSRF nonce, a locale
// echo, an A/B bucket or a session-scoped request id on a PUBLIC page into a
// high-severity cross-user disclosure claim, and a client report cannot survive
// that.
type credKind int

const (
	// credSelfIssued: the adapter asked the target for the session it then used.
	// No login happened and no operator credential was supplied.
	credSelfIssued credKind = iota
	// credOperator: a human (or the login tool) handed this run a session that
	// belongs to a real account.
	credOperator
)

// diffKind is WHAT the credentialled response differs by, which is the second
// half of the question. A response the anonymous caller cannot get at all is a
// private DOCUMENT; a response the anonymous caller gets in full apart from a
// short per-session value is the SAME document carrying a token. Both can be
// cached wrongly, and they are not the same severity.
type diffKind int

const (
	diffDocument diffKind = iota
	diffTokenOnly
)

// sameDocumentRatio is how much of the two bodies has to be shared, character
// for character at the same ends, before the credentialled response is called
// the same document as the anonymous one. It is deliberately high: misreading a
// private document as "just a token" under-reports, which is the direction this
// repo prefers to be wrong in.
const sameDocumentRatio = 0.85

// classifyDiff decides which of the two the pair in front of it is. It reads
// only the two responses — no path list, no content patterns.
func classifyDiff(auth, anon resp) diffKind {
	if anon.status < 200 || anon.status >= 300 {
		return diffDocument // the anonymous caller is not served this at all
	}
	if sharedRatio(auth.body, anon.body) >= sameDocumentRatio {
		return diffTokenOnly
	}
	return diffDocument
}

// sharedRatio is the fraction of the longer body that the two bodies share as a
// common prefix plus a common suffix. A per-session token substituted into one
// template leaves everything before and after it identical, so the ratio is
// near 1; a login page against a statement shares a doctype and little else.
func sharedRatio(a, b string) float64 {
	if a == "" || b == "" {
		return 0
	}
	n := min(len(a), len(b))
	pre := 0
	for pre < n && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < n-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	return float64(pre+suf) / float64(max(len(a), len(b)))
}

var tokenSplit = regexp.MustCompile(`[^A-Za-z0-9._@:-]+`)

// privateMarkers is the per-target definition of "this response is private":
// the tokens that appear in the CREDENTIALLED response to a URL and are absent
// from the ANONYMOUS response to the same URL. It is computed from the two
// responses every time, so it carries no knowledge of any application — and it
// is what later lets "an anonymous client received the authenticated document"
// be a measurement instead of an assertion.
func privateMarkers(auth, anon string, skip ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, tok := range tokenSplit.Split(auth, -1) {
		if len(tok) < 10 || seen[tok] {
			continue
		}
		if strings.Contains(anon, tok) {
			continue // not private: the anonymous caller gets it too
		}
		bad := false
		for _, s := range skip {
			if s != "" && strings.Contains(tok, s) {
				bad = true // our own buster/marker is not the target's secret
				break
			}
		}
		if bad || !hasLetterAndDigitOrAt(tok) {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

// hasLetterAndDigitOrAt keeps the token set to things that look like identifiers,
// addresses or opaque values and drops ordinary prose words, which would
// otherwise differ between two renderings of the same page for uninteresting
// reasons.
func hasLetterAndDigitOrAt(s string) bool {
	var letter, other bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			letter = true
		case r >= '0' && r <= '9', r == '@', r == '_', r == ':':
			other = true
		}
	}
	return letter && other
}

func firstPresent(markers []string, r resp) string {
	for _, m := range markers {
		if r.has(m) {
			return m
		}
	}
	return ""
}

func quote(s, around string) string {
	i := strings.Index(s, around)
	if i < 0 {
		if len(s) > quoteLen {
			return strings.TrimSpace(s[:quoteLen]) + "…"
		}
		return strings.TrimSpace(s)
	}
	start := i - quoteLen/2
	if start < 0 {
		start = 0
	}
	end := i + len(around) + quoteLen/2
	if end > len(s) {
		end = len(s)
	}
	return strings.TrimSpace(strings.ReplaceAll(s[start:end], "\n", " "))
}

func runID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%08x", time.Now().UnixNano()&0xffffffff)
	}
	return hex.EncodeToString(b[:])
}

func normalizeURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}

func (p *probe) add(res *action.Result, f state.Finding) {
	f.ID = fmt.Sprintf("CACHE-%s-%d", strings.ToUpper(p.id), len(res.Findings)+1)
	f.Tool = "cachepoison"
	res.Findings = append(res.Findings, f)
}
