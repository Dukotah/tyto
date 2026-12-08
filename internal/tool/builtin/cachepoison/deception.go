package cachepoison

import (
	"context"
	"fmt"
	"strings"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// deceptionExts and deceptionForms together are the path-confusion grammar. The
// forms are the three ways a router and a cache are known to disagree about
// where a path ends: an appended extension, an appended path segment, and a
// path parameter introduced by a semicolon (RFC 3986 allows it in a segment, and
// many frameworks strip it while caches do not). None of them is specific to any
// application — they are the shapes, and the base path always comes from the
// target.
var (
	deceptionExts  = []string{".css", ".js", ".jpg", ".svg"}
	deceptionForms = []string{"append", "segment", "semicolon"}
)

func (p *probe) variants(page string) []string {
	trimmed := strings.TrimRight(page, "/")
	seg := "tyto-" + p.id
	var out []string
	for _, form := range deceptionForms {
		for _, ext := range deceptionExts {
			if len(out) >= maxVariants {
				return out
			}
			switch form {
			case "append":
				out = append(out, trimmed+ext)
			case "segment":
				out = append(out, trimmed+"/"+seg+ext)
			case "semicolon":
				out = append(out, trimmed+";"+seg+ext)
			}
		}
	}
	return out
}

// deception looks for a path that LOOKS static, is treated as publicly
// cacheable, and carries the authenticated document. The proof is two requests
// to ONE url: the first carries the credential, the second carries nothing. If
// the second one comes back with content only the first was entitled to, the
// cache handed an authenticated response to a stranger, and that is the finding.
//
// Both requests go to a cache-busted url, so the entry they create is one no
// real user will ever request. The exception is a cache that strips the query
// from its key, which is checked for explicitly afterwards because it is both a
// finding of its own and the only way this probe can reach a bystander.
func (p *probe) deception(ctx context.Context, pages []string, res *action.Result) {
	if p.cookie == "" {
		p.noted("deception: no credential available (params.cookie unset, no engine session, and " +
			"the target issued no cookie), so an authenticated response cannot be told from a " +
			"public one and the class is unprovable here")
		return
	}

	for _, page := range pages {
		if ctx.Err() != nil {
			return
		}
		// PREVENTION, BEFORE THE CREDENTIAL IS SENT ANYWHERE. A cache that keys
		// without the query string voids the cache-buster, so even this page's
		// own credentialled response could land on the entry real users request.
		// Ask read-only first; a positive answer abandons the whole half.
		if p.unkeyedQuery(ctx, page, page+"|"+extOf(pathOf(page)), res) {
			return
		}
		anon, err := p.get(ctx, p.bust(page), "", nil)
		if err != nil {
			p.noted("deception: %s unreachable (%v)", page, err)
			continue
		}
		auth, err := p.get(ctx, p.bust(page), p.cookie, nil)
		if err != nil {
			p.noted("deception: %s unreachable with credential (%v)", page, err)
			continue
		}
		if auth.status < 200 || auth.status >= 300 {
			p.noted("deception: %s returned HTTP %d to the credential, so there is no "+
				"authenticated document to find in a cache", page, auth.status)
			continue
		}
		// WHAT the credentialled response actually differs by, decided from the
		// two responses and nothing else. It is half of what the finding is
		// allowed to claim; the other half is where the credential came from.
		p.diff = classifyDiff(auth, anon)
		markers := privateMarkers(auth.body, anon.body, p.id, "tyto-cache-probe")
		if len(markers) == 0 {
			p.noted("deception: %s renders the same for a credentialled and an anonymous caller, "+
				"so nothing private could be cached from it", page)
			continue
		}

		if p.deceptionOn(ctx, page, markers, res) {
			return // contamination of a canonical entry: stop probing, report, get out
		}
	}
}

// deceptionOn tries the variants of one page. It returns true when the run has
// reached a CANONICAL cache entry, which is the signal to stop probing entirely.
func (p *probe) deceptionOn(ctx context.Context, page string, markers []string, res *action.Result) bool {
	// quiet records that this page's cache told us nothing about its own hits
	// and answered a credentialled request with a response we had already been
	// given. One note per page is enough, and it REPLACES the confident "the
	// router does not confuse the suffix" negative, which would be a false
	// negative with an explanation attached.
	quiet := false
	for _, variant := range p.variants(page) {
		if ctx.Err() != nil {
			return false
		}
		// PREVENTION, BEFORE THE CREDENTIAL IS SENT. If this cache keys without
		// the query string, the cache-buster cannot isolate the probe and the
		// credentialled body below would land on the entry real users request.
		// Ask first, read-only; the memo means this costs two GETs per url shape.
		// The pre-flight is per VARIANT URL, not per page or per extension.
		// Memoising it more broadly was tried and is wrong: /page.css and
		// /page/<seg>.css are different canonical entries, so a verdict read
		// from one of them would let a credential reach the other un-probed,
		// which is the whole harm this exists to prevent. The cost is two
		// anonymous GETs per variant.
		scope := variant
		if p.unkeyedQuery(ctx, variant, scope, res) {
			return true
		}
		busted := p.bust(variant)
		auth, err := p.get(ctx, busted, p.cookie, nil)
		if err != nil {
			continue
		}
		if auth.status < 200 || auth.status >= 300 {
			// A cache that reports nothing about its own hits defeats the
			// read-only key pre-flight, and this is what that looks like from
			// here: the credentialled request came back byte-identical to the
			// credential-less pre-flight for the same url. It is NOT proof — an
			// origin may answer both the same way — so it is a note and never a
			// finding. What it must not do is leave the operator with "the
			// router does not confuse the suffix", which would be a false
			// negative with a confident explanation attached.
			if pre, ok := p.pre[scope]; ok && quietCache(auth) && !quiet &&
				pre.status == auth.status && pre.body == auth.body {
				quiet = true
				p.noted("deception: %s answered the credentialled request with the response the "+
					"credential-less probe had already received, and this cache reports nothing "+
					"about its own hits (%s). If its key ignores the query string, no probe here "+
					"can be isolated from real users and this class cannot be tested safely: purge "+
					"%s and re-check, or aim the action at a path whose cache behaviour is known",
					pathOf(variant), auth.cacheHints(), pathOf(variant))
			}
			continue
		}
		hit := firstPresent(markers, auth)
		if hit == "" {
			continue // the router did NOT confuse the suffix: correct behaviour
		}

		// The precondition holds: a static-looking path served the private
		// document. Now ask the cache, as a stranger, for the same url.
		anon, err := p.get(ctx, busted, "", nil)
		if err != nil {
			continue
		}

		switch {
		case anon.has(hit):
			p.add(res, p.provedDeception(page, variant, busted, hit, auth, anon))
		default:
			p.add(res, p.unconfirmedDeception(page, variant, busted, hit, auth, anon))
		}

		// Did the probe land on the url real users request? Only a cache that
		// ignores the query string in its key can do this, and if it did, the
		// operator has to purge before leaving.
		if p.canonicalReached(ctx, variant, hit, res) {
			return true
		}
		return false // one proven variant per page is enough; stop hammering
	}
	if !quiet {
		p.noted("deception: no static-looking variant of %s returned the private document "+
			"(the router does not ignore the suffix)", page)
	}
	return false
}

// WHAT THIS FINDING IS ALLOWED TO SAY
//
// The two-request replay proves exactly one thing: content that appears with a
// cookie and not without one was stored by a shared cache and handed to a
// caller who sent no cookie. It does NOT prove that the content belonged to a
// logged-in user, and it does not prove that the content is sensitive. The
// first cut of this adapter asserted both — Severity High, "whatever
// authenticated user most recently warmed it: session-bearing HTML, personal
// data" — on every replay, including one the audit reproduced against an
// explicitly public page whose only cookie-differential content was a CSRF
// token. That is a lie with a severity rating on it, and it is the single worst
// thing an adapter in this repo can do.
//
// So the wording and the severity are now a function of the two things the run
// actually knows:
//
//	credOperator + diffDocument  -> HIGH. A session belonging to a real account
//	                                was supplied, and the anonymous caller
//	                                cannot otherwise get this document. That is
//	                                cross-user disclosure; say so.
//	credOperator + diffTokenOnly -> MEDIUM. Real session, but the anonymous
//	                                caller gets the same document; only a short
//	                                per-session value differs.
//	credSelfIssued (either)      -> MEDIUM, and the word "authenticated" does
//	                                not appear anywhere in the finding. Nobody
//	                                is logged in: the credential is one the
//	                                adapter asked the target for.
type phrasing struct {
	high    bool
	title   string // what the class is called in the title
	subject string // what the credentialled response may be called
	token   string // what the differing value may be called
	caveat  string // what was NOT established, in the description
	impact  string
	cvss    string
}

func (p *probe) phrasing() phrasing {
	switch {
	case p.cred == credOperator && p.diff == diffDocument:
		return phrasing{
			high:    true,
			title:   "Web cache deception: authenticated response served to an anonymous client at ",
			subject: "the authenticated page",
			token:   "private token",
			impact: "any party who requests a url of this shape receives whatever authenticated " +
				"user most recently warmed it: session-bearing HTML, personal data, CSRF tokens. It " +
				"needs no interaction from the victim beyond visiting the crafted link once, it " +
				"scales to every user who can be induced to load it, and it persists for the " +
				"lifetime of the cache entry",
			cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
		}
	case p.cred == credOperator:
		return phrasing{
			title:   "Web cache deception: per-session value from a logged-in session served to an anonymous client at ",
			subject: "the session's own copy of the page",
			token:   "per-session token",
			caveat: "SCOPE OF THE CLAIM: the session supplied to this run and an anonymous caller " +
				"receive the SAME document here — the two responses are identical apart from the " +
				"short per-session value quoted below. So what the cache replays across sessions is " +
				"that value, not a distinct private document, and the severity is capped at medium " +
				"accordingly. If the value is a CSRF token, an anti-automation nonce or a session " +
				"identifier, the consequence is a bypass of whatever it protects rather than a " +
				"disclosure of personal data.",
			impact: "an anonymous caller receives the per-session value that the last credentialled " +
				"request's response carried. Where that value is a CSRF token or similar nonce, " +
				"serving it from a shared cache defeats the protection it exists to provide and " +
				"makes it usable by whoever requests the cached url; no disclosure of a private " +
				"document is demonstrated",
			cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		}
	default:
		caveat := "SCOPE OF THE CLAIM, WHICH IS NARROWER THAN THE MECHANISM: this run had NO " +
			"LOGGED-IN SESSION. No credential was supplied to it (params.cookie and the engine " +
			"session were both empty) and this tool does not log in, so it reused the cookie the " +
			"target itself issued on first contact. What is established is that a response which " +
			"varies by session is stored in a shared cache and replayed in full to a caller that " +
			"sent no cookie at all. What is NOT established is whose response it is or whether it " +
			"holds anything sensitive: the differing value could be a CSRF nonce, a cart or " +
			"A/B-bucket id, a locale or theme echo, or a session-scoped request id. Re-run with " +
			"params.cookie set to a session belonging to a real account to settle that, and treat " +
			"this as the cache misconfiguration it is until then."
		if p.diff == diffTokenOnly {
			caveat += " The two responses here are also the same document apart from that value, " +
				"which is the shape of a per-session token rather than of a per-session document."
		}
		return phrasing{
			title:   "Per-session response stored in a shared cache and replayed to an anonymous client at ",
			subject: "the session-differential response",
			token:   "session-differential token",
			caveat:  caveat,
			impact: "a response generated for one session is stored under a key any caller can " +
				"request and is replayed to callers that send no cookie. The consequence depends on " +
				"what varies by session on this page, which this run did not establish: a cached " +
				"nonce defeats whatever it protects, and a session-scoped document would be a " +
				"cross-session disclosure. The cache misconfiguration itself is demonstrated and is " +
				"worth fixing on its own terms",
			cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
		}
	}
}

// credProvenance is one line of evidence about the credential itself, because a
// reader cannot judge any of these findings without it.
func (p *probe) credProvenance() string {
	if p.cred == credOperator {
		return "a session supplied to this run (params.cookie or an engine session), i.e. one belonging to a real account"
	}
	return "a cookie this target issued to tyto on first contact; no login was performed and no credential was supplied to the run"
}

func (p *probe) provedDeception(page, variant, busted, hit string, auth, anon resp) state.Finding {
	w := p.phrasing()
	sev := state.SeverityMedium
	if w.high {
		sev = state.SeverityHigh
	}
	desc := fmt.Sprintf("%s is a dynamic page whose response varies with the session cookie. "+
		"Appending a static-looking suffix produces %s, which the origin still routes to that page "+
		"while the cache in front of it treats as a public asset. Two requests to the SAME url show "+
		"the consequence: the first carried a session cookie and the second carried no credential at "+
		"all, and the second came back containing %q, which the first response carried and a "+
		"credential-less request to %s does not. Fix it at both ends: cache on the response's "+
		"Cache-Control rather than on the path's spelling, and make the origin 404 a path it does "+
		"not actually serve.", pathOf(page), pathOf(variant), hit, pathOf(page))
	if w.caveat != "" {
		desc += "\n\n" + w.caveat
	}
	return state.Finding{
		Title:       w.title + pathOf(variant),
		Severity:    sev,
		Target:      busted,
		Param:       "URL path suffix",
		Description: desc,
		Evidence: fmt.Sprintf(
			"1. GET %s   (Cookie sent)\n   HTTP %d · %s\n   contains %s %q: %s\n"+
				"2. GET %s   (NO Cookie, NO credential of any kind)\n   HTTP %d · %s\n   contains the same %s: %s\n"+
				"   that token is a string present in the credentialled response to %s and absent from the credential-less one, computed for this target\n"+
				"   credential used: %s",
			busted, auth.status, auth.cacheHints(), w.token, hit, quote(auth.body, hit),
			busted, anon.status, anon.cacheHints(), w.token, quote(anon.body, hit), pathOf(page),
			p.credProvenance()),
		Repro: fmt.Sprintf("curl -s -H 'Cookie: <a session>' '%s' >/dev/null   # warm the entry\n"+
			"curl -s '%s'   # no credential: the cache replays %s", busted, busted, w.subject),
		Impact:    w.impact,
		CVSS:      w.cvss,
		Validated: true,
	}
}

func (p *probe) unconfirmedDeception(page, variant, busted, hit string, auth, anon resp) state.Finding {
	why := "the cache did not replay it"
	if auth.noStore() {
		why = "the response forbids storage (" + auth.cacheHints() + "), so no cache in this " +
			"path stored it"
	}
	w := p.phrasing()
	desc := fmt.Sprintf("the origin routes %s — a path that ends in a static asset extension — to "+
		"%s at %s, and returned %q to the credentialled request. That is HALF of web cache "+
		"deception: the router's disagreement with the url's spelling is present. The other half is "+
		"NOT confirmed here, because when the same url was requested without a credential %s. So "+
		"this is reported as the precondition it is, not as a proven disclosure: no claim is made "+
		"that any cache stored the response. It still matters, because the defect becomes a "+
		"disclosure the moment any cache, CDN or browser cache ahead of this origin applies an "+
		"extension rule to the path.",
		pathOf(variant), w.subject, pathOf(page), hit, why)
	if w.caveat != "" {
		desc += "\n\n" + w.caveat
	}
	return state.Finding{
		Title:       "Path confusion: static-looking " + pathOf(variant) + " serves " + w.subject,
		Severity:    state.SeverityMedium,
		Target:      busted,
		Param:       "URL path suffix",
		Description: desc,
		Evidence: fmt.Sprintf(
			"1. GET %s   (Cookie sent)\n   HTTP %d · %s\n   contains %s %q: %s\n"+
				"2. GET %s   (no credential)\n   HTTP %d · %s\n   that token NOT replayed — cache storage unproven\n"+
				"   credential used: %s",
			busted, auth.status, auth.cacheHints(), w.token, hit, quote(auth.body, hit),
			busted, anon.status, anon.cacheHints(), p.credProvenance()),
		Repro: fmt.Sprintf("curl -si -H 'Cookie: <a session>' '%s'   # a .%s path answers with %s",
			busted, strings.TrimPrefix(extOf(variant), "."), w.subject),
		Impact: "no disclosure is demonstrated. The exposure is conditional: any cache layer that " +
			"keys 'is this static?' off the path extension — a CDN rule, a reverse-proxy location " +
			"block, a browser's heuristic cache — turns this into the class above, with the scope " +
			"the credential used here can support and no more",
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N",
		Validated: true,
	}
}

// canonicalReached asks whether a tyto probe reached the un-busted url, i.e.
// whether the cache ignores the query string in its key. Answering it costs one
// anonymous GET to a url the target serves anyway, and not answering it would
// mean leaving an engagement without knowing whether the probe touched a real
// user's entry.
func (p *probe) canonicalReached(ctx context.Context, variant, hit string, res *action.Result) bool {
	canon, err := p.get(ctx, variant, "", nil)
	if err != nil || !canon.has(hit) {
		return false
	}
	p.canonical = append(p.canonical, variant)
	p.add(res, state.Finding{
		Title:    "Cache key ignores the query string, so a throwaway probe reached the canonical entry " + pathOf(variant),
		Severity: state.SeverityHigh,
		Target:   variant,
		Param:    busterParam,
		Description: fmt.Sprintf("every probe this tool sends carries a unique %s query parameter so "+
			"that the entry it creates is one no real user requests. Requesting %s WITHOUT that "+
			"parameter returned the probe's own content, which proves the cache strips the query "+
			"string when it builds the key: two different urls share one entry. Two consequences. "+
			"First, this is a finding: any caller can place content on the canonical url by requesting "+
			"a decorated variant of it, and no cache-buster works against this cache. Second, THIS RUN "+
			"HAS AFFECTED THE CANONICAL ENTRY and the operator must evict it — the eviction target is "+
			"below and in the result output.", busterParam, pathOf(variant)),
		Evidence: fmt.Sprintf("GET %s (no %s, no credential) -> HTTP %d · %s\n  replays the probe's own content: %s\n"+
			"EVICT: %s", variant, busterParam, canon.status, canon.cacheHints(),
			quote(canon.body, hit), variant),
		Repro: fmt.Sprintf("curl -s '%s?%s=anything' >/dev/null && curl -s '%s'   # the second url was never requested with that query",
			variant, busterParam, variant),
		Impact: "cache-key normalisation defeats the one discipline that bounds a cache probe. For " +
			"an attacker it means a poisoned or deceived entry can be placed on the exact url real " +
			"users request; for this engagement it means the entry at the url above now holds content " +
			"tyto put there and must be purged before the engagement closes",
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
		Validated: true,
	})
	return true
}

func pathOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		if j := strings.Index(raw[i+3:], "/"); j >= 0 {
			return raw[i+3+j:]
		}
		return "/"
	}
	return raw
}

func extOf(raw string) string {
	if i := strings.LastIndex(raw, "."); i >= 0 {
		return raw[i:]
	}
	return ""
}
