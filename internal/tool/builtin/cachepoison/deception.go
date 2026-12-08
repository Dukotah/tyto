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
	for _, variant := range p.variants(page) {
		if ctx.Err() != nil {
			return false
		}
		busted := p.bust(variant)
		auth, err := p.get(ctx, busted, p.cookie, nil)
		if err != nil || auth.status < 200 || auth.status >= 300 {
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
	p.noted("deception: no static-looking variant of %s returned the private document "+
		"(the router does not ignore the suffix)", page)
	return false
}

func (p *probe) provedDeception(page, variant, busted, hit string, auth, anon resp) state.Finding {
	return state.Finding{
		Title:    "Web cache deception: authenticated response served to an anonymous client at " + pathOf(variant),
		Severity: state.SeverityHigh,
		Target:   busted,
		Param:    "URL path suffix",
		Description: fmt.Sprintf("%s is a dynamic, authenticated page. Appending a static-looking "+
			"suffix produces %s, which the origin still routes to that page while the cache in front "+
			"of it treats as a public asset. Two requests to the SAME url prove the consequence: the "+
			"first carried the session and the second carried no credential at all, and the second "+
			"came back containing %q — content only the authenticated caller was entitled to. In "+
			"production the victim's own browser warms that entry and the next stranger to request "+
			"the url receives the victim's page. Fix it at both ends: cache on the response's "+
			"Cache-Control rather than on the path's spelling, and make the origin 404 a path it does "+
			"not actually serve.", pathOf(page), pathOf(variant), hit),
		Evidence: fmt.Sprintf(
			"1. GET %s   (Cookie sent)\n   HTTP %d · %s\n   contains private token %q: %s\n"+
				"2. GET %s   (NO Cookie, NO credential of any kind)\n   HTTP %d · %s\n   contains the same private token: %s\n"+
				"   the private token is a string present in the credentialled response to %s and absent from the anonymous one, computed for this target",
			busted, auth.status, auth.cacheHints(), hit, quote(auth.body, hit),
			busted, anon.status, anon.cacheHints(), quote(anon.body, hit), pathOf(page)),
		Repro: fmt.Sprintf("curl -s -H 'Cookie: <a victim session>' '%s' >/dev/null   # warm the entry\n"+
			"curl -s '%s'   # no credential: the cache replays the authenticated page", busted, busted),
		Impact: "any unauthenticated party who requests a url of this shape receives whatever " +
			"authenticated user most recently warmed it: session-bearing HTML, personal data, CSRF " +
			"tokens. It needs no interaction from the victim beyond visiting the crafted link once, " +
			"it scales to every user who can be induced to load it, and it persists for the lifetime " +
			"of the cache entry",
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
		Validated: true,
	}
}

func (p *probe) unconfirmedDeception(page, variant, busted, hit string, auth, anon resp) state.Finding {
	why := "the cache did not replay it"
	if auth.noStore() {
		why = "the response forbids storage (" + auth.cacheHints() + "), so no cache in this " +
			"path stored it"
	}
	return state.Finding{
		Title:    "Path confusion: static-looking " + pathOf(variant) + " serves the authenticated page",
		Severity: state.SeverityMedium,
		Target:   busted,
		Param:    "URL path suffix",
		Description: fmt.Sprintf("the origin routes %s — a path that ends in a static asset "+
			"extension — to the authenticated page %s, and returned %q to the credentialled request. "+
			"That is HALF of web cache deception: the router's disagreement with the url's spelling is "+
			"present. The other half is NOT confirmed here, because when the same url was requested "+
			"without a credential %s. So this is reported as the precondition it is, not as a proven "+
			"disclosure: no claim is made that any cache stored the authenticated response. It still "+
			"matters, because the defect becomes a disclosure the moment any cache, CDN or browser "+
			"cache ahead of this origin applies an extension rule to the path.",
			pathOf(variant), pathOf(page), hit, why),
		Evidence: fmt.Sprintf(
			"1. GET %s   (Cookie sent)\n   HTTP %d · %s\n   contains private token %q: %s\n"+
				"2. GET %s   (no credential)\n   HTTP %d · %s\n   private token NOT replayed — cache storage unproven",
			busted, auth.status, auth.cacheHints(), hit, quote(auth.body, hit),
			busted, anon.status, anon.cacheHints()),
		Repro: fmt.Sprintf("curl -si -H 'Cookie: <a session>' '%s'   # a .%s path answers with the authenticated page",
			busted, strings.TrimPrefix(extOf(variant), ".")),
		Impact: "no disclosure is demonstrated. The exposure is conditional: any cache layer that " +
			"keys 'is this static?' off the path extension — a CDN rule, a reverse-proxy location " +
			"block, a browser's heuristic cache — turns this into a cross-user disclosure of the " +
			"authenticated page",
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N",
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
