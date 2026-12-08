package cachepoison

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// CACHE-KEY NORMALISATION, CHECKED BEFORE ANYTHING IS WRITTEN
//
// The whole safety argument for this tool is cache-buster discipline: every
// probe carries a unique tyto_cb value, so the entry it creates is one no real
// user will ever request. A cache that drops the query string from its key —
// the ordinary "assets have no query" CDN rule — voids that argument entirely:
// the probe's content lands on the CANONICAL entry real users ask for.
//
// The first cut of this adapter only noticed afterwards. canonicalReached()
// runs once a marker (or an authenticated body) has already been stored, so the
// headline safety property degraded into after-the-fact detection: the operator
// was handed an eviction target for damage already done. The audit watched that
// happen on a live lab at a /cdn/ path.
//
// unkeyedQuery is the prevention. It answers "does this cache key on the query
// string?" with two READ-ONLY, anonymous, marker-free GETs before any
// credential or marker is sent:
//
//  1. GET <url>?tyto_cb=<run>-<n>      — a url nobody has ever requested
//  2. GET <url>?tyto_cb=<run>-<n+1>    — a DIFFERENT url nobody has ever
//     requested
//
// If request 2 is answered from the cache's store (X-Cache/CF-Cache-Status say
// hit, or Age is non-zero) with the same body as request 1, then two distinct
// urls share one entry and the query is not in the key. That is proof, not a
// hint: request 2's url was minted microseconds earlier and had never been
// requested by anyone.
//
// What the pre-flight still costs a bystander, stated plainly: request 1 itself
// may populate the canonical entry, because on such a cache EVERY request does.
// What it stores is the target's OWN anonymous response to a url the target
// already serves — no credential, no marker, nothing of tyto's in the body —
// which is the smallest footprint any HTTP request can have here. It is still a
// write, so it is still reported and the eviction target still goes in the
// output. What never happens any more is an authenticated body or a poisoning
// marker landing there.
//
// It returns true when the page must be abandoned. The memo means the two GETs
// are spent once per url SHAPE (page + extension), because a normalisation rule
// is a property of a path prefix or an extension, not of an individual url.
func (p *probe) unkeyedQuery(ctx context.Context, u, scope string, res *action.Result) bool {
	key := scope
	if v, ok := p.keyed[key]; ok {
		return !v // memoised: v is "the query IS part of the key"
	}
	first, err := p.get(ctx, p.bust(u), "", nil)
	if err != nil {
		p.keyed[key] = true // unknown: do not claim, and do not abort on a guess
		return false
	}
	second, err := p.get(ctx, p.bust(u), "", nil)
	if err != nil {
		p.keyed[key] = true
		return false
	}
	if p.pre == nil {
		p.pre = map[string]resp{}
	}
	p.pre[key] = first
	why, hit := servedFromStore(second)
	// A second, header-independent proof for the caches that do not say whether
	// they answered from their store: if the response echoes the request url at
	// all, then a response to url B that carries url A's buster can only be A's
	// stored response. Costs nothing — the buster is already in the url.
	if !hit && strings.Contains(first.body, p.busterValue(p.n-1)) &&
		strings.Contains(second.body, p.busterValue(p.n-1)) {
		why, hit = "it replayed the previous probe's own "+busterParam+" value in its body", true
	}
	if !hit || second.body != first.body || second.status != first.status {
		p.keyed[key] = true
		return false
	}
	p.keyed[key] = false
	canon := unbust(u)
	p.canonical = append(p.canonical, canon)
	p.add(res, p.normalisationFinding(canon, why, first, second))
	p.noted("key normalisation: %s shares one cache entry across query strings, so no probe of "+
		"this tool can be isolated from real users there; the page was abandoned BEFORE any "+
		"credential or marker was sent", pathOf(canon))
	return true
}

// servedFromStore reads the cache's own account of whether it answered from its
// store. It is only ever consulted about a url minted moments earlier that
// nobody has requested, which is what makes a "hit" meaningful rather than
// routine.
func servedFromStore(r resp) (string, bool) {
	for _, h := range []string{"X-Cache", "X-Cache-Status", "Cf-Cache-Status", "X-Proxy-Cache",
		"X-Varnish-Cache", "X-Drupal-Cache", "X-Litespeed-Cache"} {
		if v := r.hdr.Get(h); v != "" && strings.Contains(strings.ToLower(v), "hit") {
			return h + ": " + v, true
		}
	}
	if v := strings.TrimSpace(r.hdr.Get("Age")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return "Age: " + v, true
		}
	}
	return "", false
}

// quietCache reports that this response says nothing about whether a cache
// answered it — no cache-status header of any flavour and no Age. The read-only
// key pre-flight is blind against such a cache, which is a thing the operator
// has to be told rather than a thing to guess about.
func quietCache(r resp) bool {
	for _, h := range []string{"X-Cache", "X-Cache-Status", "Cf-Cache-Status", "X-Proxy-Cache",
		"X-Varnish-Cache", "X-Drupal-Cache", "X-Litespeed-Cache", "Age"} {
		if r.hdr.Get(h) != "" {
			return false
		}
	}
	return true
}

// unbust strips tyto's own cache-buster back off a url, giving the canonical url
// real users request — which is the eviction target.
func unbust(u string) string {
	i := strings.Index(u, "?")
	if i < 0 {
		return u
	}
	var keep []string
	for _, kv := range strings.Split(u[i+1:], "&") {
		if kv != "" && !strings.HasPrefix(kv, busterParam+"=") {
			keep = append(keep, kv)
		}
	}
	if len(keep) == 0 {
		return u[:i]
	}
	return u[:i] + "?" + strings.Join(keep, "&")
}

func (p *probe) normalisationFinding(canon, why string, first, second resp) state.Finding {
	return state.Finding{
		Title:    "Cache key ignores the query string, so a throwaway probe reached the canonical entry " + pathOf(canon),
		Severity: state.SeverityHigh,
		Target:   canon,
		Param:    busterParam,
		Description: fmt.Sprintf("the cache in front of %s does not include the query string in its "+
			"key. Two urls that had never been requested by anyone — they carry a %s value minted for "+
			"this run — were answered with one stored entry: the second request was served from the "+
			"cache's store (%s) with a byte-identical body. Two consequences. First, this is a finding "+
			"of its own: any caller can place content on the canonical url by requesting a decorated "+
			"variant of it, and no cache-buster works against this cache. Second, it voids the one "+
			"discipline that bounds this tool, so the page was ABANDONED at this point — no credential "+
			"and no injected marker was sent to it. What the two probe requests may have stored at the "+
			"canonical entry is this origin's own anonymous response to a url it already serves; purge "+
			"it anyway, because tyto caused it.", pathOf(canon), busterParam, why),
		Evidence: fmt.Sprintf(
			"1. GET %s   (no credential, no injected value — a url never requested before)\n   HTTP %d · %s\n"+
				"2. GET %s   (a DIFFERENT %s value, also never requested before)\n   HTTP %d · %s\n"+
				"   answered from the cache's own store (%s) with a byte-identical body, which can only happen if the query string is not part of the key\n"+
				"   the body both requests received, which is this origin's own response to a url it already serves: %s\n"+
				"EVICT: %s",
			first.url, first.status, first.cacheHints(),
			second.url, busterParam, second.status, second.cacheHints(), why,
			quote(first.body, ""), canon),
		Repro: fmt.Sprintf("curl -si '%s?%s=a' | head -1   # MISS\ncurl -si '%s?%s=b' | head -1   # HIT: a url nobody ever requested",
			canon, busterParam, canon, busterParam),
		Impact: "cache-key normalisation defeats the one discipline that bounds a cache probe, for " +
			"an attacker as much as for a tester: a poisoned or deceived entry can be placed on the " +
			"exact url real users request, by anyone, from an undecorated request. For this engagement " +
			"it also means the canonical entry above holds a response tyto caused the cache to store " +
			"and should be purged before the engagement closes",
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
		Validated: true,
	}
}
