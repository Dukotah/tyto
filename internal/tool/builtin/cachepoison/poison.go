package cachepoison

import (
	"context"
	"fmt"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// unkeyed is a candidate UNKEYED INPUT: a request header an application may
// reflect into its response while the cache in front of it leaves the header out
// of the cache key. The names are generic infrastructure vocabulary — the
// headers a reverse proxy, load balancer or CDN inserts, which is exactly why
// applications trust them and caches ignore them. There is nothing here about
// any particular target.
//
// `value` builds the injected value from the run's marker. It is never a
// payload: a host-shaped header gets a hostname in the reserved .invalid TLD
// (RFC 2606, can never resolve), a path-shaped header gets a path that cannot
// exist, a scheme-shaped header gets the marker as an unknown scheme. The worst
// a visitor who received a poisoned entry could see is a broken reference that
// names tyto.
var unkeyed = []struct {
	name  string
	kind  string // what a reflected value means, for the finding's wording
	value func(marker string) string
}{
	{"X-Forwarded-Host", "absolute URLs the page builds for itself", func(m string) string { return m }},
	{"X-Host", "absolute URLs the page builds for itself", func(m string) string { return m }},
	{"X-Original-Host", "absolute URLs the page builds for itself", func(m string) string { return m }},
	{"X-Forwarded-Server", "absolute URLs the page builds for itself", func(m string) string { return m }},
	{"Forwarded", "absolute URLs the page builds for itself", func(m string) string { return "host=" + m }},
	{"X-Forwarded-Scheme", "the scheme of self-referential URLs", func(m string) string { return m }},
	{"X-Forwarded-Proto", "the scheme of self-referential URLs", func(m string) string { return m }},
	{"X-Forwarded-Port", "the port of self-referential URLs", func(m string) string { return m }},
	{"X-Forwarded-Prefix", "the path prefix the page mounts its assets under", func(m string) string { return "/" + m }},
	{"X-Original-URL", "which route the request is served from", func(m string) string { return "/" + m }},
	{"X-Rewrite-URL", "which route the request is served from", func(m string) string { return "/" + m }},
	{"X-Forwarded-For", "whatever the page does with the client address", func(m string) string { return m }},
}

// poison looks for an unkeyed input: a header the application reflects and the
// cache does not key on. The claim requires TWO observations in order, and the
// second one is the whole point:
//
//  1. with the header, the response carries the marker — the application
//     reflects it. On its own this is not a vulnerability, and a tool that
//     stopped here would report every reflecting endpoint, including the ones
//     whose responses are never stored.
//  2. WITHOUT the header, the same url still carries the marker — the cache
//     served a stored copy of the poisoned response, and the key therefore does
//     not include the header.
//
// This is what separates a real poisoning from the two things that look like
// one: an endpoint that reflects but forbids storage (nothing was stored, so
// request 2 is clean) and an endpoint whose cache correctly keys on the header
// (request 2 is a different key, so it is clean too). Neither is claimed.
//
// This path is only reached with explicit operator approval (NeedsApproval),
// and every probe is cache-busted so the poisoned entry is at a url no real user
// requests — unless the cache ignores the query string, which is checked, is
// itself reported, and comes with the eviction target.
func (p *probe) poison(ctx context.Context, pages []string, res *action.Result) {
	marker := p.marker()
	for _, page := range pages {
		if ctx.Err() != nil {
			return
		}
		// PREVENTION, BEFORE THE FIRST MARKER. If this cache keys without the
		// query string then the cache-buster is void and the marker below would
		// be written to the entry real users request. Two read-only, anonymous,
		// marker-free GETs answer that, and a positive answer abandons the run
		// with the normalisation finding and the eviction target. The audit
		// watched the old order put a marker on a canonical /cdn/ entry and only
		// then tell the operator to purge it.
		if p.unkeyedQuery(ctx, page, page+"|"+extOf(pathOf(page)), res) {
			return
		}
		reflected := 0
		for i, h := range unkeyed {
			if ctx.Err() != nil || i >= maxHeaders {
				break
			}
			busted := p.bust(page)
			withHdr, err := p.get(ctx, busted, "", map[string]string{h.name: h.value(marker)})
			if err != nil {
				break
			}
			if !withHdr.has(marker) {
				continue // not reflected: this header is not an input to the response
			}
			reflected++

			// The confirmation. No header this time: whatever comes back came
			// from the cache, not from the application.
			plain, err := p.get(ctx, busted, "", nil)
			if err != nil {
				continue
			}
			if !plain.has(marker) {
				p.noted("poison: %s reflects %s but the response was not replayed from cache "+
					"(%s), so no persisting poisoning is claimed", pathOf(page), h.name,
					withHdr.cacheHints())
				continue
			}

			p.add(res, p.provedPoisoning(page, busted, h.name, h.kind, h.value(marker), marker, withHdr, plain))
			if p.canonicalReached(ctx, page, marker, res) {
				return // the canonical entry is contaminated: stop, report, get out
			}
			break // one proven unkeyed input per page is enough
		}
		if reflected == 0 {
			p.noted("poison: %s reflects none of the %d forwarded/override headers tried, so it has "+
				"no unkeyed input of this kind", pathOf(page), min(len(unkeyed), maxHeaders))
		}
	}
}

func (p *probe) provedPoisoning(page, busted, header, kind, sent, marker string, withHdr, plain resp) state.Finding {
	return state.Finding{
		Title:    "Web cache poisoning via unkeyed " + header + " at " + pathOf(page),
		Severity: state.SeverityHigh,
		Target:   busted,
		Param:    header,
		Description: fmt.Sprintf("%s reflects the request header %s into %s, and the cache in front "+
			"of it stores the result without including that header in the cache key. The pair of "+
			"requests below proves both halves: the first sent %s: %s and got it back; the second sent "+
			"NO such header to the same url and got it back anyway, which can only mean a stored copy "+
			"of the first response was replayed. One request therefore decides what every later "+
			"visitor to that url receives. Fix it by removing the header from the application's "+
			"trusted input (derive self-referential URLs from configuration, not from a client-supplied "+
			"header) or by adding it to the cache key with Vary — both, ideally.",
			pathOf(page), header, kind, header, sent),
		Evidence: fmt.Sprintf(
			"1. GET %s\n   %s: %s\n   HTTP %d · %s\n   reflected: %s\n"+
				"2. GET %s   (no %s header at all)\n   HTTP %d · %s\n   STILL carries the injected value, i.e. served from cache: %s\n"+
				"injected value was a hostname in the reserved .invalid TLD, which cannot resolve\n"+
				"EVICT: %s  (a throwaway %s url; purge it or let it expire)",
			busted, header, sent, withHdr.status, withHdr.cacheHints(), quote(withHdr.body, marker),
			busted, header, plain.status, plain.cacheHints(), quote(plain.body, marker),
			busted, busterParam),
		Repro: fmt.Sprintf("curl -s -H '%s: %s' '%s' >/dev/null   # poison the entry\n"+
			"curl -s '%s'   # no header: the cache replays the poisoned response",
			header, sent, busted, busted),
		Impact: "an unauthenticated party chooses the content of a cached page for everyone who " +
			"requests it: the host every script, stylesheet and form action on the page points at, or " +
			"the destination of a cached redirect. That is stored cross-user compromise — mass " +
			"credential capture or script execution against every visitor — and it lasts for the " +
			"lifetime of the entry, which outlives the request that created it. tyto's own probe " +
			"injected only an unresolvable hostname at a throwaway url; a real attacker injects a " +
			"host they control at the canonical one",
		CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:L",
		Validated: true,
	}
}
