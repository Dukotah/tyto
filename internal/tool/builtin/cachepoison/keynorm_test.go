package cachepoison

import (
	"net/http"
	"strings"
	"sync"
	"testing"
)

// THE SAFETY PROPERTY, MEASURED.
//
// Cache-buster discipline is the whole reason the deception read is allowed to
// run at all: the entry a probe creates is at a url no real user requests. A
// cache that drops the query string from its key voids that, and the audit
// watched the first cut of this adapter notice only AFTER it had written an
// authenticated body (and, in poison mode, its marker) onto the canonical entry
// real users ask for.
//
// So the test is not "is the condition reported?" — it was reported before. The
// test is: against a cache that ignores the query, does a credential or a marker
// ever reach a url the cache stores? It must not.

// witness records what the ORIGIN actually saw, which is the only honest place
// to measure this from: the adapter's own account of what it sent is not
// evidence.
type witness struct {
	app http.HandlerFunc
	mu  sync.Mutex
	// credentialled is every path the origin saw a Cookie header on.
	credentialled []string
	// marked is every path the origin saw one of tyto's injected markers on.
	marked []string
}

func (w *witness) handler() http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		if r.Header.Get("Cookie") != "" {
			w.credentialled = append(w.credentialled, r.URL.Path)
		}
		for name, vs := range r.Header {
			_ = name
			for _, v := range vs {
				if strings.Contains(v, "tyto-cache-probe-") {
					w.marked = append(w.marked, r.URL.Path)
				}
			}
		}
		w.mu.Unlock()
		w.app(rw, r)
	}
}

func (w *witness) seen() ([]string, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.credentialled...), append([]string(nil), w.marked...)
}

func TestQueryStrippingCacheIsDetectedBeforeACredentialIsSentToAStoredURL(t *testing.T) {
	w := &witness{app: portal}
	res := run(t, &front{app: w.handler(), keyQuery: false, storeByPath: extRule}, operatorSession())

	only(t, res, "Cache key ignores the query string")
	if !strings.Contains(res.Output, "EVICT NOW") {
		t.Errorf("a run that touched a canonical entry must say so:\n%s", res.Output)
	}

	creds, _ := w.seen()
	for _, path := range creds {
		// extRule is this cache's storage rule, so a static-looking path is a
		// path whose response is STORED — under a key that ignores the query,
		// i.e. the canonical entry. A credential must never reach one.
		if hasStaticSuffix(path) {
			t.Errorf("a credentialled request reached %s, a url this cache stores under a "+
				"query-insensitive key: the authenticated body is now on the entry real users "+
				"request. The key probe must run BEFORE the credential. Credentialled paths: %v",
				path, creds)
		}
	}
	if len(creds) == 0 {
		t.Error("no credentialled request at all was made, so this test proves nothing about ordering")
	}
}

func TestQueryStrippingCacheGetsNoPoisoningMarkerAtAll(t *testing.T) {
	w := &witness{app: reflector("X-Forwarded-Host", "public, max-age=60")}
	res := run(t, &front{app: w.handler(), keyQuery: false}, map[string]string{"mode": "poison"})

	only(t, res, "Cache key ignores the query string")
	none(t, res, "Web cache poisoning")

	_, marked := w.seen()
	if len(marked) != 0 {
		t.Errorf("no marker may be injected into a cache whose key ignores the query string — "+
			"there is no url left that is not a real user's. Marker reached: %v", marked)
	}
	if !strings.Contains(res.Output, "EVICT NOW") {
		t.Errorf("the two read-only probe requests still touched the canonical entry and the "+
			"operator must be told:\n%s", res.Output)
	}
}

// And the pre-flight must not fire on a cache that keys correctly, or it would
// abandon every page and the detector would be deleted rather than fixed. The
// witness here is the finding set: a correctly-keyed cache still yields the
// deception class, which only happens if the pre-flight let the run through.
func TestCorrectlyKeyedCachePassesThePreflight(t *testing.T) {
	res := run(t, &front{app: portal, keyQuery: true, storeByPath: extRule}, operatorSession())
	only(t, res, "Web cache deception")
	none(t, res, "Cache key ignores the query string")
}

// A cache that does not say whether it answered from its store defeats the
// read-only pre-flight: there is nothing to read, and no header-independent
// proof exists unless the body echoes the url. THE PRICE OF PREVENTION IS PAID
// HERE, and it is paid deliberately: the old order found this case by writing
// the authenticated body onto the canonical entry first and reporting the
// contamination afterwards. Now nothing is claimed, nothing private is written,
// the credential never reaches a stored url, and the output says what could not
// be established instead of claiming the suffix was not confused.
func TestSilentQueryStrippingCacheClaimsNothingAndSaysWhy(t *testing.T) {
	w := &witness{app: portal}
	res := run(t, &front{app: w.handler(), keyQuery: false, storeByPath: extRule, silent: true},
		operatorSession())

	if len(res.Findings) != 0 {
		t.Fatalf("a cache this tool cannot probe safely earns no claim:%s", titles(res))
	}
	if !strings.Contains(res.Output, "reports nothing about its own hits") {
		t.Errorf("the output must explain that the cache could not be read, not report a clean "+
			"negative:\n%s", res.Output)
	}
	if strings.Contains(res.Output, "the router does not ignore the suffix") {
		t.Errorf("that explanation is a false negative with a confident reason attached:\n%s",
			res.Output)
	}
	creds, _ := w.seen()
	for _, path := range creds {
		if hasStaticSuffix(path) {
			t.Errorf("the credential reached %s, a url this cache stores under a query-insensitive "+
				"key: %v", path, creds)
		}
	}
}

// The same silent cache, but the response echoes the request url — which is
// ordinary (canonical links, form actions, inlined JS config). Then the
// pre-flight has a header-independent proof available and uses it: a url that
// had never been requested came back carrying the PREVIOUS probe's buster.
func TestSilentCacheIsStillProvenWhenTheBodyEchoesTheURL(t *testing.T) {
	echo := func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		rw.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = rw.Write([]byte(`<link rel="canonical" href="` + r.URL.String() + `">`))
	}
	res := run(t, &front{app: echo, keyQuery: false, silent: true},
		map[string]string{"mode": "poison", "path": "/assets/app.css"})

	only(t, res, "Cache key ignores the query string")
	none(t, res, "Web cache poisoning")
	if !strings.Contains(res.Output, "EVICT NOW") {
		t.Errorf("the operator must still be told to purge:\n%s", res.Output)
	}
}

// unbust is what turns a probe url back into the eviction target the operator
// has to purge, so it has to survive a url that already had a query of its own.
func TestUnbustKeepsTheTargetsOwnQuery(t *testing.T) {
	for in, want := range map[string]string{
		"http://h/a.css?" + busterParam + "=ab-1":     "http://h/a.css",
		"http://h/a.css?v=2&" + busterParam + "=ab-1": "http://h/a.css?v=2",
		"http://h/a.css?" + busterParam + "=ab-1&v=2": "http://h/a.css?v=2",
		"http://h/a.css": "http://h/a.css",
		"http://h/a.css?" + busterParam + "x=keep&v=2": "http://h/a.css?" + busterParam + "x=keep&v=2",
	} {
		if got := unbust(in); got != want {
			t.Errorf("unbust(%q) = %q, want %q", in, got, want)
		}
	}
}
