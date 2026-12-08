package xxeprobe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
)

// THE NEGATIVE TARGETS
// ====================
// Everything in this file is a CORRECTLY CONFIGURED application. The parser
// refuses `<!DOCTYPE` and `xi:include` outright — defusedxml's posture — and
// resolves nothing, ever. Its only sins are the two most ordinary things a
// server-rendered app does:
//
//   - every page, including the error pages, is rendered with the same
//     site-wide layout as `/`; and
//   - the framework is in debug mode, so the 500 page echoes the request body.
//
// Neither is a vulnerability and neither has anything to do with XML parsing.
// An adapter that reports entity resolution or SSRF-through-the-parser here is
// putting a HIGH-severity lie into a client report, which costs more than the
// finding it would have missed. These tests therefore assert ZERO findings, and
// they are the reason the fetch class now carries three baselines and a status
// gate, and the reason the resolution-attempt probe carries its own in-document
// echo control.
//
// Reproduced from a live adversarial audit of this branch, which ran the
// adapter against a 40-line Python app of exactly this shape and got two
// Validated=true findings in the DEFAULT, no-approval detect mode.

// layoutLine is the nav bar every page of the site shares. It is the longest
// line of `/`, which is what made it the fetch probe's needle.
const layoutLine = `<nav class="site-nav"><a href="/">Northwind Logistics Partner Portal</a>` +
	` &middot; <a href="/about">About</a> &middot; <a href="/contact">Contact us</a></nav>`

func layoutPage(inner string) string {
	return "<!doctype html><html><body>\n" + layoutLine + "\n" + inner + "</body></html>"
}

// hardenedSharedLayout is the negative target. echoRequest turns the debug-mode
// request echo on the 500 page on or off, which is the only difference between
// the two variants the auditor built.
func hardenedSharedLayout(t *testing.T, echoRequest bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				_, _ = io.WriteString(w, layoutPage("<p>home</p>"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, layoutPage("<p>404</p>"))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		if r.URL.Path != "/api/xml" {
			// Shared layout on the 404 too: the ordinary case.
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, layoutPage("<p>404</p>"))
			return
		}
		if !wellFormed(body) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><err>not well-formed</err>`)
			return
		}
		if strings.Contains(body, "<!DOCTYPE") || strings.Contains(body, "xi:include") {
			// HARDENED. The construct is REFUSED; nothing is resolved, nothing
			// is fetched, no file is touched. The response is a debug traceback
			// page, which wears the site layout and (in variant 1) quotes the
			// request that caused it.
			echoed := "<h2>request body omitted</h2>"
			if echoRequest {
				echoed = "<h2>Request body</h2><pre>" +
					strings.ReplaceAll(body, "<", "&lt;") + "</pre>"
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, layoutPage(
				"<h1>UnsupportedConstructError: DTD/XInclude processing is disabled</h1>"+
					echoed+`<pre>  File "parser.py", line 88, in parse</pre>`))
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0"?><ok>parsed</ok>`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Variant 1: shared layout on the error page AND a debug-mode echo of the
// request body. The auditor measured two findings here — [high] "server-side
// fetches of caller-supplied URIs" and [medium] "resolves external entities" —
// both Validated=true, in detect mode, against a parser that resolves nothing.
func TestSharedLayoutAndDebugEchoAreNeverClaimed(t *testing.T) {
	srv := hardenedSharedLayout(t, true)
	for _, mode := range []string{"", "read"} {
		params := map[string]string{}
		if mode != "" {
			params["mode"] = mode
		}
		res, err := New().Execute(context.Background(), action.Action{
			ID: "fp1", Target: srv.URL, Params: params,
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if len(res.Findings) != 0 {
			for _, f := range res.Findings {
				t.Errorf("mode=%q FALSE POSITIVE [%s] %s @ %s\nevidence: %s",
					mode, f.Severity, f.Title, f.Target, f.Evidence)
			}
			t.Fatalf("mode=%q: a parser that refuses DTDs and XInclude must earn no finding; "+
				"got %d", mode, len(res.Findings))
		}
	}
}

// Variant 2: the shared layout ALONE, with the request body never echoed. The
// auditor measured one finding here: [high] "server-side fetches of
// caller-supplied URIs", from nothing but the nav bar appearing on both `/` and
// the parser's refusal page.
func TestSharedLayoutAloneIsNeverClaimedAsAFetch(t *testing.T) {
	srv := hardenedSharedLayout(t, false)
	res, err := New().Execute(context.Background(), action.Action{ID: "fp2", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, f := range res.Findings {
		t.Errorf("FALSE POSITIVE [%s] %s @ %s\nevidence: %s", f.Severity, f.Title, f.Target, f.Evidence)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("a site-wide template line shared with the error page is not an SSRF; got %d finding(s)",
			len(res.Findings))
	}
}

// ------------------------------------------------- one control per negative shape
//
// The two tests above are both killed by the needle-selection rule alone, so on
// their own they prove nothing about the fetch class's other two guards. The
// next two targets are built so that exactly ONE guard stands between the
// adapter and a false positive, which is what makes a mutation of that guard
// show up as a failure instead of leaving the suite green.

// pageLine is a long line of the homepage that is NOT site chrome: it is absent
// from the app's 404, so needle selection cannot reject it.
const pageLine = `<p>Partner document exchange gateway &mdash; batch EDI intake, revision 3, ` +
	`operated by Arcwell Freight Systems</p>`

func indexPage() string {
	return "<!doctype html><html><body>\n<h1>Arcwell</h1>\n" + pageLine + "\n</body></html>"
}

// ONLY THE STATUS GATE STANDS HERE. A correctly configured parser refuses the
// DTD; the framework's debug handler renders the refusal as a 500 that embeds
// the homepage. The app's 404 is plain, so the needle is a legitimate page line;
// the malformed document is caught by the parser before any page is rendered, so
// the parse-error baseline is plain too. Nothing but "content inside a 5xx is
// not a parse result" separates this from an SSRF claim.
func TestLayoutOnlyOnTheDebugErrorPageIsNeverClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				_, _ = io.WriteString(w, indexPage())
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found\n")
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		if r.URL.Path != "/services" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found\n")
			return
		}
		if !wellFormed(body) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><fault>not well-formed</fault>`)
			return
		}
		if strings.Contains(body, "<!DOCTYPE") || strings.Contains(body, "xi:include") {
			// REFUSED. The debug handler renders the whole site, homepage
			// content and all, round the traceback. Nothing was resolved.
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, indexPage()+
				"\n<h1>UnsupportedConstructError: external entities are disabled</h1>")
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0"?><ok>parsed</ok>`)
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "fp4", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, f := range res.Findings {
		t.Errorf("FALSE POSITIVE [%s] %s @ %s\nevidence: %s", f.Severity, f.Title, f.Target, f.Evidence)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("page content inside a 5xx debug page is not a parse result; got %d finding(s)",
			len(res.Findings))
	}
}

// ONLY THE PARSE-ERROR BASELINE STANDS HERE. This app answers a refused
// construct with HTTP 200 and an error page that embeds the homepage, so the
// status gate passes. Its 404 is plain, so needle selection passes. The one
// thing that gives it away is that the app renders the SAME page when it is
// handed a malformed document — which the run already asked it, to establish
// that the endpoint is a parser at all.
func TestRefusalPageEmbeddingTheHomepageIsNeverClaimed(t *testing.T) {
	errPage := func() string {
		return indexPage() + "\n<div class=\"err\">the document could not be processed</div>"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				_, _ = io.WriteString(w, indexPage())
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found\n")
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		if r.URL.Path != "/services" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found\n")
			return
		}
		if !wellFormed(body) {
			// Same page, different status: the endpoint IS a parser (it reacts
			// to well-formedness), and this is the sample of its error page.
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, errPage())
			return
		}
		if strings.Contains(body, "<!DOCTYPE") || strings.Contains(body, "xi:include") {
			// REFUSED, and reported as a 200 with the same error page. Nothing
			// was resolved and nothing was fetched.
			_, _ = io.WriteString(w, errPage())
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0"?><ok>parsed</ok>`)
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "fp5", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, f := range res.Findings {
		t.Errorf("FALSE POSITIVE [%s] %s @ %s\nevidence: %s", f.Severity, f.Title, f.Target, f.Evidence)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("an error page that embeds the homepage is not a server-side fetch; got %d finding(s)",
			len(res.Findings))
	}
}

// ONLY THE DTD-LESS ECHO CONTROL STANDS HERE. The resolution-attempt class has
// two echo controls and they catch different reflectors. The in-document marker
// (echoToken) catches an app that prints the request VERBATIM. It does not catch
// a formatter that re-serialises what it parsed: this one hands back the prolog,
// the DOCTYPE as submitted and the text of <data>, and silently drops every
// element it does not know — so the URI comes back and the marker does not,
// while nothing whatsoever was resolved. The DTD-less control document, whose
// marker rides in <data> where this app does echo, is what rules it out.
//
// Keeping both controls is only defensible if both are measured; this test is
// why the older one is still in the adapter.
func TestSelectiveReserialisingFormatterIsNeverClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				_, _ = io.WriteString(w, indexPage())
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found\n")
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		if r.URL.Path != "/parse" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "not found\n")
			return
		}
		if !wellFormed(body) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `<?xml version="1.0"?><fault>not well-formed</fault>`)
			return
		}
		// A pretty-printer. It RESOLVES NOTHING: the DOCTYPE is copied through
		// as submitted text and the entity reference in <data> is copied
		// unexpanded. Elements it has no rule for are dropped.
		doctype := ""
		if sub, ok := doctypeSubset(body); ok {
			doctype = "<!DOCTYPE probe [" + sub + "]>"
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<?xml version="1.0"?>`+doctype+
			"<formatted><data>"+innerData(body)+"</data></formatted>")
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "fp6", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, f := range res.Findings {
		t.Errorf("FALSE POSITIVE [%s] %s @ %s\nevidence: %s", f.Severity, f.Title, f.Target, f.Evidence)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("a formatter that copies the DOCTYPE back resolved nothing; got %d finding(s)",
			len(res.Findings))
	}
}

// The needle the fetch class decides on must not be site chrome. The benign
// probe already costs the run a request to a path that cannot exist; its
// response is the cheapest available sample of "what this app says when it is
// not answering a real request", and anything present in it proves nothing.
func TestFetchNeedleRejectsSiteChrome(t *testing.T) {
	index := "<html>\n" + layoutLine + "\n<p>Partner document exchange, batch EDI intake v3</p>\n</html>"
	errPage := layoutPage("<p>404</p>")

	chrome := layoutLine[:120] // distinctiveChunk caps a needle at 120 bytes
	if got := distinctiveChunk(index); got != chrome {
		t.Fatalf("precondition: the longest line of the index is the chrome, got %q", got)
	}
	got := distinctiveChunk(index, errPage)
	if got == chrome {
		t.Fatal("the needle is the site-wide layout line, which the error page also carries: " +
			"a fetch can never be proven with it")
	}
	if !strings.Contains(index, got) || len(got) < chunkMin {
		t.Fatalf("needle %q is not a usable line of the index", got)
	}
	if strings.Contains(errPage, got) {
		t.Fatalf("needle %q still appears in the error baseline", got)
	}
}

// A page whose every long line is chrome gives no usable needle at all, and the
// honest answer is to decline the class rather than to pick one anyway.
func TestFetchNeedleIsEmptyWhenEveryLongLineIsChrome(t *testing.T) {
	page := "<html>\n" + layoutLine + "\n<p>hi</p>\n</html>"
	if got := distinctiveChunk(page, layoutPage("<p>404</p>")); got != "" {
		t.Fatalf("chunk = %q; nothing on this page distinguishes a fetch from the error page", got)
	}
}

// An endpoint that answers every body with the same response is not a parser,
// and acceptsXML's malformed-document discriminator is the only thing that says
// so. Mutating that comparison away used to leave the entire suite green.
func TestEndpointIndifferentToWellFormednessIsNotAParser(t *testing.T) {
	const reply = `<?xml version="1.0"?><result><data>` + hollisPasswd + `</data>` +
		`<note>Hollis Freight partner document gateway, EDI intake v3</note></result>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				_, _ = io.WriteString(w, "<html>\n"+
					"<h1>Hollis Freight partner document gateway, EDI intake v3</h1>\n</html>")
				return
			}
			http.NotFound(w, r)
			return
		}
		// Only /parse answers at all, so the catch-all guard is satisfied and
		// the malformed-document control is the live discriminator.
		if r.URL.Path != "/parse" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{
		ID: "fp3", Target: srv.URL, Params: map[string]string{"mode": "read"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, f := range res.Findings {
		t.Errorf("FALSE POSITIVE [%s] %s @ %s", f.Severity, f.Title, f.Target)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("an endpoint indifferent to well-formedness is not an XML parser; got %d finding(s)",
			len(res.Findings))
	}
	if !strings.Contains(res.Output, "no endpoint accepted an XML document") {
		t.Errorf("the run should report no XML sink at all, got %q", res.Output)
	}
}
