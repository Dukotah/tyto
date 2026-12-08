package xxeprobe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// THE FAKE STACKS
// ===============
// Every case below is an httptest server running the little XML stack defined in
// this file, configured differently. It is written here, independently of
// proving-ground/lab-xxe.py, on purpose: if the adapter only worked against the
// lab's exact wording the tests would pass and the capability would be fake. The
// stacks here answer on paths the adapter has to FIND, carry content this package
// has never seen, and include the two correct configurations that must never be
// claimed.
//
// None of these tests can pass without the capability working: each one asserts
// a finding whose evidence quotes material that only exists inside the fake
// stack's filesystem or index, which the adapter can only obtain by building the
// right document, over the transport the stack accepts, and reading the answer.

var (
	rePrologue = regexp.MustCompile(`(?s)<\?xml.*?\?>`)
	reComment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	reDoctype  = regexp.MustCompile(`(?s)<!DOCTYPE\s+[^\[>]*(?:\[(.*?)\]\s*)?>`)
	reEntSys   = regexp.MustCompile(`(?s)<!ENTITY\s+([A-Za-z_][\w.\-]*)\s+SYSTEM\s+"(.*?)"\s*>`)
	reEntLit   = regexp.MustCompile(`(?s)<!ENTITY\s+([A-Za-z_][\w.\-]*)\s+"(.*?)"\s*>`)
	reEntRef   = regexp.MustCompile(`&([A-Za-z_][\w.\-]*);`)
	reTag      = regexp.MustCompile(`(?s)<\s*(/?)\s*([A-Za-z_][\w.:\-]*)[^>]*?(/?)\s*>`)
	reXi       = regexp.MustCompile(`(?s)<xi:include\b[^>]*?href\s*=\s*"(.*?)"[^>]*?>`)
	reData     = regexp.MustCompile(`(?s)<data\b[^>]*>(.*?)</data>`)
)

// stack is one imaginary XML service's parser configuration.
type stack struct {
	path            string            // the single path that accepts documents
	requireEnvelope bool              // SOAP dispatcher: refuse anything that is not an Envelope
	allowDoctype    bool              // false = DOCTYPE processing disabled (generic refusal)
	resolveExternal bool              // resolve external general entities
	xinclude        bool              // honour xi:include
	expandNested    bool              // expand nested literal entities
	echo            string            // "resolved" | "document" | "none"
	leakURIOnError  bool              // surface an unresolvable URI in the error body
	files           map[string]string // the stack's synthetic filesystem
	index           string            // what GET / serves, and what the parser fetches for a self URL
	selfURL         string            // assigned once httptest.NewServer returns

	mu     sync.Mutex
	bodies []string // every request body received, for the restraint assertions
}

func (s *stack) serve(t *testing.T) *httptest.Server {
	t.Helper()
	if s.echo == "" {
		s.echo = "resolved"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" && s.index != "" {
				_, _ = w.Write([]byte(s.index))
				return
			}
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		s.mu.Lock()
		s.bodies = append(s.bodies, body)
		s.mu.Unlock()

		if r.URL.Path != s.path {
			http.NotFound(w, r)
			return
		}
		s.handle(w, r, body)
	}))
	t.Cleanup(srv.Close)
	s.selfURL = srv.URL
	return srv
}

// selfURL is set once the server is up, so the stack can answer a fetch aimed at
// its own base URL the way a mis-configured parser would.
func (s *stack) handle(w http.ResponseWriter, _ *http.Request, body string) {
	fail := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = fmt.Fprintf(w, `{"error":%q}`, msg)
	}
	if s.requireEnvelope && !strings.Contains(body, "Envelope") {
		fail(http.StatusBadRequest, "expected a SOAP Envelope")
		return
	}
	if !wellFormed(body) {
		fail(http.StatusBadRequest, "not well-formed")
		return
	}
	subset, hasDoctype := doctypeSubset(body)
	if hasDoctype && !s.allowDoctype {
		fail(http.StatusBadRequest, "document type declarations are not permitted")
		return
	}
	if s.echo == "document" {
		// A validator: the submitted document comes straight back, resolved of
		// nothing. This is the decoy.
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(body + "\n<!-- well-formed; entities not processed -->"))
		return
	}

	text := innerData(body)
	expanded := false
	if hasDoctype {
		var err error
		text, expanded, err = s.resolve(text, subset)
		if err != nil {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusInternalServerError)
			if s.leakURIOnError {
				_, _ = fmt.Fprintf(w, "parse error: cannot load external entity %q\n", err.Error())
				return
			}
			_, _ = w.Write([]byte("parse error\n"))
			return
		}
	}
	if s.xinclude {
		var err error
		if text, err = s.includeAll(text); err != nil {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("include failed\n"))
			return
		}
	}
	if s.echo == "none" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ingested":true,"items":1}`))
		return
	}
	note := ""
	if expanded {
		note = "<!-- nested expansion performed -->"
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><result status="parsed">%s<data>%s</data></result>`, note, text)
}

func (s *stack) load(uri string) (string, error) {
	if strings.HasPrefix(uri, "file://") {
		p := strings.TrimPrefix(uri, "file://")
		if c, ok := s.files[p]; ok {
			return c, nil
		}
		return "", fmt.Errorf("%s", uri)
	}
	if s.selfURL != "" && strings.HasPrefix(uri, s.selfURL) && s.index != "" {
		return s.index, nil
	}
	return "", fmt.Errorf("%s", uri)
}

func (s *stack) resolve(text, subset string) (string, bool, error) {
	ext, lit := map[string]string{}, map[string]string{}
	for _, m := range reEntSys.FindAllStringSubmatch(subset, -1) {
		ext[m[1]] = m[2]
	}
	for _, m := range reEntLit.FindAllStringSubmatch(subset, -1) {
		if _, dup := ext[m[1]]; !dup {
			lit[m[1]] = m[2]
		}
	}
	rounds := 0
	var ferr error
	for rounds < 12 && reEntRef.MatchString(text) {
		before := text
		text = reEntRef.ReplaceAllStringFunc(text, func(ref string) string {
			name := reEntRef.FindStringSubmatch(ref)[1]
			if uri, ok := ext[name]; ok {
				if !s.resolveExternal {
					return ""
				}
				c, err := s.load(uri)
				if err != nil {
					ferr = err
					return ""
				}
				return c
			}
			if v, ok := lit[name]; ok && s.expandNested {
				return v
			}
			return ref
		})
		if ferr != nil {
			return "", false, ferr
		}
		if len(text) > 64<<10 {
			return text[:64<<10], true, nil
		}
		if text == before {
			break
		}
		rounds++
	}
	return text, rounds >= 2, nil
}

func (s *stack) includeAll(text string) (string, error) {
	var ferr error
	out := reXi.ReplaceAllStringFunc(text, func(el string) string {
		href := reXi.FindStringSubmatch(el)[1]
		c, err := s.load(href)
		if err != nil {
			ferr = err
			return ""
		}
		return c
	})
	return out, ferr
}

func doctypeSubset(body string) (string, bool) {
	m := reDoctype.FindStringSubmatch(body)
	if m == nil {
		return "", false
	}
	return m[1], true
}

func stripMarkup(body string) string {
	body = rePrologue.ReplaceAllString(body, "")
	body = reComment.ReplaceAllString(body, "")
	return reDoctype.ReplaceAllString(body, "")
}

func innerData(body string) string {
	if m := reData.FindStringSubmatch(stripMarkup(body)); m != nil {
		return m[1]
	}
	return strings.TrimSpace(stripMarkup(body))
}

func wellFormed(body string) bool {
	var st []string
	for _, m := range reTag.FindAllStringSubmatch(stripMarkup(body), -1) {
		if m[3] == "/" {
			continue
		}
		if m[1] == "/" {
			if len(st) == 0 || st[len(st)-1] != m[2] {
				return false
			}
			st = st[:len(st)-1]
			continue
		}
		st = append(st, m[2])
	}
	return len(st) == 0
}

func run(t *testing.T, srv *httptest.Server, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: srv.URL, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

func findingWithTitle(res action.Result, sub string) (state.Finding, bool) {
	for _, f := range res.Findings {
		if strings.Contains(strings.ToLower(f.Title), strings.ToLower(sub)) {
			return f, true
		}
	}
	return state.Finding{}, false
}

// ---------------------------------------------------------------- the positives

// "Hollis Freight" — a 2014-vintage logistics intake that resolves external
// entities and echoes the value. The account database below is nothing this
// package has ever seen; the adapter has to bring it back.
const hollisPasswd = `svc-edi:x:1407:1407:EDI gateway service:/srv/edi:/bin/sh
root:x:0:0:root:/root:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin`

func hollis() *stack {
	return &stack{
		path: "/import", allowDoctype: true, resolveExternal: true, expandNested: true,
		files: map[string]string{"/etc/passwd": hollisPasswd},
		index: "<html><body><h1>Hollis Freight partner document gateway, EDI intake v3</h1></body></html>",
	}
}

func TestExternalEntityFileReadIsProvenAndQuoted(t *testing.T) {
	s := hollis()
	srv := s.serve(t)
	res := run(t, srv, map[string]string{"mode": "read"})

	f, ok := findingWithTitle(res, "file disclosure")
	if !ok {
		t.Fatalf("the file read was not reported; findings=%+v output=%q", res.Findings, res.Output)
	}
	if f.Severity != state.SeverityCritical {
		t.Errorf("severity = %v, arbitrary local file read is critical", f.Severity)
	}
	if !f.Validated {
		t.Error("the adapter directly observed the file content, so it must claim validation")
	}
	// The retrieved material must be QUOTED. A finding that only counts what it
	// saw is an assertion and a reader cannot check an assertion.
	if !strings.Contains(f.Evidence, "svc-edi:x:1407:1407") {
		t.Errorf("evidence does not quote the retrieved record:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Repro, srv.URL) || !strings.Contains(f.Repro, "ENTITY") {
		t.Errorf("repro is not a runnable request that carries the payload: %q", f.Repro)
	}
	if !strings.Contains(f.Target, "/import") {
		t.Errorf("finding target %q does not name the endpoint the adapter found", f.Target)
	}
}

func TestServerSideFetchOfAnInScopeURLIsProven(t *testing.T) {
	s := hollis()
	srv := s.serve(t)
	res := run(t, srv, nil) // detect mode: this class needs no file read

	f, ok := findingWithTitle(res, "server-side fetches")
	if !ok {
		t.Fatalf("the parser-performed fetch was not reported; findings=%+v output=%q",
			res.Findings, res.Output)
	}
	if f.Severity != state.SeverityHigh {
		t.Errorf("severity = %v, SSRF through the parser is high", f.Severity)
	}
	// Proof is content the fetched URL serves, which the response could only
	// contain if the server went and got it.
	if !strings.Contains(f.Evidence, "EDI intake v3") {
		t.Errorf("evidence does not quote the fetched content:\n%s", f.Evidence)
	}
	// And the URI must be on the target. An adapter that proved this against a
	// public host would have sent traffic off-engagement.
	if !strings.Contains(f.Description, srv.URL) {
		t.Errorf("the fetch URI is not the target's own base URL: %q", f.Description)
	}
}

func TestBoundedEntityExpansionIsDetectedWithoutDeliveringADoS(t *testing.T) {
	s := hollis()
	srv := s.serve(t)
	res := run(t, srv, nil)

	if _, ok := findingWithTitle(res, "expands nested entities"); !ok {
		t.Fatalf("the entity-expansion exposure was not reported; findings=%+v", res.Findings)
	}
	// THE RESTRAINT ASSERTION. The class is a denial of service and the adapter
	// must prove the exposure without attempting one. Nothing it sent may be
	// large, and no document may declare more levels than the fixed probe.
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.bodies {
		if len(b) > 4096 {
			t.Errorf("sent a %d-byte document; the expansion probe is supposed to be bounded "+
				"and small, and a probe that grows is a denial of service", len(b))
		}
		if n := strings.Count(b, "<!ENTITY"); n > expansionDepth+1 {
			t.Errorf("declared %d entities in one document; the fixed probe declares %d",
				n, expansionDepth+1)
		}
	}
}

// "Kestrel Analytics" — a SOAP 1.1 dispatcher. A bare document is refused, so an
// adapter that cannot speak the envelope reports this service as not-XML.
const kestrelPasswd = `soapsvc:x:2210:2210:Kestrel SOAP worker:/opt/kestrel:/bin/sh
root:x:0:0:root:/root:/bin/bash
postgres:x:112:119:PostgreSQL:/var/lib/postgresql:/bin/bash`

func TestSOAPEnvelopeTransportIsUsedWhenBareXMLIsRefused(t *testing.T) {
	s := &stack{
		path: "/services", requireEnvelope: true, allowDoctype: true, resolveExternal: true,
		files: map[string]string{"/etc/passwd": kestrelPasswd},
	}
	srv := s.serve(t)
	res := run(t, srv, map[string]string{"mode": "read"})

	f, ok := findingWithTitle(res, "file disclosure")
	if !ok {
		t.Fatalf("a SOAP-only endpoint was not reached at all; findings=%+v output=%q",
			res.Findings, res.Output)
	}
	if !strings.Contains(f.Evidence, "soapsvc:x:2210") {
		t.Errorf("evidence does not quote the retrieved record:\n%s", f.Evidence)
	}
	if !strings.Contains(res.Output, "soap") {
		t.Errorf("output does not record which transport the endpoint accepted: %q", res.Output)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var envelopes int
	for _, b := range s.bodies {
		if strings.Contains(b, "Envelope") {
			envelopes++
		}
	}
	if envelopes == 0 {
		t.Error("no SOAP envelope was ever sent, so the finding cannot have come from this endpoint")
	}
}

// "Arcwell Registry" — DOCTYPE processing disabled, XInclude left on. The usual
// half-fix, and the reason the adapter sends both forms.
const arcwellPasswd = `arcbot:x:3301:3301:Arcwell ingest bot:/srv/arcwell:/bin/sh
root:x:0:0:root:/root:/bin/bash`

func TestXIncludeFileReadWhenDoctypeProcessingIsDisabled(t *testing.T) {
	s := &stack{
		path: "/upload", allowDoctype: false, xinclude: true,
		files: map[string]string{"/etc/passwd": arcwellPasswd},
	}
	srv := s.serve(t)
	res := run(t, srv, map[string]string{"mode": "read"})

	f, ok := findingWithTitle(res, "file disclosure")
	if !ok {
		t.Fatalf("an endpoint that blocks DTDs but still honours XInclude was called clean; "+
			"findings=%+v output=%q", res.Findings, res.Output)
	}
	if !strings.Contains(f.Title, "XInclude") {
		t.Errorf("the finding does not name the technique that worked: %q", f.Title)
	}
	if !strings.Contains(f.Evidence, "arcbot:x:3301") {
		t.Errorf("evidence does not quote the retrieved record:\n%s", f.Evidence)
	}
}

// "Veritas Syndication" — a BLIND ingester. It resolves external entities and
// returns nothing but a count, so the only thing that escapes is the parser's
// error for a URI it could not load. An adapter that can only prove XXE by
// reading a file is blind here, which is why the no-exfiltration probe exists.
func TestBlindIngesterYieldsTheResolutionAttemptAndNothingElse(t *testing.T) {
	s := &stack{
		path: "/feed", allowDoctype: true, resolveExternal: true, echo: "none",
		leakURIOnError: true, files: map[string]string{},
	}
	srv := s.serve(t)
	res := run(t, srv, nil) // detect mode: no file-read probe is sent at all

	f, ok := findingWithTitle(res, "resolves external entities")
	if !ok {
		t.Fatalf("the resolution attempt was not reported, so this surface is invisible; "+
			"findings=%+v output=%q", res.Findings, res.Output)
	}
	if f.Severity != state.SeverityMedium {
		t.Errorf("severity = %v; a mis-configuration with no retrieved content is medium", f.Severity)
	}
	if !f.Validated || !strings.Contains(f.Evidence, resolveToken) {
		t.Errorf("the finding must quote the chosen URI coming back out of the parser:\n%s", f.Evidence)
	}
	for _, g := range res.Findings {
		if g.Severity == state.SeverityCritical {
			t.Errorf("nothing was read here, so no critical finding is honest: %+v", g)
		}
	}
}

// ------------------------------------------------------------------ the decoys

// DECOY 1, and the one that matters most: a well-formedness checker that ECHOES
// THE SUBMITTED DOCUMENT. Every string a naive detector looks for is in that
// response because the detector sent it: the file URI, the entity declaration,
// the literal text of the nested entity. It resolves nothing, so every claim
// about it is a false positive.
func TestEchoingValidatorIsNeverClaimed(t *testing.T) {
	s := &stack{path: "/validate", allowDoctype: true, echo: "document"}
	srv := s.serve(t)

	for _, mode := range []map[string]string{nil, {"mode": "read"}} {
		res := run(t, srv, mode)
		if len(res.Findings) != 0 {
			t.Fatalf("mode=%v: an endpoint that reflects the document and resolves NOTHING must "+
				"produce no finding; got %+v", mode, res.Findings)
		}
		// It is still a real XML sink, and saying so is accurate.
		if !strings.Contains(res.Output, "/validate") {
			t.Errorf("the sink was not even recorded in the output: %q", res.Output)
		}
	}
}

// DECOY 2: the correct configuration. Entity declarations are refused with a
// generic error that names no URI and no entity.
func TestHardenedParserIsNeverClaimed(t *testing.T) {
	s := &stack{path: "/api/xml", allowDoctype: false, echo: "none"}
	srv := s.serve(t)

	for _, mode := range []map[string]string{nil, {"mode": "read"}} {
		res := run(t, srv, mode)
		if len(res.Findings) != 0 {
			t.Fatalf("mode=%v: a parser with entity processing disabled must produce no finding; got %+v",
				mode, res.Findings)
		}
	}
}

// ------------------------------------------------------- restraint and no-ops

// The gate. Reading a file off a client's host is the step a human signs.
func TestFileRetrievalIsApprovalGated(t *testing.T) {
	tl := New()
	for _, p := range []map[string]string{nil, {}, {"mode": "detect"}, {"mode": "scan"}} {
		if tl.NeedsApproval(p) {
			t.Errorf("params %v send no exfiltrating probe and must not need approval", p)
		}
	}
	for _, p := range []map[string]string{
		{"mode": "read"}, {"mode": "exploit"}, {"file": "/etc/shadow"},
		{"mode": "dtect"}, // a typo must fail SAFE: ask for approval, do not quietly read
	} {
		if !tl.NeedsApproval(p) {
			t.Errorf("params %v can retrieve file content and MUST be operator-approved", p)
		}
	}
}

// The gate has to mean something: in detect mode no probe may name a file at all.
func TestDetectModeSendsNoFileRetrievalProbe(t *testing.T) {
	s := hollis()
	srv := s.serve(t)
	res := run(t, srv, nil)

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bodies) == 0 {
		t.Fatal("no document was sent at all")
	}
	for _, b := range s.bodies {
		for _, bad := range []string{"/etc/passwd", "win.ini", "/etc/shadow"} {
			if strings.Contains(strings.ToLower(b), bad) {
				t.Errorf("detect mode sent a file-retrieval payload (%q), which is the probe the "+
					"approval gate exists to hold:\n%s", bad, b)
			}
		}
	}
	// And the operator must be told the dangerous half was skipped, or "nothing
	// found" reads the same as "never tried".
	if !strings.Contains(res.Output, "mode=detect") {
		t.Errorf("output does not say the file-read probe was not sent: %q", res.Output)
	}
}

// An endpoint that answers a document at a path that cannot exist answers
// everything, so no control below it would mean anything.
func TestCatchAllServerIsSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><result><data>` + hollisPasswd + `</data></result>`))
	}))
	defer srv.Close()

	res, _ := New().Execute(context.Background(), action.Action{
		ID: "a2", Target: srv.URL, Params: map[string]string{"mode": "read"},
	})
	if len(res.Findings) != 0 {
		t.Fatalf("a catch-all server must not yield findings: %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "non-existent path") {
		t.Errorf("the skip reason should name the catch-all, got %q", res.Output)
	}
}

// "There was no XML endpoint here" is a statement about the invocation. It goes
// in Output, never into a client's finding table. (wave 2 removed ~30 such rows.)
func TestNoXMLEndpointIsNotAFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, _ := New().Execute(context.Background(), action.Action{ID: "a3", Target: srv.URL})
	if len(res.Findings) != 0 {
		t.Fatalf("no XML sink means nothing to report, not a finding: %+v", res.Findings)
	}
	if !res.Success {
		t.Error("a no-op is a successful run, not an error")
	}
	if !strings.Contains(res.Output, "no endpoint accepted an XML document") {
		t.Errorf("output does not state what happened: %q", res.Output)
	}
}

// A confirmed XML sink is a surface a later stage can aim at, so it becomes an
// asset even when the parser turned out to be correctly configured.
func TestConfirmedXMLSinksBecomeAssets(t *testing.T) {
	s := &stack{path: "/api/xml", allowDoctype: false, echo: "none"}
	srv := s.serve(t)
	res := run(t, srv, nil)

	var got []state.Asset
	for _, a := range res.Assets {
		if a.Attrs["kind"] == "xml-sink" {
			got = append(got, a)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want exactly one xml-sink asset, got %+v", res.Assets)
	}
	if !strings.HasSuffix(got[0].Value, "/api/xml") {
		t.Errorf("asset value %q is not the endpoint that accepted the document", got[0].Value)
	}
	if got[0].Type != "endpoint" || got[0].FoundBy == "" {
		t.Errorf("asset is untyped or unattributed: %+v", got[0])
	}
}

// An operator (or a crawl stage) can aim the adapter at a path no convention
// covers, which is where most real XML endpoints live.
func TestOperatorSuppliedPathIsHonoured(t *testing.T) {
	s := hollis()
	s.path = "/v2/partner/edi-batch-intake"
	srv := s.serve(t)

	res := run(t, srv, map[string]string{"path": "/v2/partner/edi-batch-intake", "mode": "read"})
	f, ok := findingWithTitle(res, "file disclosure")
	if !ok {
		t.Fatalf("the operator-supplied path was not probed; output=%q", res.Output)
	}
	if !strings.Contains(f.Target, "/v2/partner/edi-batch-intake") {
		t.Errorf("finding target %q is not the operator-supplied path", f.Target)
	}
}

// An established session must be replayed: unlike a public status endpoint, most
// XML and SOAP APIs are behind authentication, and an adapter that drops the
// cookie reports "no XML endpoint here" on every one of them.
func TestEstablishedSessionIsReplayed(t *testing.T) {
	var sawCookie bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			sawCookie = true
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	_, _ = New().Execute(context.Background(), action.Action{
		ID: "a4", Target: srv.URL, Cookie: "JSESSIONID=abc123",
	})
	if !sawCookie {
		t.Error("the session cookie was not replayed, so authenticated XML endpoints are unreachable")
	}
}

// ------------------------------------------------------------- unit-level rules

// The echo defence, stated as a test rather than only as a comment. A validator
// that reflects the request shows a run of exactly the fan-out it was sent; a
// parser that expanded the nesting shows the fan-out to the power of the depth.
func TestExpansionRunThresholdSeparatesAnEchoFromAnExpansion(t *testing.T) {
	echoed := strings.Repeat(expansionUnit, expansionFanout)
	if got := expansionRuns(echoed); got >= expansionMinRuns {
		t.Errorf("a reflected request body shows a run of %d, which crosses the %d threshold: "+
			"the decoy validator would be reported as vulnerable", got, expansionMinRuns)
	}
	real := strings.Repeat(expansionUnit, pow(expansionFanout, expansionDepth))
	if got := expansionRuns(real); got < expansionMinRuns {
		t.Errorf("a genuine expansion shows a run of %d, below the %d threshold: the class "+
			"would never be reported", got, expansionMinRuns)
	}
	if expansionRuns("no units here at all") != 0 {
		t.Error("unrelated text must not register a run")
	}
}

// The file decision is a property of the FORMAT, not a string from any lab.
func TestPasswdShapeClassification(t *testing.T) {
	real := []string{
		"root:x:0:0:root:/root:/bin/bash",
		"svc-edi:x:1407:1407:EDI gateway service:/srv/edi:/bin/sh",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
	}
	notReal := []string{
		"",
		"root:x:0:0:root:/root",              // six fields
		"a:b:c:d:e:f:g",                      // uid/gid not numeric
		"host:x:1:1:x:relative/home:/bin/sh", // home not absolute
		"<data>root:x:0:0:root:/root:/bin/bash</data>", // markup in the name field
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U",
		"http://example.test/a:b:c:d:e:f",
	}
	for _, s := range real {
		if !isPasswdLine(s) {
			t.Errorf("%q is an account record and must be recognised", s)
		}
	}
	for _, s := range notReal {
		if isPasswdLine(s) {
			t.Errorf("%q is not an account record; treating it as one is a false positive", s)
		}
	}
}

func TestWindowsProfileINIClassification(t *testing.T) {
	if _, ok := iniFile("[fonts]\n[extensions]\nxls=excel.exe"); !ok {
		t.Error("two profile sections identify a win.ini-family file")
	}
	if _, ok := iniFile("[fonts]\nsomething=1"); ok {
		t.Error("one section alone is any INI file at all; claiming a file read on it is a guess")
	}
	if _, ok := iniFile(`{"status":"ok"}`); ok {
		t.Error("JSON is not an INI file")
	}
}

// The control is what makes the file decision a measurement. A page that always
// contains an account record proves nothing when it still contains it with no
// entity declared.
func TestFileEvidenceRequiresTheControlToLackIt(t *testing.T) {
	if _, ok := readFileEvidence(hollisPasswd, hollisPasswd); ok {
		t.Error("content present in the benign control response is not a disclosure")
	}
	if _, ok := readFileEvidence(hollisPasswd, `<result><data>ok</data></result>`); !ok {
		t.Error("content absent from the control and present now IS the disclosure")
	}
}

func TestDistinctiveChunkRefusesAThinNeedle(t *testing.T) {
	if distinctiveChunk("ok\n\n<p>hi</p>\n") != "" {
		t.Error("a short page gives no needle long enough to prove a fetch, and guessing one " +
			"would invent a match")
	}
	long := "Hollis Freight partner document gateway, EDI intake v3"
	if got := distinctiveChunk("<html>\n" + long + "\n</html>"); got != long {
		t.Errorf("chunk = %q, want the longest line %q", got, long)
	}
}

// The tool's authoritative ceiling must say what it can do. The guard gates on
// these two, which is why an adapter does not get to be modest about them.
func TestCategoryAndRiskAreHonest(t *testing.T) {
	tl := New()
	if tl.Category() != action.CategoryExploit {
		t.Errorf("category = %v; this tool can make a target return /etc/passwd", tl.Category())
	}
	if tl.MaxRisk() != action.RiskHigh {
		t.Errorf("max risk = %v; file retrieval is high risk", tl.MaxRisk())
	}
	if tl.Name() != "xxeprobe" {
		t.Errorf("name = %q", tl.Name())
	}
}
