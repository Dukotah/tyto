package cachepoison

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// These tests stand up a REAL caching front end in front of a REAL application
// and make the adapter work out, from the responses alone, which of them has a
// defect. The front end below is the thing under test as much as the adapter is:
// it decides what to store, what to key on, and what to replay, and the adapter
// is given no hint about any of it.
//
// Nothing the adapter needs is in the adapter. The application's paths, its
// session cookie name, and the private tokens in its authenticated page are
// invented here, and TestAdapterCarriesNoLabStrings asserts that none of them
// appears in the adapter's source — so a test cannot pass by the adapter
// recognising this file's fixtures.

// ------------------------------------------------------------------ the cache

type entry struct {
	code int
	hdr  http.Header
	body []byte
}

// front is a small caching reverse proxy. Its three knobs are the three things
// real edges get wrong, and each test turns exactly one of them.
type front struct {
	app http.HandlerFunc
	// keyQuery false reproduces the "assets have no query string" rule: the
	// cache key drops the query, so two different urls share one entry.
	keyQuery bool
	// keyHeader, when set, is included in the key — a CORRECTLY keyed cache.
	keyHeader string
	// silent suppresses the X-Cache header, i.e. a cache that does not say
	// whether it answered from its store. The read-only key pre-flight cannot
	// tell anything from such a cache, which is why the post-hoc content check
	// still exists behind it.
	silent bool
	// storeByPath overrides the origin's own Cache-Control, which is the
	// misconfiguration behind web cache deception: "it ends in .css, cache it".
	storeByPath func(path string) bool

	mu    sync.Mutex
	store map[string]entry
}

func (f *front) key(r *http.Request) string {
	k := r.Method + " " + r.URL.Path
	if f.keyQuery {
		k += "?" + r.URL.RawQuery
	}
	if f.keyHeader != "" {
		k += "|" + f.keyHeader + "=" + r.Header.Get(f.keyHeader)
	}
	return k
}

func (f *front) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k := f.key(r)
	f.mu.Lock()
	hit, ok := f.store[k]
	f.mu.Unlock()
	if ok {
		for name, vs := range hit.hdr {
			for _, v := range vs {
				w.Header().Add(name, v)
			}
		}
		if !f.silent {
			w.Header().Set("X-Cache", "HIT")
		}
		w.WriteHeader(hit.code)
		_, _ = w.Write(hit.body)
		return
	}

	rec := httptest.NewRecorder()
	f.app(rec, r)
	res := rec.Result()
	body := rec.Body.Bytes()

	cc := strings.ToLower(res.Header.Get("Cache-Control"))
	storable := strings.Contains(cc, "public") || strings.Contains(cc, "max-age")
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "private") {
		storable = false
	}
	if f.storeByPath != nil && f.storeByPath(r.URL.Path) {
		storable = true // the extension rule wins over the origin's wishes
	}

	hdr := res.Header.Clone()
	hdr.Del("Cache-Control")
	if storable {
		hdr.Set("Cache-Control", "public, max-age=60")
		f.mu.Lock()
		if f.store == nil {
			f.store = map[string]entry{}
		}
		f.store[k] = entry{code: res.StatusCode, hdr: hdr.Clone(), body: body}
		f.mu.Unlock()
	} else {
		hdr.Set("Cache-Control", res.Header.Get("Cache-Control"))
	}
	for name, vs := range hdr {
		for _, v := range vs {
			w.Header().Add(name, v)
		}
	}
	if !f.silent {
		w.Header().Set("X-Cache", "MISS")
	}
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(body)
}

func extRule(path string) bool { return hasStaticSuffix(path) }

// ------------------------------------------------------------ the application

// The private page's content. Invented here, nowhere in the adapter.
const (
	sessionName  = "ssid"
	sessionValue = "Z6tq-41bf-okonkwo"
	acctCanary   = "acct-77301-amelia"
	mailCanary   = "amelia.okonkwo@example.test"
	csrfCanary   = "csrf_7f31ab9e4d02"
)

const portalIndex = `<!doctype html><html><head>
<link rel="stylesheet" href="/static/app.css">
</head><body><h1>Portal</h1>
<ul><li><a href="/account/profile">Your profile</a></li>
<li><a href="/api/config">config</a></li></ul>
</body></html>`

const genuineCSS = "body{font-family:system-ui;margin:0}\n/* real static asset, correctly cached */\n"

// portal is an application with a greedy prefix route for its profile page —
// the ordinary framework behaviour that makes /account/profile<anything> reach
// the profile handler. It hands out a session on first contact, which is also
// ordinary, and is what gives the adapter a credential to work with.
func portal(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/":
		http.SetCookie(w, &http.Cookie{Name: sessionName, Value: sessionValue, Path: "/"})
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(portalIndex))
	case r.URL.Path == "/static/app.css":
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=31536000")
		_, _ = w.Write([]byte(genuineCSS))
	case strings.HasPrefix(r.URL.Path, "/account/profile"):
		c, err := r.Cookie(sessionName)
		if err != nil || c.Value != sessionValue {
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Location", "/signin")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = w.Write([]byte("<h1>Profile</h1><p>account " + acctCanary + "</p><p>" + mailCanary +
			"</p><input name=\"_t\" value=\"" + csrfCanary + "\">"))
	default:
		http.NotFound(w, r)
	}
}

// reflector serves a config document whose asset host comes from a forwarded
// header. hdr names the header it trusts; cc is the Cache-Control it sets.
func reflector(hdr, cc string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="/api/config">config</a>`))
		case "/api/config":
			host := r.Header.Get(hdr)
			if host == "" {
				host = "assets.example.test"
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", cc)
			_, _ = w.Write([]byte(`{"asset_base":"https://` + host + `/v3/","build":"9201"}`))
		default:
			http.NotFound(w, r)
		}
	}
}

// -------------------------------------------------------------------- harness

func run(t *testing.T, f *front, params map[string]string) action.Result {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: srv.URL, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("result not successful: %+v", res)
	}
	return res
}

func titles(res action.Result) string {
	var b strings.Builder
	for _, f := range res.Findings {
		b.WriteString("\n  - " + f.Title)
	}
	if b.Len() == 0 {
		return "\n  (none)"
	}
	return b.String()
}

func only(t *testing.T, res action.Result, substr string) state.Finding {
	t.Helper()
	var hits []state.Finding
	for _, f := range res.Findings {
		if strings.Contains(f.Title, substr) {
			hits = append(hits, f)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("want exactly 1 finding whose title contains %q, got %d. Findings:%s",
			substr, len(hits), titles(res))
	}
	return hits[0]
}

func none(t *testing.T, res action.Result, substr string) {
	t.Helper()
	for _, f := range res.Findings {
		if strings.Contains(f.Title+f.Description+f.Evidence, substr) {
			t.Fatalf("no finding may mention %q, but one does: %s\n%s", substr, f.Title, f.Evidence)
		}
	}
}

// ------------------------------------------------------------------ deception

// operatorSession is a credential the OPERATOR supplies, which is what entitles
// a finding to the word "authenticated": this session belongs to an account,
// and the page behind it is a document an anonymous caller cannot otherwise
// have. Without it the adapter can only reuse a cookie the target handed out on
// first contact, and the claim it is allowed to make is narrower — see
// TestSelfIssuedSessionIsNotCalledAuthenticated and falsepositive_test.go.
func operatorSession() map[string]string {
	return map[string]string{"cookie": sessionName + "=" + sessionValue}
}

// The class: the edge caches by extension, the origin routes by prefix, so a
// credentialled request to /account/profile.css is stored publicly and the next
// anonymous caller is handed it.
func TestCacheDeceptionProvedByAnonymousReplay(t *testing.T) {
	res := run(t, &front{app: portal, keyQuery: true, storeByPath: extRule}, operatorSession())

	f := only(t, res, "Web cache deception")
	if f.Severity != state.SeverityHigh {
		t.Errorf("severity = %v, an anonymous client receiving another user's authenticated page is high", f.Severity)
	}
	if !f.Validated {
		t.Error("the adapter observed the anonymous replay directly, so it must claim validation")
	}
	// The proof has to be quoted, and it has to be the AUTHENTICATED content: a
	// finding that only counts what it saw cannot be checked by a reader.
	if !strings.Contains(f.Evidence, mailCanary) && !strings.Contains(f.Evidence, acctCanary) &&
		!strings.Contains(f.Evidence, csrfCanary) {
		t.Errorf("evidence quotes none of the private tokens that were replayed:\n%s", f.Evidence)
	}
	// Both halves of the proof must be in the evidence: the credentialled
	// request and the one that carried nothing.
	if !strings.Contains(f.Evidence, "NO Cookie") {
		t.Errorf("evidence does not record that the second request carried no credential:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "X-Cache") {
		t.Errorf("evidence should quote the cache's own headers:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Repro, "curl") || !strings.Contains(f.Repro, busterParam) {
		t.Errorf("repro should be a runnable pair of requests at the cache-busted url, got %q", f.Repro)
	}
	if f.Impact == "" || f.CVSS == "" {
		t.Error("a submittable finding carries an impact and a vector")
	}

	// The genuinely static asset is linked from the index and correctly cached
	// in public. Claiming it would be the obvious false positive for this class.
	none(t, res, "/static/app.css")

	// Blast radius must be reported whether or not anything was found.
	if !strings.Contains(res.Output, busterParam) {
		t.Errorf("the output must tell the operator which entries this run created:\n%s", res.Output)
	}
	// A reader cannot judge any of these findings without knowing where the
	// credential came from, so the finding has to say.
	if !strings.Contains(f.Evidence, "credential used:") {
		t.Errorf("the evidence must record the credential's provenance:\n%s", f.Evidence)
	}
}

// THE SAME TARGET, THE SAME DEFECT, NO OPERATOR CREDENTIAL. The adapter falls
// back to reusing the cookie the target issued it on first contact. The cache
// defect is identical and is still reported — but nobody is logged in, so the
// finding may not call the response authenticated, and it may not be a high.
// This is the severity half of the audit's false positive; falsepositive_test.go
// is the wording half, on a target where nothing can log in at all.
func TestSelfIssuedSessionIsNotCalledAuthenticated(t *testing.T) {
	res := run(t, &front{app: portal, keyQuery: true, storeByPath: extRule}, nil)

	none(t, res, "Web cache deception")
	f := only(t, res, "Per-session response stored in a shared cache")
	if f.Severity != state.SeverityHigh && f.Severity != state.SeverityMedium {
		t.Errorf("unexpected severity %v", f.Severity)
	}
	if f.Severity == state.SeverityHigh {
		t.Errorf("a credential the adapter asked the target for cannot support a high: %q", f.Title)
	}
	if !strings.Contains(strings.ToLower(f.Description), "no logged-in session") {
		t.Errorf("the description must say the run had no logged-in session:\n%s", f.Description)
	}
	// The mechanism is still proven and still quoted: this must not be a fix by
	// deletion.
	if !f.Validated || !strings.Contains(f.Evidence, "NO Cookie") {
		t.Errorf("the replay was still observed directly and must still be evidenced:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Evidence, csrfCanary) && !strings.Contains(f.Evidence, acctCanary) &&
		!strings.Contains(f.Evidence, mailCanary) {
		t.Errorf("evidence quotes none of the tokens that were replayed:\n%s", f.Evidence)
	}
}

// The path confusion is present but nothing cached it. That is the precondition,
// not the disclosure, and the adapter must say so without claiming the class.
func TestPathConfusionWithoutCachingIsNotClaimedAsDeception(t *testing.T) {
	res := run(t, &front{app: portal, keyQuery: true}, nil) // no extension rule: nothing public is stored

	none(t, res, "Web cache deception")
	f := only(t, res, "Path confusion")
	if f.Severity != state.SeverityMedium {
		t.Errorf("severity = %v; an unproven precondition is not a high", f.Severity)
	}
	if !strings.Contains(f.Evidence, "cache storage unproven") {
		t.Errorf("the evidence must state that storage was not proven:\n%s", f.Evidence)
	}
	if strings.Contains(strings.ToLower(f.Description), "proves") {
		t.Errorf("an unconfirmed finding must not claim proof:\n%s", f.Description)
	}
}

// A cache that drops the query from its key defeats the cache-buster, which
// means the probe reached the url real users request. The adapter has to notice
// that about itself and hand the operator the eviction target.
func TestQueryStrippingKeyIsReportedWithEvictionTarget(t *testing.T) {
	res := run(t, &front{app: portal, keyQuery: false, storeByPath: extRule}, nil)

	f := only(t, res, "Cache key ignores the query string")
	if !strings.Contains(f.Evidence, "EVICT:") {
		t.Errorf("the finding must name what to evict:\n%s", f.Evidence)
	}
	if !strings.Contains(res.Output, "EVICT NOW") {
		t.Errorf("a run that contaminated a canonical entry must say so in its output:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "/account/profile") {
		t.Errorf("the output must name the contaminated path:\n%s", res.Output)
	}
}

// ------------------------------------------------------------------- poisoning

func TestUnkeyedHeaderPoisoningProvedByReplayWithoutTheHeader(t *testing.T) {
	res := run(t, &front{app: reflector("X-Forwarded-Host", "public, max-age=60"), keyQuery: true},
		map[string]string{"mode": "poison"})

	f := only(t, res, "Web cache poisoning")
	if !strings.Contains(f.Title, "X-Forwarded-Host") {
		t.Errorf("the finding must name the unkeyed header, got %q", f.Title)
	}
	if f.Param != "X-Forwarded-Host" {
		t.Errorf("Param should be the header the finding is about, got %q", f.Param)
	}
	if f.Severity != state.SeverityHigh || !f.Validated {
		t.Errorf("severity=%v validated=%v; a confirmed shared-cache poisoning is a validated high",
			f.Severity, f.Validated)
	}
	// The injected value must be tyto's own harmless marker, never a payload.
	if !strings.Contains(f.Evidence, "tyto-cache-probe-") || !strings.Contains(f.Evidence, ".invalid") {
		t.Errorf("the injected value must be an unresolvable tyto marker:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "no "+"X-Forwarded-Host"+" header at all") {
		t.Errorf("the evidence must record the confirming request that sent no header:\n%s", f.Evidence)
	}
	// A tool that leaves a poisoned entry behind and does not say so is a
	// liability: the finding has to carry the eviction.
	if !strings.Contains(f.Evidence, "EVICT:") {
		t.Errorf("a poisoning finding must tell the operator what to evict:\n%s", f.Evidence)
	}
}

// DECOY 1. The application reflects the header, and the cache keys on it. Two
// different header values are two entries, so nothing is poisoned. A probe that
// stopped at "it reflected" would call this a vulnerability.
func TestCorrectlyKeyedReflectionIsNotPoisoning(t *testing.T) {
	res := run(t, &front{app: reflector("X-Forwarded-Host", "public, max-age=60"),
		keyQuery: true, keyHeader: "X-Forwarded-Host"}, map[string]string{"mode": "poison"})

	if len(res.Findings) != 0 {
		t.Fatalf("a correctly keyed cache must produce no finding, got:%s", titles(res))
	}
	if !strings.Contains(res.Output, "not replayed from cache") {
		t.Errorf("the output should explain the negative, not just be empty:\n%s", res.Output)
	}
}

// DECOY 2. The application reflects the header but forbids storage. A naive
// probe reports poisoning that cannot persist; the confirming request is what
// tells them apart.
func TestNoStoreReflectionIsNotPoisoning(t *testing.T) {
	res := run(t, &front{app: reflector("X-Forwarded-Host", "no-store"), keyQuery: true},
		map[string]string{"mode": "poison"})

	if len(res.Findings) != 0 {
		t.Fatalf("a no-store response cannot be poisoned persistently; got:%s", titles(res))
	}
	if !strings.Contains(res.Output, "not replayed from cache") {
		t.Errorf("the output should explain the negative:\n%s", res.Output)
	}
}

// A target with no reflection and no personalisation is not a finding of any
// kind — it is a statement about the invocation, which belongs in the output.
func TestNothingToTestIsNotAFinding(t *testing.T) {
	plain := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<h1>Brochure</h1><a href="/about">about</a>`))
	}
	res := run(t, &front{app: plain, keyQuery: true}, map[string]string{"mode": "both"})

	if len(res.Findings) != 0 {
		t.Fatalf("no defect is present, so no finding may be emitted:%s", titles(res))
	}
	if res.Output == "" {
		t.Error("the fact that the adapter ran and found nothing must survive in the output")
	}
}

// ------------------------------------------------------------------- the gate

// Poisoning a shared cache affects every other user of the target, so every
// mode that writes a poisoning probe is forced through operator approval,
// whatever the run's global setting. Reading what the cache hands an anonymous
// client is not, and that is the default.
func TestOnlyPoisoningModesRequireApproval(t *testing.T) {
	tool := New()
	for params, want := range map[string]bool{
		"":               false,
		"deception":      false,
		"DECEPTION":      false,
		"something-else": false, // an unknown mode falls back to the safest one
		"poison":         true,
		"POISON":         true,
		"both":           true,
	} {
		got := tool.NeedsApproval(map[string]string{"mode": params})
		if got != want {
			t.Errorf("NeedsApproval(mode=%q) = %v, want %v", params, got, want)
		}
	}
	if tool.NeedsApproval(nil) {
		t.Error("the default invocation (no params) must be the ungated deception read")
	}
}

// The approval gate is NOT the only control, because it cannot be: guard's
// AlwaysAllowed matches an engagement always-allow entry against the tool's
// DECLARED risk and then cancels the forced prompt, so a declared ceiling of
// medium would have auto-approved mode=poison — a write into a cache every other
// user of the target reads — with no operator click, and guard's
// requiresAuthorization would not have demanded a signed grant either. MaxRisk
// cannot see params, so the ceiling has to be true of the worst thing the tool
// can do.
//
// Lowering this back to medium is only safe together with a
// guard.RiskClassifier at registration that raises mode=poison|both to high. If
// you are here because this test failed after you lowered it, that classifier is
// what you owe.
func TestDeclaredRiskCoversTheWorstModeTheToolHas(t *testing.T) {
	tl := New()
	if tl.MaxRisk() != action.RiskHigh {
		t.Errorf("MaxRisk = %v; a tool that can write into a shared cache declares high", tl.MaxRisk())
	}
	if tl.Category() != action.CategoryScan {
		t.Errorf("declared category changed: %v", tl.Category())
	}
}

// ---------------------------------------------------------------- no cheating

// This repo has been burned by adapters that "find" a planted class because the
// class is spelled in the adapter. Every string this lab's defect depends on is
// defined in THIS file; none of them may appear in the adapter.
func TestAdapterCarriesNoLabStrings(t *testing.T) {
	forbidden := []string{
		sessionName, sessionValue, acctCanary, mailCanary, csrfCanary,
		// and the second lab, the one the audit's false positive lives on
		noticeCSRF, "/pub/notice", "/pub/subscribe",
		"/account/profile", "/api/config", "asset_base", "assets.example.test",
		"portal", "profile", "8095", "lab-cache",
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var checked int
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatalf("ReadFile %s: %v", name, err)
		}
		checked++
		src := strings.ToLower(string(b))
		for _, bad := range forbidden {
			if strings.Contains(src, strings.ToLower(bad)) {
				t.Errorf("%s contains %q. The adapter must find the class by reasoning about the "+
					"response, not by recognising this lab's fixtures", name, bad)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no adapter source was checked, so this test proves nothing")
	}
}

// privateMarkers is the per-target definition of "private", and the property
// that matters is that it is a DIFFERENCE, not a pattern: a token the anonymous
// caller also receives can never be a marker.
func TestPrivateMarkersAreADifferenceNotAPattern(t *testing.T) {
	auth := "welcome acct-99120-x build_20261115 session_tok_aa11bb22"
	anon := "welcome build_20261115"
	got := privateMarkers(auth, anon)
	joined := strings.Join(got, " ")
	for _, want := range []string{"acct-99120-x", "session_tok_aa11bb22"} {
		if !strings.Contains(joined, want) {
			t.Errorf("%q is in the authenticated response only and must be a marker; got %v", want, got)
		}
	}
	if strings.Contains(joined, "build_20261115") {
		t.Errorf("a token the anonymous caller also receives is not private: %v", got)
	}
	if len(privateMarkers(auth, auth)) != 0 {
		t.Error("identical responses mean nothing is private")
	}
}
