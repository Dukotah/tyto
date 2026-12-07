package httpfetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
)

// gatedServer is the shape this adapter exists for: a tier that refuses an
// unauthenticated caller and serves one that presents a header-borne token.
// It is an httptest server rather than the multihost lab on purpose — the lab
// binds fixed ports another process already holds, and the behaviour under test
// is the adapter's, not the lab's.
func gatedServer(t *testing.T, headerName, headerValue, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(headerName) != headerValue {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized\n"))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Tool: "httpfetch", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

// The recording seam (see CLAUDE.md "The HTTP archive"): evidence.Install
// replaces http.DefaultTransport, and a nil Client.Transport is what makes a
// nil-Transport client resolve to it per request. A custom Transport here would
// drop this adapter, and only this adapter, out of the HTTP archive — so the
// nil is asserted rather than left to a reviewer to notice.
func TestClientLeavesTransportNilForTheRecordingSeam(t *testing.T) {
	if New().http.Transport != nil {
		t.Fatal("httpfetch built a custom Transport; evidence.Install can no longer " +
			"record it and its findings will fail the proof contract")
	}
}

// The header reaches the target, and Output carries the status line and the
// body excerpt that a chain stage's proof regexp and carry rules read.
func TestOperatorHeaderIsSentAndBodyLandsInOutput(t *testing.T) {
	srv := gatedServer(t, "X-Pivot-Token", "pv_abc123", "token=sk_live_9f3a\n")
	res := run(t, srv.URL+"/admin", map[string]string{"header.X-Pivot-Token": "pv_abc123"})

	if !res.Success {
		t.Fatalf("Success=false, Err=%q", res.Err)
	}
	if !strings.Contains(res.Output, "200 OK") {
		t.Errorf("Output has no status line:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "token=sk_live_9f3a") {
		t.Errorf("Output does not carry the response body, so no carry rule could "+
			"extract from it:\n%s", res.Output)
	}
}

// The whole point of the control request: 401 without, 200 with, therefore an
// observation about the target. And the credential value appears nowhere that
// is rendered to audit or report.
func TestBoundaryCrossEmitsOneFindingWithTheValueRedacted(t *testing.T) {
	const secret = "pv_7c1d9f4ab2e84e51"
	srv := gatedServer(t, "X-Pivot-Token", secret, "internal tier\n")
	res := run(t, srv.URL+"/", map[string]string{"header.X-Pivot-Token": secret})

	if len(res.Findings) != 1 {
		t.Fatalf("want 1 finding for a header-gated success, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if !f.Validated {
		t.Error("both halves of the pair were directly observed; the finding should be validated")
	}
	if f.Param != "X-Pivot-Token" {
		t.Errorf("Param = %q, want the header name that was required", f.Param)
	}
	if !strings.Contains(f.Title, "X-Pivot-Token") && !strings.Contains(f.Description, "X-Pivot-Token") {
		t.Error("the header NAME is the observation and must be shown somewhere")
	}
	for name, s := range map[string]string{
		"Output":      res.Output,
		"Description": f.Description,
		"Evidence":    f.Evidence,
		"Repro":       f.Repro,
		"Impact":      f.Impact,
		"Title":       f.Title,
	} {
		if strings.Contains(s, secret) {
			t.Errorf("%s leaks the credential-bearing header value verbatim:\n%s", name, s)
		}
	}
	if !strings.Contains(res.Output, redactedValue) {
		t.Errorf("Output should say the value was redacted:\n%s", res.Output)
	}
}

// An endpoint that serves everyone is not a boundary. Emitting a finding here
// would be a statement about the invocation ("I sent a header") dressed up as a
// statement about the target.
func TestOpenEndpointIsNotAFindingEvenWithAHeaderSent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("public\n"))
	}))
	t.Cleanup(srv.Close)
	res := run(t, srv.URL, map[string]string{"header.X-Pivot-Token": "anything"})
	if len(res.Findings) != 0 {
		t.Errorf("an endpoint open to an unauthenticated caller is not a crossed "+
			"boundary; got %+v", res.Findings)
	}
}

// No headers, a rejected credential, and a 404 are all statements about the
// invocation. cmdexec's comment on this binds here.
func TestInvocationFactsAreNeverFindings(t *testing.T) {
	gated := gatedServer(t, "X-Pivot-Token", "right", "secret tier\n")
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(notFound.Close)

	cases := []struct {
		name   string
		target string
		params map[string]string
	}{
		{"no headers supplied at all", gated.URL, nil},
		{"credential rejected", gated.URL, map[string]string{"header.X-Pivot-Token": "wrong"}},
		{"unsubstituted chain variable leaves an empty value", gated.URL,
			map[string]string{"header.X-Pivot-Token": ""}},
		{"endpoint 404s", notFound.URL, map[string]string{"header.X-Pivot-Token": "right"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := run(t, c.target, c.params)
			if !res.Success {
				t.Fatalf("Success=false, Err=%q", res.Err)
			}
			if len(res.Findings) != 0 {
				t.Errorf("got %d finding(s), want 0: %+v", len(res.Findings), res.Findings)
			}
			if res.Output == "" {
				t.Error("the fact still has to be recorded somewhere; Output is empty")
			}
		})
	}
}

// An unsubstituted ${...} must not be sent as an empty header: the resulting
// 401 would otherwise be read as a fact about the target's auth rather than a
// fact about the chain's plumbing.
func TestEmptyAndMalformedHeaderParamsAreDropped(t *testing.T) {
	got := operatorHeaders(map[string]string{
		"header.X-Pivot-Token": "",
		"header.":              "orphan",
		"header.Accept":        "application/json",
		"command":              "id", // not a header param
	})
	if len(got) != 1 || got[0].Name != "Accept" || got[0].Value != "application/json" {
		t.Fatalf("operatorHeaders = %+v, want only the Accept header", got)
	}
	if got[0].Secret {
		t.Error("Accept carries no credential and its value should be shown")
	}
}

// Redaction is decided by the header NAME, and the fixed list cannot cover an
// operator-chosen name, so the substring rule is the one that actually protects
// a recovered token. Both halves are asserted.
func TestCredentialHeaderDetection(t *testing.T) {
	for _, name := range []string{
		"Authorization", "authorization", "Cookie", "X-Api-Key", "X-Amz-Security-Token",
		"X-Pivot-Token", "X-Internal-Secret", "X-Session-Id", "x-jwt", "X-Request-Signature",
	} {
		if !isCredentialHeader(name) {
			t.Errorf("%q should be treated as credential-bearing", name)
		}
	}
	for _, name := range []string{"Accept", "Content-Type", "X-Forwarded-For", "User-Agent", "Range"} {
		if isCredentialHeader(name) {
			t.Errorf("%q carries no credential; redacting it hides evidence for no gain", name)
		}
	}
}

// A truncated excerpt must SAY it was truncated, or a proof regexp that failed
// because its evidence was cut off is indistinguishable from one that failed
// because the condition was absent.
func TestOversizeBodyIsCappedAndSaysSo(t *testing.T) {
	big := strings.Repeat("A", maxBody+4096)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	if !strings.Contains(res.Output, "[body truncated:") {
		t.Fatalf("Output does not state truncation; tail = %q", tail(res.Output, 120))
	}
	if !strings.Contains(res.Output, "of 69632 bytes") {
		t.Errorf("truncation note should report the FULL size, got %q", tail(res.Output, 120))
	}
	if n := strings.Count(res.Output, "A"); n != maxBody {
		t.Errorf("quoted %d body bytes, want the %d-byte cap", n, maxBody)
	}
}

// A 302 to a login page is the target saying the credential did not work.
// Following it would turn that into a 200 and manufacture a boundary cross.
func TestRedirectIsNotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			_, _ = w.Write([]byte("please sign in"))
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL+"/admin", map[string]string{"header.X-Pivot-Token": "pv_x"})
	if !strings.Contains(res.Output, "302") {
		t.Errorf("want the service's own first response, got:\n%s", res.Output)
	}
	if len(res.Findings) != 0 {
		t.Errorf("a redirect is not an authenticated success: %+v", res.Findings)
	}
}

// The engine still injects a session cookie, and an operator header must not
// quietly delete it.
func TestSessionCookieSurvivesAlongsideOperatorHeaders(t *testing.T) {
	var gotCookie, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Pivot-Token") != "" {
			gotCookie, gotToken = r.Header.Get("Cookie"), r.Header.Get("X-Pivot-Token")
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	if _, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: srv.URL, Cookie: "sid=deadbeef",
		Params: map[string]string{"header.X-Pivot-Token": "pv_x"},
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if gotCookie != "sid=deadbeef" || gotToken != "pv_x" {
		t.Errorf("cookie=%q token=%q; both should reach the target", gotCookie, gotToken)
	}
}

// A dead target is the target's answer, not a tool crash: the run continues.
func TestConnectionFailureIsReportedNotReturnedAsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a1", Target: url})
	if err != nil {
		t.Fatalf("a connection error should not fail the action: %v", err)
	}
	if res.Success || res.Err == "" || !strings.Contains(res.Output, "no HTTP response") {
		t.Errorf("want a reported connection failure, got Success=%v Err=%q Output=%q",
			res.Success, res.Err, res.Output)
	}
}

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://x/y":     "https://x/y",
		"127.0.0.1:8081":  "http://127.0.0.1:8081",
		"example.com":     "http://example.com",
		"example.com:443": "https://example.com:443",
	} {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// The adapter declares what the Scope Guard reads. Changing either silently
// re-tiers the tool.
func TestGuardFacingIdentity(t *testing.T) {
	tl := New()
	if tl.Name() != "httpfetch" {
		t.Errorf("Name = %q", tl.Name())
	}
	if tl.Category() != action.CategoryRecon {
		t.Errorf("Category = %v, want recon", tl.Category())
	}
	if tl.MaxRisk() != action.RiskLow {
		t.Errorf("MaxRisk = %v, want low", tl.MaxRisk())
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
