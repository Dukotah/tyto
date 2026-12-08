package deserprobe

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Every server below is an INDEPENDENT imitation of one endpoint behaviour, and
// none of them shares a string with the adapter: the cookie names, the paths and
// the field names are invented per test, so a finding can only come from the
// adapter reasoning about responses. There is deliberately one server per
// behaviour the decision table distinguishes, including the three that must
// produce NO claim.

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("adapter did not succeed: %+v", res)
	}
	return res
}

func only(t *testing.T, res action.Result) state.Finding {
	t.Helper()
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly 1 finding, got %d (%s): %+v", len(res.Findings), res.Output, res.Findings)
	}
	return res.Findings[0]
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func cookieVal(r *http.Request, name string) (string, bool) {
	c, err := r.Cookie(name)
	if err != nil {
		return "", false
	}
	return c.Value, true
}

// ------------------------------------------------------- the vulnerable shapes

// phpSessionApp is an endpoint that issues a serialized session blob and
// unserialises it on the way back, rendering one of its fields. Its validity
// check is the declared-length rule the format itself defines.
func phpSessionApp(t *testing.T, cookie, blob, renderKey string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, cookie)
		if !ok {
			http.SetCookie(w, &http.Cookie{Name: cookie, Value: b64(blob), Path: "/"})
			fmt.Fprint(w, "<h1>Portal</h1><p>session issued</p>")
			return
		}
		dec, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<p>not base64</p>")
			return
		}
		v, err := phpDecode(string(dec))
		if err != nil {
			// A structural complaint, with an offset, the way a deserialiser's
			// own error reads.
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "<pre>unserialize(): Error at %v</pre>", err)
			return
		}
		got := ""
		for _, it := range v.items {
			if it.key.str == renderKey {
				got = it.val.str
			}
		}
		fmt.Fprintf(w, "<h1>Portal</h1><p>%s</p>", got)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const profileBlob = `O:11:"AccountView":2:{s:7:"tagline";s:29:"the quarterly ledger overview";s:4:"rank";s:6:"bronze";}`

func TestFieldProofOnASerializedSessionCookie(t *testing.T) {
	srv := phpSessionApp(t, "acct_view", profileBlob, "tagline")
	res := run(t, srv.URL, nil)
	f := only(t, res)

	if f.Severity != state.SeverityHigh {
		t.Errorf("severity = %v, a proven deserialisation of client input is high", f.Severity)
	}
	if !f.Validated {
		t.Error("the adapter directly observed the field coming back; it must claim validation")
	}
	if !strings.Contains(strings.ToLower(f.Title), "insecure deserialization") {
		t.Errorf("title does not name the class: %q", f.Title)
	}
	if f.Param != "acct_view" {
		t.Errorf("the finding must name the location it is about, got %q", f.Param)
	}
	if !strings.Contains(f.Description, "PHP serialize()") {
		t.Errorf("the format must be named: %q", f.Description)
	}
	// The evidence has to carry the thing a reader can check: the nonce that was
	// placed INSIDE the structure and came back out.
	if !strings.Contains(f.Evidence, "nonce tyto") || !strings.Contains(f.Evidence, "came back in the response") {
		t.Errorf("evidence does not carry the field proof:\n%s", f.Evidence)
	}
	// And the three-way differential, because that is the half that survives
	// when the field proof is unavailable.
	for _, want := range []string{"original blob", "same format, invalid", "not the format"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence is missing the %q leg of the differential:\n%s", want, f.Evidence)
		}
	}
	if !strings.Contains(f.Evidence, "unserialize()") {
		t.Errorf("the deserialiser's own complaint should be quoted:\n%s", f.Evidence)
	}
}

// The field proof must survive the blob living in a hidden form field submitted
// by POST, because that is where ViewState-shaped state lives. Nothing about the
// field name or the form action is known to the adapter: both are read out of
// the document.
func TestFieldProofThroughAHiddenFormFieldPostedToAnotherPath(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `<html><body><a href="/queue">queue</a></body></html>`)
		case "/queue":
			fmt.Fprintf(w, `<form method="POST" action="/queue/go">`+
				`<input type="hidden" name="jobstate" value="%s"></form>`, b64(profileBlob))
		case "/queue/go":
			_ = r.ParseForm()
			dec, err := base64.StdEncoding.DecodeString(r.PostFormValue("jobstate"))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, "not base64")
				return
			}
			v, err := phpDecode(string(dec))
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, "unserialize(): Error at %v", err)
				return
			}
			for _, it := range v.items {
				if it.key.str == "tagline" {
					fmt.Fprintf(w, "queued: %s", it.val.str)
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	f := only(t, res)
	if f.Param != "jobstate" {
		t.Errorf("the hidden field was not the reported location: %q", f.Param)
	}
	if !strings.Contains(f.Target, "/queue/go") {
		t.Errorf("the form's action is where the blob is submitted; target = %q", f.Target)
	}
	if !strings.Contains(f.Evidence, "came back in the response") {
		t.Errorf("the field proof did not survive the POST form submission:\n%s", f.Evidence)
	}
}

// javaStateApp answers three ways: well-framed stream, same-magic-but-corrupt,
// and not-a-stream. The blob cannot be rewritten from outside, so the adapter
// must reach its verdict on the differential alone.
func javaStateApp(t *testing.T, cookie string, stream []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, cookie)
		if !ok {
			http.SetCookie(w, &http.Cookie{Name: cookie, Value: b64(string(stream)), Path: "/"})
			fmt.Fprint(w, "<p>token issued</p>")
			return
		}
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(b) < 4 || b[0] != 0xAC || b[1] != 0xED {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<p>not a serialized object</p>")
			return
		}
		// The stream declares its own length; a truncated one cannot be read.
		if len(b) != len(stream) || b[len(b)-1] != 0x78 {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "<pre>java.io.StreamCorruptedException: invalid type code</pre>")
			return
		}
		fmt.Fprint(w, "<p>report ready</p>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func javaStream(payload string) []byte {
	b := []byte{0xAC, 0xED, 0x00, 0x05, 0x7A, 0x00, 0x00, 0x00, byte(len(payload))}
	b = append(b, payload...)
	return append(b, 0x78)
}

func TestFormatAwareDifferentialProvesABinaryFormatIsParsed(t *testing.T) {
	srv := javaStateApp(t, "legacy_token", javaStream("northwind legacy handle"))
	res := run(t, srv.URL, nil)
	if len(res.Findings) == 0 {
		t.Fatalf("no finding; the endpoint answered valid, malformed and non-format three "+
			"different ways and that is the proof for a format this adapter cannot rewrite (%s)", res.Output)
	}
	f := res.Findings[0]
	if !strings.Contains(f.Description, "Java serialization") {
		t.Errorf("the format was not identified from its magic header: %q", f.Description)
	}
	if f.Severity != state.SeverityHigh {
		t.Errorf("a three-way differential is the strong proof for a binary format; severity = %v", f.Severity)
	}
	if !strings.Contains(f.Description, "only a deserialiser for that format can make") {
		t.Errorf("the reasoning must be in the finding, not just in the code: %q", f.Description)
	}
	if !strings.Contains(f.Evidence, "StreamCorruptedException") {
		t.Errorf("the runtime's own complaint should be quoted:\n%s", f.Evidence)
	}
}

// --------------------------------------------------- the shapes that must NOT fire

// THE DECOY. An endpoint that echoes a serialized-looking blob back and never
// parses it. Every input gets the same status and the same shape, and the body
// contains the blob, which is exactly what makes a naive differential fire.
func TestEchoingEndpointIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<h1>Echo</h1><pre>%s</pre>", r.URL.Query().Get("carry"))
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL+"/relay?carry="+b64(profileBlob), nil)
	if len(res.Findings) != 0 {
		t.Fatalf("an endpoint that echoes a blob without parsing it must not be claimed; got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "echoed without parsing") {
		t.Errorf("the echo should be recorded as a status, not silently dropped: %q", res.Output)
	}
}

// An endpoint that issues a serialized blob and IGNORES it on the way back
// (a signed or opaque token). The surface is real and worth recording; the
// vulnerability is not, and must not be claimed.
func TestOpaqueServerIssuedBlobIsSurfaceNotVulnerability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := cookieVal(r, "opaque_state"); !ok {
			http.SetCookie(w, &http.Cookie{Name: "opaque_state", Value: b64(profileBlob), Path: "/"})
		}
		fmt.Fprint(w, "<h1>Dashboard</h1><p>nothing varies here</p>")
	}))
	t.Cleanup(srv.Close)

	f := only(t, run(t, srv.URL, nil))
	if f.Severity != state.SeverityLow {
		t.Errorf("an unproven parse is surface, severity low; got %v", f.Severity)
	}
	if !strings.Contains(f.Title, "parsing not established") {
		t.Errorf("the title must not imply a vulnerability: %q", f.Title)
	}
	// The claim-bearing words belong to the proven case only.
	for _, forbidden := range []string{"Insecure deserialization", "deserialises it"} {
		if strings.Contains(f.Title+f.Description, forbidden) {
			t.Errorf("an unproven finding claims %q:\n%s\n%s", forbidden, f.Title, f.Description)
		}
	}
}

// The same opaque blob, supplied by the OPERATOR in the target URL rather than
// issued by the application. "I put a blob in a parameter and nothing happened"
// is a statement about the invocation, so it goes in res.Output, not into a
// finding.
func TestOperatorSuppliedBlobThatGoesNowhereIsNotAFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<h1>Static</h1>")
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL+"/page?state="+b64(profileBlob), nil)
	if len(res.Findings) != 0 {
		t.Fatalf("want no findings, got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "serialized blob location(s) found") {
		t.Errorf("the fact must survive in the status: %q", res.Output)
	}
}

// THE PRECISION GUARD. A response carrying a counter (or a timestamp, or a fresh
// CSRF token) differs on every request, so every differential looks positive.
// That is the one way this check could manufacture a finding out of nothing, so
// the location is dropped.
func TestUnstableResponseIsDroppedNotReported(t *testing.T) {
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := cookieVal(r, "drift"); !ok {
			http.SetCookie(w, &http.Cookie{Name: "drift", Value: b64(profileBlob), Path: "/"})
		}
		fmt.Fprintf(w, "<h1>Live</h1><p>request %d</p>", atomic.AddInt64(&n, 1))
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("a response that is not a function of the blob must not be claimed; got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "unstable") {
		t.Errorf("the drop should be stated: %q", res.Output)
	}
}

// A base64 cookie carrying JSON is not a serialized object graph. Base64 in a
// cookie is not insecure deserialization, and recognising the difference is the
// whole first half of this adapter.
func TestBase64JSONCookieIsNotASerializedBlob(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := cookieVal(r, "ui"); !ok {
			http.SetCookie(w, &http.Cookie{Name: "ui",
				Value: b64(`{"theme":"dark","density":"compact"}`), Path: "/"})
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("base64 JSON is not an object graph; got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "no serialized object graph") {
		t.Errorf("want the nothing-to-test status, got %q", res.Output)
	}
}

func TestNoBlobAnywhereIsNothingToTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body><h1>Brochure</h1></body></html>")
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("want no findings, got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "nothing to probe") {
		t.Errorf("want the nothing-to-test status, got %q", res.Output)
	}
}

// ------------------------------------------------------------- recognition

func TestClassifyRecognisesEachFormatByItsOwnHeader(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want format
	}{
		{"java", javaStream("x"), fmtJava},
		{"ruby marshal", []byte{0x04, 0x08, 0x49, 0x22}, fmtRuby},
		{"dotnet binaryformatter", []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}, fmtDotNetBF},
		{"asp.net viewstate", []byte{0xFF, 0x01, 0x32, 0x64}, fmtViewState},
		{"pickle binary", []byte{0x80, 0x04, 0x95, 0x05, '.'}, fmtPickle},
		{"pickle protocol 0", []byte("(dp0\nS'k'\np1\nS'v'\np2\ns."), fmtPickle},
		{"node-serialize", []byte(`{"f":"_$$ND_FUNC$$_function(){}"}`), fmtNodeSer},
		{"php", []byte(profileBlob), fmtPHP},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Both on the wire as-is and base64'd, which is how they actually
			// travel in a cookie.
			for label, wire := range map[string]string{"raw": string(c.raw), "base64": b64(string(c.raw))} {
				got, _, _, ok := classify(wire)
				if !ok || got != c.want {
					t.Errorf("%s: classify = (%q, %v), want %q", label, got, ok, c.want)
				}
			}
		})
	}
}

func TestClassifyRefusesWhatIsNotAnObjectGraph(t *testing.T) {
	for _, wire := range []string{
		b64(`{"theme":"dark","density":"compact"}`), // base64 JSON
		b64("plain configuration text, nothing more"),
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc", // a JWT: signed, not a graph
		"a7f3c9d1e5b2", // an opaque id
		"i:1;",         // a serialized scalar: no structure to probe
		"",
		"short",
	} {
		if f, _, _, ok := classify(wire); ok {
			t.Errorf("classify(%q) claimed %q; recognising non-graphs is how this adapter "+
				"starts producing noise", wire, f)
		}
	}
}
