package deserprobe

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// The MAC-protected-token false positive.
//
// A correctly signed opaque token is the single most common real-world carrier
// of 0xACED / 0xFF01 / 0x0408 magic bytes: ASP.NET ViewState with MAC enabled,
// a Rails or Flask signed session, an itsdangerous cookie, any
// base64(payload||hmac) blob. Such a target is SECURE BY DESIGN and it must
// never be reported as deserialising client input.
//
// From outside, a signature check is indistinguishable from a deserialiser with
// one generic error handler: both reject a same-format-but-corrupt blob and
// equal-length filler, and both accept the original. So "rejects both the same
// way" cannot establish a parse, and when the target's own error attributes the
// rejection to a signature, nothing about the rejection may be read as a parse
// at all.
//
// Neither server below deserialises anything. Neither shares a string with the
// adapter or with the lab.

// claimsDeserialisation reports whether a finding asserts the target
// deserialises or parses client-controlled data. These are the words that put a
// vulnerability in a client report.
func claimsDeserialisation(f state.Finding) bool {
	hay := strings.ToLower(f.Title + "\n" + f.Description + "\n" + f.Impact)
	for _, claim := range []string{
		"insecure deserialization",
		"deserialises client-controlled",
		"object graph is parsed by",
		"is validating the structure",
		"it inspects the format header",
	} {
		if strings.Contains(hay, claim) {
			return true
		}
	}
	return false
}

// noVulnerabilityClaim is the assertion for a secure target: the adapter may
// record the surface (the application does round-trip an opaque blob through
// the client, which is a true fact about it), but it may not claim a parse and
// it may not raise the severity above informational.
func noVulnerabilityClaim(t *testing.T, findings []state.Finding, shape string) {
	t.Helper()
	for _, f := range findings {
		if claimsDeserialisation(f) {
			t.Errorf("%s: FALSE POSITIVE — the target never deserialises anything, "+
				"but the adapter claims it does:\n  [%v] %s\n  %s\n  evidence:\n%s",
				shape, f.Severity, f.Title, f.Description, f.Evidence)
		}
		if f.Severity != state.SeverityLow && f.Severity != state.SeverityInfo {
			t.Errorf("%s: a secure target produced a [%v] finding %q; an unproven parse is "+
				"informational surface at most", shape, f.Severity, f.Title)
		}
	}
}

// signedCookieApp: cookie = base64(payload || HMAC-SHA256(payload)). The server
// verifies the MAC and deserialises NOTHING. Both a truncated copy of the blob
// and equal-length filler fail the MAC and get an IDENTICAL rejection, which is
// precisely the "rejects malformed and non-format alike" shape.
func signedCookieApp(t *testing.T, cookie string, payload []byte) *httptest.Server {
	t.Helper()
	key := []byte("a key that never leaves this process")
	sign := func(b []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(b)
		return m.Sum(nil)
	}
	token := append(append([]byte{}, payload...), sign(payload)...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, cookie)
		if !ok {
			http.SetCookie(w, &http.Cookie{
				Name: cookie, Value: base64.StdEncoding.EncodeToString(token), Path: "/",
			})
			fmt.Fprint(w, "<h1>Members</h1><p>token issued</p>")
			return
		}
		b, err := base64.StdEncoding.DecodeString(raw)
		// One rejection path, one body, for every way the token can be wrong.
		// The value is never handed to a deserialiser: the MAC gates it.
		if err != nil || len(b) <= sha256.Size ||
			!hmac.Equal(b[len(b)-sha256.Size:], sign(b[:len(b)-sha256.Size])) {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<h1>Members</h1><p>request rejected</p>")
			return
		}
		fmt.Fprint(w, "<h1>Members</h1><p>welcome back</p>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMACProtectedTokenIsNotReportedAsDeserialised(t *testing.T) {
	srv := signedCookieApp(t, "sess", javaStream("members area handle"))
	res := run(t, srv.URL, nil)
	noVulnerabilityClaim(t, res.Findings, "base64(java stream||hmac), MAC verified")
}

// The same bug one severity higher, and the shape the auditor did not reach:
// ASP.NET-style ViewState processing checks the FORMAT MARKER before it checks
// the MAC, so a malformed-but-marked blob and unmarked filler get two DIFFERENT
// errors while the original succeeds. That is three distinct answers — the
// adapter's strongest differential — produced by a target that deserialises
// nothing at all. The target says so itself, in its own error text.
func viewStateMACApp(t *testing.T, cookie string, payload []byte) *httptest.Server {
	t.Helper()
	key := []byte("machine key, process local")
	sign := func(b []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(b)
		return m.Sum(nil)
	}
	body := append([]byte{0xFF, 0x01}, payload...)
	token := append(append([]byte{}, body...), sign(body)...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, cookie)
		if !ok {
			http.SetCookie(w, &http.Cookie{
				Name: cookie, Value: base64.StdEncoding.EncodeToString(token), Path: "/",
			})
			fmt.Fprint(w, "<h1>Reports</h1><p>state issued</p>")
			return
		}
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(b) < 2+sha256.Size || b[0] != 0xFF || b[1] != 0x01 {
			// Marker check, BEFORE any signature work and before any parse.
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "<pre>Invalid state: the format marker is missing.</pre>")
			return
		}
		if !hmac.Equal(b[len(b)-sha256.Size:], sign(b[:len(b)-sha256.Size])) {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "<pre>Validation of viewstate MAC failed. The state was "+
				"not signed by this machine key and was not read.</pre>")
			return
		}
		fmt.Fprint(w, "<h1>Reports</h1><p>state accepted</p>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMarkerBeforeMACGivesThreeAnswersAndStillIsNotADeserialisation(t *testing.T) {
	srv := viewStateMACApp(t, "rstate", []byte("report page 3 scroll 40"))
	res := run(t, srv.URL, nil)
	noVulnerabilityClaim(t, res.Findings, "marker-then-MAC, three distinct answers")
}

// A finding's title must name WHERE the blob was submitted. At a site root the
// URL path is the empty string, which used to be interpolated straight into the
// title and produced "... is parsed by  (cookie ...)".
func TestFindingTitleNamesALocationAtASiteRoot(t *testing.T) {
	srv := javaStateApp(t, "legacy_token", javaStream("northwind legacy handle"))
	res := run(t, srv.URL, nil)
	if len(res.Findings) == 0 {
		t.Fatalf("expected the differential to still prove this one (%s)", res.Output)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "  ") {
			t.Errorf("empty location interpolated into the title: %q", f.Title)
		}
		if !strings.Contains(f.Title, "/") {
			t.Errorf("the title names no location: %q", f.Title)
		}
	}
}
