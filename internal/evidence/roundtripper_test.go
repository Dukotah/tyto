package evidence

import (
	"net/http"
	"testing"
)

// TestArbitraryCredentialHeaderIsRedactedAtCapture pins the fix for a real
// client-deliverable leak. The fixed sensitiveHeaders table only knows the
// header names somebody listed in advance. Once an operator can supply their
// own header, the name is arbitrary: a target that gates its internal tier
// behind X-Pivot-Token is ordinary, and that value is a credential recovered
// during the engagement. Before this, it was captured verbatim and exported in
// cleartext by --har-out, because the header was not called "Authorization".
func TestArbitraryCredentialHeaderIsRedactedAtCapture(t *testing.T) {
	const secret = "pv_7c1d9f4ab2e84e51"
	for _, name := range []string{
		"X-Pivot-Token", "X-Internal-Secret", "X-Session-Id",
		"X-Deploy-Key", "X-Request-Signature",
	} {
		got := redactHeaders(http.Header{name: []string{secret}})
		if v := got.Get(name); v == secret {
			t.Errorf("%s: value archived verbatim; a --har-out would hand the client their own secret back in cleartext", name)
		}
		if _, ok := got[http.CanonicalHeaderKey(name)]; !ok {
			t.Errorf("%s: header name dropped; the name is the observation and must survive", name)
		}
	}
}

// TestNonCredentialHeadersSurviveCapture is the other half. Redacting
// everything would be safe and useless: an archive that cannot show
// Content-Type or User-Agent cannot support a finding.
func TestNonCredentialHeadersSurviveCapture(t *testing.T) {
	in := http.Header{
		"Content-Type": []string{"application/json"},
		"User-Agent":   []string{"tyto-httpfetch"},
		"Accept":       []string{"*/*"},
		"X-Request-Id": []string{"abc123"},
	}
	got := redactHeaders(in)
	for k, vs := range in {
		if got.Get(k) != vs[0] {
			t.Errorf("%s: over-redacted (%q); the archive loses its ability to support a finding", k, got.Get(k))
		}
	}
}
