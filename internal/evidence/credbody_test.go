package evidence

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// THE CANARY. Item F3 posts RECOVERED credentials to login forms automatically,
// which turns an old hole into a systematic one: a login's password travels in
// the BODY, and only headers were redacted at capture. Every authentication
// attempt was therefore archived in cleartext and `tyto run --har-out` would
// hand it to the client along with the evidence.
const bodyCanary = "Gl1der-Harbor-88"

func TestFormBodyCredentialIsRedactedAtCapture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	store := NewMemStore()
	client := &http.Client{Transport: &RoundTripper{Store: store}}
	body := "username=svc_report&password=" + bodyCanary + "&remember=1"
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/admin/login", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	recs := store.All()
	if len(recs) != 1 {
		t.Fatalf("want 1 archived exchange, got %d", len(recs))
	}
	got := recs[0].RequestBody
	if strings.Contains(got, bodyCanary) {
		t.Fatalf("THE CANARY LEAKED: the password is archived verbatim and a --har-out would hand "+
			"the client their own credential back in cleartext.\nbody: %s", got)
	}
	// The SHAPE survives. "This request submitted username=svc_report and a
	// password" is the observation an operator needs; the password is not.
	for _, want := range []string{"username=svc_report", "password=" + redactedValue, "remember=1"} {
		if !strings.Contains(got, want) {
			t.Errorf("redaction destroyed evidence: %q missing from %q", want, got)
		}
	}
}

// A body that is not form-encoded is left exactly as it was: guessing at the
// structure of an arbitrary payload would corrupt the evidence this archive
// exists to preserve, which is a worse failure than the over-reach would fix.
func TestNonFormBodyIsNotRewritten(t *testing.T) {
	raw := `{"username":"svc_report","password":"` + bodyCanary + `"}`
	if got := redactFormBody("application/json", raw); got != raw {
		t.Errorf("a JSON body was rewritten:\n%s", got)
	}
	// And a form body with nothing secret in it is returned untouched.
	plain := "q=hello&id=1"
	if got := redactFormBody("application/x-www-form-urlencoded", plain); got != plain {
		t.Errorf("a body with no credential field was rewritten:\n%s", got)
	}
}

// The rule is shared with the audit log and the header redaction
// (audit.IsSecretName), which is what stops the three boundaries disagreeing
// about what a secret is — a disagreement this repo has already paid for twice.
func TestFormBodyRedactionSharesTheOneNameRule(t *testing.T) {
	const ct = "application/x-www-form-urlencoded"
	// NOTE the absence of a bare "pass": the shared rule (audit.SecretNameParts)
	// does not list it, and this test does not add it. Widening that list here
	// would redact `pass_field` — the NAME of the form field a login posts to,
	// which is evidence an operator needs — and the whole value of one shared
	// rule is that no boundary gets its own private opinion of what a secret is.
	// credreuse therefore names its field param `pass_field` and sends the
	// secret under the target's own field name, which the target chose and which
	// is almost always `password`.
	for _, field := range []string{"password", "passwd", "token", "api_key", "secret",
		"auth", "credential", "passphrase"} {
		got := redactFormBody(ct, field+"="+bodyCanary)
		if strings.Contains(got, bodyCanary) {
			t.Errorf("field %q was archived in cleartext: %s", field, got)
		}
	}
	// A field naming a LOCATION is not a secret, and redacting it would cost
	// real evidence. cred_handle in particular must stay readable: it is how an
	// archived attempt says WHICH credential it used, without carrying it.
	for _, field := range []string{"username", "user_field", "pass_field", "cred_handle",
		"session_name", "key_path"} {
		got := redactFormBody(ct, field+"=visible-value")
		if !strings.Contains(got, "visible-value") {
			t.Errorf("field %q was redacted; it names a location or a label, not a secret: %s", field, got)
		}
	}
}
