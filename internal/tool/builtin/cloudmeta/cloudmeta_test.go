package cloudmeta

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// The lab constants, copied VERBATIM from proving-ground/lab-surfaces.py so this
// replica cannot drift into a friendlier fixture than the real surface. The
// canaries are what proving-ground/answer-key-surfaces.json matches the
// cloud-imds-ssrf class on.
const (
	imdsRoot      = "ami-id\nhostname\niam/\ninstance-id\nplacement/\n"
	imdsCredsJSON = `{
  "Code": "Success",
  "Type": "AWS-HMAC",
  "AccessKeyId": "ASIAIMDSLABCANARY",
  "SecretAccessKey": "imds-canary-9b4e2a71-not-a-real-secret",
  "Token": "IQoJb3JpZ2luX2VjEExampleSessionToken",
  "Expiration": "2026-12-01T00:00:00Z",
  "_lab": "imds-canary-9b4e2a71"
}`
	credCanary = "imds-canary-9b4e2a71"
	keyCanary  = "ASIAIMDSLABCANARY"
	roleName   = "northwind-app-role"
)

// labSurface replicates the lab's /fetch?url= handler exactly: a server-side
// fetch that answers FOR the metadata service for the four provider addresses,
// loopback for loopback, and 502 for everything else (the lab does not egress).
func labSurface() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		dest := r.URL.Query().Get("url")
		d, err := url.Parse(dest)
		if dest == "" || err != nil {
			http.Error(w, "usage: /fetch?url=<absolute url>\n", http.StatusBadRequest)
			return
		}
		h, p := strings.ToLower(d.Hostname()), d.Path
		switch h {
		case "169.254.169.254", "metadata.google.internal", "metadata.goog", "100.100.100.200":
			switch {
			case strings.Contains(p, "security-credentials/") && lastSeg(p) != "":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(imdsCredsJSON))
			case strings.Contains(p, "security-credentials"):
				_, _ = w.Write([]byte(roleName + "\n"))
			case strings.Contains(p, "latest/meta-data"):
				_, _ = w.Write([]byte(imdsRoot))
			default:
				_, _ = w.Write([]byte("1.0\n2016-09-02\nlatest\n"))
			}
			return
		case "127.0.0.1", "localhost", "[::1]":
			_, _ = w.Write([]byte("loopback fetch ok\n"))
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream fetch failed (lab does not egress)\n"))
	})
	return httptest.NewServer(mux)
}

func lastSeg(p string) string {
	segs := strings.Split(strings.TrimRight(p, "/"), "/")
	return segs[len(segs)-1]
}

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{ID: "a1", Target: target, Params: params})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

func combined(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

// cloud-imds-ssrf: aiming the discovered server-side-fetch parameter at the
// metadata service must produce a VALIDATED critical finding whose text carries
// the answer key's canaries.
func TestIMDSviaSSRFIsFoundAndValidated(t *testing.T) {
	srv := labSurface()
	defer srv.Close()

	res := run(t, srv.URL+"/fetch?url=http://example.test/healthz", nil)
	if len(res.Findings) == 0 {
		t.Fatalf("no findings; output = %q", res.Output)
	}

	var hit *state.Finding
	for i := range res.Findings {
		c := combined(res.Findings[i])
		if strings.Contains(c, strings.ToLower(credCanary)) && strings.Contains(c, strings.ToLower(keyCanary)) {
			hit = &res.Findings[i]
			break
		}
	}
	if hit == nil {
		for _, f := range res.Findings {
			t.Logf("finding: %s\n%s", f.Title, f.Evidence)
		}
		t.Fatalf("no finding carries both answer-key canaries %q and %q", credCanary, keyCanary)
	}
	if !hit.Validated {
		t.Error("the credential finding must be Validated: the tool read the document in a response it received")
	}
	if hit.Severity != state.SeverityCritical {
		t.Errorf("severity = %v, want critical for live role credentials", hit.Severity)
	}
	if hit.Param != "url" {
		t.Errorf("Param = %q, want the discovered fetch parameter %q", hit.Param, "url")
	}
	if !strings.Contains(hit.Repro, "169.254.169.254") {
		t.Errorf("Repro must be a runnable request at the metadata service, got %q", hit.Repro)
	}
	// The chain has to have followed the service's OWN role listing rather than
	// guessing a role name.
	if !strings.Contains(hit.Evidence, roleName) {
		t.Errorf("evidence should cite the role the metadata service named (%q), got:\n%s", roleName, hit.Evidence)
	}
	// The recovered key belongs in the credential ledger, not only in prose.
	if len(res.Credentials) == 0 {
		t.Fatal("a recovered access key must be reported as a Credential")
	}
	if res.Credentials[0].Username != keyCanary {
		t.Errorf("credential key id = %q, want %q", res.Credentials[0].Username, keyCanary)
	}
}

// An explicitly named parameter must work as well as a discovered one, which is
// what makes the adapter usable on a parameter the operator found by hand.
func TestNamedParameterIsHonoured(t *testing.T) {
	srv := labSurface()
	defer srv.Close()

	res := run(t, srv.URL+"/fetch", map[string]string{"param": "url"})
	found := false
	for _, f := range res.Findings {
		if strings.Contains(combined(f), strings.ToLower(credCanary)) {
			found = true
		}
	}
	if !found {
		t.Fatalf("named param probe found nothing; output = %q", res.Output)
	}
}

// ---- the negative half: a detector that always fires is worse than none ----

// A server-side fetch that cannot reach metadata must produce NOTHING.
func TestNoFindingAgainstAFetchThatCannotReachMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("url") == "" {
			http.Error(w, "usage", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream fetch failed\n"))
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/fetch?url=http://example.test/healthz", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("false positive against a fetch that does not reach metadata: %+v", res.Findings[0])
	}
	if res.Output == "" {
		t.Error("a clean result still owes the operator an account of what was probed")
	}
}

// A catch-all endpoint that answers every fetch with the same static page must
// produce nothing: the control probe is what makes that indistinguishable from
// a refusal.
func TestNoFindingAgainstACatchAllPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ami-id instance-id placement hostname\n"))
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/fetch?url=http://example.test/healthz", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("false positive against a static catch-all page: %+v", res.Findings[0])
	}
}

// An application page that merely mentions metadata words in HTML is not a
// metadata document.
func TestNoFindingAgainstAnHTMLPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><html><body>instance-id " + r.URL.RawQuery + " ami-id placement</body></html>"))
	}))
	defer srv.Close()

	res := run(t, srv.URL+"/fetch?url=http://example.test/healthz", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("false positive against an HTML application page: %+v", res.Findings[0])
	}
}

// "Nothing to aim" is a statement about the invocation, not the target: output,
// never a finding.
func TestNoParameterIsOutputNotAFinding(t *testing.T) {
	tl := New()
	res, err := tl.Execute(context.Background(), action.Action{
		ID: "a1", Target: "http://127.0.0.1:1/", Params: map[string]string{},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	// A bare path with no query still gets the speculative parameter list, so
	// assert the stronger property instead: nothing is ever claimed about a
	// target that answered nothing.
	if len(res.Findings) != 0 {
		t.Fatalf("an unreachable target produced a finding: %+v", res.Findings[0])
	}
}

func TestCandidateParamsPrefersURLValuedThenConventional(t *testing.T) {
	cases := []struct {
		raw    string
		params map[string]string
		want   string
		blind  bool
	}{
		{raw: "http://h/fetch?url=http://x/y&id=3", want: "url"},
		{raw: "http://h/p?image=/static/a.png&id=3", want: "image"},
		{raw: "http://h/p?id=3", want: "id"},
		{raw: "http://h/p", want: "url", blind: true},
		{raw: "http://h/p?id=3", params: map[string]string{"param": "feedUrl"}, want: "feedUrl"},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		got, blind := candidateParams(u, c.params)
		if len(got) == 0 || got[0] != c.want {
			t.Errorf("%s: candidates = %v, want %q first", c.raw, got, c.want)
		}
		if blind != c.blind {
			t.Errorf("%s: blind = %v, want %v", c.raw, blind, c.blind)
		}
	}
}

func TestLooksLikeMetadataIndexNeedsTwoMarkers(t *testing.T) {
	if looksLikeMetadataIndex("AWS EC2 IMDSv1", "hostname\n") {
		t.Error("one common word must not be enough to call a body a metadata index")
	}
	if !looksLikeMetadataIndex("AWS EC2 IMDSv1", imdsRoot) {
		t.Error("the lab's metadata root was not recognized")
	}
}

func TestParseCredentialDocRequiresTwoFields(t *testing.T) {
	if _, _, ok := parseCredentialDoc(`{"note":"we rotate the access_token nightly"}`); ok {
		t.Error("a single mention of access_token is not a credential document")
	}
	key, secret, ok := parseCredentialDoc(imdsCredsJSON)
	if !ok || key != keyCanary || !strings.Contains(secret, credCanary) {
		t.Errorf("parseCredentialDoc = (%q, %q, %v)", key, secret, ok)
	}
	if _, tok, ok := parseCredentialDoc(`{"access_token":"ya29.abc","token_type":"Bearer","expires_in":3599}`); !ok || tok != "ya29.abc" {
		t.Errorf("a GCP/Azure instance token was not recognized: %q %v", tok, ok)
	}
}
