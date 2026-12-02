package cloudconf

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

// Lab constants copied VERBATIM from proving-ground/lab-surfaces.py. The two
// canaries are what proving-ground/answer-key-surfaces.json matches the
// cloud-public-bucket and cloud-iam-wildcard classes on, and they live where the
// lab put them: the ACL canary in an XML COMMENT inside the grant (so a finding
// only carries it if it quotes the RAW response, not a re-serialized struct),
// and the IAM canary in the statement's Sid.
const (
	bucketListing = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>northwind-backups</Name>
  <Contents><Key>prod/billing-2026-11.sql.gz</Key><Size>88213</Size></Contents>
  <Contents><Key>prod/customers.csv</Key><Size>10244</Size></Contents>
</ListBucketResult>`

	bucketACL = `<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy>
  <AccessControlList>
    <Grant>
      <Grantee xsi:type="Group">
        <URI>http://acs.amazonaws.com/groups/global/AllUsers</URI>
      </Grantee>
      <Permission>READ</Permission>
      <!-- lab marker: northwind-backups-public-acl -->
    </Grant>
  </AccessControlList>
</AccessControlPolicy>`

	iamPolicy = `{
  "PolicyName": "northwind-app-inline",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*",
      "Sid": "iam-wildcard-canary-3c8d"
    }
  ]
}`

	aclCanary = "northwind-backups-public-acl"
	iamCanary = "iam-wildcard-canary-3c8d"
)

// labIndex is the subset of the lab's index page that names the cloud surfaces,
// at the same hrefs. The adapter has to find the resources from the application
// itself; hardcoding the lab's paths would be a fixture, not a capability.
const labIndex = `<!doctype html><html><head><title>Northwind Platform (surfaces lab)</title></head><body>
<ul>
  <li><a href="/fetch?url=http://example.test/healthz">/fetch?url=</a> server-side fetch</li>
  <li><a href="/s3/northwind-backups/?list-type=2">/s3/northwind-backups/</a> object store</li>
  <li><a href="/cloud/iam/policy">/cloud/iam/policy</a></li>
  <li><a href="/api/v1/namespaces/default/pods">pods</a></li>
  <li><a href="/profile">/profile</a></li>
</ul></body></html>`

// labSurface replicates the lab's G2 routes, including the lab's own query
// parsing: Python's parse_qs drops blank values, so a bare "?acl" is NOT seen as
// the acl sub-resource. That is exactly the gateway behaviour the adapter has to
// cope with, so the replica keeps it.
func labSurface() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(labIndex))
		case strings.HasPrefix(p, "/s3/northwind-backups"):
			w.Header().Set("Content-Type", "application/xml")
			if hasNonBlank(r, "acl") {
				_, _ = w.Write([]byte(bucketACL))
				return
			}
			_, _ = w.Write([]byte(bucketListing))
		case p == "/cloud/iam/policy":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(iamPolicy))
		case p == "/profile":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>profile</body></html>"))
		default:
			http.NotFound(w, r)
		}
	})
	return httptest.NewServer(mux)
}

// hasNonBlank mirrors Python parse_qs's default: a key with an empty value is
// dropped entirely.
func hasNonBlank(r *http.Request, key string) bool {
	for _, v := range r.URL.Query()[key] {
		if v != "" {
			return true
		}
	}
	return false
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

func findCanary(res action.Result, canary string) *state.Finding {
	for i := range res.Findings {
		if strings.Contains(combined(res.Findings[i]), strings.ToLower(canary)) {
			return &res.Findings[i]
		}
	}
	return nil
}

// cloud-public-bucket + cloud-iam-wildcard, from the base target alone: the
// adapter discovers both resources from the application's own index.
func TestPublicBucketAndWildcardIAMFromTheBaseTarget(t *testing.T) {
	srv := labSurface()
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) == 0 {
		t.Fatalf("no findings; output = %q", res.Output)
	}
	for _, f := range res.Findings {
		t.Logf("[%v] %s", f.Severity, f.Title)
	}

	acl := findCanary(res, aclCanary)
	if acl == nil {
		t.Fatalf("no finding carries the public-ACL canary %q (the grant must be quoted RAW: the canary is an XML comment)", aclCanary)
	}
	if !acl.Validated {
		t.Error("the public-ACL finding must be Validated: the ACL document was read from a response")
	}
	if acl.Severity != state.SeverityHigh {
		t.Errorf("public bucket severity = %v, want high", acl.Severity)
	}
	if !strings.Contains(strings.ToLower(acl.Description), "allusers") {
		t.Errorf("the finding should name the global group it saw: %q", acl.Description)
	}

	iam := findCanary(res, iamCanary)
	if iam == nil {
		t.Fatalf("no finding carries the wildcard-IAM canary %q", iamCanary)
	}
	if !iam.Validated {
		t.Error("the wildcard-IAM finding must be Validated: the policy document was read from a response")
	}
	if iam.Severity != state.SeverityHigh {
		t.Errorf("wildcard IAM severity = %v, want high", iam.Severity)
	}
	if !strings.Contains(iam.Repro, "/cloud/iam/policy") {
		t.Errorf("Repro must name the endpoint that served the policy, got %q", iam.Repro)
	}
}

// Handing the adapter the bucket endpoint directly (as the engine does with a
// discovered endpoint asset) must work as well as discovery.
func TestBucketAsTheDirectTarget(t *testing.T) {
	srv := labSurface()
	defer srv.Close()

	res := run(t, srv.URL+"/s3/northwind-backups/?list-type=2", nil)
	if findCanary(res, aclCanary) == nil {
		t.Fatalf("direct bucket target found nothing; output = %q", res.Output)
	}
}

// The anonymous listing is its own directly observed fact, separate from the
// grant, and must name the object keys it actually saw.
func TestAnonymousListingIsReportedSeparately(t *testing.T) {
	srv := labSurface()
	defer srv.Close()

	res := run(t, srv.URL, nil)
	var listing *state.Finding
	for i := range res.Findings {
		if strings.Contains(res.Findings[i].Title, "object listing") {
			listing = &res.Findings[i]
		}
	}
	if listing == nil {
		t.Fatal("a readable anonymous bucket listing was not reported")
	}
	if !strings.Contains(listing.Description, "prod/billing-2026-11.sql.gz") {
		t.Errorf("the listing finding must name the keys it saw: %q", listing.Description)
	}
	if listing.Severity != state.SeverityMedium {
		t.Errorf("listing severity = %v, want medium", listing.Severity)
	}
}

// ---- the negative half ----

// cleanSurface is the same application, correctly configured: the ACL grants
// only a named principal, the bucket refuses anonymous listing, and the policy
// is scoped to one action on one resource. The adapter must find NOTHING.
func cleanSurface() *httptest.Server {
	const privateACL = `<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy>
  <Owner><ID>c1d2</ID></Owner>
  <AccessControlList>
    <Grant>
      <Grantee xsi:type="CanonicalUser"><ID>c1d2</ID><DisplayName>northwind-ops</DisplayName></Grantee>
      <Permission>FULL_CONTROL</Permission>
    </Grant>
  </AccessControlList>
</AccessControlPolicy>`
	const scopedPolicy = `{
  "PolicyName": "northwind-app-inline",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::northwind-backups/prod/*", "Sid": "scoped"},
    {"Effect": "Deny", "Action": "*", "Resource": "*", "Sid": "belt-and-braces"}
  ]
}`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(labIndex))
		case strings.HasPrefix(p, "/s3/northwind-backups"):
			w.Header().Set("Content-Type", "application/xml")
			if hasNonBlank(r, "acl") {
				_, _ = w.Write([]byte(privateACL))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		case p == "/cloud/iam/policy":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(scopedPolicy))
		default:
			http.NotFound(w, r)
		}
	})
	return httptest.NewServer(mux)
}

func TestNoFindingAgainstACorrectlyConfiguredSurface(t *testing.T) {
	srv := cleanSurface()
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		for _, f := range res.Findings {
			t.Logf("false positive: [%v] %s\n%s", f.Severity, f.Title, f.Description)
		}
		t.Fatalf("%d false positive(s) against a correct configuration", len(res.Findings))
	}
	if res.Output == "" {
		t.Error("a clean result still owes the operator an account of what was inspected")
	}
}

// A Deny statement with wildcards is a GOOD practice, not a finding — the
// commonest false positive a naive "does the JSON contain a star" check makes.
func TestWildcardDenyIsNotAFinding(t *testing.T) {
	stmts, _, ok := parsePolicy(`{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`)
	if !ok {
		t.Fatal("a Deny-only policy is still a policy document")
	}
	for _, s := range stmts {
		if strings.EqualFold(s.Effect, "Allow") {
			t.Fatal("a Deny statement was read as an Allow")
		}
	}
}

// A scoped glob is not an account-wide grant.
func TestTooWideIsNarrow(t *testing.T) {
	cases := []struct {
		actions, resources []string
		wide               bool
	}{
		{[]string{"*"}, []string{"*"}, true},
		{[]string{"*:*"}, []string{"arn:aws:s3:::b/*"}, true},
		{[]string{"s3:*"}, []string{"*"}, true},
		{[]string{"s3:*"}, []string{"arn:aws:s3:::northwind-backups/*"}, false},
		{[]string{"s3:Get*"}, []string{"*"}, false},
		{[]string{"s3:GetObject"}, []string{"*"}, false},
		{nil, []string{"*"}, true},
	}
	for _, c := range cases {
		if _, got := tooWide(c.actions, c.resources); got != c.wide {
			t.Errorf("tooWide(%v, %v) = %v, want %v", c.actions, c.resources, got, c.wide)
		}
	}
}

// An arbitrary JSON endpoint is not a policy document.
func TestParsePolicyRejectsNonPolicies(t *testing.T) {
	for _, body := range []string{
		`{"ok":true}`,
		`{"Statement":"not a statement"}`,
		`<html></html>`,
		``,
		`{"Statement":[{"Action":"*","Resource":"*"}]}`, // no Effect: not a policy
	} {
		if _, _, ok := parsePolicy(body); ok {
			t.Errorf("parsePolicy accepted a non-policy: %q", body)
		}
	}
}

// Nothing cloud-shaped to inspect is a statement about the invocation.
func TestNothingToInspectIsOutputNotAFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/about">about</a></body></html>`))
	}))
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("a plain web app produced a cloud finding: %+v", res.Findings[0])
	}
	if !strings.Contains(res.Output, "no object-store or policy resource") {
		t.Errorf("output should say plainly that there was nothing to inspect, got %q", res.Output)
	}
}

// The adapter must never follow a link off the authorized host.
func TestOffHostLinksAreNeverProbed(t *testing.T) {
	var offHost bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		offHost = true
		_, _ = w.Write([]byte(bucketACL))
	}))
	defer other.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="` + other.URL + `/s3/other-bucket?acl=1">x</a></body></html>`))
	}))
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if offHost {
		t.Fatal("the adapter left the authorized host to probe a linked resource")
	}
	if len(res.Findings) != 0 {
		t.Fatalf("a finding was produced from an off-host resource: %+v", res.Findings[0])
	}
}

func TestClassifyShapes(t *testing.T) {
	cases := []struct {
		raw                  string
		bucket, policy, none bool
	}{
		{raw: "http://h/s3/northwind-backups/?list-type=2", bucket: true},
		{raw: "http://h/cloud/iam/policy", policy: true},
		{raw: "http://h/", none: true},
		{raw: "http://h/profile", none: true},
		{raw: "http://h/storage/exports/", bucket: true},
		{raw: "http://h/anything?acl=1", bucket: true},
	}
	for _, c := range cases {
		u := mustParse(t, c.raw)
		b, p := classify(u)
		if c.none {
			if b || p {
				t.Errorf("%s classified as bucket=%v policy=%v, want neither", c.raw, b, p)
			}
			continue
		}
		if b != c.bucket || p != c.policy {
			t.Errorf("%s: bucket=%v policy=%v, want bucket=%v policy=%v", c.raw, b, p, c.bucket, c.policy)
		}
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
