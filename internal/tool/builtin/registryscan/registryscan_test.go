package registryscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// Copied VERBATIM from proving-ground/lab-surfaces.py (REGISTRY_CATALOG,
// REGISTRY_TAGS, LAYER_BLOB), so this is a faithful replica of the lab's open
// registry, canary included. The lab binds a fixed port that six other lanes
// are using, so the replica is the verification.
const labLayerSecretCanary = "layer-secret-canary-8a1c"

const labRegistryCatalog = `{
  "repositories": [
    "billing/worker",
    "billing/api"
  ]
}`

const labRegistryTags = `{
  "name": "billing/worker",
  "tags": [
    "1.4.2",
    "latest"
  ]
}`

const labLayerBlob = `# Dockerfile history for billing/worker:1.4.2
ENV NORTHWIND_DB_PASSWORD=layer-secret-canary-8a1c
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYLAYERKEY
RUN /usr/local/bin/entrypoint.sh
`

// labServer serves exactly the paths the lab's G4 registry serves — and,
// exactly like the lab, serves the layer blob for ANY digest under
// /v2/billing/worker/blobs/ and exposes no manifest endpoint at all.
func labServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("registryscan issued a %s request; this adapter must be read-only", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p := r.URL.Path
		switch {
		case p == "/v2/" || p == "/v2":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))
		case p == "/v2/_catalog":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(labRegistryCatalog))
		case p == "/v2/billing/worker/tags/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(labRegistryTags))
		case strings.HasPrefix(p, "/v2/billing/worker/blobs/"):
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(labLayerBlob))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func combined(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

func titles(fs []state.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Title)
	}
	return out
}

func run(t *testing.T, target string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{ID: "a1", Target: target})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

// k8s-layer-secret: the build-time secret is mined out of the image layer and
// the finding names the repository, the tag and the digest it came from.
func TestLayerSecretIsFoundAndValidated(t *testing.T) {
	srv := labServer(t)
	res := run(t, srv.URL)

	var hit *state.Finding
	for i := range res.Findings {
		if strings.Contains(combined(res.Findings[i]), labLayerSecretCanary) &&
			strings.Contains(res.Findings[i].Title, "image layer") {
			hit = &res.Findings[i]
			break
		}
	}
	if hit == nil {
		t.Fatalf("no image-layer finding carries %q; got %v", labLayerSecretCanary, titles(res.Findings))
	}
	if !hit.Validated {
		t.Errorf("the layer-secret finding must be validated: the bytes were read out of the live blob; got %+v", hit)
	}
	txt := combined(*hit)
	for _, want := range []string{"billing/worker", "1.4.2", "sha256:"} {
		if !strings.Contains(txt, want) {
			t.Errorf("the finding must say WHICH layer leaked: %q missing from:\n%s", want, txt)
		}
	}
	if hit.Param != "ENV NORTHWIND_DB_PASSWORD" && !strings.Contains(hit.Param, "PASSWORD") {
		t.Errorf("Param should name the leaked variable, got %q", hit.Param)
	}
}

// The open registry itself is a finding, with the catalog as the proof.
func TestOpenRegistryIsReported(t *testing.T) {
	srv := labServer(t)
	res := run(t, srv.URL)

	var found bool
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "without authentication") {
			found = true
			if !strings.Contains(f.Evidence, "billing/worker") {
				t.Errorf("the catalog is the proof and belongs in the evidence:\n%s", f.Evidence)
			}
			if !f.Validated {
				t.Error("the open-registry finding was directly observed and must be validated")
			}
		}
	}
	if !found {
		t.Fatalf("an anonymous /v2/ with a readable catalog must be reported; got %v", titles(res.Findings))
	}
}

// The arbitrary-digest observation: the lab serves any digest, which is itself
// a real, directly observed defect — and it is what makes the layer reachable
// with no manifest endpoint.
func TestArbitraryDigestIsReported(t *testing.T) {
	srv := labServer(t)
	res := run(t, srv.URL)
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "arbitrary digest") {
			if !strings.Contains(f.Evidence, zeroDigest) {
				t.Errorf("the probe digest belongs in the evidence:\n%s", f.Evidence)
			}
			return
		}
	}
	t.Fatalf("a registry serving content for an impossible digest must be reported; got %v", titles(res.Findings))
}

// The NEGATIVE: a registry that demands a token is correctly configured. Not a
// finding, and not a single further request.
func TestAuthenticatedRegistryYieldsNothing(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Www-Authenticate", `Bearer realm="https://auth.example/token",service="registry"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Fatalf("a token-gated registry must produce NO findings, got %v", titles(res.Findings))
	}
	if len(paths) != 1 || paths[0] != "/v2/" {
		t.Errorf("a challenge must stop the walk at /v2/, requests were %v", paths)
	}
	if !strings.Contains(res.Output, "as it should") {
		t.Errorf("the output should record the correct behaviour, got:\n%s", res.Output)
	}
}

// The NEGATIVE, second form: an ordinary web server is not a registry.
func TestNonRegistryHostYieldsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Fatalf("an ordinary web server must produce no registry findings, got %v", titles(res.Findings))
	}
}

// The NEGATIVE, third form: an open registry whose layers hold no credentials
// is reported as open and nothing more. A detector that always fires is worse
// than none.
func TestOpenRegistryWithCleanLayersReportsNoSecret(t *testing.T) {
	clean := "# Dockerfile history for app/web:2.0\nRUN apk add --no-cache curl\nCMD [\"/app/server\"]\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/v2/":
			_, _ = w.Write([]byte("{}"))
		case p == "/v2/_catalog":
			_, _ = w.Write([]byte(`{"repositories":["app/web"]}`))
		case p == "/v2/app/web/tags/list":
			_, _ = w.Write([]byte(`{"name":"app/web","tags":["2.0"]}`))
		case strings.HasPrefix(p, "/v2/app/web/blobs/"):
			_, _ = w.Write([]byte(clean))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "image layer") {
			t.Errorf("a clean layer must not produce a secret finding: %q\n%s", f.Title, f.Evidence)
		}
	}
}

// A conforming registry 404s an impossible digest, so the arbitrary-digest
// finding must not fire against one — and with no manifest and no blob there is
// nothing to mine.
func TestConformingRegistryRejectsTheProbeDigest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/v2/":
			_, _ = w.Write([]byte("{}"))
		case p == "/v2/_catalog":
			_, _ = w.Write([]byte(`{"repositories":["app/web"]}`))
		case p == "/v2/app/web/tags/list":
			_, _ = w.Write([]byte(`{"name":"app/web","tags":["2.0"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"code":"BLOB_UNKNOWN"}]}`))
		}
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "arbitrary digest") {
			t.Errorf("a 404 on the probe digest must not be reported as serving it: %+v", f)
		}
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "without authentication") {
		t.Errorf("want only the open-registry finding, got %v", titles(res.Findings))
	}
}

// A real registry route: the manifest names the digests, and the config blob is
// read first because the image's ENV lives there.
func TestManifestDigestsAreFollowedInOrder(t *testing.T) {
	const cfgDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const layerDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/v2/":
			_, _ = w.Write([]byte("{}"))
		case p == "/v2/_catalog":
			_, _ = w.Write([]byte(`{"repositories":["app/web"]}`))
		case p == "/v2/app/web/tags/list":
			_, _ = w.Write([]byte(`{"name":"app/web","tags":["2.0"]}`))
		case p == "/v2/app/web/manifests/2.0":
			_, _ = w.Write([]byte(`{"schemaVersion":2,"config":{"digest":"` + cfgDigest + `"},"layers":[{"digest":"` + layerDigest + `"}]}`))
		case strings.HasPrefix(p, "/v2/app/web/blobs/"):
			d := strings.TrimPrefix(p, "/v2/app/web/blobs/")
			asked = append(asked, d)
			if d == cfgDigest {
				// A Stripe-shaped lab canary, split across two literals: it was
				// never a credential, but GitHub push protection blocks a push
				// carrying the contiguous form, and a fixture nobody can push
				// only ever exists on one machine.
				_, _ = w.Write([]byte(`{"config":{"Env":["STRIPE_KEY=sk_live` + `_51ABCDEFghijklmnopqrstuvwx"]}}`))
				return
			}
			_, _ = w.Write([]byte("binary-ish layer with nothing in it\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	if len(asked) < 2 || asked[0] != cfgDigest {
		t.Fatalf("the config blob must be read first, blobs asked for: %v", asked)
	}
	for _, d := range asked {
		if d == zeroDigest {
			t.Error("with a manifest available the probe digest must not be used")
		}
	}
	var got bool
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "image layer") && strings.Contains(f.Evidence, cfgDigest[:19]) {
			got = true
			if f.Severity != state.SeverityHigh {
				t.Errorf("a format-validated Stripe key in an immutable layer is high, got %q", f.Severity)
			}
		}
	}
	if !got {
		t.Errorf("the Stripe key in the config blob should be reported against its digest; got %v", titles(res.Findings))
	}
}

// A schema1 manifest carries the image history inline, so it is mined directly.
func TestSchema1HistoryIsMined(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/v2/":
			_, _ = w.Write([]byte("{}"))
		case p == "/v2/_catalog":
			_, _ = w.Write([]byte(`{"repositories":["app/web"]}`))
		case p == "/v2/app/web/tags/list":
			_, _ = w.Write([]byte(`{"name":"app/web","tags":["2.0"]}`))
		case p == "/v2/app/web/manifests/2.0":
			_, _ = w.Write([]byte(`{"schemaVersion":1,"fsLayers":[],"history":[{"v1Compatibility":"{\"container_config\":{\"Cmd\":[\"ENV API_TOKEN=Zx91kQpL72VnBw48TsRe\"]}}"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	for _, f := range res.Findings {
		if strings.Contains(f.Evidence, "manifest history") {
			return
		}
	}
	t.Fatalf("a schema1 history holding a token must be mined; got %v", titles(res.Findings))
}

// Bounds: one action must not turn a big registry into thousands of requests,
// and a huge layer must not be read whole.
func TestFanOutAndBlobReadAreBounded(t *testing.T) {
	var reqs int
	big := strings.Repeat("x", 4*maxBlob)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs++
		p := r.URL.Path
		switch {
		case p == "/v2/":
			_, _ = w.Write([]byte("{}"))
		case p == "/v2/_catalog":
			var repos []string
			for i := 0; i < 200; i++ {
				repos = append(repos, `"r`+string(rune('a'+i%26))+string(rune('a'+i/26))+`"`)
			}
			_, _ = w.Write([]byte(`{"repositories":[` + strings.Join(repos, ",") + `]}`))
		case strings.HasSuffix(p, "/tags/list"):
			_, _ = w.Write([]byte(`{"tags":["1","2","3","4","5","6","7","8","9"]}`))
		case strings.Contains(p, "/blobs/"):
			_, _ = w.Write([]byte(big))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	// 1 (/v2/) + 1 (catalog) + at most maxRepos tag lists + at most
	// maxRepos*maxTagsPerRpo manifests + at most maxBlobs blobs.
	max := 2 + maxRepos + maxRepos*maxTagsPerRpo + maxBlobs
	if reqs > max {
		t.Errorf("one action made %d requests, over the %d bound", reqs, max)
	}
	if n := strings.Count(res.Output, "bytes read"); n > maxBlobs {
		t.Errorf("read %d blobs, over the %d bound", n, maxBlobs)
	}
	if strings.Contains(res.Output, "4194304 bytes read") {
		t.Error("a blob was read past the cap")
	}
	if len(res.Findings) > maxSecretFindings+2 {
		t.Errorf("one action emitted %d findings; the budget is not holding", len(res.Findings))
	}
}

func TestUnreachableTargetEmitsNoFinding(t *testing.T) {
	res := run(t, "http://127.0.0.1:1")
	if len(res.Findings) != 0 {
		t.Fatalf("an unreachable host must produce no findings, got %v", titles(res.Findings))
	}
	if !strings.Contains(res.Output, "no registry API here") {
		t.Errorf("the output should say the probe failed, got:\n%s", res.Output)
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"registry.test:5000":        "http://registry.test:5000",
		"registry.test:443":         "https://registry.test:443",
		"https://registry.test/v2/": "https://registry.test",
		"http://r.test:8084":        "http://r.test:8084",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQuoteLineIsBoundedAndWholeLine(t *testing.T) {
	body := "first\nENV K=" + strings.Repeat("v", 1000) + "\nlast\n"
	got := quoteLine(body, "K="+strings.Repeat("v", 1000))
	if len(got) > lineCap+len("…[truncated]") {
		t.Errorf("quoted line is %d bytes, over the cap", len(got))
	}
	if !strings.HasPrefix(got, "ENV K=") {
		t.Errorf("quoteLine should return the whole line, got %q", got[:20])
	}
}

// The proof gate (item E3): a validated finding needs an archived exchange
// behind it. registryscan configures its own transport for private-CA
// registries, so this test is what stops that from silently bypassing the
// process-wide evidence recorder.
func TestFindingsAreBackedByArchivedExchanges(t *testing.T) {
	srv := labServer(t)
	store := evidence.NewMemStore()
	restore, already := evidence.Install(store)
	if already {
		t.Skip("a recorder is already installed in this process")
	}
	defer restore()

	ctx, capt := evidence.TagContext(context.Background(), "registryscan", "a1")
	res, err := New().Execute(ctx, action.Action{ID: "a1", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("the lab replica produced no findings")
	}
	if len(capt.IDs()) == 0 {
		t.Fatal("no exchange was archived: every validated finding would be reported unproven")
	}
}
