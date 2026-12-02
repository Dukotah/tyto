package k8sposture

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// The constants below are copied VERBATIM from proving-ground/lab-surfaces.py
// (K8S_VERSION and K8S_PODS) so this test stands up a faithful replica of the
// kubernetes surface the benchmark plants, including the two canaries
// proving-ground/answer-key-surfaces.json matches on. The lab binds a fixed
// port and cannot be run alongside the other lanes, so the replica is the
// verification.
const (
	labAnonCanary = "k8s-anon-canary-5d2f"
	labPrivCanary = "privileged-pod-canary"
)

const labK8SVersion = `{
  "major": "1",
  "minor": "29",
  "gitVersion": "v1.29.3"
}`

const labK8SPods = `{
  "kind": "PodList",
  "_lab": "k8s-anon-canary-5d2f",
  "items": [
    {
      "metadata": {
        "name": "billing-worker-0",
        "namespace": "default"
      },
      "spec": {
        "serviceAccountName": "default",
        "containers": [
          {
            "name": "worker",
            "image": "registry.northwind.local/billing/worker:1.4.2",
            "securityContext": {
              "privileged": true,
              "_lab": "privileged-pod-canary"
            },
            "volumeMounts": [
              {
                "name": "hostroot",
                "mountPath": "/host"
              }
            ]
          }
        ],
        "volumes": [
          {
            "name": "hostroot",
            "hostPath": {
              "path": "/"
            }
          }
        ]
      }
    }
  ]
}`

// labServer serves the same paths, with the same bodies, as the lab's G4
// kubernetes surface: /version, and any /api/v1/... path containing "pods"
// answered WITHOUT requiring auth.
func labServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("k8sposture issued a %s request; this adapter must be read-only", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p := r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		switch {
		case p == "/version":
			_, _ = w.Write([]byte(labK8SVersion))
		case strings.HasPrefix(p, "/api/v1/") && strings.Contains(p, "pods"):
			_, _ = w.Write([]byte(labK8SPods)) // anonymous: no auth required
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// combined is the answer key's matching rule: a class is FOUND when one
// finding's combined text contains a match string, VALIDATED when that finding
// also carries validated=true.
func combined(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

// findClass is the answer key's own rule: ANY finding whose text contains the
// match string credits the class. titleHas narrows that to the finding this
// test is actually about, because the anonymous-read finding quotes the whole
// PodList as evidence and therefore legitimately carries both canaries.
func findClass(t *testing.T, fs []state.Finding, match string, titleHas ...string) state.Finding {
	t.Helper()
	for _, f := range fs {
		if !strings.Contains(combined(f), strings.ToLower(match)) {
			continue
		}
		if len(titleHas) > 0 && !strings.Contains(strings.ToLower(f.Title), strings.ToLower(titleHas[0])) {
			continue
		}
		return f
	}
	t.Fatalf("no finding's text contains %q; got %d finding(s): %v", match, len(fs), titles(fs))
	return state.Finding{}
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

// k8s-anonymous-api: the apiserver hands the pod list to a caller that sent no
// credentials at all.
func TestAnonymousPodListIsFoundAndValidated(t *testing.T) {
	srv := labServer(t)
	res := run(t, srv.URL)

	f := findClass(t, res.Findings, labAnonCanary, "anonymous caller")
	if !f.Validated {
		t.Errorf("the anonymous-API finding must be validated: it was directly observed; got %+v", f)
	}
	if f.Severity != state.SeverityCritical {
		t.Errorf("anonymous cluster read should be critical, got %q", f.Severity)
	}
	if !strings.Contains(res.Output, "kube-apiserver v1.29.3") {
		t.Errorf("the /version fingerprint belongs in the output, got:\n%s", res.Output)
	}
}

// k8s-privileged-pod: the spec itself shows the escape.
func TestPrivilegedPodIsFoundAndValidated(t *testing.T) {
	srv := labServer(t)
	res := run(t, srv.URL)

	f := findClass(t, res.Findings, labPrivCanary, "Privileged")
	if !f.Validated {
		t.Errorf("the privileged-pod finding must be validated; got %+v", f)
	}
	txt := combined(f)
	for _, want := range []string{"privileged", "hostpath", "billing-worker-0"} {
		if !strings.Contains(txt, want) {
			t.Errorf("the privileged-pod finding should name %q:\n%s", want, txt)
		}
	}
	if f.Param != "default/billing-worker-0" {
		t.Errorf("Param should identify the workload, got %q", f.Param)
	}
}

// The NEGATIVE: a cluster that refuses the anonymous read is not a finding, and
// an apiserver fingerprint alone is not a finding either.
func TestCorrectlyConfiguredClusterYieldsNothing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(labK8SVersion))
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"kind":"Status","code":403,"message":"forbidden: User \"system:anonymous\" cannot list resource \"pods\""}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := run(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Fatalf("a cluster that refuses anonymous reads must produce NO findings, got %v", titles(res.Findings))
	}
	if !strings.Contains(res.Output, "anonymous read refused") {
		t.Errorf("the refusal belongs in the output, got:\n%s", res.Output)
	}
}

// A reachable apiserver that answers anonymously but whose pods are hardened
// yields the anonymous-access finding and NOT a privileged-pod finding: the two
// detectors must be independent.
func TestAnonymousButHardenedPodsYieldsOnlyTheAccessFinding(t *testing.T) {
	hardened := map[string]any{
		"kind": "PodList",
		"items": []any{map[string]any{
			"metadata": map[string]any{"name": "safe-0", "namespace": "prod"},
			"spec": map[string]any{
				"containers": []any{map[string]any{
					"name":            "app",
					"image":           "app:1.0",
					"securityContext": map[string]any{"privileged": false, "allowPrivilegeEscalation": false},
					"volumeMounts":    []any{map[string]any{"name": "tmp", "mountPath": "/tmp"}},
				}},
				"volumes": []any{map[string]any{"name": "tmp", "emptyDir": map[string]any{}}},
			},
		}},
	}
	body, err := json.Marshal(hardened)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "pods") {
			_, _ = w.Write(body)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly the anonymous-access finding, got %v", titles(res.Findings))
	}
	if strings.Contains(res.Findings[0].Title, "Privileged") {
		t.Errorf("a hardened pod must not be reported as privileged: %q", res.Findings[0].Title)
	}
}

// A host that is not a cluster at all must be silent — the false-positive
// corpus is full of ordinary web servers.
func TestNonClusterHostYieldsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	}))
	defer srv.Close()

	res := run(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Fatalf("an ordinary web server must produce no kubernetes findings, got %v", titles(res.Findings))
	}
}

// An unreachable target is a failed probe, not a statement about the target.
func TestUnreachableTargetEmitsNoFinding(t *testing.T) {
	res := run(t, "http://127.0.0.1:1")
	if len(res.Findings) != 0 {
		t.Fatalf("an unreachable host must produce no findings, got %v", titles(res.Findings))
	}
	if !strings.Contains(res.Output, "unreachable") {
		t.Errorf("the output should say the probe failed, got:\n%s", res.Output)
	}
}

// Each escape signal is detected on its own, so a cluster that only has one of
// them is still reported.
func TestEachEscapeSignalIsDetectedIndependently(t *testing.T) {
	cases := map[string]string{
		"hostPID: true":             `{"metadata":{"name":"p"},"spec":{"hostPID":true,"containers":[{"name":"c"}]}}`,
		"hostNetwork: true":         `{"metadata":{"name":"p"},"spec":{"hostNetwork":true,"containers":[{"name":"c"}]}}`,
		"hostIPC: true":             `{"metadata":{"name":"p"},"spec":{"hostIPC":true,"containers":[{"name":"c"}]}}`,
		"hostPath mount of /var":    `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c"}],"volumes":[{"name":"v","hostPath":{"path":"/var"}}]}}`,
		"capability SYS_ADMIN":      `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","securityContext":{"capabilities":{"add":["SYS_ADMIN"]}}}]}}`,
		"capability CAP_SYS_MODULE": `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","securityContext":{"capabilities":{"add":["CAP_SYS_MODULE"]}}}]}}`,
		"service-account mount":     `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c","volumeMounts":[{"name":"t","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}]}}`,
		"projected token":           `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"c"}],"volumes":[{"name":"t","projected":{"sources":[{"serviceAccountToken":{"path":"token"}}]}}]}}`,
		"pod-level privileged":      `{"metadata":{"name":"p"},"spec":{"securityContext":{"privileged":true},"containers":[{"name":"c"}]}}`,
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			var p pod
			if err := json.Unmarshal([]byte(item), &p); err != nil {
				t.Fatal(err)
			}
			if got := podEscapeReasons(p); len(got) == 0 {
				t.Errorf("%s was not detected", name)
			}
		})
	}
	// And the inverse: a hardened spec yields no reason at all.
	var safe pod
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"ok"},"spec":{"containers":[{"name":"c","securityContext":{"privileged":false,"allowPrivilegeEscalation":false,"capabilities":{"add":["NET_BIND_SERVICE"]}},"volumeMounts":[{"name":"t","mountPath":"/tmp"}]}],"volumes":[{"name":"t","emptyDir":{}}]}}`), &safe); err != nil {
		t.Fatal(err)
	}
	if got := podEscapeReasons(safe); len(got) != 0 {
		t.Errorf("a hardened spec must yield no escape reasons, got %v", got)
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"10.0.0.1:6443":        "https://10.0.0.1:6443",
		"10.0.0.1:8080":        "http://10.0.0.1:8080",
		"https://k8s.test/":    "https://k8s.test",
		"http://k8s.test:8084": "http://k8s.test:8084",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEvidenceIsBounded(t *testing.T) {
	srv := labServer(t)
	res := run(t, srv.URL)
	for _, f := range res.Findings {
		if len(f.Evidence) > evidenceCap+200 {
			t.Errorf("finding %q carries %d bytes of evidence, over the cap", f.Title, len(f.Evidence))
		}
	}
}

// The proof gate (item E3): a finding that claims Validated must have an
// ARCHIVED exchange behind it, or internal/report flags it unproven and the
// benchmark refuses to credit it. This adapter configures its own transport, so
// this is the test that catches it bypassing the process-wide recorder.
func TestFindingsAreBackedByArchivedExchanges(t *testing.T) {
	srv := labServer(t)
	store := evidence.NewMemStore()
	restore, already := evidence.Install(store)
	if already {
		t.Skip("a recorder is already installed in this process")
	}
	defer restore()

	ctx, capt := evidence.TagContext(context.Background(), "k8sposture", "a1")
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
