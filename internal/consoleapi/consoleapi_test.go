package consoleapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/consoleapi"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/readmodel"
	"github.com/dukotah/tyto/internal/state"
)

// fakeApprovals is a read-only pending set. It is NOT an approval mechanism:
// there is no way to clear an entry through it, which is the point.
type fakeApprovals struct{ recs []readmodel.ApprovalRecord }

func (f fakeApprovals) PendingApprovals() []readmodel.ApprovalRecord { return f.recs }

type fixture struct {
	srv        *httptest.Server
	findingID  string
	evidenceID string
	assetKey   string
	assetID    string
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	eng := &engagement.Engagement{
		ID:         "ENG-LAB-1",
		Client:     "tyto proving ground",
		Objectives: []string{"assess the lab web app"},
		Authorization: engagement.Authorization{
			AuthorizedBy: "operator",
			AuthorizedOn: "2026-11-30",
			AgreementRef: "self/lab",
			Mode:         "self-attested",
		},
		Scope: engagement.Scope{
			InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}},
		},
		RoE: engagement.RoE{MaxRisk: "medium", AllowedCategories: []string{"recon"}, MaxRPS: 5},
	}

	st := state.New()
	st.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"})
	st.AddFinding(state.Finding{
		ID: "F-1", Title: "Missing security headers", Severity: state.SeverityLow,
		Target: "http://127.0.0.1:8080/", Tool: "headers", Validated: true,
		FoundAt: time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC),
	})
	st.AddFinding(state.Finding{
		ID: "F-2", Title: "Reflected XSS", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8080/search", Tool: "webinject",
		FoundAt: time.Date(2026, 11, 30, 11, 0, 0, 0, time.UTC),
	})

	ev := evidence.NewMemStore()
	evID := ev.Put(evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/search?q=x", Status: 200})
	ev.Associate("F-2", evID)

	src := &readmodel.Source{
		Eng: eng, St: st, Ev: ev,
		Appr: fakeApprovals{recs: []readmodel.ApprovalRecord{{
			ID: "AP-1", Tool: "kali", Target: "127.0.0.1", Risk: "high",
			Rationale: "verify the shell", Reason: "state-changing command",
			RequestedAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		}}},
		Status: func() string { return "running" },
		Now:    func() time.Time { return time.Date(2026, 11, 30, 12, 30, 0, 0, time.UTC) },
	}

	var key string
	for _, n := range st.Graph() {
		if n.Value == "127.0.0.1" {
			key = n.Key
		}
	}
	if key == "" {
		t.Fatalf("no graph node mirrored for the seeded asset")
	}

	srv := httptest.NewServer(consoleapi.New(src))
	t.Cleanup(srv.Close)
	return fixture{srv: srv, findingID: "F-2", evidenceID: evID, assetKey: key, assetID: readmodel.EncodeKey(key)}
}

func get(t *testing.T, f fixture, path string) (*http.Response, map[string]any) {
	t.Helper()
	resp, err := f.srv.Client().Get(f.srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("GET %s: decode: %v", path, err)
	}
	return resp, body
}

// TestEveryRouteIsContractTested walks the published route table and asserts
// each endpoint answers 200 with the documented envelope. A route added to
// Routes() without a case here fails the test, so the table cannot outrun its
// contract tests.
func TestEveryRouteIsContractTested(t *testing.T) {
	f := newFixture(t)

	concrete := map[string]string{
		"/api/v1/":                       "/api/v1/",
		"/api/v1/run":                    "/api/v1/run",
		"/api/v1/assets":                 "/api/v1/assets",
		"/api/v1/assets/{id}":            "/api/v1/assets/" + f.assetID,
		"/api/v1/findings":               "/api/v1/findings",
		"/api/v1/findings/{id}":          "/api/v1/findings/" + f.findingID,
		"/api/v1/findings/{id}/evidence": "/api/v1/findings/" + f.findingID + "/evidence",
		"/api/v1/approvals":              "/api/v1/approvals",
		"/api/v1/approvals/{id}":         "/api/v1/approvals/AP-1",
		"/api/v1/evidence/{id}":          "/api/v1/evidence/" + f.evidenceID,
	}

	for _, rt := range consoleapi.Routes() {
		path, ok := concrete[rt.Path]
		if !ok {
			t.Fatalf("route %s %s has no contract-test case", rt.Method, rt.Path)
		}
		resp, body := get(t, f, path)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200", path, resp.StatusCode)
			continue
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Errorf("GET %s: content-type %q", path, ct)
		}
		if v := resp.Header.Get("X-Tyto-Api-Version"); v != "v1" {
			t.Errorf("GET %s: version header %q, want v1", path, v)
		}
		if body["api_version"] != "v1" {
			t.Errorf("GET %s: api_version %v, want v1", path, body["api_version"])
		}
		if body["kind"] != rt.Kind {
			t.Errorf("GET %s: kind %v, want %s", path, body["kind"], rt.Kind)
		}
		if _, ok := body["data"]; !ok {
			t.Errorf("GET %s: no data field", path)
		}
		if _, isList := body["count"]; isList != isListKind(rt.Kind) {
			t.Errorf("GET %s: count present=%v for kind %s", path, isList, rt.Kind)
		}
	}
}

func isListKind(kind string) bool {
	switch kind {
	case "index", "asset_list", "finding_list", "evidence_list", "approval_list":
		return true
	}
	return false
}

func TestRunPayload(t *testing.T) {
	f := newFixture(t)
	_, body := get(t, f, "/api/v1/run")
	data := body["data"].(map[string]any)

	if data["engagement_id"] != "ENG-LAB-1" {
		t.Errorf("engagement_id %v", data["engagement_id"])
	}
	if data["status"] != "running" {
		t.Errorf("status %v, want running", data["status"])
	}
	auth := data["authorization"].(map[string]any)
	if auth["self_attested"] != true {
		t.Errorf("self_attested %v, want true", auth["self_attested"])
	}
	scope := data["scope"].(map[string]any)
	if in := scope["in_scope"].([]any); len(in) != 1 {
		t.Fatalf("in_scope %v", in)
	}
	counts := data["counts"].(map[string]any)
	for field, want := range map[string]float64{
		"findings": 2, "validated_findings": 1, "pending_approvals": 1,
	} {
		if counts[field] != want {
			t.Errorf("counts.%s = %v, want %v", field, counts[field], want)
		}
	}
	// Signed-grant material must never appear in a console payload.
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "client_public_key") || strings.Contains(string(raw), "signature") {
		t.Errorf("run payload leaks grant key material: %s", raw)
	}
}

func TestFindingFilters(t *testing.T) {
	f := newFixture(t)

	_, all := get(t, f, "/api/v1/findings")
	if all["count"] != float64(2) {
		t.Fatalf("unfiltered count %v, want 2", all["count"])
	}
	// Severity-descending: high before low.
	first := all["data"].([]any)[0].(map[string]any)
	if first["severity"] != "high" {
		t.Errorf("first finding severity %v, want high (severity-descending)", first["severity"])
	}

	_, high := get(t, f, "/api/v1/findings?severity=HIGH")
	if high["count"] != float64(1) {
		t.Errorf("severity filter count %v, want 1", high["count"])
	}

	_, validated := get(t, f, "/api/v1/findings?validated=true")
	if validated["count"] != float64(1) {
		t.Errorf("validated filter count %v, want 1", validated["count"])
	}

	_, targeted := get(t, f, "/api/v1/findings?target=http://127.0.0.1:8080/search")
	if targeted["count"] != float64(1) {
		t.Errorf("target filter count %v, want 1", targeted["count"])
	}

	resp, body := get(t, f, "/api/v1/findings?validated=maybe")
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad validated value: status %d, want 400", resp.StatusCode)
	}
	if body["kind"] != "error" {
		t.Errorf("bad validated value: kind %v, want error", body["kind"])
	}
}

func TestFindingEvidenceLinkage(t *testing.T) {
	f := newFixture(t)

	_, finding := get(t, f, "/api/v1/findings/"+f.findingID)
	ids := finding["data"].(map[string]any)["evidence_ids"].([]any)
	if len(ids) != 1 || ids[0] != f.evidenceID {
		t.Fatalf("evidence_ids %v, want [%s]", ids, f.evidenceID)
	}

	_, list := get(t, f, "/api/v1/findings/"+f.findingID+"/evidence")
	if list["count"] != float64(1) {
		t.Errorf("finding evidence count %v, want 1", list["count"])
	}

	// A finding with no evidence is an empty list, not a 404.
	resp, empty := get(t, f, "/api/v1/findings/F-1/evidence")
	if resp.StatusCode != http.StatusOK || empty["count"] != float64(0) {
		t.Errorf("F-1 evidence: status %d count %v, want 200/0", resp.StatusCode, empty["count"])
	}
}

func TestAssetDetail(t *testing.T) {
	f := newFixture(t)
	_, body := get(t, f, "/api/v1/assets/"+f.assetID)
	data := body["data"].(map[string]any)
	if data["value"] != "127.0.0.1" {
		t.Errorf("asset value %v", data["value"])
	}
	if data["key"] != f.assetKey {
		t.Errorf("asset key %v, want %v", data["key"], f.assetKey)
	}
	if data["id"] != f.assetID {
		t.Errorf("asset id %v, want %v", data["id"], f.assetID)
	}
	prov := data["provenance"].(map[string]any)
	if prov["action"] == "" {
		t.Errorf("asset provenance is empty: %v", prov)
	}
}

func TestAssetKindFilter(t *testing.T) {
	f := newFixture(t)
	_, all := get(t, f, "/api/v1/assets")
	if all["count"].(float64) < 1 {
		t.Fatalf("asset count %v", all["count"])
	}
	_, none := get(t, f, "/api/v1/assets?kind=form")
	if none["count"] != float64(0) {
		t.Errorf("kind=form count %v, want 0", none["count"])
	}
}

func TestNotFoundIsJSON404(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{
		"/api/v1/findings/NOPE",
		"/api/v1/assets/nope",
		"/api/v1/evidence/nope",
		"/api/v1/approvals/nope",
		"/api/v1/nope",
	} {
		resp, body := get(t, f, path)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", path, resp.StatusCode)
		}
		if body["kind"] != "error" || body["api_version"] != "v1" {
			t.Errorf("GET %s: body %v", path, body)
		}
	}
}

func TestNoRunIsConflictNotError(t *testing.T) {
	src := &readmodel.Source{St: state.New()}
	srv := httptest.NewServer(consoleapi.New(src))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/api/v1/run")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("no engagement: status %d, want 409", resp.StatusCode)
	}

	// Collections still answer, empty, so a console can boot before engage.
	for _, path := range []string{"/api/v1/assets", "/api/v1/findings", "/api/v1/approvals"} {
		r, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || body["count"] != float64(0) {
			t.Errorf("GET %s with no engagement: status %d count %v", path, r.StatusCode, body["count"])
		}
	}
}

// TestNoMutatingRoutes is the read-only guarantee: every documented route is a
// GET, and a write verb on a real path is refused with 405 rather than being
// quietly routed somewhere. The approval gate must stay the only door.
func TestNoMutatingRoutes(t *testing.T) {
	for _, rt := range consoleapi.Routes() {
		if rt.Method != http.MethodGet {
			t.Errorf("route %s %s is not a GET; the v1 API is read-only", rt.Method, rt.Path)
		}
	}

	f := newFixture(t)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, path := range []string{"/api/v1/run", "/api/v1/approvals", "/api/v1/approvals/AP-1", "/api/v1/findings/F-2"} {
			req, err := http.NewRequest(method, f.srv.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := f.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d, want 405", method, path, resp.StatusCode)
			}
			if allow := resp.Header.Get("Allow"); allow != "GET" {
				t.Errorf("%s %s: Allow %q, want GET", method, path, allow)
			}
		}
	}
}

func TestIndexListsEveryRoute(t *testing.T) {
	f := newFixture(t)
	_, body := get(t, f, "/api/v1/")
	data := body["data"].([]any)
	if len(data) != len(consoleapi.Routes()) {
		t.Fatalf("index lists %d routes, table has %d", len(data), len(consoleapi.Routes()))
	}
	seen := map[string]bool{}
	for _, raw := range data {
		r := raw.(map[string]any)
		seen[r["path"].(string)] = true
		if r["view"] == "" {
			t.Errorf("route %v has no console view mapping", r["path"])
		}
	}
	for _, rt := range consoleapi.Routes() {
		if !seen[rt.Path] {
			t.Errorf("index omits %s", rt.Path)
		}
	}
}

func TestResponsesAreNotCacheable(t *testing.T) {
	f := newFixture(t)
	resp, _ := get(t, f, "/api/v1/run")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control %q, want no-store", cc)
	}
}
