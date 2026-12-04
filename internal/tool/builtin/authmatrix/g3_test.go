package authmatrix

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/session"
	"github.com/dukotah/tyto/internal/state"
)

// authLab mirrors the authorization plants in proving-ground/lab-vulnapp.py.
// Keep the two in step: the lab is what an end-to-end run exercises, this is
// what the unit suite exercises, and they are deliberately the same app.
//
//	/api/account?id=N   IDOR     authenticates, then trusts the id (BOLA)
//	/api/admin/users    BFLA     checks logged-in, never checks role
//	/internal/metrics   forced   no credential required at all
//	/api/profile        CONTROL  correctly scoped per session (must be refuted)
//	/api/admin/audit    CONTROL  correctly role-checked    (must be refuted)
func authLab(t *testing.T) (*httptest.Server, *methodLog) {
	t.Helper()
	log := &methodLog{}

	identities := map[string]struct {
		user    string
		account int
		role    string
	}{
		"alice": {"alice", 1001, "user"},
		"bob":   {"bob", 1002, "user"},
		"admin": {"admin", 1000, "admin"},
	}
	accounts := map[int]map[string]any{
		1000: {"id": 1000, "owner": "admin", "plan": "internal", "balance_cents": 0},
		1001: {"id": 1001, "owner": "alice", "plan": "business", "balance_cents": 184250, "card_last4": "4242"},
		1002: {"id": 1002, "owner": "bob", "plan": "starter", "balance_cents": 1999, "card_last4": "1881"},
	}
	adminUsers := map[string]any{"users": []any{
		map[string]any{"user": "admin", "role": "admin"},
		map[string]any{"user": "alice", "role": "user"},
		map[string]any{"user": "bob", "role": "user"},
	}}

	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	h := http.NewServeMux()
	who := func(r *http.Request) (string, int, string, bool) {
		c, err := r.Cookie("session")
		if err != nil {
			return "", 0, "", false
		}
		id, ok := identities[c.Value]
		if !ok {
			return "", 0, "", false
		}
		return id.user, id.account, id.role, true
	}

	h.HandleFunc("/api/account", func(w http.ResponseWriter, r *http.Request) {
		if _, _, _, ok := who(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		var id int
		_, _ = fmt.Sscanf(r.URL.Query().Get("id"), "%d", &id)
		acct, ok := accounts[id]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such account"})
			return
		}
		writeJSON(w, http.StatusOK, acct) // never checks ownership
	})
	h.HandleFunc("/api/profile", func(w http.ResponseWriter, r *http.Request) {
		_, acct, _, ok := who(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication required"})
			return
		}
		writeJSON(w, http.StatusOK, accounts[acct])
	})
	h.HandleFunc("/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if _, _, _, ok := who(r); !ok {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		writeJSON(w, http.StatusOK, adminUsers) // never checks role
	})
	h.HandleFunc("/api/admin/audit", func(w http.ResponseWriter, r *http.Request) {
		_, _, role, ok := who(r)
		if !ok || role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin role required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": []any{map[string]any{"who": "admin"}}})
	})
	h.HandleFunc("/internal/metrics", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"queue_depth": 17, "db_host": "10.0.3.14",
			"debug_token": "dbg-7f31aa90"})
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.record(r.Method)
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, log
}

type methodLog struct {
	mu      sync.Mutex
	methods map[string]int
}

func (m *methodLog) record(method string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.methods == nil {
		m.methods = map[string]int{}
	}
	m.methods[method]++
}

func (m *methodLog) snapshot() map[string]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int{}
	for k, v := range m.methods {
		out[k] = v
	}
	return out
}

const labPaths = "/api/account?id=1001,/api/profile,/api/admin/users,/api/admin/audit,/internal/metrics"

func labParams() map[string]string {
	return map[string]string{
		"identity.alice": "session=alice",
		"identity.bob":   "session=bob",
		"identity.admin": "session=admin",
		"admins":         "admin",
		"paths":          labPaths,
	}
}

// ── the done-when: all three planted classes found, by response diff ─────────

func TestAuthMatrixFindsAllThreePlantedClasses(t *testing.T) {
	srv, _ := authLab(t)
	// No archive in a unit test; the tool must not reach for the process-wide one.
	tool := New()
	tool.archive = nil

	res, err := tool.Execute(context.Background(), action.Action{ID: "A1", Target: srv.URL, Params: labParams()})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("not successful: %s", res.Output)
	}

	want := map[string]string{
		"bola":    "/api/account",
		"bfla":    "/api/admin/users",
		"forced":  "/internal/metrics",
		"summary": "",
	}
	got := map[string]state.Finding{}
	for _, f := range res.Findings {
		switch {
		case strings.Contains(f.Title, "object-level"):
			got["bola"] = f
		case strings.Contains(f.Title, "function-level"):
			got["bfla"] = f
		case strings.Contains(f.Title, "Forced browsing"):
			got["forced"] = f
		case strings.Contains(f.Title, "matrix tested"):
			got["summary"] = f
		default:
			t.Errorf("unexpected finding: %s @ %s", f.Title, f.Target)
		}
	}
	for k, path := range want {
		f, ok := got[k]
		if !ok {
			t.Fatalf("planted %s class NOT found; got %d finding(s): %s", k, len(res.Findings), titles(res.Findings))
		}
		if path != "" && !strings.Contains(f.Target, path) {
			t.Errorf("%s reported on %q, want %q", k, f.Target, path)
		}
		if !f.Validated {
			t.Errorf("%s is not marked validated; a recorded response diff IS the validation", k)
		}
	}
	// The validation must be a DIFF, not an inference: both identities' status,
	// size, hash and the similarity ratio have to be in the evidence.
	for _, k := range []string{"bola", "bfla", "forced"} {
		ev := got[k].Evidence
		for _, need := range []string{"status=", "bytes=", "sha256=", "similarity="} {
			if !strings.Contains(ev, need) {
				t.Errorf("%s evidence is missing %q (no response diff recorded):\n%s", k, need, ev)
			}
		}
	}
	if got["bola"].Severity != state.SeverityCritical {
		t.Errorf("cross-tenant object read should be critical, got %q", got["bola"].Severity)
	}
}

func TestAuthMatrixRefutesCorrectlyProtectedEndpoints(t *testing.T) {
	srv, _ := authLab(t)
	tool := New()
	tool.archive = nil
	res, err := tool.Execute(context.Background(), action.Action{ID: "A2", Target: srv.URL, Params: labParams()})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "matrix tested") {
			continue
		}
		if strings.Contains(f.Target, "/api/profile") || strings.Contains(f.Target, "/api/admin/audit") {
			t.Fatalf("FALSE POSITIVE on a correctly-protected endpoint: %s @ %s\n%s", f.Title, f.Target, f.Evidence)
		}
	}
	var summary string
	for _, f := range res.Findings {
		if strings.Contains(f.Title, "matrix tested") {
			summary = f.Evidence
		}
	}
	if !strings.Contains(summary, "/api/profile") || !strings.Contains(summary, "materially different") {
		t.Errorf("the per-identity-scoped control should appear as a refutation:\n%s", summary)
	}
	if !strings.Contains(summary, "was denied") {
		t.Errorf("the role-checked control should appear as a denial refutation:\n%s", summary)
	}
}

// TestAuthMatrixIsGETOnly: a replay must never change state under another
// identity's name, so every request the matrix issues is a GET.
func TestAuthMatrixIsGETOnly(t *testing.T) {
	srv, log := authLab(t)
	tool := New()
	tool.archive = nil
	if _, err := tool.Execute(context.Background(), action.Action{ID: "A3", Target: srv.URL, Params: labParams()}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	methods := log.snapshot()
	if methods["GET"] == 0 {
		t.Fatal("no request reached the lab")
	}
	for m, n := range methods {
		if m != http.MethodGet {
			t.Fatalf("authmatrix issued %d %s request(s); replays are GET-only", n, m)
		}
	}
}

// ── item E6 dependency: identities come from NAMED sessions ──────────────────

func TestAuthMatrixDrivesNamedSessions(t *testing.T) {
	srv, _ := authLab(t)
	host := strings.TrimPrefix(srv.URL, "http://")

	mgr, err := session.New(
		&session.Session{Name: "alice", Host: host, Cookie: "session=alice"},
		&session.Session{Name: "admin", Host: host, Cookie: "session=admin"},
	)
	if err != nil {
		t.Fatalf("session manager: %v", err)
	}
	tool := New()
	tool.archive = nil
	tool.SetSessions(mgr)

	res, err := tool.Execute(context.Background(), action.Action{
		ID: "A4", Target: srv.URL,
		Params: map[string]string{"admins": "admin", "paths": labPaths},
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(res.Output, "4 identities") { // alice, admin, engagement-less, anonymous
		t.Logf("output: %s", res.Output)
	}
	var kinds []string
	for _, f := range res.Findings {
		kinds = append(kinds, f.Title)
	}
	for _, need := range []string{"object-level", "function-level", "Forced browsing"} {
		if !anyContains(kinds, need) {
			t.Fatalf("named sessions did not drive the matrix: %q missing from %v", need, kinds)
		}
	}
}

func TestAuthMatrixWithoutSecondIdentityReportsCoverageGap(t *testing.T) {
	srv, _ := authLab(t)
	tool := New()
	tool.archive = nil
	res, err := tool.Execute(context.Background(), action.Action{ID: "A5", Target: srv.URL,
		Params: map[string]string{"paths": labPaths}})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	// The honest answer is a STATUS, not a finding: with one identity there is
	// no matrix, which says nothing about the target. The gap stays visible in
	// res.Output (and in the coverage ledger and the audit log).
	if len(res.Findings) != 0 {
		t.Fatalf("a coverage gap is not a finding, got %s", titles(res.Findings))
	}
	if !res.Success {
		t.Fatalf("a no-op is still a successful run: %q", res.Err)
	}
	if !strings.Contains(res.Output, "NOT tested") {
		t.Errorf("a coverage gap must not read as a pass: %q", res.Output)
	}
}

// ── item E2 dependency: candidates come from the ARCHIVE ─────────────────────

func TestAuthMatrixReplaysArchivedAuthenticatedExchanges(t *testing.T) {
	srv, _ := authLab(t)
	store := evidence.NewMemStore()
	// An authenticated exchange some other adapter already issued. Its header
	// VALUES are redacted at capture; the presence of Cookie is what marks it
	// as part of the authenticated surface.
	hdr := http.Header{}
	hdr.Set("Cookie", "[redacted]")
	store.Put(evidence.Record{
		Method: http.MethodGet, URL: srv.URL + "/api/account?id=1001", Status: 200,
		Host: strings.TrimPrefix(srv.URL, "http://"), RequestHeaders: hdr,
	})
	store.Put(evidence.Record{
		Method: http.MethodGet, URL: srv.URL + "/internal/metrics", Status: 200,
		Host: strings.TrimPrefix(srv.URL, "http://"),
	})

	tool := New()
	tool.archive = func() evidence.Archive { return store }
	res, err := tool.Execute(context.Background(), action.Action{
		ID: "A6", Target: srv.URL,
		Params: map[string]string{ // NO paths param: the archive supplies them
			"identity.alice": "session=alice",
			"identity.bob":   "session=bob",
		},
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !anyFindingContains(res.Findings, "object-level") {
		t.Fatalf("the archived authenticated exchange was not replayed; findings: %s", titles(res.Findings))
	}
	if !anyFindingContains(res.Findings, "Forced browsing") {
		t.Errorf("the archived anonymous exchange was not replayed; findings: %s", titles(res.Findings))
	}
}

func TestCandidatesStayOnTheTargetHost(t *testing.T) {
	store := evidence.NewMemStore()
	store.Put(evidence.Record{Method: http.MethodGet, URL: "http://other.example/secret", Status: 200,
		Host: "other.example"})
	tool := New()
	tool.archive = func() evidence.Archive { return store }
	got := tool.candidates(action.Action{}, "http://127.0.0.1:9/", "127.0.0.1:9")
	if len(got) != 0 {
		t.Fatalf("an off-target host must never become a candidate: %v", got)
	}
}

// ── the pure diff logic ─────────────────────────────────────────────────────

func TestClassifyRefutesAndProves(t *testing.T) {
	owner := newResponse("alice", 200, []byte(`{"id":1001,"owner":"alice","balance_cents":184250}`))
	same := newResponse("bob", 200, []byte(`{"id":1001,"owner":"alice","balance_cents":184250}`))
	other := newResponse("bob", 200, []byte(`{"id":1002,"owner":"bob","balance_cents":1999}`))
	denied403 := newResponse("bob", 403, []byte(`{"error":"forbidden"}`))
	loginPage := newResponse("bob", 200, []byte(`<html><body>Please sign in to continue to your account</body></html>`))
	thin := newResponse("alice", 200, []byte(`{}`))

	cases := []struct {
		name                        string
		target                      string
		owner, replay               response
		ownerPriv, replayPriv, anon bool
		wantKind                    kind
		wantProven                  bool
	}{
		{name: "identical object under another user is BOLA", target: "http://h/api/account?id=1001",
			owner: owner, replay: same, wantKind: kindBOLA, wantProven: true},
		{name: "anonymous success is forced browsing", target: "http://h/internal/metrics",
			owner: owner, replay: same, anon: true, wantKind: kindForcedBrowsing, wantProven: true},
		{name: "lower role on a function endpoint is BFLA", target: "http://h/api/admin/users",
			owner: owner, replay: same, ownerPriv: true, wantKind: kindBFLA, wantProven: true},
		{name: "explicit denial is refuted", target: "http://h/api/account?id=1001",
			owner: owner, replay: denied403},
		{name: "login body with 200 is refuted", target: "http://h/api/account?id=1001",
			owner: owner, replay: loginPage},
		{name: "different content is refuted", target: "http://h/api/profile",
			owner: owner, replay: other},
		{name: "thin baseline proves nothing", target: "http://h/api/account?id=1001",
			owner: thin, replay: same},
		{name: "shared resource with no object ref is not reported", target: "http://h/api/products",
			owner: owner, replay: same},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := classify(c.target, c.owner, c.replay, c.ownerPriv, c.replayPriv, c.anon)
			if v.Proven != c.wantProven || v.Kind != c.wantKind {
				t.Fatalf("got kind=%q proven=%t (%s), want kind=%q proven=%t",
					v.Kind, v.Proven, v.Reason, c.wantKind, c.wantProven)
			}
			if v.Reason == "" {
				t.Error("every verdict must carry a reason an operator can read")
			}
		})
	}
}

func TestObjectRefDetection(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want bool
	}{
		{"http://h/api/account?id=1001", true},
		{"http://h/api/orders/4711", true},
		{"http://h/api/doc/550e8400-e29b-41d4-a716-446655440000", true},
		{"http://h/api/products", false},
		{"http://h/api/search?q=widget", false},
		{"http://h/api/list?page=2", false},
	} {
		if _, got := objectRef(c.raw); got != c.want {
			t.Errorf("objectRef(%q) = %t, want %t", c.raw, got, c.want)
		}
	}
}

func TestSimilarityBounds(t *testing.T) {
	if s := similarity("a b c", "a b c"); s != 1 {
		t.Errorf("identical bodies = %v, want 1", s)
	}
	if s := similarity("a b c", "x y z"); s != 0 {
		t.Errorf("disjoint bodies = %v, want 0", s)
	}
	if s := similarity(`{"id":1001,"owner":"alice"}`, `{"id":1002,"owner":"bob"}`); s >= simThreshold {
		t.Errorf("two different users' records scored %v, above the %v threshold", s, simThreshold)
	}
}

// ── helpers ─────────────────────────────────────────────────────────────────

func titles(fs []state.Finding) string {
	if len(fs) == 0 {
		return "(none)"
	}
	var out []string
	for _, f := range fs {
		out = append(out, f.Title+" @ "+f.Target)
	}
	return strings.Join(out, " | ")
}

func anyContains(xs []string, sub string) bool {
	for _, x := range xs {
		if strings.Contains(x, sub) {
			return true
		}
	}
	return false
}

func anyFindingContains(fs []state.Finding, sub string) bool {
	for _, f := range fs {
		if strings.Contains(f.Title, sub) {
			return true
		}
	}
	return false
}
