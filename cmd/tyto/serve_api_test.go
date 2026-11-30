package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dukotah/tyto/internal/consoleapi"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/readmodel"
	"github.com/dukotah/tyto/internal/state"
)

func newConsoleAPI(t *testing.T) (*console, *httptest.Server) {
	t.Helper()
	c := &console{pending: map[string]chan bool{}}
	srv := httptest.NewServer(consoleapi.New(consoleReadSource{c: c}))
	t.Cleanup(srv.Close)
	return c, srv
}

func getJSON(t *testing.T, srv *httptest.Server, path string) (int, map[string]any) {
	t.Helper()
	resp, err := srv.Client().Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("GET %s: decode: %v", path, err)
	}
	return resp.StatusCode, body
}

// TestConsoleAPIReflectsLiveConsoleState: the adapter must re-read the console
// on every call, because engage/clear swap the engagement and state pointers.
func TestConsoleAPIReflectsLiveConsoleState(t *testing.T) {
	c, srv := newConsoleAPI(t)

	if status, _ := getJSON(t, srv, "/api/v1/run"); status != http.StatusConflict {
		t.Errorf("idle console: /run status %d, want 409 (no engagement loaded)", status)
	}

	c.mu.Lock()
	c.eng = &engagement.Engagement{
		ID:     "ENG-LIVE",
		Client: "lab",
		Scope:  engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}}},
		RoE:    engagement.RoE{MaxRisk: "low"},
	}
	c.st = state.New()
	c.st.AddFinding(state.Finding{ID: "F-1", Title: "open port", Severity: state.SeverityInfo, Target: "127.0.0.1"})
	c.running = true
	c.mu.Unlock()

	status, body := getJSON(t, srv, "/api/v1/run")
	if status != http.StatusOK {
		t.Fatalf("/run status %d after engage, want 200", status)
	}
	data := body["data"].(map[string]any)
	if data["engagement_id"] != "ENG-LIVE" {
		t.Errorf("engagement_id %v, want ENG-LIVE", data["engagement_id"])
	}
	if data["status"] != "running" {
		t.Errorf("status %v, want running", data["status"])
	}
	if _, f := getJSON(t, srv, "/api/v1/findings"); f["count"] != float64(1) {
		t.Errorf("findings count %v, want 1", f["count"])
	}
}

// TestConsoleApprovalsAreReadOnlyAndTrackThePendingSet: the read side reports
// what is waiting, and reports nothing once the authoritative pending channel
// is gone. It has no path to approve.
func TestConsoleApprovalsAreReadOnlyAndTrackThePendingSet(t *testing.T) {
	c, srv := newConsoleAPI(t)

	if _, body := getJSON(t, srv, "/api/v1/approvals"); body["count"] != float64(0) {
		t.Errorf("idle approvals count %v, want 0", body["count"])
	}

	ch := make(chan bool, 1)
	c.mu.Lock()
	c.pending["act-1"] = ch
	c.pendingMeta = map[string]readmodel.ApprovalRecord{"act-1": {
		ID: "act-1", Tool: "kali", Target: "127.0.0.1", Risk: "high",
		Rationale: "verify the finding", Reason: "action requires operator approval",
	}}
	c.mu.Unlock()

	_, body := getJSON(t, srv, "/api/v1/approvals")
	if body["count"] != float64(1) {
		t.Fatalf("approvals count %v, want 1", body["count"])
	}
	rec := body["data"].([]any)[0].(map[string]any)
	if rec["id"] != "act-1" || rec["tool"] != "kali" {
		t.Errorf("approval record %v", rec)
	}

	if status, _ := getJSON(t, srv, "/api/v1/approvals/act-1"); status != http.StatusOK {
		t.Errorf("approval detail status %d, want 200", status)
	}

	// A write verb cannot reach the gate through this API.
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/approvals/act-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/v1/approvals/act-1: status %d, want 405", resp.StatusCode)
	}
	select {
	case v := <-ch:
		t.Fatalf("the read API delivered an approval decision (%v) — it must not be able to", v)
	default:
	}

	// Once the live channel is gone, the stale read-side record is not reported.
	c.mu.Lock()
	delete(c.pending, "act-1")
	c.mu.Unlock()
	if _, after := getJSON(t, srv, "/api/v1/approvals"); after["count"] != float64(0) {
		t.Errorf("approvals count %v after the channel went away, want 0", after["count"])
	}
}
