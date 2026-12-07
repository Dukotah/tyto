package mcpsrv

import (
	"bytes"
	"context"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/core"
	"github.com/dukotah/tyto/internal/state"
)

// TestMCPSessionIsReplayableFromItsLog is the gap-5 half of phase 1: an
// engagement driven over MCP used to live entirely in one process's heap, so two
// `tyto mcp` processes were two different worlds. Now every observation the
// session makes is a typed event in its hash-chained log, and the world model
// can be rebuilt from that log alone.
//
// This does not yet make two processes share one engagement — that needs claims
// and a shared appender (REDESIGN.md phase 5). It makes it possible, which is
// what phase 1 is for.
func TestMCPSessionIsReplayableFromItsLog(t *testing.T) {
	tl := &fakeTool{
		name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive,
		res: &action.Result{
			Success: true, Output: "200 OK",
			Assets: []state.Asset{{ID: "svc-1", Type: "service", Value: "127.0.0.1:8080", FoundBy: "httpprobe"}},
			Findings: []state.Finding{{
				ID: "F-1", Title: "Missing security header", Severity: state.SeverityLow,
				Target: "http://127.0.0.1:8080/", Tool: "httpprobe", Validated: true,
			}},
			Credentials: []state.Credential{{
				Kind: state.CredToken, Username: "svc", Secret: "plaintext-token-value",
				Target: "127.0.0.1:8080", Source: "http://127.0.0.1:8080/.env",
			}},
		},
	}
	srv, sink := newTestServer(t, tl)

	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "127.0.0.1",
	})
	if isErr {
		t.Fatalf("tyto_execute failed: %s", out)
	}

	live := srv.State()
	if len(live.Findings()) == 0 || len(live.Assets()) == 0 {
		t.Fatalf("the call recorded nothing, so this test would prove nothing: %s", out)
	}

	raw := sink.Bytes()
	if bytes.Contains(raw, []byte("plaintext-token-value")) {
		t.Fatal("the plaintext secret reached the session log")
	}

	replayed, events, err := core.Replay(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("the session wrote no core events — the MCP server is not writing through core")
	}

	// Credentials are the one deliberately lossy part of the log, so compare the
	// rest of the world model and check the credential's descriptors separately.
	if got, want := len(replayed.Findings()), len(live.Findings()); got != want {
		t.Fatalf("replayed %d finding(s), live has %d", got, want)
	}
	if got, want := len(replayed.Assets()), len(live.Assets()); got != want {
		t.Fatalf("replayed %d asset(s), live has %d", got, want)
	}
	rc := replayed.Credentials()
	if len(rc) != 1 {
		t.Fatalf("want 1 replayed credential, got %d", len(rc))
	}
	if rc[0].Secret != "" {
		t.Fatal("a replayed credential must not carry a secret")
	}
	if rc[0].Username != "svc" || rc[0].Target != "127.0.0.1:8080" {
		t.Fatalf("replayed credential lost its descriptors: %+v", rc[0])
	}
	if res, err := core.Verify(bytes.NewReader(raw)); err != nil {
		t.Fatalf("verify: %v", err)
	} else if !res.OK() {
		t.Fatalf("the session log does not verify: %s", res.Summary())
	}
}
