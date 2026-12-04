package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/core"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
	"github.com/dukotah/tyto/internal/tool/builtin/httpprobe"
	"github.com/dukotah/tyto/internal/tool/builtin/webcheck"
)

// TestRunIsReplayableFromItsLog is the dual-write acceptance test for phase 1.
//
// A real run, against a real local server, through the real guard: afterwards the
// world model rebuilt from the audit log ALONE must equal the world model the run
// held in memory. That equality is what "the event log is the source of truth"
// means operationally — and it is the thing that makes two `tyto mcp` processes
// able to share an engagement later, because the engagement now lives in a file
// rather than in one process's heap.
func TestRunIsReplayableFromItsLog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "test-srv/1.0")
		_, _ = w.Write([]byte("<html><title>Demo</title></html>"))
	}))
	defer srv.Close()
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	eng := &engagement.Engagement{
		ID: "replay-lab", Client: "Demo Co",
		Authorization: engagement.Authorization{AuthorizedBy: "Demo CISO", AgreementRef: "REF-REPLAY"},
		Scope:         engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetIP, Value: host}}},
		RoE:           engagement.RoE{MaxRisk: "medium", AllowedCategories: []string{"recon", "scan"}},
	}

	reg := tool.NewRegistry()
	reg.MustRegister(httpprobe.New())
	reg.MustRegister(webcheck.New())
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}

	plan := fmt.Sprintf(`{"actions":[
	  {"tool":"httpprobe","category":"recon","target":%q,"risk":"low","params":{},"rationale":"fingerprint"},
	  {"tool":"webcheck","category":"scan","target":%q,"risk":"low","params":{},"rationale":"safe checks"}
	]}`, srv.URL, srv.URL)

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	alog, closer, err := audit.Open(logPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}

	live := state.New()
	eg := New(eng, guard.New(eng, snap, nil), planner.New(&llm.Mock{Responses: []string{plan}}),
		reg, live, alog, io.Discard, Options{MaxCycles: 1})
	if err := eg.Run(context.Background()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if err := closer(); err != nil {
		t.Fatalf("close log: %v", err)
	}

	if len(live.Findings()) == 0 {
		t.Fatal("the run produced no findings, so this test would prove nothing")
	}

	// The chain the run wrote must still verify: core appends through
	// internal/audit and does not get to weaken it.
	res, err := core.VerifyFile(logPath)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.OK() {
		t.Fatalf("the run's own log does not verify: %s", res.Summary())
	}

	replayed, events, err := core.ReplayFile(logPath)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("the run wrote no core events — the engine is not writing through core")
	}
	if got, want := core.Snapshot(replayed), core.Snapshot(live); got != want {
		t.Fatalf("the world model rebuilt from the log differs from the live one.\n--- live ---\n%s\n--- replayed ---\n%s", want, got)
	}
}
