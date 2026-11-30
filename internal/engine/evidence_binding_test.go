package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// httpProbeTool is shaped exactly like tyto's real HTTP adapters: it builds its
// own client with a nil Transport and makes a context-carrying request. Nothing
// about evidence is passed to it — which is the point of the seam.
type httpProbeTool struct{ target string }

func (httpProbeTool) Name() string              { return "probe" }
func (httpProbeTool) Category() action.Category { return action.CategoryScan }
func (httpProbeTool) MaxRisk() action.RiskLevel { return action.RiskLow }

func (p httpProbeTool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: "probe", Success: true}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.target+"/vuln?id=1", nil)
	if err != nil {
		return res, err
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	res.Findings = []state.Finding{{
		ID: "F-sqli", Title: "SQL injection", Severity: state.SeverityHigh,
		Target: p.target, Tool: "probe", Validated: true,
	}}
	res.Output = "probed"
	return res, nil
}

// TestFindingsAreBoundToTheirExchanges is the E3 engine half: the engine tags
// each action's context, the installed recorder archives what the tool sends,
// and every finding the action produced cites those exchanges — with no tool
// involvement at all.
func TestFindingsAreBoundToTheirExchanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "you have an error in your SQL syntax")
	}))
	defer srv.Close()
	host := mustHost(t, srv.URL)

	arc := evidence.NewMemStore()
	restore, already := evidence.Install(arc)
	if already {
		t.Fatal("an archive was already installed")
	}
	defer restore()

	eng := &engagement.Engagement{
		ID: "e-evidence", Client: "lab",
		Scope: engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}}},
		RoE:   engagement.RoE{MaxRisk: "medium"},
	}
	reg := tool.NewRegistry()
	reg.MustRegister(httpProbeTool{target: srv.URL})
	g := guard.New(eng, map[string]guard.ToolMeta{"probe": {Category: action.CategoryScan, MaxRisk: action.RiskLow}}, nil)
	st := state.New()
	plan := fmt.Sprintf(`{"actions":[{"tool":"probe","category":"scan","target":%q,"risk":"low","params":{},"rationale":"r"}]}`, host)
	e := New(eng, g, planner.New(&llm.Mock{Responses: []string{plan}}), reg, st,
		audit.NewLog(io.Discard), io.Discard,
		Options{MaxCycles: 1, Evidence: arc})
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if arc.Len() != 1 {
		t.Fatalf("archived %d exchanges, want 1 — the recorder seam is not wired", arc.Len())
	}
	bound := arc.For("F-sqli")
	if len(bound) != 1 {
		t.Fatalf("finding cites %d exchanges, want 1", len(bound))
	}
	rec := bound[0]
	if !strings.Contains(rec.ResponseBody, "SQL syntax") {
		t.Errorf("bound exchange is not the proving response: %q", rec.ResponseBody)
	}
	if rec.Tool != "probe" {
		t.Errorf("exchange tool provenance = %q, want probe", rec.Tool)
	}
	if rec.ActionID == "" {
		t.Error("exchange carries no action provenance")
	}
	// The reverse lookup must agree: the exchange knows which finding cites it.
	if cited := arc.BoundTo(rec.EvidenceID); len(cited) != 1 || cited[0] != "F-sqli" {
		t.Errorf("BoundTo = %v, want [F-sqli]", cited)
	}
}

// TestNoEvidenceOptionLeavesRunUnchanged: with Options.Evidence nil the engine
// must not tag contexts or bind anything — the archive stays empty and the run
// behaves exactly as before the archive existed.
func TestNoEvidenceOptionLeavesRunUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	host := mustHost(t, srv.URL)

	arc := evidence.NewMemStore()
	restore, _ := evidence.Install(arc)
	defer restore()

	eng := &engagement.Engagement{
		ID: "e-no-evidence", Client: "lab",
		Scope: engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}}},
		RoE:   engagement.RoE{MaxRisk: "medium"},
	}
	reg := tool.NewRegistry()
	reg.MustRegister(httpProbeTool{target: srv.URL})
	g := guard.New(eng, map[string]guard.ToolMeta{"probe": {Category: action.CategoryScan, MaxRisk: action.RiskLow}}, nil)
	st := state.New()
	plan := fmt.Sprintf(`{"actions":[{"tool":"probe","category":"scan","target":%q,"risk":"low","params":{},"rationale":"r"}]}`, host)
	e := New(eng, g, planner.New(&llm.Mock{Responses: []string{plan}}), reg, st,
		audit.NewLog(io.Discard), io.Discard, Options{MaxCycles: 1})
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(st.Findings()) != 1 {
		t.Fatalf("the run itself changed: %d findings, want 1", len(st.Findings()))
	}
	if arc.Len() != 0 {
		t.Fatalf("untagged run archived %d exchanges, want 0", arc.Len())
	}
	if len(arc.For("F-sqli")) != 0 {
		t.Fatal("a finding was bound to evidence with archiving off")
	}
}

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}
