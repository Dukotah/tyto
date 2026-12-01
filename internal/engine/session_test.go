package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/planner"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/session"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// cleanTool is the failure mode item E6 exists to end: an adapter that is
// handed an expired session, sees a login page, finds nothing, and reports
// success with zero findings. Indistinguishable from a healthy app.
type cleanTool struct {
	cookieSeen string
}

func (*cleanTool) Name() string              { return "authscan" }
func (*cleanTool) Category() action.Category { return action.CategoryScan }
func (*cleanTool) MaxRisk() action.RiskLevel { return action.RiskLow }

func (c *cleanTool) Execute(_ context.Context, a action.Action) (action.Result, error) {
	c.cookieSeen = a.Cookie
	return action.Result{ActionID: a.ID, Tool: "authscan", Success: true, Output: "no issues found"}, nil
}

func sessionEngine(t *testing.T, mgr *session.Manager, tl tool.Tool, out io.Writer) (*Engine, *state.State) {
	t.Helper()
	eng := &engagement.Engagement{
		ID: "e-session", Client: "lab",
		Scope: engagement.Scope{InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}}},
		RoE:   engagement.RoE{MaxRisk: "medium"},
	}
	reg := tool.NewRegistry()
	reg.MustRegister(tl)
	g := guard.New(eng, map[string]guard.ToolMeta{tl.Name(): {Category: action.CategoryScan, MaxRisk: action.RiskLow}}, nil)
	st := state.New()
	plan := fmt.Sprintf(`{"actions":[{"tool":%q,"category":"scan","target":"127.0.0.1","risk":"low","params":{},"rationale":"r"}]}`, tl.Name())
	e := New(eng, g, planner.New(&llm.Mock{Responses: []string{plan}}), reg, st,
		audit.NewLog(io.Discard), out, Options{MaxCycles: 1, Sessions: mgr})
	return e, st
}

// loginApp is an app whose session has already expired and whose /login is
// broken, so the session cannot be renewed: the dead case.
func deadSessionManager(t *testing.T) (*session.Manager, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<h1>Sign in</h1>") // HTTP 200 with a login page
	}))
	mgr, err := session.New(&session.Session{
		Name: "portal-admin", Host: "127.0.0.1", Cookie: "session=expired",
		Liveness: session.Probe{URL: srv.URL + "/account", DeadIfBodyContains: "Sign in"},
	})
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	return mgr, srv.Close
}

// E6's done-when at the engine level: the action STILL RUNS (no new gating) and
// its clean, empty result is annotated as unauthenticated.
func TestDeadSessionAnnotatesTheResultAndStillRunsTheAction(t *testing.T) {
	mgr, closeSrv := deadSessionManager(t)
	defer closeSrv()

	var out strings.Builder
	tl := &cleanTool{}
	e, _ := sessionEngine(t, mgr, tl, &out)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	log := out.String()
	// The action ran: a dead session is a warning, never a denial.
	if !strings.Contains(log, "authscan") {
		t.Fatalf("the action did not run:\n%s", log)
	}
	if strings.Contains(log, "DENY") || strings.Contains(log, "denied") {
		t.Errorf("a dead session produced a denial — E6 must not add gating:\n%s", log)
	}
	// And the operator was told, loudly, twice: at admit and on the result.
	if !strings.Contains(log, "is DEAD") {
		t.Errorf("no dead-session warning at admit:\n%s", log)
	}
	if !strings.Contains(log, "SESSION DEAD") || !strings.Contains(log, "UNAUTHENTICATED") {
		t.Errorf("the clean-but-empty result was not annotated:\n%s", log)
	}
	if !strings.Contains(log, "no issues found") {
		t.Errorf("the tool's own output was lost:\n%s", log)
	}
}

// A live session is injected as the action's cookie, silently and without
// warnings — the no-friction path.
func TestLiveSessionIsInjectedWithoutNoise(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<h1>Welcome, admin</h1>")
	}))
	defer srv.Close()
	mgr, err := session.New(&session.Session{
		Name: "portal-admin", Host: "127.0.0.1", Cookie: "session=good",
		Liveness: session.Probe{URL: srv.URL + "/account", ExpectStatus: []int{200}, ExpectBodyContains: "Welcome"},
	})
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}

	var out strings.Builder
	tl := &cleanTool{}
	e, _ := sessionEngine(t, mgr, tl, &out)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if tl.cookieSeen != "session=good" {
		t.Errorf("tool ran with cookie %q, want the managed session's", tl.cookieSeen)
	}
	log := out.String()
	if strings.Contains(log, "DEAD") {
		t.Errorf("a live session produced a dead warning:\n%s", log)
	}
	if strings.Contains(log, "session=good") {
		t.Errorf("the run log printed the credential:\n%s", log)
	}
}

// With no session manager, nothing changes at all — the default path is
// byte-for-byte the old behaviour.
func TestNoSessionManagerChangesNothing(t *testing.T) {
	var out strings.Builder
	tl := &cleanTool{}
	e, _ := sessionEngine(t, nil, tl, &out)
	if err := e.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	log := out.String()
	if strings.Contains(log, "SESSION") || strings.Contains(log, "session") {
		t.Errorf("a run with no session manager mentioned sessions:\n%s", log)
	}
	if tl.cookieSeen != "" {
		t.Errorf("a cookie appeared from nowhere: %q", tl.cookieSeen)
	}
}
