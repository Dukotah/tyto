package mcpsrv

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// ---- fixtures -------------------------------------------------------------

type fakeTool struct {
	name   string
	cat    action.Category
	risk   action.RiskLevel
	out    string
	res    *action.Result
	gated  bool
	called int
}

func (f *fakeTool) Name() string              { return f.name }
func (f *fakeTool) Category() action.Category { return f.cat }
func (f *fakeTool) MaxRisk() action.RiskLevel { return f.risk }
func (f *fakeTool) Execute(_ context.Context, a action.Action) (action.Result, error) {
	f.called++
	if f.res != nil {
		r := *f.res
		r.ActionID, r.Tool = a.ID, f.name
		return r, nil
	}
	return action.Result{ActionID: a.ID, Tool: f.name, Success: true, Output: f.out}, nil
}

// gatedTool forces the approval path regardless of params (the kali pattern).
type gatedTool struct{ fakeTool }

func (g *gatedTool) NeedsApproval(map[string]string) bool { return true }

func testEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		ID:            "ENG-MCP-TEST",
		Client:        "Lab",
		Authorization: engagement.Authorization{AuthorizedBy: "Operator", AgreementRef: "SELF"},
		Scope: engagement.Scope{
			InScope: []engagement.Target{
				{Type: engagement.TargetIP, Value: "127.0.0.1"},
			},
		},
		RoE: engagement.RoE{
			MaxRisk:             "medium",
			AllowedCategories:   []string{"recon", "scan"},
			ForbiddenCategories: []string{"exploit"},
		},
	}
}

// newTestServer wires a server over fake tools and an in-memory audit log.
func newTestServer(t *testing.T, tools ...tool.Tool) (*Server, *bytes.Buffer) {
	t.Helper()
	reg := tool.NewRegistry()
	for _, tl := range tools {
		reg.MustRegister(tl)
	}
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	eng := testEngagement()
	var sink bytes.Buffer
	srv := New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink))
	return srv, &sink
}

func probeTool() *fakeTool {
	return &fakeTool{name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive, out: "200 OK"}
}

// ---- A1: the handler table ------------------------------------------------

// TestHandlerTableMatchesManifest is the contract that keeps the advertised MCP
// surface and the dispatch table from drifting apart.
func TestHandlerTableMatchesManifest(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	handlers := srv.Handlers()

	var manifest []string
	for _, m := range ToolManifest() {
		name, _ := m["name"].(string)
		if name == "" {
			t.Fatalf("manifest entry with no name: %#v", m)
		}
		if _, ok := m["description"].(string); !ok {
			t.Errorf("%s: manifest entry has no description", name)
		}
		if _, ok := m["inputSchema"].(map[string]any); !ok {
			t.Errorf("%s: manifest entry has no inputSchema", name)
		}
		manifest = append(manifest, name)
	}
	var table []string
	for name := range handlers {
		table = append(table, name)
	}
	sort.Strings(manifest)
	sort.Strings(table)
	if strings.Join(manifest, ",") != strings.Join(table, ",") {
		t.Fatalf("manifest and handler table disagree:\n manifest: %v\n handlers: %v", manifest, table)
	}
}

func TestHandlerTableReadOnlyToolsRespond(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	for _, name := range []string{"tyto_scope", "tyto_list_tools", "tyto_findings", "tyto_report"} {
		out, isErr := srv.Call(context.Background(), name, nil)
		if isErr {
			t.Errorf("%s: unexpected isError, out=%q", name, out)
		}
		if strings.TrimSpace(out) == "" {
			t.Errorf("%s: empty reply", name)
		}
	}
	if out, isErr := srv.Call(context.Background(), "tyto_nope", nil); !isErr || !strings.Contains(out, "unknown tool") {
		t.Errorf("unknown tool should be an error reply, got isErr=%v out=%q", isErr, out)
	}
}

func TestScopeTextShowsBoundary(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	out, _ := srv.Call(context.Background(), "tyto_scope", nil)
	for _, want := range []string{"ENG-MCP-TEST", "127.0.0.1", "medium", "recon, scan", "exploit"} {
		if !strings.Contains(out, want) {
			t.Errorf("tyto_scope output missing %q:\n%s", want, out)
		}
	}
}

// ---- A1: the guard path survives the move --------------------------------

func TestExecuteAllowedInScope(t *testing.T) {
	ft := probeTool()
	srv, sink := newTestServer(t, ft)
	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "127.0.0.1",
	})
	if isErr {
		t.Fatalf("in-scope passive action should run: %q", out)
	}
	if ft.called != 1 {
		t.Fatalf("tool executed %d times, want 1", ft.called)
	}
	if !strings.Contains(out, "200 OK") {
		t.Errorf("reply missing tool output:\n%s", out)
	}
	if !strings.Contains(sink.String(), `"kind":"decision"`) {
		t.Errorf("no decision record in audit log:\n%s", sink.String())
	}
}

func TestExecuteOutOfScopeDeniedWithGuidance(t *testing.T) {
	ft := probeTool()
	srv, _ := newTestServer(t, ft)
	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "example.com",
	})
	if !isErr {
		t.Fatalf("out-of-scope target must be denied, got: %q", out)
	}
	if ft.called != 0 {
		t.Fatalf("denied action must not execute (called %d)", ft.called)
	}
	if !strings.Contains(out, "out_of_scope") || !strings.Contains(out, "127.0.0.1") {
		t.Errorf("denial should name the code and the in-scope targets:\n%s", out)
	}
}

func TestExecuteUnknownToolFailsClosed(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprob", "target": "127.0.0.1",
	})
	if !isErr {
		t.Fatalf("unknown tool must fail closed, got: %q", out)
	}
	if !strings.Contains(out, "DENIED") || !strings.Contains(out, "httpprobe") {
		t.Errorf("unknown-tool denial should suggest the near match:\n%s", out)
	}
}

func TestExecuteApprovalGateBlocksThenRuns(t *testing.T) {
	gt := &gatedTool{fakeTool{name: "kali", cat: action.CategoryRecon, risk: action.RiskPassive, out: "uid=0"}}
	srv, sink := newTestServer(t, gt)

	out, isErr := srv.Call(context.Background(), "tyto_kali", map[string]any{
		"target": "127.0.0.1", "command": "id",
	})
	if isErr {
		t.Fatalf("a blocked approval is not an error reply: %q", out)
	}
	if !strings.Contains(out, "BLOCKED") || !strings.Contains(out, "approve=true") {
		t.Errorf("block should tell the driver how to clear it:\n%s", out)
	}
	if gt.called != 0 {
		t.Fatalf("gated action ran without approval (called %d)", gt.called)
	}
	if !strings.Contains(sink.String(), `"kind":"approval_required"`) {
		t.Errorf("approval_required not audited:\n%s", sink.String())
	}

	out, isErr = srv.Call(context.Background(), "tyto_kali", map[string]any{
		"target": "127.0.0.1", "command": "id", "approve": true,
	})
	if isErr {
		t.Fatalf("approved action should run: %q", out)
	}
	if gt.called != 1 {
		t.Fatalf("approved action executed %d times, want 1", gt.called)
	}
	if !strings.Contains(sink.String(), `"kind":"approval_granted"`) {
		t.Errorf("approval_granted not audited:\n%s", sink.String())
	}
}

func TestExecuteRequiresToolAndTarget(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	for _, args := range []map[string]any{
		{"tool": "httpprobe"},
		{"target": "127.0.0.1"},
		{},
	} {
		if out, isErr := srv.Call(context.Background(), "tyto_execute", args); !isErr {
			t.Errorf("args %v should error, got %q", args, out)
		}
	}
}

// TestExecuteFoldsStateAndSessions covers the observe step: findings, assets and
// credentials land in shared state, and a session cookie is replayed.
func TestExecuteFoldsStateAndSessions(t *testing.T) {
	ft := probeTool()
	ft.res = &action.Result{
		Success:     true,
		Output:      "logged in",
		Findings:    []state.Finding{{ID: "F1", Title: "weak cookie", Target: "127.0.0.1", Severity: state.SeverityLow}},
		Assets:      []state.Asset{{Type: "host", Value: "127.0.0.1"}},
		Credentials: []state.Credential{{Username: "admin", Secret: "hunter2", Target: "127.0.0.1"}},
		Session:     &action.Session{Host: "127.0.0.1", Cookie: "sid=abc"},
	}
	srv, sink := newTestServer(t, ft)
	if out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "http://127.0.0.1:8080/login",
	}); isErr {
		t.Fatalf("unexpected error reply: %q", out)
	}
	if n := len(srv.State().Findings()); n != 1 {
		t.Errorf("findings in state = %d, want 1", n)
	}
	if n := len(srv.State().Credentials()); n != 1 {
		t.Errorf("credentials in state = %d, want 1", n)
	}
	if got := srv.sessions["127.0.0.1"]; got != "sid=abc" {
		t.Errorf("session cookie not stored, got %q", got)
	}
	if strings.Contains(sink.String(), "hunter2") {
		t.Error("raw credential secret leaked into the audit log")
	}
	if out, _ := srv.Call(context.Background(), "tyto_findings", nil); !strings.Contains(out, "weak cookie") {
		t.Errorf("tyto_findings should surface the finding:\n%s", out)
	}
}

// ---- A1: JSON-RPC envelope behaviour -------------------------------------

func serveLines(t *testing.T, srv *Server, lines ...string) []map[string]any {
	t.Helper()
	in := strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	var got []map[string]any
	br := bufio.NewReader(&out)
	for {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var m map[string]any
			if e := json.Unmarshal(bytes.TrimSpace(line), &m); e != nil {
				t.Fatalf("non-JSON frame on stdout: %q", line)
			}
			got = append(got, m)
		}
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("read: %v", err)
		}
	}
	return got
}

func TestServeInitializeAndList(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	frames := serveLines(t,
		srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
	)
	if len(frames) != 3 {
		t.Fatalf("got %d frames, want 3 (notifications get no reply): %v", len(frames), frames)
	}
	res := frames[0]["result"].(map[string]any)
	if res["protocolVersion"] != ProtocolVersion {
		t.Errorf("protocolVersion = %v, want %s", res["protocolVersion"], ProtocolVersion)
	}
	tools := frames[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(ToolManifest()) {
		t.Errorf("tools/list returned %d tools, want %d", len(tools), len(ToolManifest()))
	}
}

func TestServeErrorFrames(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	frames := serveLines(t, srv,
		`not json at all`,
		`{"jsonrpc":"2.0","id":9,"method":"no/such/method"}`,
	)
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2: %v", len(frames), frames)
	}
	if code := frames[0]["error"].(map[string]any)["code"].(float64); code != -32700 {
		t.Errorf("parse error code = %v, want -32700", code)
	}
	if code := frames[1]["error"].(map[string]any)["code"].(float64); code != -32601 {
		t.Errorf("method-not-found code = %v, want -32601", code)
	}
}

func TestHostKey(t *testing.T) {
	for in, want := range map[string]string{
		"http://Example.COM:8080/a?b#c": "example.com",
		"127.0.0.1:8080":                "127.0.0.1",
		" host.example ":                "host.example",
	} {
		if got := hostKey(in); got != want {
			t.Errorf("hostKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestArgCoercion(t *testing.T) {
	m := map[string]any{"s": "x", "n": 3, "b": true, "bs": "TRUE", "p": map[string]any{"k": "v", "i": 2}}
	if got := argStr(m, "n"); got != "3" {
		t.Errorf("argStr non-string = %q", got)
	}
	if !argBool(m, "b") || !argBool(m, "bs") || argBool(m, "s") {
		t.Error("argBool coercion wrong")
	}
	p := argParams(m, "p")
	if p["k"] != "v" || p["i"] != "2" {
		t.Errorf("argParams = %v", p)
	}
	if len(argParams(m, "missing")) != 0 {
		t.Error("argParams on a missing key should be empty, not nil-panicking")
	}
}
