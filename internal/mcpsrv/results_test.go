package mcpsrv

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
)

// newTestServerCeiling is newTestServer with an explicit per-call byte ceiling.
func newTestServerCeiling(t *testing.T, ceiling int, tools ...tool.Tool) (*Server, *bytes.Buffer) {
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
	srv := NewWithCeiling(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink), ceiling)
	return srv, &sink
}

// hugeTool emits a blob far larger than any sane context budget.
func hugeTool(n int) *fakeTool {
	return &fakeTool{
		name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive,
		out: strings.Repeat("A", n),
	}
}

// ---- A4: the ceiling holds -----------------------------------------------

func TestResultSummaryNeverExceedsCeiling(t *testing.T) {
	for _, ceiling := range []int{MinResultByteCeiling, 2048, DefaultResultByteCeiling, 32768} {
		for _, blob := range []int{0, 10, 5000, 1 << 20} {
			srv, _ := newTestServerCeiling(t, ceiling, hugeTool(blob))
			out, isErr := srv.Call(context.Background(), "tyto_execute", map[string]any{
				"tool": "httpprobe", "target": "127.0.0.1",
			})
			if isErr {
				t.Fatalf("ceiling=%d blob=%d: unexpected error %q", ceiling, blob, out)
			}
			if len(out) > ceiling {
				t.Errorf("ceiling=%d blob=%d: reply is %d bytes, over the ceiling", ceiling, blob, len(out))
			}
			if !strings.Contains(out, "result_id: mcp-001") {
				t.Errorf("ceiling=%d blob=%d: reply carries no result_id:\n%s", ceiling, blob, out[:min(len(out), 300)])
			}
		}
	}
}

func TestResultSummaryKeepsStructuredPartAndFlagsTruncation(t *testing.T) {
	ft := hugeTool(1 << 20)
	ft.res = &action.Result{
		Success:  true,
		Output:   strings.Repeat("B", 1<<20),
		Findings: []state.Finding{{ID: "F1", Title: "open redirect", Target: "127.0.0.1", Severity: state.SeverityMedium, Validated: true}},
		Assets:   []state.Asset{{Type: "host", Value: "127.0.0.1"}},
	}
	srv, _ := newTestServerCeiling(t, DefaultResultByteCeiling, ft)
	out, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "127.0.0.1",
	})
	for _, want := range []string{"open redirect", "[validated]", "host: 127.0.0.1", "truncated", "tyto_result"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
	if len(out) > DefaultResultByteCeiling {
		t.Fatalf("summary is %d bytes, over the ceiling", len(out))
	}
}

// TestLongListsAreCappedInline proves a result with hundreds of findings does not
// enumerate them all into the driver's context.
func TestLongListsAreCappedInline(t *testing.T) {
	var fs []state.Finding
	var as []state.Asset
	for i := 0; i < 200; i++ {
		fs = append(fs, state.Finding{ID: fmt.Sprintf("F%d", i), Title: fmt.Sprintf("issue-%d", i), Target: "127.0.0.1", Severity: state.SeverityLow})
		as = append(as, state.Asset{Type: "url", Value: fmt.Sprintf("http://127.0.0.1/%d", i)})
	}
	ft := &fakeTool{name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive,
		res: &action.Result{Success: true, Findings: fs, Assets: as}}
	srv, _ := newTestServerCeiling(t, DefaultResultByteCeiling, ft)
	out, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "127.0.0.1",
	})
	if strings.Contains(out, "issue-199") {
		t.Error("all 200 findings were enumerated inline")
	}
	if !strings.Contains(out, "issue-0") {
		t.Error("the first findings should still be listed")
	}
	if !strings.Contains(out, `path:"findings"`) {
		t.Errorf("capped list should point at the drill-down:\n%s", out)
	}
	// The full set is still reachable.
	full, isErr := srv.Call(context.Background(), "tyto_result", map[string]any{"id": "mcp-001", "path": "findings"})
	if isErr {
		t.Fatalf("drill-down failed: %s", full)
	}
	if !strings.Contains(full, "issue-199") {
		t.Error("drill-down did not return the full findings list")
	}
}

// ---- A4: drill-down retrieves the full blob ------------------------------

func TestResultDrillDownReturnsFullBlob(t *testing.T) {
	const n = 1 << 20
	srv, _ := newTestServerCeiling(t, 2048, hugeTool(n))
	summary, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{
		"tool": "httpprobe", "target": "127.0.0.1",
	})
	if len(summary) > 2048 {
		t.Fatalf("summary %d bytes > 2048", len(summary))
	}
	full, isErr := srv.Call(context.Background(), "tyto_result", map[string]any{"id": "mcp-001", "path": "output"})
	if isErr {
		t.Fatalf("drill-down errored: %s", full)
	}
	if len(full) != n {
		t.Errorf("drill-down returned %d bytes, want the full %d", len(full), n)
	}
	if strings.Trim(full, "A") != "" {
		t.Error("drill-down blob is not the original output")
	}
}

func TestResultDrillDownPaths(t *testing.T) {
	ft := &fakeTool{name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive,
		res: &action.Result{
			Success:  true,
			Output:   "raw body",
			Findings: []state.Finding{{ID: "F1", Title: "weak tls", Target: "127.0.0.1", Severity: state.SeverityHigh, Evidence: "TLS1.0 offered"}},
		}}
	srv, _ := newTestServerCeiling(t, DefaultResultByteCeiling, ft)
	srv.Call(context.Background(), "tyto_execute", map[string]any{"tool": "httpprobe", "target": "127.0.0.1"})

	cases := []struct{ path, want string }{
		{"output", "raw body"},
		{"findings.0.title", "weak tls"},
		{"findings.0.evidence", "TLS1.0 offered"},
		{"tool", "httpprobe"},
	}
	for _, c := range cases {
		got, isErr := srv.Call(context.Background(), "tyto_result", map[string]any{"id": "mcp-001", "path": c.path})
		if isErr {
			t.Errorf("path %q errored: %s", c.path, got)
			continue
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("path %q = %q, want it to contain %q", c.path, got, c.want)
		}
	}

	// No path: list what is available rather than dumping everything.
	listing, isErr := srv.Call(context.Background(), "tyto_result", map[string]any{"id": "mcp-001"})
	if isErr || !strings.Contains(listing, "output") || !strings.Contains(listing, "findings") {
		t.Errorf("pathless drill-down should list paths, got isErr=%v: %s", isErr, listing)
	}
}

func TestResultDrillDownErrorsAreActionable(t *testing.T) {
	srv, _ := newTestServerCeiling(t, DefaultResultByteCeiling, hugeTool(10))
	if out, isErr := srv.Call(context.Background(), "tyto_result", map[string]any{"id": "mcp-999"}); !isErr ||
		!strings.Contains(out, "no stored result") {
		t.Errorf("unknown id should error clearly, got isErr=%v: %s", isErr, out)
	}
	if out, isErr := srv.Call(context.Background(), "tyto_result", nil); !isErr ||
		!strings.Contains(out, "'id' is required") {
		t.Errorf("missing id should error clearly, got isErr=%v: %s", isErr, out)
	}
	srv.Call(context.Background(), "tyto_execute", map[string]any{"tool": "httpprobe", "target": "127.0.0.1"})
	out, isErr := srv.Call(context.Background(), "tyto_result", map[string]any{"id": "mcp-001", "path": "nope"})
	if !isErr || !strings.Contains(out, "available:") {
		t.Errorf("bad path should name the available paths, got isErr=%v: %s", isErr, out)
	}
}

// TestDrillDownNeverLeaksPlaintextSecrets: the drill-down is a context channel, so
// it applies the same redaction the summary does.
func TestDrillDownNeverLeaksPlaintextSecrets(t *testing.T) {
	ft := &fakeTool{name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive,
		res: &action.Result{
			Success:     true,
			Credentials: []state.Credential{{Username: "admin", Secret: "s3cr3t-plaintext", Target: "127.0.0.1"}},
			Session:     &action.Session{Host: "127.0.0.1", Cookie: "sid=supersecret"},
		}}
	srv, _ := newTestServerCeiling(t, DefaultResultByteCeiling, ft)
	srv.Call(context.Background(), "tyto_execute", map[string]any{"tool": "httpprobe", "target": "127.0.0.1"})
	for _, path := range []string{"", "credentials", "session"} {
		args := map[string]any{"id": "mcp-001"}
		if path != "" {
			args["path"] = path
		}
		out, _ := srv.Call(context.Background(), "tyto_result", args)
		if strings.Contains(out, "s3cr3t-plaintext") {
			t.Errorf("path %q leaked the plaintext credential:\n%s", path, out)
		}
		if strings.Contains(out, "supersecret") {
			t.Errorf("path %q leaked the session cookie:\n%s", path, out)
		}
	}
}

// ---- A4: nothing is lost ------------------------------------------------

// TestAuditStillHoldsTheRawOutput is the load-bearing claim: the summarizer only
// shrinks what the DRIVER sees. The evidence of record is unchanged.
func TestAuditStillHoldsTheRawOutput(t *testing.T) {
	const marker = "NEEDLE-abc123"
	ft := &fakeTool{name: "httpprobe", cat: action.CategoryRecon, risk: action.RiskPassive,
		out: strings.Repeat("X", 50000) + marker}
	srv, sink := newTestServerCeiling(t, 2048, ft)
	out, _ := srv.Call(context.Background(), "tyto_execute", map[string]any{"tool": "httpprobe", "target": "127.0.0.1"})
	if strings.Contains(out, marker) {
		t.Fatal("test is not exercising truncation")
	}
	if !strings.Contains(sink.String(), marker) {
		t.Error("the raw output did not reach the audit log")
	}
}

func TestResultStoreEvictsOldest(t *testing.T) {
	rs := newResultStore(2)
	for _, id := range []string{"a", "b", "c"} {
		rs.put(storedResult{id: id})
	}
	if _, ok := rs.get("a"); ok {
		t.Error("oldest entry should have been evicted")
	}
	for _, id := range []string{"b", "c"} {
		if _, ok := rs.get(id); !ok {
			t.Errorf("%s should still be stored", id)
		}
	}
	if got := rs.ids(); len(got) != 2 {
		t.Errorf("ids() = %v, want 2", got)
	}
}

func TestResolveCeiling(t *testing.T) {
	if got := resolveCeiling(0); got != DefaultResultByteCeiling {
		t.Errorf("resolveCeiling(0) = %d, want %d", got, DefaultResultByteCeiling)
	}
	if got := resolveCeiling(1); got != MinResultByteCeiling {
		t.Errorf("a too-small ceiling should floor at %d, got %d", MinResultByteCeiling, got)
	}
	if got := resolveCeiling(4096); got != 4096 {
		t.Errorf("resolveCeiling(4096) = %d", got)
	}
	t.Setenv("TYTO_MCP_RESULT_BYTES", "3000")
	if got := resolveCeiling(0); got != 3000 {
		t.Errorf("env ceiling not honoured, got %d", got)
	}
}

// clampUTF8 must never split a rune, or the JSON-RPC frame carries mojibake.
func TestClampUTF8RuneSafe(t *testing.T) {
	s := strings.Repeat("é", 10) // 2 bytes each
	for n := 0; n <= len(s)+2; n++ {
		got := clampUTF8(s, n)
		if len(got) > n {
			t.Fatalf("clampUTF8(_, %d) returned %d bytes", n, len(got))
		}
		if !strings.HasPrefix(s, got) {
			t.Fatalf("clampUTF8(_, %d) is not a prefix", n)
		}
		for _, r := range got {
			if r == '\uFFFD' {
				t.Fatalf("clampUTF8(_, %d) split a rune", n)
			}
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
