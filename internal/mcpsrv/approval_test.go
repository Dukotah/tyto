package mcpsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/tool"
)

// newQueuedServer is newTestServer with a DURABLE approval queue at path, so a
// test can throw the server away and build a new one over the same queue — the
// stand-in for "the driver was killed and reconnected as a new process".
func newQueuedServer(t *testing.T, path string, tools ...tool.Tool) (*Server, *bytes.Buffer) {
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
	q, err := approval.Open(path)
	if err != nil {
		t.Fatalf("approval.Open: %v", err)
	}
	var sink bytes.Buffer
	srv := New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink)).WithApprovals(q)
	return srv, &sink
}

func gatedProbe() *gatedTool {
	return &gatedTool{fakeTool{name: "gatedprobe", cat: action.CategoryScan, risk: action.RiskLow, out: "done"}}
}

func execArgs() map[string]any {
	return map[string]any{"tool": "gatedprobe", "target": "127.0.0.1", "params": map[string]any{"mode": "deep"}}
}

// auditKinds returns the kind sequence and, for each entry, its data.
func auditEntries(t *testing.T, sink *bytes.Buffer) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	for _, line := range strings.Split(strings.TrimSpace(sink.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func findEntry(t *testing.T, sink *bytes.Buffer, kind string) audit.Entry {
	t.Helper()
	for _, e := range auditEntries(t, sink) {
		if e.Kind == kind {
			return e
		}
	}
	t.Fatalf("no %q entry in the audit log:\n%s", kind, sink.String())
	return audit.Entry{}
}

// D1 + A6: the owner answers ONCE, out-of-band, in another process, and the
// action completes when the driver reconnects.
func TestGatedActionSurvivesDriverRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")

	// --- driver process #1: hits the gate, then dies.
	tool1 := gatedProbe()
	srv1, sink1 := newQueuedServer(t, path, tool1)
	out, isErr := srv1.Call(context.Background(), "tyto_execute", execArgs())
	if isErr {
		t.Fatalf("a gate is not an error: %q", out)
	}
	if !strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("want BLOCKED, got %q", out)
	}
	if tool1.called != 0 {
		t.Fatal("the gated tool ran without approval")
	}
	req := findEntry(t, sink1, "approval_requested")
	id, _ := req.Data["approval_id"].(string)
	if !strings.HasPrefix(id, "apr-") {
		t.Fatalf("no durable approval id in the audit: %#v", req.Data)
	}
	if !strings.Contains(out, id) {
		t.Fatalf("the BLOCKED reply does not name the durable request %s: %q", id, out)
	}
	if br, _ := req.Data["blast_radius"].(string); !strings.Contains(br, "127.0.0.1") {
		t.Fatalf("the request carries no blast radius: %#v", req.Data)
	}

	// --- the owner clears it out-of-band, in a third process, from the file.
	q, err := approval.Open(path)
	if err != nil {
		t.Fatalf("reopen queue: %v", err)
	}
	if p := q.Pending(); len(p) != 1 {
		t.Fatalf("pending = %d, want the one gated request", len(p))
	}
	if _, err := q.Decide(id, "owner@lab", true, "lab host"); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// --- driver process #2: reconnects, re-attempts, and it just runs.
	tool2 := gatedProbe()
	srv2, sink2 := newQueuedServer(t, path, tool2)
	out, isErr = srv2.Call(context.Background(), "tyto_execute", execArgs())
	if isErr || strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("the out-of-band approval did not carry across the restart: isErr=%v out=%q", isErr, out)
	}
	if tool2.called != 1 {
		t.Fatalf("tool ran %d times, want 1", tool2.called)
	}
	g := findEntry(t, sink2, "approval_granted")
	if g.Data["approver"] != "owner@lab" {
		t.Fatalf("the audit does not name who cleared it: %#v", g.Data)
	}
	if relayed, _ := g.Data["relayed"].(bool); relayed {
		t.Fatal("an out-of-band approval was logged as a driver relay")
	}

	// request -> decision -> execution, linked by the one id.
	for _, kind := range []string{"approval_requested", "approval_granted", "action"} {
		e := findEntry(t, sink2, kind)
		if e.Data["approval_id"] != id {
			t.Errorf("audit %q does not link to approval %s: %#v", kind, id, e.Data)
		}
	}

	// The approval was single-use: the same action is gated again.
	tool3 := gatedProbe()
	srv3, _ := newQueuedServer(t, path, tool3)
	out, _ = srv3.Call(context.Background(), "tyto_execute", execArgs())
	if !strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("a spent approval authorized a second run: %q", out)
	}
	if tool3.called != 0 {
		t.Fatal("the tool ran on a spent approval")
	}
}

// A recorded refusal is an answer: the driver is told no instead of the owner
// being asked the same thing again.
func TestRecordedDenialIsReportedNotReAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := gatedProbe()
	srv, _ := newQueuedServer(t, path, tl)
	srv.Call(context.Background(), "tyto_execute", execArgs())

	q, _ := approval.Open(path)
	id := q.Pending()[0].ID
	q.Decide(id, "owner", false, "out of window")

	tl2 := gatedProbe()
	srv2, sink := newQueuedServer(t, path, tl2)
	out, isErr := srv2.Call(context.Background(), "tyto_execute", execArgs())
	if isErr {
		t.Fatalf("a refusal is a verdict, not a transport error: %q", out)
	}
	if !strings.HasPrefix(out, "REFUSED") {
		t.Fatalf("want REFUSED, got %q", out)
	}
	if !strings.Contains(out, "out of window") {
		t.Errorf("the refusal does not tell the driver why: %q", out)
	}
	if tl2.called != 0 {
		t.Fatal("a refused action ran")
	}
	findEntry(t, sink, "approval_refused")
}

// The pre-D1 relay (approve=true, signed off through the driver's own client)
// still works, and is recorded honestly as a relay.
func TestRelayedApproveStillWorksAndIsLabelled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := gatedProbe()
	srv, sink := newQueuedServer(t, path, tl)
	args := execArgs()
	args["approve"] = true
	out, isErr := srv.Call(context.Background(), "tyto_execute", args)
	if isErr || strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("approve=true no longer runs the action: %q", out)
	}
	if tl.called != 1 {
		t.Fatalf("tool called %d times, want 1", tl.called)
	}
	g := findEntry(t, sink, "approval_granted")
	if relayed, _ := g.Data["relayed"].(bool); !relayed {
		t.Fatalf("a driver relay was not labelled as one: %#v", g.Data)
	}
	if g.Data["approver"] != "operator-via-agent" {
		t.Fatalf("approver = %v, want operator-via-agent", g.Data["approver"])
	}
	// And it is durable: the record is spent, not pending.
	q, _ := approval.Open(path)
	rec, ok := q.Get(g.Data["approval_id"].(string))
	if !ok || rec.Status != approval.StatusExecuted {
		t.Fatalf("relayed approval not persisted as spent: %#v", rec)
	}
}

// A DENIED action never reaches the queue: the guard's verdict is final and an
// approval record for it cannot exist, let alone clear it.
func TestDeniedActionNeverEntersTheQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := gatedProbe()
	srv, _ := newQueuedServer(t, path, tl)
	args := execArgs()
	args["target"] = "10.9.9.9" // out of scope
	args["approve"] = true
	out, _ := srv.Call(context.Background(), "tyto_execute", args)
	if !strings.Contains(strings.ToLower(out), "out of scope") && !strings.Contains(strings.ToLower(out), "not in scope") {
		t.Fatalf("an out-of-scope action was not denied: %q", out)
	}
	if tl.called != 0 {
		t.Fatal("an out-of-scope action ran")
	}
	q, _ := approval.Open(path)
	if n := len(q.All()); n != 0 {
		t.Fatalf("a denied action left %d approval record(s); denials must not be approvable", n)
	}
}

// An unapproved gate is never executed even if the queue write fails, and the
// in-memory default keeps a server with no path working exactly as before.
func TestMemoryQueueServerStillGates(t *testing.T) {
	tl := gatedProbe()
	srv, _ := newTestServer(t, tl)
	out, _ := srv.Call(context.Background(), "tyto_execute", execArgs())
	if !strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("want BLOCKED, got %q", out)
	}
	if tl.called != 0 {
		t.Fatal("the gated tool ran without approval")
	}
	if srv.Approvals() == nil {
		t.Fatal("a server with no approval path has a nil queue; the gate would panic")
	}
}

// ---- A6: the approval flow as MCP tools ----------------------------------

// The whole A6 loop over MCP only: hit the gate, enumerate it, clear it, run it.
func TestPendingAndApproveClearAGateOverMCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := gatedProbe()
	srv, sink := newQueuedServer(t, path, tl)
	ctx := context.Background()

	out, _ := srv.Call(ctx, "tyto_pending", nil)
	if !strings.Contains(out, "No gated actions") {
		t.Fatalf("a fresh queue is not empty: %q", out)
	}

	blocked, _ := srv.Call(ctx, "tyto_execute", execArgs())
	if !strings.HasPrefix(blocked, "BLOCKED") {
		t.Fatalf("want BLOCKED, got %q", blocked)
	}
	id := findEntry(t, sink, "approval_requested").Data["approval_id"].(string)

	out, isErr := srv.Call(ctx, "tyto_pending", nil)
	if isErr {
		t.Fatalf("tyto_pending errored: %q", out)
	}
	for _, want := range []string{id, "why gated", "blast radius", "waiting on"} {
		if !strings.Contains(out, want) {
			t.Errorf("tyto_pending output missing %q:\n%s", want, out)
		}
	}

	out, isErr = srv.Call(ctx, "tyto_approve", map[string]any{"id": id, "note": "lab host"})
	if isErr {
		t.Fatalf("tyto_approve errored: %q", out)
	}
	if tl.called != 0 {
		t.Fatal("tyto_approve executed the action itself; approving must not run anything")
	}
	if !strings.Contains(out, "lab host") {
		t.Errorf("the decision note was not recorded in the reply:\n%s", out)
	}
	g := findEntry(t, sink, "approval_granted")
	if relayed, _ := g.Data["relayed"].(bool); !relayed {
		t.Fatalf("a tyto_approve decision was not labelled as a driver relay: %#v", g.Data)
	}
	if src, _ := g.Data["source"].(string); src != "mcp-tyto_approve" {
		t.Errorf("source = %q, want mcp-tyto_approve", src)
	}

	// Re-attempt: it runs, once.
	out, isErr = srv.Call(ctx, "tyto_execute", execArgs())
	if isErr || strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("the cleared gate did not run: isErr=%v out=%q", isErr, out)
	}
	if tl.called != 1 {
		t.Fatalf("tool called %d times, want 1", tl.called)
	}
	out, _ = srv.Call(ctx, "tyto_execute", execArgs())
	if !strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("a spent approval ran the action twice: %q", out)
	}
	if tl.called != 1 {
		t.Fatalf("tool called %d times after the approval was spent, want 1", tl.called)
	}
}

// tyto_approve{approve:false} records the operator's refusal durably.
func TestApproveToolCanRecordARefusal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := gatedProbe()
	srv, sink := newQueuedServer(t, path, tl)
	ctx := context.Background()
	srv.Call(ctx, "tyto_execute", execArgs())
	id := findEntry(t, sink, "approval_requested").Data["approval_id"].(string)

	out, isErr := srv.Call(ctx, "tyto_approve", map[string]any{"id": id, "approve": false, "note": "not today"})
	if isErr {
		t.Fatalf("tyto_approve errored: %q", out)
	}
	findEntry(t, sink, "approval_refused")
	out, _ = srv.Call(ctx, "tyto_execute", execArgs())
	if !strings.HasPrefix(out, "REFUSED") {
		t.Fatalf("want REFUSED after a recorded refusal, got %q", out)
	}
	if tl.called != 0 {
		t.Fatal("a refused action ran")
	}
}

// tyto_approve cannot invent a request, and cannot clear a guard DENY (a denied
// action has no queue record at all, so there is nothing to approve).
func TestApproveToolCannotInventOrClearADeny(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := gatedProbe()
	srv, _ := newQueuedServer(t, path, tl)
	ctx := context.Background()

	out, isErr := srv.Call(ctx, "tyto_approve", map[string]any{"id": "apr-deadbeefdead"})
	if !isErr || !strings.Contains(out, "no approval request") {
		t.Fatalf("approving an unknown id must error, got isErr=%v %q", isErr, out)
	}
	if out, isErr := srv.Call(ctx, "tyto_approve", map[string]any{}); !isErr || !strings.Contains(out, "'id' is required") {
		t.Fatalf("tyto_approve with no id must error, got isErr=%v %q", isErr, out)
	}

	args := execArgs()
	args["target"] = "10.9.9.9" // out of scope: a guard DENY
	srv.Call(ctx, "tyto_execute", args)
	id := approval.Fingerprint(testEngagement().ID, "gatedprobe", "10.9.9.9", map[string]string{"mode": "deep"})
	if out, isErr := srv.Call(ctx, "tyto_approve", map[string]any{"id": id}); !isErr {
		t.Fatalf("a denied action was approvable: %q", out)
	}
	if tl.called != 0 {
		t.Fatal("an out-of-scope action ran")
	}
}
