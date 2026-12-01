package mcpsrv

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/approval"
)

// A9: question and answer are both audit-logged and the run blocks rather than
// guessing — including across a driver restart.
func TestAskOperatorBlocksThenDeliversTheAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	srv, sink := newQueuedServer(t, path, probeTool())
	ctx := context.Background()

	out, isErr := srv.Call(ctx, "tyto_ask_operator", map[string]any{
		"question": "is 127.0.0.2 in scope for this engagement?",
		"kind":     "scope",
		"context":  "nmap found it adjacent to the in-scope host",
	})
	if isErr {
		t.Fatalf("asking is not an error: %q", out)
	}
	if !strings.HasPrefix(out, "WAITING") {
		t.Fatalf("want WAITING, got %q", out)
	}
	if !strings.Contains(out, "Do NOT invent an answer") {
		t.Errorf("the reply does not tell the driver to stop instead of guessing:\n%s", out)
	}
	q := findEntry(t, sink, "operator_question")
	id, _ := q.Data["question_id"].(string)
	if !strings.HasPrefix(id, "ask-") || q.Data["kind"] != "scope" {
		t.Fatalf("question not audited properly: %#v", q.Data)
	}
	if !strings.Contains(out, id) {
		t.Errorf("the WAITING reply does not name the question id %s:\n%s", id, out)
	}

	// Re-asking the same thing must not queue a second question.
	srv.Call(ctx, "tyto_ask_operator", map[string]any{"question": "is 127.0.0.2 in scope for this engagement?"})
	if n := len(srv.Approvals().Questions()); n != 1 {
		t.Fatalf("%d questions queued for one text, want 1", n)
	}

	// The operator answers out-of-band, in another process.
	qu, err := approval.Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := qu.Answer(id, "no — 127.0.0.2 is NOT in scope", "owner@lab", false); err != nil {
		t.Fatalf("Answer: %v", err)
	}

	// A restarted driver polls by id and gets it.
	srv2, sink2 := newQueuedServer(t, path, probeTool())
	out, isErr = srv2.Call(ctx, "tyto_ask_operator", map[string]any{"id": id})
	if isErr {
		t.Fatalf("poll errored: %q", out)
	}
	if !strings.HasPrefix(out, "ANSWERED") || !strings.Contains(out, "NOT in scope") {
		t.Fatalf("the answer did not reach the driver: %q", out)
	}
	a := findEntry(t, sink2, "operator_answer")
	if a.Data["answered_by"] != "owner@lab" || a.Data["answer"] != "no — 127.0.0.2 is NOT in scope" {
		t.Fatalf("answer not audited: %#v", a.Data)
	}
}

// A credential answer is usable by the driver but never lands in the audit log
// in plaintext.
func TestCredentialAnswerIsAuditedRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	srv, sink := newQueuedServer(t, path, probeTool())
	ctx := context.Background()
	out, _ := srv.Call(ctx, "tyto_ask_operator", map[string]any{"question": "which lab credential may I spray?", "kind": "credential"})
	id := findEntry(t, sink, "operator_question").Data["question_id"].(string)

	qu, _ := approval.Open(path)
	qu.Answer(id, "svc_lab:Sup3r-Secret", "owner", true)

	srv2, sink2 := newQueuedServer(t, path, probeTool())
	out, _ = srv2.Call(ctx, "tyto_ask_operator", map[string]any{"id": id})
	if !strings.Contains(out, "svc_lab:Sup3r-Secret") {
		t.Fatalf("the driver did not receive the credential it was given: %q", out)
	}
	if strings.Contains(sink2.String(), "Sup3r-Secret") {
		t.Fatalf("a secret answer was written to the audit log in plaintext:\n%s", sink2.String())
	}
	a := findEntry(t, sink2, "operator_answer")
	red, ok := a.Data["answer"].(map[string]any)
	if !ok || red["handle"] != "redacted" || red["sha256"] == "" {
		t.Fatalf("secret answer not audited as a redacted handle: %#v", a.Data)
	}
}

func TestAskOperatorArgumentErrors(t *testing.T) {
	srv, _ := newTestServer(t, probeTool())
	ctx := context.Background()
	if out, isErr := srv.Call(ctx, "tyto_ask_operator", map[string]any{}); !isErr || !strings.Contains(out, "ERROR") {
		t.Fatalf("an empty call must error, got isErr=%v %q", isErr, out)
	}
	if out, isErr := srv.Call(ctx, "tyto_ask_operator", map[string]any{"id": "ask-nope"}); !isErr || !strings.Contains(out, "was ever asked") {
		t.Fatalf("polling a question that was never asked must error, got isErr=%v %q", isErr, out)
	}
}

// Asking is not an action: it executes no tool and records no decision, so it
// cannot have added a gate.
func TestAskOperatorIsNotAnAction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	tl := probeTool()
	srv, sink := newQueuedServer(t, path, tl)
	srv.Call(context.Background(), "tyto_ask_operator", map[string]any{"question": "go ahead with the intrusive step?", "kind": "go_no_go"})
	if tl.called != 0 {
		t.Fatal("asking a question executed a tool")
	}
	for _, e := range auditEntries(t, sink) {
		if e.Kind == "decision" || e.Kind == "approval_required" || e.Kind == "action" {
			t.Fatalf("asking a question produced a %q audit entry; it must not be gated: %#v", e.Kind, e.Data)
		}
	}
	if n := len(srv.Approvals().Pending()); n != 0 {
		t.Fatalf("asking a question put %d request(s) in the approval queue", n)
	}
}
