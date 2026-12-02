package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/approval"
)

func seedQueue(t *testing.T) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ENG-1.approvals.json")
	q, err := approval.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	rec, _, err := q.Ask(approval.Request{
		Engagement: "ENG-1", ActionID: "mcp-001", Tool: "kali", Target: "127.0.0.1",
		Params:   map[string]string{"command": "apt-get install -y nmap"},
		Category: "recon", Risk: "medium", GuardReason: "non-read-only kali command",
		BlastRadius: approval.BlastRadius("kali", "127.0.0.1", "recon", "medium", map[string]string{"command": "apt-get install -y nmap"}),
	})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	return path, rec.ID
}

func TestApprovalsListShowsJustification(t *testing.T) {
	path, id := seedQueue(t)
	out, err := execute("approvals", "list", "--queue", path)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, want := range []string{id, "why gated   non-read-only kali command", "blast radius", "apt-get install -y nmap", "waiting on"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}
}

func TestApprovalsApproveRecordsWhoCleared(t *testing.T) {
	path, id := seedQueue(t)
	out, err := execute("approvals", "approve", id, "--queue", path, "--by", "owner@lab", "--note", "lab host")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if !strings.Contains(out, "cleared by  owner@lab") || !strings.Contains(out, "lab host") {
		t.Fatalf("approve output lost the provenance:\n%s", out)
	}
	q, _ := approval.Open(path)
	rec, ok := q.Get(id)
	if !ok || rec.Status != approval.StatusApproved || rec.DecidedBy != "owner@lab" {
		t.Fatalf("decision not persisted: %#v", rec)
	}
	// And the queue is quiet again.
	out, _ = execute("approvals", "list", "--queue", path)
	if !strings.Contains(out, "nothing is waiting on you") {
		t.Fatalf("a cleared request is still listed as waiting:\n%s", out)
	}
}

func TestApprovalsDenyIsRecorded(t *testing.T) {
	path, id := seedQueue(t)
	if _, err := execute("approvals", "deny", id, "--queue", path, "--by", "owner"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	q, _ := approval.Open(path)
	rec, _ := q.Get(id)
	if rec.Status != approval.StatusDenied {
		t.Fatalf("status = %q, want denied", rec.Status)
	}
}

func TestApprovalsUnknownIDErrors(t *testing.T) {
	path, _ := seedQueue(t)
	if _, err := execute("approvals", "approve", "apr-nope", "--queue", path); err == nil {
		t.Fatal("approving an id that is not in the queue should error")
	}
	if _, err := execute("approvals", "show", "apr-nope", "--queue", path); err == nil {
		t.Fatal("showing an unknown id should error")
	}
}

func TestApprovalsRequiresQueuePath(t *testing.T) {
	if _, err := execute("approvals", "list"); err == nil {
		t.Fatal("list without --queue should error rather than guess a path")
	}
}

func TestApprovalsAnswerQuestion(t *testing.T) {
	path, _ := seedQueue(t)
	q, _ := approval.Open(path)
	rec, _, err := q.AskQuestion("credential", "which service account may I use?", "smb on 127.0.0.1", "driver")
	if err != nil {
		t.Fatalf("AskQuestion: %v", err)
	}

	out, err := execute("approvals", "questions", "--queue", path)
	if err != nil {
		t.Fatalf("questions: %v", err)
	}
	if !strings.Contains(out, rec.ID) || !strings.Contains(out, "which service account may I use?") {
		t.Fatalf("questions output:\n%s", out)
	}

	out, err = execute("approvals", "answer", rec.ID, "svc_lab / Lab-Passw0rd", "--queue", path, "--by", "owner", "--secret")
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	if strings.Contains(out, "Lab-Passw0rd") {
		t.Fatalf("a --secret answer was echoed back to the terminal:\n%s", out)
	}
	q2, _ := approval.Open(path)
	got, ok := q2.GetQuestion(rec.ID)
	if !ok || got.Answer != "svc_lab / Lab-Passw0rd" || !got.AnswerSecret || got.AnsweredBy != "owner" {
		t.Fatalf("answer not persisted: %#v", got)
	}
	out, _ = execute("approvals", "questions", "--queue", path)
	if !strings.Contains(out, "not waiting on any answer") {
		t.Fatalf("an answered question is still open:\n%s", out)
	}
}
