package approval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedQueue(t *testing.T, path string) *Queue {
	t.Helper()
	q, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	n := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return n }
	return q
}

func sampleReq() Request {
	return Request{
		Engagement:  "ENG-1",
		ActionID:    "mcp-007",
		Tool:        "kali",
		Target:      "127.0.0.1",
		Params:      map[string]string{"command": "rm -rf /tmp/lab"},
		Category:    "recon",
		Risk:        "medium",
		Rationale:   "clear the lab scratch dir",
		GuardReason: "non-read-only kali command",
		BlastRadius: "reaches the single host 127.0.0.1.",
		RequestedBy: "driver",
	}
}

// D1: the queue survives a restart — a decision made by one process is visible
// to the next one that opens the same file.
func TestQueueSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")

	q1 := fixedQueue(t, path)
	rec, created, err := q1.Ask(sampleReq())
	if err != nil || !created {
		t.Fatalf("Ask: created=%v err=%v", created, err)
	}
	if rec.Status != StatusPending {
		t.Fatalf("new request status = %q, want pending", rec.Status)
	}

	// A different process clears it out of band.
	q2 := fixedQueue(t, path)
	if got := q2.Pending(); len(got) != 1 || got[0].ID != rec.ID {
		t.Fatalf("reopened queue pending = %#v, want the one request %s", got, rec.ID)
	}
	if _, err := q2.Decide(rec.ID, "owner@lab", true, "lab scratch only"); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// The driver reconnects in a third process and finds the answer.
	q3 := fixedQueue(t, path)
	again, created, err := q3.Ask(sampleReq())
	if err != nil {
		t.Fatalf("re-Ask: %v", err)
	}
	if created {
		t.Fatal("re-asking the same shape created a second record; the owner would be asked twice")
	}
	if again.Status != StatusApproved {
		t.Fatalf("re-asked status = %q, want approved (the decision must survive)", again.Status)
	}
	if again.DecidedBy != "owner@lab" || again.DecidedAt.IsZero() {
		t.Fatalf("decision provenance lost across restart: %#v", again)
	}
	if again.Asks != 2 {
		t.Fatalf("Asks = %d, want 2", again.Asks)
	}
}

// A refusal is as durable as an approval: the driver must be told "no", not
// re-prompt the owner.
func TestDenialIsDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	q := fixedQueue(t, path)
	rec, _, _ := q.Ask(sampleReq())
	if _, err := q.Decide(rec.ID, "owner", false, "not in this window"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	again, _, _ := fixedQueue(t, path).Ask(sampleReq())
	if again.Status != StatusDenied {
		t.Fatalf("status = %q, want denied", again.Status)
	}
	if len(fixedQueue(t, path).Pending()) != 0 {
		t.Fatal("a denied request is still pending")
	}
}

// An approval authorises ONE execution. This is the property that keeps the
// durable queue from degrading into a standing permission.
func TestApprovalIsSingleUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	q := fixedQueue(t, path)
	rec, _, _ := q.Ask(sampleReq())
	if _, err := q.Consume(rec.ID); err == nil {
		t.Fatal("consumed a request that was never approved")
	}
	q.Decide(rec.ID, "owner", true, "")
	if _, err := q.Consume(rec.ID); err != nil {
		t.Fatalf("Consume approved: %v", err)
	}
	if _, err := q.Consume(rec.ID); err == nil {
		t.Fatal("consumed the same approval twice — an approval was replayed")
	}
	// A later ask for the same shape starts fresh, pending again.
	again, created, _ := fixedQueue(t, path).Ask(sampleReq())
	if !created || again.Status != StatusPending {
		t.Fatalf("after execution, re-ask = (created=%v, %q); want a fresh pending request", created, again.Status)
	}
	if n := len(fixedQueue(t, path).All()); n != 1 {
		t.Fatalf("queue holds %d records for one shape, want 1 live record", n)
	}
}

func TestDecideUnknownIDFails(t *testing.T) {
	q := NewMemory()
	if _, err := q.Decide("apr-nope", "owner", true, ""); err == nil {
		t.Fatal("decided on an id that is not in the queue")
	}
}

func TestFingerprintIsShapeStable(t *testing.T) {
	a := Fingerprint("E", "kali", "127.0.0.1", map[string]string{"command": "id", "x": "1"})
	b := Fingerprint("E", "kali", "127.0.0.1", map[string]string{"x": "1", "command": "id"})
	if a != b {
		t.Fatalf("fingerprint depends on map order: %s vs %s", a, b)
	}
	if c := Fingerprint("E", "kali", "127.0.0.1", map[string]string{"command": "id -u"}); c == a {
		t.Fatal("a different command fingerprints the same — one approval would cover another command")
	}
	if c := Fingerprint("E2", "kali", "127.0.0.1", map[string]string{"command": "id", "x": "1"}); c == a {
		t.Fatal("an approval in one engagement fingerprints the same in another")
	}
}

func TestCorruptQueueIsHardError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	os.WriteFile(path, []byte("{not json"), 0o600)
	if _, err := Open(path); err == nil {
		t.Fatal("a corrupt queue loaded as empty; the owner's decisions would be silently discarded")
	}
}

func TestSaveIsAtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "approvals.json")
	q := fixedQueue(t, path)
	q.Ask(sampleReq())
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("queue file mode %v is group/world readable", perm)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file %s left behind", e.Name())
		}
	}
}

// ---- A9: the question channel --------------------------------------------

func TestQuestionRoundTripSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	q := fixedQueue(t, path)
	rec, created, err := q.AskQuestion("cred", "what password should I use for svc_lab?", "smb login on 127.0.0.1", "driver")
	if err != nil || !created {
		t.Fatalf("AskQuestion: created=%v err=%v", created, err)
	}
	if rec.Kind != KindCredential {
		t.Fatalf("kind = %q, want credential", rec.Kind)
	}
	if rec.Answered() {
		t.Fatal("a fresh question is already answered")
	}
	// Same question again must not create a second record.
	if _, created, _ := q.AskQuestion("credential", "what password should I use for svc_lab?", "", ""); created {
		t.Fatal("the same question was queued twice")
	}

	q2 := fixedQueue(t, path)
	if n := len(q2.OpenQuestions()); n != 1 {
		t.Fatalf("open questions after restart = %d, want 1", n)
	}
	if _, err := q2.Answer(rec.ID, "Lab-Passw0rd", "owner", true); err != nil {
		t.Fatalf("Answer: %v", err)
	}

	q3 := fixedQueue(t, path)
	got, ok := q3.GetQuestion(rec.ID)
	if !ok || got.Answer != "Lab-Passw0rd" || got.AnsweredBy != "owner" || !got.AnswerSecret {
		t.Fatalf("answer did not survive the restart: %#v", got)
	}
	if len(q3.OpenQuestions()) != 0 {
		t.Fatal("an answered question is still open")
	}
}

func TestAnswerUnknownQuestionFails(t *testing.T) {
	if _, err := NewMemory().Answer("ask-nope", "x", "owner", false); err == nil {
		t.Fatal("answered a question that was never asked")
	}
}

func TestNormalizeKind(t *testing.T) {
	for in, want := range map[string]string{
		"credential": KindCredential, "creds": KindCredential,
		"scope": KindScope, "clarification": KindScope,
		"go/no-go": KindGoNoGo, "GO_NO_GO": KindGoNoGo,
		"": KindOther, "whatever": KindOther,
	} {
		if got := NormalizeKind(in); got != want {
			t.Errorf("NormalizeKind(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---- D1: the justification snapshot --------------------------------------

func TestJustifySnapshot(t *testing.T) {
	r := sampleReq()
	r.ID = "apr-abc123abc123"
	r.Status = StatusPending
	r.Asks = 2
	r.RequestedAt = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const want = `APPROVAL apr-abc123abc123 — pending
  action      kali (recon, risk medium) against 127.0.0.1
  param       command = rm -rf /tmp/lab
  asked by    driver at 2026-11-30T12:00:00Z (asked 2 times)
  audit id    mcp-007
  why gated   non-read-only kali command
  blast radius reaches the single host 127.0.0.1.
  rationale   clear the lab scratch dir
  waiting on  a human decision — the action will not run until then
`
	if got := Justify(r); got != want {
		t.Fatalf("Justify snapshot drifted.\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestJustifyShowsWhoCleared(t *testing.T) {
	r := sampleReq()
	r.ID = "apr-1"
	r.Status = StatusExecuted
	r.Asks = 1
	r.DecidedBy = "owner@lab"
	r.DecidedAt = time.Date(2026, 11, 30, 12, 5, 0, 0, time.UTC)
	r.DecisionNote = "lab only"
	r.ExecutedAt = time.Date(2026, 11, 30, 12, 6, 0, 0, time.UTC)
	got := Justify(r)
	for _, want := range []string{"cleared by  owner@lab at 2026-11-30T12:05:00Z — lab only", "executed    2026-11-30T12:06:00Z (this approval is spent)"} {
		if !strings.Contains(got, want) {
			t.Errorf("Justify missing %q:\n%s", want, got)
		}
	}
}

// Every gated action carries a justification: no field of the rendered block is
// ever empty, even for a bare request.
func TestJustifyNeverBlank(t *testing.T) {
	got := Justify(Request{ID: "apr-0", Status: StatusPending})
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), " ") {
			t.Errorf("blank field in %q", line)
		}
	}
	for _, want := range []string{"why gated   (none)", "blast radius (none)", "waiting on"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestBlastRadiusReadsTheRealRequest(t *testing.T) {
	cases := []struct{ target, cat, want string }{
		{"10.0.0.0/24", "scan", "every host in 10.0.0.0/24"},
		{"http://127.0.0.1:8080/x", "recon", "the single URL http://127.0.0.1:8080/x"},
		{"127.0.0.1", "exploit", "the single host 127.0.0.1"},
	}
	for _, c := range cases {
		got := BlastRadius("t", c.target, c.cat, "medium", nil)
		if !strings.Contains(got, c.want) {
			t.Errorf("BlastRadius(%q,%q) = %q, want reach %q", c.target, c.cat, got, c.want)
		}
	}
	got := BlastRadius("kali", "127.0.0.1", "recon", "medium", map[string]string{"command": "apt-get install -y nmap"})
	if !strings.Contains(got, "apt-get install -y nmap") {
		t.Errorf("the concrete command line is not in the blast radius: %q", got)
	}
	if !strings.Contains(BlastRadius("x", "h", "exploit", "high", nil), "crash") {
		t.Error("exploit blast radius does not mention that it can crash the service")
	}
}

// Totality: every Status the package defines renders a distinct, non-empty
// disposition line. Derived from the declared statuses, not a hardcoded count.
func TestJustifyCoversEveryStatus(t *testing.T) {
	statuses := []Status{StatusPending, StatusApproved, StatusDenied, StatusExecuted}
	seen := map[string]Status{}
	for _, st := range statuses {
		r := sampleReq()
		r.ID, r.Status, r.Asks = "apr-1", st, 1
		r.DecidedBy, r.DecidedAt = "owner", time.Unix(1, 0).UTC()
		lines := strings.Split(strings.TrimSpace(Justify(r)), "\n")
		last := lines[len(lines)-1]
		if prev, dup := seen[last]; dup {
			t.Errorf("status %q renders the same closing line as %q: %q", st, prev, last)
		}
		seen[last] = st
	}
	if len(seen) != len(statuses) {
		t.Fatalf("rendered %d distinct dispositions for %d statuses", len(seen), len(statuses))
	}
}

// A re-ask with the kind omitted or guessed differently must find the SAME
// record: the question text is the identity, so the owner is never queued a
// duplicate of a question they have already answered.
func TestQuestionIdentityIsTheTextAlone(t *testing.T) {
	q := NewMemory()
	first, created, _ := q.AskQuestion("scope", "is 127.0.0.2 in scope?", "", "driver")
	if !created {
		t.Fatal("first ask did not create a record")
	}
	again, created, _ := q.AskQuestion("", "is 127.0.0.2 in scope?", "", "driver")
	if created || again.ID != first.ID {
		t.Fatalf("re-asking with no kind queued a duplicate: %s vs %s", again.ID, first.ID)
	}
	if n := len(q.Questions()); n != 1 {
		t.Fatalf("%d questions for one text, want 1", n)
	}
}
