package run

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

// childEnv names the session file the restart child reads. Its presence is also
// what tells the child test to run at all.
const childEnv = "TYTO_TEST_RUN_SESSION"

func testEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		ID:     "lane-b-lab",
		Client: "Lab",
		Scope: engagement.Scope{
			InScope: []engagement.Target{{Type: "host", Value: "127.0.0.1"}},
		},
		RoE: engagement.RoE{MaxRisk: "medium"},
	}
}

// seedState builds a state with a service asset (so the frontier is non-empty),
// two findings and a graph, i.e. everything a resumed run must not lose.
func seedState(t *testing.T) *state.State {
	t.Helper()
	st := state.New()
	st.AddAsset(&state.Asset{ID: "127.0.0.1", Type: "host", Value: "127.0.0.1"})
	st.AddAsset(&state.Asset{ID: "127.0.0.1:8080", Type: "service", Value: "127.0.0.1:8080",
		Attrs: map[string]string{"port": "8080", "service": "http"}})
	st.AddAsset(&state.Asset{ID: "127.0.0.1:22", Type: "service", Value: "127.0.0.1:22",
		Attrs: map[string]string{"port": "22", "service": "ssh"}})
	st.AddFinding(state.Finding{ID: "F-1", Title: "SQL injection", Severity: state.SeverityHigh,
		Target: "127.0.0.1:8080", Tool: "sqli", Validated: true, FoundAt: time.Now().UTC()})
	st.AddFinding(state.Finding{ID: "F-2", Title: "Missing security headers", Severity: state.SeverityLow,
		Target: "127.0.0.1:8080", Tool: "headers", FoundAt: time.Now().UTC()})
	if len(st.Frontier()) == 0 {
		t.Fatal("seed state should already have a frontier")
	}
	return st
}

// TestSessionSurvivesProcessRestart is item B1's done-when, done honestly: the
// session is written by THIS process and read by a SECOND, genuinely separate
// one (the test binary re-executed), which then asserts the frontier and
// findings are intact. Nothing is handed over in memory.
func TestSessionSurvivesProcessRestart(t *testing.T) {
	if os.Getenv(childEnv) != "" {
		t.Skip("this is the parent half; the child runs TestSessionRestartChild")
	}
	eng := testEngagement()
	s, err := NewSession(eng, Budget{MaxCycles: 5, MaxWallClock: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	st := seedState(t)
	s.Usage = Ledger{Cycles: 3, Actions: 11, Requests: 42, ModelCalls: 3, Tokens: 1234}
	s.Capture(st, []string{"scanner|127.0.0.1", "headers|127.0.0.1:8080"},
		Terminal{Reason: ReasonBlockedOnOperator, Detail: "SIGINT"})

	path := filepath.Join(t.TempDir(), "lane-b-lab.run.json")
	if err := Save(path, s); err != nil {
		t.Fatal(err)
	}

	// Re-execute the test binary: a real second process, a cold start, reading
	// only the file.
	cmd := exec.Command(os.Args[0], "-test.run=TestSessionRestartChild", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"="+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("restarted process failed to resume the run: %v\n%s", err, out)
	}
	got := string(out)
	for _, want := range []string{
		"frontier=2", // the two service assets; the bare host has no technique frontier
		"findings=2",
		"completed=2",
		"terminal=blocked_on_operator",
		"CHILD-OK",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("restarted process did not report %q:\n%s", want, got)
		}
	}
	t.Logf("second process resumed the run from %s:\n%s", filepath.Base(path), extractChildLine(got))
}

// TestSessionRestartChild is the second process. It runs only when the parent
// points it at a session file; under a normal `go test` it skips.
func TestSessionRestartChild(t *testing.T) {
	path := os.Getenv(childEnv)
	if path == "" {
		t.Skip("child half; driven by TestSessionSurvivesProcessRestart")
	}
	s, err := Load(path)
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	eng := testEngagement()
	if err := s.Resume(eng); err != nil {
		t.Fatalf("resume: %v", err)
	}
	st := state.New()
	completed := s.Restore(st)

	// The frontier is RECOMPUTED from the restored assets and coverage, not
	// copied, so a resumed frontier cannot disagree with the state behind it.
	fr := st.Frontier()
	findings := st.Findings()
	if s.Resumes != 1 {
		t.Fatalf("resume count=%d, want 1", s.Resumes)
	}
	if s.Usage.Requests != 42 || s.Usage.Tokens != 1234 {
		t.Fatalf("usage ledger did not survive: %+v", s.Usage)
	}
	if !s.Terminal.Reason.Valid() && s.Terminal.Reason != "" {
		t.Fatalf("unexpected terminal reason %q", s.Terminal.Reason)
	}
	var high bool
	for _, f := range findings {
		if f.Title == "SQL injection" && f.Severity == state.SeverityHigh && f.Validated {
			high = true
		}
	}
	if !high {
		t.Fatal("the validated high-severity finding did not survive the restart")
	}
	// Terminal is cleared by Resume (the run is live again), so read the ending
	// from the file as written.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk Session
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	t.Logf("CHILD-OK frontier=%d findings=%d completed=%d terminal=%s",
		len(fr), len(findings), len(completed), onDisk.Terminal.Reason)
}

// extractChildLine pulls the child's summary line out of its test output for the
// parent's log, so the evidence of the restart is readable.
func extractChildLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "CHILD-OK") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func TestResumeRefusesAnotherEngagement(t *testing.T) {
	s, err := NewSession(testEngagement(), Budget{})
	if err != nil {
		t.Fatal(err)
	}
	other := testEngagement()
	other.ID = "someone-elses-engagement"
	if err := s.Resume(other); err == nil {
		t.Fatal("resuming a session into a different engagement must fail closed")
	}
}

// TestResumeRefusesAScopeChange is the authorization-boundary check: state
// gathered under one authorized scope must not be carried into a run operating
// under a different one.
func TestResumeRefusesAScopeChange(t *testing.T) {
	eng := testEngagement()
	s, err := NewSession(eng, Budget{})
	if err != nil {
		t.Fatal(err)
	}
	widened := testEngagement()
	widened.Scope.InScope = append(widened.Scope.InScope,
		engagement.Target{Type: "host", Value: "10.0.0.1"})
	if s.ScopeHash == widened.ScopeHash() {
		t.Fatal("widening the scope must change the scope hash")
	}
	err = s.Resume(widened)
	if err == nil {
		t.Fatal("resuming across a scope change must fail closed")
	}
	if !strings.Contains(err.Error(), "scope") {
		t.Fatalf("the error must name the scope change, got %v", err)
	}
}

func TestSaveIsAtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.run.json")
	s, err := NewSession(testEngagement(), Budget{MaxActions: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(path, s); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// A run session quotes client targets and tool output; it is not world-readable.
	if runtimeIsPOSIX() && fi.Mode().Perm() != 0o600 {
		t.Fatalf("session file mode %v, want 0600", fi.Mode().Perm())
	}
	// No temp files left behind.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("atomic save left extra files: %v", names)
	}
}

// runtimeIsPOSIX reports whether file permission bits are meaningful here;
// Windows does not honour 0600 the way the check assumes.
func runtimeIsPOSIX() bool { return os.PathSeparator == '/' }

func TestBudgetZeroIsUnlimited(t *testing.T) {
	var b Budget
	if b.Bounded() {
		t.Fatal("the zero budget must be unlimited, so giving every run one changes nothing")
	}
	for _, c := range AllBudgetClasses() {
		if _, ok := b.Limit(c); ok {
			t.Fatalf("class %s should be unbounded in the zero budget", c)
		}
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Budget{MaxCycles: -1}).Validate(); err == nil {
		t.Fatal("a negative ceiling must be rejected, not read as unlimited")
	}
}

// TestBudgetClassTotality derives totality from AllBudgetClasses, so appending a
// seventh class fails here instead of silently going unaccounted.
func TestBudgetClassTotality(t *testing.T) {
	b := Budget{MaxCycles: 1, MaxActions: 2, MaxRequests: 3, MaxModelCalls: 4, MaxTokens: 5, MaxWallClock: 6 * time.Millisecond}
	l := Ledger{Cycles: 1, Actions: 2, Requests: 3, ModelCalls: 4, Tokens: 5, Elapsed: 6 * time.Millisecond}
	for _, c := range AllBudgetClasses() {
		v, ok := b.Limit(c)
		if !ok || v == 0 {
			t.Fatalf("Budget.Limit has no arm for class %q", c)
		}
		if got := l.Used(c); got != v {
			t.Fatalf("Ledger.Used has no arm for class %q (got %d, want %d)", c, got, v)
		}
	}
}

// TestTerminalReasonTotality derives the taxonomy from AllTerminalReasons, so a
// seventh ending cannot be added without a headline and a validity arm.
func TestTerminalReasonTotality(t *testing.T) {
	seen := map[TerminalReason]bool{}
	for _, r := range AllTerminalReasons() {
		if seen[r] {
			t.Fatalf("duplicate reason %q in the taxonomy", r)
		}
		seen[r] = true
		if !r.Valid() {
			t.Fatalf("reason %q is in the taxonomy but Valid() says no", r)
		}
		if h := r.Headline(); h == "" || h == "ended for an unrecorded reason" {
			t.Fatalf("reason %q has no headline of its own", r)
		}
		term := Terminal{Reason: r}
		if r == ReasonBudget {
			term.BudgetClass = ClassCycles
		}
		if err := term.Validate(); err != nil {
			t.Fatalf("reason %q should be a valid ending: %v", r, err)
		}
	}
	if TerminalReason("made_up").Valid() {
		t.Fatal("the taxonomy must be closed")
	}
	if err := (Terminal{Reason: ReasonBudget}).Validate(); err == nil {
		t.Fatal("a budget ending must name its class")
	}
	if err := (Terminal{Reason: ReasonError, BudgetClass: ClassTokens}).Validate(); err == nil {
		t.Fatal("a non-budget ending must not carry a budget class")
	}
	if !ReasonBudget.Partial() || ReasonGoalsMet.Partial() {
		t.Fatal("only a goals-met ending is a complete run")
	}
}
