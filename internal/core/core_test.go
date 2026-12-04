package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/state"
)

// fixedClock pins the append-side clock so a test stream is byte-stable. The
// projection side never reads a clock at all, which is what the replay tests
// below actually prove.
func fixedClock() func() time.Time {
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	n := 0
	return func() time.Time {
		n++
		return base.Add(time.Duration(n) * time.Second)
	}
}

// writeFixtureStream appends one representative engagement's worth of events
// through a Core, and returns the log path. It deliberately includes repeats
// (the same finding twice, the same asset twice) because dedup and merge are
// where a projection most easily stops being deterministic.
func writeFixtureStream(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	c, closer, err := Open(store, "lab-frontier", Options{Actor: "test", Now: fixedClock()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if err := closer(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}()

	if err := c.OpenEngagement("lab-frontier", "self-attested lab"); err != nil {
		t.Fatalf("OpenEngagement: %v", err)
	}

	st := state.New()
	mustObserve := func(label string, ok bool, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}

	ok, err := c.ObserveAsset(st, state.Asset{ID: "h1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"})
	mustObserve("asset h1", ok, err)
	if !ok {
		t.Fatalf("first asset should be new")
	}
	// Same asset again: the log grows, the world model does not.
	ok, err = c.ObserveAsset(st, state.Asset{ID: "h1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"})
	mustObserve("asset h1 repeat", ok, err)

	_, err = c.ObserveAsset(st, state.Asset{
		ID: "s1", Type: "service", Value: "127.0.0.1:8082",
		Attrs: map[string]string{"proto": "http", "tool": "nmap"}, FoundBy: "nmap",
	})
	mustObserve("asset s1", true, err)

	_, err = c.ObserveCoverage(st, state.CoverageAnchor{
		AssetRef: "127.0.0.1:8082", Kind: state.CoverageAction, Ref: "http-probe", Tool: "http-probe",
	})
	mustObserve("coverage", true, err)

	f := state.Finding{
		ID: "F-1", Title: "reflected xss", Severity: state.SeverityHigh,
		Target: "http://127.0.0.1:8082/search", Param: "q", Tool: "xss-probe",
		Evidence: "<script>1</script> reflected", Validated: true,
	}
	ok, err = c.ObserveFinding(st, f)
	mustObserve("finding", ok, err)
	if !ok {
		t.Fatalf("first finding should be new")
	}
	// Second sighting of the same logical issue: merge, not duplicate.
	ok, err = c.ObserveFinding(st, f)
	mustObserve("finding repeat", ok, err)
	if ok {
		t.Fatalf("repeat finding should not be reported as new")
	}

	_, err = c.ObserveCredential(st, state.Credential{
		ID: "C-1", Kind: state.CredPassword, Username: "svc", Secret: "hunter2",
		Source: "http://127.0.0.1:8082/backup.sql", Target: "127.0.0.1:8082",
	})
	mustObserve("credential", true, err)

	if err := c.RecordDecision(DecisionEvent{
		ActionID: "a-9", Tool: "sqlmap", Target: "127.0.0.1:8082",
		Verdict: "allow", Reason: "in scope", RiskClass: "intrusive",
	}); err != nil {
		t.Fatalf("RecordDecision: %v", err)
	}
	if err := c.RecordResult(ResultEvent{
		ActionID: "a-9", Tool: "sqlmap", Target: "127.0.0.1:8082", Success: true, Findings: 1,
	}); err != nil {
		t.Fatalf("RecordResult: %v", err)
	}

	path, err := store.Path("lab-frontier")
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	return path
}

// TestReplayIsDeterministic is the phase-1 contract: same events in, same world
// model out, every time. Two independent replays of one stream must produce
// byte-identical canonical snapshots.
func TestReplayIsDeterministic(t *testing.T) {
	path := writeFixtureStream(t)

	first, events, err := ReplayFile(path)
	if err != nil {
		t.Fatalf("replay 1: %v", err)
	}
	second, events2, err := ReplayFile(path)
	if err != nil {
		t.Fatalf("replay 2: %v", err)
	}
	if len(events) != len(events2) {
		t.Fatalf("event count differs between replays: %d vs %d", len(events), len(events2))
	}
	if len(events) == 0 {
		t.Fatal("fixture stream produced no events")
	}

	a, b := Snapshot(first), Snapshot(second)
	if a != b {
		t.Fatalf("projection is not deterministic.\n--- first ---\n%s\n--- second ---\n%s", a, b)
	}
	// And a third projection straight from the decoded events, to catch a
	// difference that came from the reader rather than the projector.
	third, err := Project(events)
	if err != nil {
		t.Fatalf("project: %v", err)
	}
	if got := Snapshot(third); got != a {
		t.Fatalf("Project disagrees with Replay.\n--- replay ---\n%s\n--- project ---\n%s", a, got)
	}
}

// TestReplayMatchesLiveState is the dual-write contract: the state the engine
// built in memory as it ran, and the state rebuilt from the log alone, are the
// same world model. If this ever fails, the log is no longer the source of truth.
func TestReplayMatchesLiveState(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	c, closer, err := Open(store, "live", Options{Actor: "engine", Now: fixedClock()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	live := state.New()
	if _, err := c.ObserveAsset(live, state.Asset{ID: "h1", Type: "host", Value: "10.9.9.9", FoundBy: "nmap"}); err != nil {
		t.Fatalf("asset: %v", err)
	}
	if _, err := c.ObserveCoverage(live, state.CoverageAnchor{
		AssetRef: "10.9.9.9", Kind: state.CoverageAction, Ref: "nmap", Tool: "nmap",
	}); err != nil {
		t.Fatalf("coverage: %v", err)
	}
	if _, err := c.ObserveFinding(live, state.Finding{
		ID: "F-7", Title: "open redirect", Severity: state.SeverityMedium,
		Target: "http://10.9.9.9/go", Param: "next", Tool: "redirect-probe", Validated: true,
	}); err != nil {
		t.Fatalf("finding: %v", err)
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}

	replayed, _, err := ReplayStore(store, "live")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if got, want := Snapshot(replayed), Snapshot(live); got != want {
		t.Fatalf("replayed state differs from live state.\n--- live ---\n%s\n--- replayed ---\n%s", want, got)
	}
}

// TestCredentialPlaintextNeverEntersTheLog pins the one place the event log is
// deliberately lossy. A log on disk must not be a secret store, so the
// credential event carries a handle and the replayed credential has no secret.
func TestCredentialPlaintextNeverEntersTheLog(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	c, closer, err := Open(store, "loot", Options{Now: fixedClock()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	live := state.New()
	if _, err := c.ObserveCredential(live, state.Credential{
		Kind: state.CredPassword, Username: "root", Secret: "s3kr1t-plaintext", Target: "10.0.0.5",
	}); err != nil {
		t.Fatalf("credential: %v", err)
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}

	path, err := store.Path("loot")
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if strings.Contains(string(raw), "s3kr1t-plaintext") {
		t.Fatal("the plaintext secret reached the log")
	}
	if !strings.Contains(string(raw), "secret_sha256") {
		t.Fatal("the credential event carries no secret handle")
	}
	// The live model keeps it, because the operator's report needs it.
	creds := live.Credentials()
	if len(creds) != 1 || creds[0].Secret != "s3kr1t-plaintext" {
		t.Fatalf("live credential lost its secret: %+v", creds)
	}
	replayed, _, err := ReplayFile(path)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	rc := replayed.Credentials()
	if len(rc) != 1 {
		t.Fatalf("want 1 replayed credential, got %d", len(rc))
	}
	if rc[0].Secret != "" {
		t.Fatal("a replayed credential must not carry a secret")
	}
	if rc[0].Username != "root" || rc[0].Target != "10.0.0.5" {
		t.Fatalf("replayed credential lost its descriptors: %+v", rc[0])
	}
}

// TestChainVerifiesAndTamperIsDetected proves core did not weaken the chain: the
// stream it writes verifies through internal/audit's own verifier, and editing a
// record breaks it.
func TestChainVerifiesAndTamperIsDetected(t *testing.T) {
	path := writeFixtureStream(t)

	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.OK() {
		t.Fatalf("a freshly written core log must verify, got: %s", res.Summary())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	tampered := strings.Replace(string(raw), "reflected xss", "reflected xsS", 1)
	if tampered == string(raw) {
		t.Fatal("test could not find the record to tamper with")
	}
	bad := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(bad, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	res, err = VerifyFile(bad)
	if err != nil {
		t.Fatalf("verify tampered: %v", err)
	}
	if res.OK() {
		t.Fatal("an edited record must break the chain")
	}
}

// TestNonCoreRecordsAreSkipped proves core events and the engine's legacy audit
// records share one chain without either breaking the other.
func TestNonCoreRecordsAreSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mixed.jsonl")
	l, closer, err := audit.Open(path)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	if err := l.Record("decision", map[string]any{"tool": "nmap", "verdict": "allow"}); err != nil {
		t.Fatalf("legacy record: %v", err)
	}
	c := New(l, Options{Actor: "engine", Engagement: "mixed", Now: fixedClock()})
	live := state.New()
	if _, err := c.ObserveAsset(live, state.Asset{ID: "h1", Type: "host", Value: "127.0.0.1", FoundBy: "nmap"}); err != nil {
		t.Fatalf("asset: %v", err)
	}
	if err := l.Record("result", map[string]any{"action": "a-1", "success": true}); err != nil {
		t.Fatalf("legacy result: %v", err)
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}

	st, events, err := ReplayFile(path)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want 1 core event out of the mixed stream, got %d", len(events))
	}
	if got := len(st.Assets()); got != 1 {
		t.Fatalf("want 1 asset, got %d", got)
	}
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.OK() {
		t.Fatalf("mixed stream must verify: %s", res.Summary())
	}
}

// TestAppendFailureDoesNotTouchState is the fail-closed half of dual-write: if
// the log cannot record a fact, the world model must not come to believe it.
func TestAppendFailureDoesNotTouchState(t *testing.T) {
	c := New(audit.NewLog(brokenWriter{}), Options{Actor: "test", Now: fixedClock()})
	live := state.New()
	if _, err := c.ObserveAsset(live, state.Asset{ID: "h1", Type: "host", Value: "127.0.0.1"}); err == nil {
		t.Fatal("a failed log write must be returned, not swallowed")
	}
	if got := len(live.Assets()); got != 0 {
		t.Fatalf("state was mutated despite a failed log write: %d assets", got)
	}
	if _, err := c.ObserveFinding(live, state.Finding{Title: "x", Target: "127.0.0.1"}); err == nil {
		t.Fatal("finding: a failed log write must be returned")
	}
	if got := len(live.Findings()); got != 0 {
		t.Fatalf("state was mutated despite a failed log write: %d findings", got)
	}
	if _, err := c.ObserveCredential(live, state.Credential{Kind: state.CredPassword, Secret: "x"}); err == nil {
		t.Fatal("credential: a failed log write must be returned")
	}
	if got := len(live.Credentials()); got != 0 {
		t.Fatalf("state was mutated despite a failed log write: %d credentials", got)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

// TestNilCoreIsStateOnly pins the strangler seam: a caller with no Core behaves
// exactly as it did before core existed.
func TestNilCoreIsStateOnly(t *testing.T) {
	var c *Core
	st := state.New()
	ok, err := c.ObserveAsset(st, state.Asset{ID: "h1", Type: "host", Value: "127.0.0.1"})
	if err != nil || !ok {
		t.Fatalf("nil core asset: ok=%v err=%v", ok, err)
	}
	if ok, err = c.ObserveFinding(st, state.Finding{Title: "t", Target: "127.0.0.1"}); err != nil || !ok {
		t.Fatalf("nil core finding: ok=%v err=%v", ok, err)
	}
	if ok, err = c.ObserveCoverage(st, state.CoverageAnchor{AssetRef: "127.0.0.1", Kind: state.CoverageAction, Ref: "nmap"}); err != nil || !ok {
		t.Fatalf("nil core coverage: ok=%v err=%v", ok, err)
	}
	if ok, err = c.ObserveCredential(st, state.Credential{Kind: state.CredToken, Secret: "t"}); err != nil || !ok {
		t.Fatalf("nil core credential: ok=%v err=%v", ok, err)
	}
	if c.Head() != audit.GenesisHash {
		t.Fatalf("nil core head: %q", c.Head())
	}
	if err := c.Append(Event{Kind: KindDecision, Decision: &DecisionEvent{Verdict: "allow"}}); err != nil {
		t.Fatalf("nil core append: %v", err)
	}
}

func TestUnknownEventKindIsRefused(t *testing.T) {
	st := state.New()
	if _, err := Apply(st, Event{V: 1, Kind: "teleport", At: time.Now()}); err == nil {
		t.Fatal("an unknown event kind must be refused, not ignored")
	}
}

func TestFutureSchemaVersionIsRefused(t *testing.T) {
	data := map[string]any{"v": float64(SchemaVersion + 1), "kind": string(KindAssetObserved)}
	if _, err := DecodeEvent(KindAssetObserved.AuditKind(), data); err == nil {
		t.Fatal("a newer schema version must be refused rather than guessed at")
	}
}

func TestSeverityRoundTripsAsAName(t *testing.T) {
	for _, s := range []state.Severity{
		state.SeverityInfo, state.SeverityLow, state.SeverityMedium,
		state.SeverityHigh, state.SeverityCritical,
	} {
		ev := FindingEventOf(state.Finding{Severity: s})
		if ev.Severity != s.String() {
			t.Fatalf("severity %v encoded as %q, want %q", s, ev.Severity, s.String())
		}
		if got := severityValue(ev.Severity); got != s {
			t.Fatalf("severity %q decoded as %v, want %v", ev.Severity, got, s)
		}
	}
}

func TestFileStoreRefusesATraversingEngagementID(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	for _, id := range []string{"", "../escape", "a/b", ".hidden", "with space"} {
		if _, err := store.Path(id); err == nil {
			t.Fatalf("engagement id %q should be refused as a log file name", id)
		}
	}
}
