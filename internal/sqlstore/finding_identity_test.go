package sqlstore_test

import (
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/sqlstore"
	"github.com/dukotah/tyto/internal/state"
)

// TestRerunUpdatesFindingInPlace is the persistence half of item C5: a second
// run against the same engagement database must leave the finding COUNT alone
// and bump last_seen, not append a second row with a new id.
func TestRerunUpdatesFindingInPlace(t *testing.T) {
	s, err := sqlstore.Open("file:" + t.Name() + "?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	t0 := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	mk := func(id string, at time.Time) state.Finding {
		return state.Finding{ID: id, Title: "SQL injection in search",
			Target: "http://127.0.0.1:8080/search", Param: "q", Tool: "sqliexploit",
			Severity: state.SeverityHigh, Evidence: "sqlite error after 3 payloads",
			Validated: true, FoundAt: at, LastSeen: at}
	}

	run1 := state.New()
	run1.AddFinding(mk("f-run1", t0))
	if err := s.SaveState("eng-1", run1, nil); err != nil {
		t.Fatalf("save run 1: %v", err)
	}

	// Run 2: fresh process, fresh row ids, same issue one hour later.
	run2 := state.New()
	if _, err := s.Into("eng-1", run2); err != nil {
		t.Fatalf("replay into run 2: %v", err)
	}
	if n := len(run2.Findings()); n != 1 {
		t.Fatalf("replayed findings = %d, want 1", n)
	}
	run2.AddFinding(mk("f-run2", t0.Add(time.Hour)))
	if err := s.SaveState("eng-1", run2, nil); err != nil {
		t.Fatalf("save run 2: %v", err)
	}

	var rows int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM findings WHERE engagement_id='eng-1'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("stored finding rows = %d after two runs, want 1", rows)
	}

	fresh := state.New()
	if _, err := s.Into("eng-1", fresh); err != nil {
		t.Fatalf("final replay: %v", err)
	}
	got := fresh.Findings()
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	if !got[0].LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("last_seen = %v, want it bumped to %v", got[0].LastSeen, t0.Add(time.Hour))
	}
	if !got[0].FoundAt.Equal(t0) {
		t.Errorf("found_at = %v, want the first sighting %v", got[0].FoundAt, t0)
	}
	// Run 2 replayed the stored state before re-adding, so the count accumulates.
	if got[0].Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", got[0].Occurrences)
	}
	if got[0].Fingerprint == "" || got[0].Param != "q" {
		t.Errorf("identity columns lost: %+v", got[0])
	}
}

// TestLegacyFindingRowIsAdoptedNotDuplicated: a row written before migration 4
// has no fingerprint, and re-saving must fingerprint it in place.
func TestLegacyFindingRowIsAdoptedNotDuplicated(t *testing.T) {
	s, err := sqlstore.Open("file:" + t.Name() + "?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	at := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	if _, err := s.DB().Exec(
		`INSERT INTO findings (engagement_id, id, title, severity, target, description,
		 evidence, tool, cvss, validated, found_at)
		 VALUES ('eng-1','old-1','Missing security headers',1,'http://127.0.0.1:8080/','','no CSP','webcheck','',1,?)`,
		at); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	st := state.New()
	if _, err := s.Into("eng-1", st); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if n := len(st.Findings()); n != 1 || st.Findings()[0].Fingerprint == "" {
		t.Fatalf("legacy row did not gain an identity on read: %+v", st.Findings())
	}
	if err := s.SaveState("eng-1", st, nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	var rows int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM findings WHERE engagement_id='eng-1'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("rows = %d, want the legacy row adopted in place", rows)
	}
	var fp string
	if err := s.DB().QueryRow(`SELECT fingerprint FROM findings WHERE id='old-1'`).Scan(&fp); err != nil {
		t.Fatalf("read fingerprint: %v", err)
	}
	if fp == "" {
		t.Error("the legacy row was not fingerprinted")
	}
}

// TestFreshRerunKeepsFirstSeen is the case the two-run lab proof caught: a
// second RUN starts from empty state and knows nothing of the first sighting,
// so the store must not let it move found_at forward or reset the count.
func TestFreshRerunKeepsFirstSeen(t *testing.T) {
	s, err := sqlstore.Open("file:" + t.Name() + "?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	t0 := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	mk := func(id string, at time.Time) state.Finding {
		return state.Finding{ID: id, Title: "Missing security headers",
			Target: "http://127.0.0.1:8080/", Tool: "webcheck",
			Severity: state.SeverityLow, Evidence: "no CSP", FoundAt: at, LastSeen: at}
	}

	first := state.New()
	first.AddFinding(mk("a", t0))
	first.AddFinding(mk("a", t0)) // seen twice in run 1
	if err := s.SaveState("eng-1", first, nil); err != nil {
		t.Fatalf("save run 1: %v", err)
	}
	// Run 2: no resume, so a brand-new state with a single sighting an hour on.
	second := state.New()
	second.AddFinding(mk("b", t0.Add(time.Hour)))
	if err := s.SaveState("eng-1", second, nil); err != nil {
		t.Fatalf("save run 2: %v", err)
	}

	fresh := state.New()
	if _, err := s.Into("eng-1", fresh); err != nil {
		t.Fatalf("replay: %v", err)
	}
	got := fresh.Findings()
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	if !got[0].FoundAt.Equal(t0) {
		t.Errorf("found_at = %v, want the FIRST sighting %v preserved", got[0].FoundAt, t0)
	}
	if !got[0].LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("last_seen = %v, want %v", got[0].LastSeen, t0.Add(time.Hour))
	}
	if got[0].Occurrences != 2 {
		t.Errorf("occurrences = %d, want the stored 2 kept (a fresh run knows of 1)", got[0].Occurrences)
	}
}
