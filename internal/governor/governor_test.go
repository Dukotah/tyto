package governor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is the governor's only clock, so cap behaviour is tested without
// sleeping.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 3, 20, 0, 0, 0, time.UTC)}
}

func TestRequestCapHardStops(t *testing.T) {
	clk := newClock()
	g, err := New(Caps{MaxRequests: 2, MaxRPSPerHost: 1000, MaxConcurrent: 4}, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		rel, err := g.Wait(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("request %d should be admitted: %v", i, err)
		}
		rel()
	}
	if _, err := g.Wait(context.Background(), "example.com"); !errors.Is(err, ErrStopped) {
		t.Fatalf("over the cap must return ErrStopped, got %v", err)
	}
	reason, stopped := g.Stopped()
	if !stopped || reason == "" {
		t.Fatalf("the governor must record why it stopped, got %q/%v", reason, stopped)
	}
	if g.Requests() != 2 {
		t.Fatalf("exactly the cap must be charged, got %d", g.Requests())
	}
	if g.Hosts()["example.com"] != 2 {
		t.Fatalf("per-host counts wrong: %v", g.Hosts())
	}
}

func TestWallClockAndDeadmanAreDetected(t *testing.T) {
	t.Run("wall clock", func(t *testing.T) {
		clk := newClock()
		g, _ := New(Caps{Wall: time.Hour}, clk.now)
		if _, over := g.overTime(); over {
			t.Fatal("not over yet")
		}
		clk.advance(time.Hour)
		reason, over := g.overTime()
		if !over || reason == "" {
			t.Fatalf("wall-clock cap must fire, got %q/%v", reason, over)
		}
	})
	t.Run("deadman", func(t *testing.T) {
		clk := newClock()
		g, _ := New(Caps{Deadman: 10 * time.Minute}, clk.now)
		clk.advance(9 * time.Minute)
		if _, over := g.overTime(); over {
			t.Fatal("deadman must not fire before its window")
		}
		clk.advance(2 * time.Minute)
		reason, over := g.overTime()
		if !over || reason == "" {
			t.Fatalf("deadman must fire on silence, got %q/%v", reason, over)
		}
	})
	t.Run("a request resets the deadman", func(t *testing.T) {
		clk := newClock()
		g, _ := New(Caps{Deadman: 10 * time.Minute, MaxRPSPerHost: 1000}, clk.now)
		clk.advance(9 * time.Minute)
		rel, err := g.Wait(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		rel()
		clk.advance(9 * time.Minute)
		if _, over := g.overTime(); over {
			t.Fatal("activity must push the deadman out")
		}
	})
}

// The deadman has to actually stop an unattended run, not merely be detectable.
func TestBeginCancelsTheRunWhenTheDeadmanFires(t *testing.T) {
	clk := newClock()
	g, _ := New(Caps{Deadman: 40 * time.Millisecond}, clk.now)
	ctx, stop := g.Begin(context.Background())
	defer stop()
	clk.advance(time.Second) // the watchdog's next tick sees silence
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the deadman must cancel the run context")
	}
	if reason, stopped := g.Stopped(); !stopped || reason == "" {
		t.Fatalf("stop reason missing: %q/%v", reason, stopped)
	}
}

func TestPerHostRateLimitPaces(t *testing.T) {
	g, _ := New(Caps{MaxRPSPerHost: 50, MaxConcurrent: 1}, nil)
	start := time.Now()
	for i := 0; i < 3; i++ {
		rel, err := g.Wait(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	// 50 rps with burst 1 means the second and third requests wait ~20ms each.
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("per-host pacing did not apply (elapsed %s)", elapsed)
	}
}

func TestConcurrencyCeilingIsHeld(t *testing.T) {
	g, _ := New(Caps{MaxConcurrent: 1, MaxRPSPerHost: 1000}, nil)
	rel, err := g.Wait(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := g.Wait(ctx, "example.com"); err == nil {
		t.Fatal("a second concurrent request must block while the slot is held")
	}
	rel()
	rel2, err := g.Wait(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("the slot must be released: %v", err)
	}
	rel2()
}

func TestInstalledTransportCountsAndStops(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	g, _ := New(Caps{MaxRequests: 1, MaxRPSPerHost: 1000, MaxConcurrent: 2}, nil)
	restore, err := Install(g)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	if Installed() != g {
		t.Fatal("Installed should report the live governor")
	}
	if _, err := Install(g); err == nil {
		t.Fatal("a second budget must be refused")
	}

	client := &http.Client{} // adapter-style client, nil Transport
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("the request over the cap must not reach the target")
	}
	if g.Requests() != 1 {
		t.Fatalf("exactly 1 request should be charged, got %d", g.Requests())
	}
}

func TestCapsValidateAndDefaults(t *testing.T) {
	if err := (Caps{Wall: -1}).Validate(); err == nil {
		t.Fatal("negative wall clock must be rejected")
	}
	if err := (Caps{MaxRequests: -1}).Validate(); err == nil {
		t.Fatal("negative request cap must be rejected")
	}
	if err := (Caps{Deadman: -1}).Validate(); err == nil {
		t.Fatal("negative deadman must be rejected")
	}
	// An omitted pacing field must default LOW, never to unlimited.
	c := Caps{}
	if c.rps() != DefaultRPSPerHost || c.concurrency() != DefaultConcurrency {
		t.Fatalf("omitted pacing must default conservatively, got %g/%d", c.rps(), c.concurrency())
	}
	if _, err := New(Caps{Wall: -1}, nil); err == nil {
		t.Fatal("New must reject an invalid budget")
	}
}

func TestCheckpointRoundTripAndBudgetCarry(t *testing.T) {
	clk := newClock()
	g, _ := New(Caps{MaxRequests: 10, MaxRPSPerHost: 1000}, clk.now)
	rel, err := g.Wait(context.Background(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	rel()
	clk.advance(time.Minute)

	prior := Checkpoint{Requests: 4, Elapsed: 2 * time.Minute, Hosts: map[string]int64{"a.example.com": 4}}
	cp := g.Checkpoint("eng-1", []string{"k2", "k1"}, prior)
	if cp.Requests != 5 {
		t.Fatalf("checkpoint must carry prior spend, got %d", cp.Requests)
	}
	if cp.Elapsed != 3*time.Minute {
		t.Fatalf("elapsed must accumulate across legs, got %s", cp.Elapsed)
	}
	if cp.Hosts["a.example.com"] != 5 {
		t.Fatalf("host counts must accumulate, got %v", cp.Hosts)
	}
	if cp.DoneKeys[0] != "k1" {
		t.Fatalf("done keys must be sorted for a stable checkpoint, got %v", cp.DoneKeys)
	}

	path := filepath.Join(t.TempDir(), "sub", "cp.json")
	if err := WriteCheckpoint(path, cp); err != nil {
		t.Fatal(err)
	}
	got, ok, err := LoadCheckpoint(path)
	if err != nil || !ok {
		t.Fatalf("checkpoint must load back: %v/%v", err, ok)
	}
	if got.Requests != cp.Requests || len(got.DoneKeys) != 2 {
		t.Fatalf("round trip lost data: %+v", got)
	}

	// A missing checkpoint is the first leg, not an error.
	if _, ok, err := LoadCheckpoint(filepath.Join(t.TempDir(), "nope.json")); err != nil || ok {
		t.Fatalf("missing checkpoint should be (false, nil), got %v/%v", ok, err)
	}
}

func TestRemainingShrinksTheBudgetAcrossLegs(t *testing.T) {
	original := Caps{Wall: time.Hour, MaxRequests: 100}
	c := Checkpoint{Requests: 40, Elapsed: 20 * time.Minute}
	got, ok := c.Remaining(original)
	if !ok {
		t.Fatal("budget should still have room")
	}
	if got.MaxRequests != 60 || got.Wall != 40*time.Minute {
		t.Fatalf("remaining budget wrong: %+v", got)
	}
	if _, ok := (Checkpoint{Requests: 100}).Remaining(original); ok {
		t.Fatal("a spent request budget must refuse another leg")
	}
	if _, ok := (Checkpoint{Elapsed: time.Hour}).Remaining(original); ok {
		t.Fatal("a spent wall-clock budget must refuse another leg")
	}
	// No caps means nothing to shrink.
	if _, ok := (Checkpoint{Requests: 5}).Remaining(Caps{}); !ok {
		t.Fatal("an uncapped budget is never exhausted")
	}
}

func TestDigestIsHonestAboutUnfinishedWork(t *testing.T) {
	d := Digest{
		EngagementID:   "eng-1",
		Program:        "program \"Example\"",
		Mode:           "bounty",
		StartedAt:      time.Date(2026, 12, 3, 20, 0, 0, 0, time.UTC),
		Elapsed:        90 * time.Minute,
		Caps:           Caps{Wall: 8 * time.Hour, MaxRequests: 5000, MaxRPSPerHost: 1, MaxConcurrent: 2, Deadman: 10 * time.Minute},
		Requests:       1234,
		Hosts:          map[string]int64{"b.example.com": 34, "a.example.com": 1200},
		StoppedBecause: "request cap reached (5000)",
		Findings:       map[string]int{"candidate": 2, "validated": 1},
		Unfinished:     []string{"112 host(s) never swept"},
		Marker:         "X-Bug-Bounty: dukotah",
		CheckpointPath: "eng-1.checkpoint.json",
	}
	md := d.Markdown()
	for _, want := range []string{
		"Unattended run digest — eng-1",
		"X-Bug-Bounty: dukotah",
		"request cap reached (5000)",
		"requests: 1234",
		"112 host(s) never swept",
		"eng-1.checkpoint.json",
	} {
		if !contains(md, want) {
			t.Fatalf("digest must mention %q:\n%s", want, md)
		}
	}
	// Deterministic: hosts sorted, so two renders are identical.
	if md != d.Markdown() {
		t.Fatal("digest rendering must be deterministic")
	}
	if d.Completed() {
		t.Fatal("a capped run did not complete")
	}

	// A run cut short with no accounting must SAY it does not know.
	cut := Digest{EngagementID: "eng-2", StoppedBecause: "deadman fired"}
	if !contains(cut.Markdown(), "Unknown") {
		t.Fatalf("a cut-short run with no accounting must not read as finished:\n%s", cut.Markdown())
	}
	done := Digest{EngagementID: "eng-3"}
	if !done.Completed() || !contains(done.Markdown(), "work exhausted") {
		t.Fatalf("a completed run should say so:\n%s", done.Markdown())
	}
}

func TestWriteDigestCreatesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "digest.md")
	if err := WriteDigest(path, Digest{EngagementID: "eng-1"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(data), "eng-1") {
		t.Fatalf("digest file does not name the engagement:\n%s", data)
	}
}

func contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }
