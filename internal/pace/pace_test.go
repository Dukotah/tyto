package pace

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/dukotah/tyto/internal/engagement"
)

// TestThreeConcurrentConsumersCannotExceedTheEngagementRate is item D7's
// done-when, measured. Three concurrent in-process consumers share one
// Authority; the wall-clock they need for N requests proves the engagement's
// rate was the ceiling for the SUM of their traffic, not for each of them
// separately. With a private limiter per consumer (the pre-D7 arrangement) the
// same work would finish in roughly a third of this time.
func TestThreeConcurrentConsumersCannotExceedTheEngagementRate(t *testing.T) {
	const rps = 100.0
	a := New(Config{MaxRPS: rps})

	// Drain the initial burst so the measured phase is pure steady-state rate.
	burst := int(rps)
	for i := 0; i < burst; i++ {
		rel, err := a.Wait(context.Background(), "burst")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}

	const consumers, each = 3, 30
	const total = consumers * each
	start := time.Now()
	var wg sync.WaitGroup
	var failed atomic.Int64
	for c := 0; c < consumers; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			// Each consumer hits its OWN target, so a per-target-only limiter
			// would not slow them down at all.
			target := string(rune('a' + c))
			for i := 0; i < each; i++ {
				rel, err := a.Wait(context.Background(), target)
				if err != nil {
					failed.Add(1)
					return
				}
				rel()
			}
		}(c)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if failed.Load() != 0 {
		t.Fatalf("%d consumer(s) failed to pace", failed.Load())
	}

	// The floor: total requests at the engagement rate. A 10% tolerance absorbs
	// the limiter's sub-token accounting, nothing more.
	floor := time.Duration(float64(total)/rps*float64(time.Second)) * 9 / 10
	if elapsed < floor {
		t.Fatalf("3 consumers issued %d requests in %v, faster than the engagement's %.0f req/s floor of %v — the global ceiling is not global",
			total, elapsed, rps, floor)
	}
	observed := float64(total) / elapsed.Seconds()
	if observed > rps*1.1 {
		t.Fatalf("measured %.1f req/s across 3 consumers, above the engagement's %.0f req/s", observed, rps)
	}
	if got, want := a.Granted(), int64(burst+total); got != want {
		t.Fatalf("Granted()=%d, want %d (every request accounted once)", got, want)
	}
	if a.Held() <= 0 {
		t.Fatal("Held() should account the time consumers spent waiting on pacing")
	}
	t.Logf("3 consumers × %d requests = %d in %v → %.1f req/s (ceiling %.0f)", each, total, elapsed, observed, rps)
}

func TestConcurrencyCapIsGlobal(t *testing.T) {
	a := New(Config{MaxConcurrent: 1})
	rel1, err := a.Wait(context.Background(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	// A second consumer, different target: the single slot is held, so it blocks.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := a.Wait(ctx, "h2"); err == nil {
		t.Fatal("the concurrency cap must hold across targets and consumers")
	}
	rel1()
	rel2, err := a.Wait(context.Background(), "h2")
	if err != nil {
		t.Fatalf("after release the slot must be free: %v", err)
	}
	rel2()
}

func TestUnpacedByDefault(t *testing.T) {
	a := New(Config{})
	if a.Limit() != rate.Inf {
		t.Fatalf("no MaxRPS must mean unpaced, got %v", a.Limit())
	}
	for i := 0; i < 200; i++ {
		rel, err := a.Wait(context.Background(), "h")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
}

// TestBackoffCanOnlySlowATarget is the structural guarantee that the adaptive
// governor cannot become a way to go FASTER than the engagement allows.
func TestBackoffCanOnlySlowATarget(t *testing.T) {
	a := New(Config{MaxRPS: 2}) // global ceiling 2 req/s, burst 2
	a.Backoff("h", rate.Limit(1000))
	if got := a.perTarget["h"].Limit(); got != a.limit {
		t.Fatalf("asking for 1000 req/s must clamp to the engagement rate %v, got %v", a.limit, got)
	}
	a.Backoff("h", rate.Inf)
	if got := a.perTarget["h"].Limit(); got != a.limit {
		t.Fatalf("Inf must clamp to the engagement rate %v, got %v", a.limit, got)
	}
	a.Backoff("h", rate.Limit(0.5))
	if got := a.perTarget["h"].Limit(); got != rate.Limit(0.5) {
		t.Fatalf("a slower request must be honoured, got %v", got)
	}
}

func TestQuietHoursHoldThenRelease(t *testing.T) {
	// A single one-minute window. The clock starts outside it, then moves in.
	var mu sync.Mutex
	now := time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC) // 03:00, outside 09:00-09:01
	a := New(Config{
		QuietHours: true,
		Windows:    []engagement.TimeWindow{{Start: "09:00", End: "09:01"}},
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})

	// While quiet, a request is HELD (not denied): it times out on the caller's
	// own context rather than being refused.
	ctx, cancel := context.WithTimeout(context.Background(), 2*quietPoll)
	defer cancel()
	if _, err := a.Wait(ctx, "h"); err == nil {
		t.Fatal("a request outside every window must be held while QuietHours is on")
	}
	if a.Granted() != 0 {
		t.Fatal("a held request must not be accounted as granted")
	}

	// Move the clock into the window: the same request now proceeds.
	mu.Lock()
	now = time.Date(2026, 11, 30, 9, 0, 30, 0, time.UTC)
	mu.Unlock()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	rel, err := a.Wait(ctx2, "h")
	if err != nil {
		t.Fatalf("inside the window the request must proceed: %v", err)
	}
	rel()
	if a.Granted() != 1 {
		t.Fatalf("Granted()=%d, want 1", a.Granted())
	}
}

// TestQuietHoursOffByDefault pins the hang-avoidance choice: the engine does not
// enable quiet-hour holding, so an out-of-window request is paced, never parked.
// Window enforcement stays where it belongs, in the guard.
func TestQuietHoursOffByDefault(t *testing.T) {
	a := New(Config{Windows: []engagement.TimeWindow{{Start: "09:00", End: "09:01"}},
		Now: func() time.Time { return time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC) }})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rel, err := a.Wait(ctx, "h")
	if err != nil {
		t.Fatalf("with QuietHours off, pacing must not park a request: %v", err)
	}
	rel()
}

func TestFromRoECarriesThePacingKnobs(t *testing.T) {
	cfg := FromRoE(engagement.RoE{MaxRPS: 7, MaxConcurrent: 3,
		TimeWindows: []engagement.TimeWindow{{Start: "01:00", End: "05:00"}}})
	if cfg.MaxRPS != 7 || cfg.MaxConcurrent != 3 || len(cfg.Windows) != 1 {
		t.Fatalf("FromRoE dropped a knob: %+v", cfg)
	}
	if cfg.QuietHours {
		t.Fatal("quiet-hour holding must stay opt-in")
	}
}

// TestForIsOneAuthorityPerEngagement is the registry contract: every consumer
// that names the same engagement gets the same ceiling, and a later caller
// cannot replace it with a looser one.
func TestForIsOneAuthorityPerEngagement(t *testing.T) {
	const id = "pace-test-engagement"
	Forget(id)
	defer Forget(id)
	first := For(id, Config{MaxRPS: 5})
	second := For(id, Config{MaxRPS: 5000})
	if first != second {
		t.Fatal("For must return the same authority for one engagement")
	}
	if got := second.Limit(); got != rate.Limit(5) {
		t.Fatalf("a second caller must not be able to raise the rate: got %v, want 5", got)
	}
	Forget(id)
	if third := For(id, Config{MaxRPS: 9}); third == first {
		t.Fatal("Forget must drop the authority so a new run builds a fresh one")
	}
}

func TestWaitHonoursContextCancellation(t *testing.T) {
	a := New(Config{MaxRPS: 1})
	rel, err := a.Wait(context.Background(), "h")
	if err != nil {
		t.Fatal(err)
	}
	rel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Wait(ctx, "h"); err == nil {
		t.Fatal("a cancelled context must abort pacing")
	}
}
