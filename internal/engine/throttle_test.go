package engine

import (
	"context"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/pace"
)

// testThrottle builds a throttle over a PRIVATE rate authority, so one test's
// pacing can never leak into another's through the shared registry.
func testThrottle(r engagement.RoE) *throttle {
	return newThrottleWith(pace.New(pace.FromRoE(r)))
}

func TestThrottleConcurrencyLimit(t *testing.T) {
	th := testThrottle(engagement.RoE{MaxConcurrent: 1})
	rel1, err := th.acquire(context.Background(), "h1")
	if err != nil {
		t.Fatal(err)
	}
	// With one slot held, a second acquire must block — prove it by timing out.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := th.acquire(ctx, "h2"); err == nil {
		t.Fatal("second acquire should block while the single slot is held")
	}
	rel1()
	rel2, err := th.acquire(context.Background(), "h2")
	if err != nil {
		t.Fatalf("acquire after release should succeed: %v", err)
	}
	rel2()
}

func TestThrottleRateLimitsPerTarget(t *testing.T) {
	th := testThrottle(engagement.RoE{MaxRPS: 5}) // burst = 5
	for i := 0; i < 5; i++ {
		rel, err := th.acquire(context.Background(), "h")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	// The burst is spent; the next request for the same target must wait (~200ms).
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := th.acquire(ctx, "h"); err == nil {
		t.Fatal("request beyond the burst should be rate-limited")
	}
}

// TestThrottleGlobalRateIsSharedAcrossTargets pins the behaviour change item D7
// is for. The engagement's request rate is a GLOBAL ceiling: spreading the work
// over more targets must not buy more requests per second. Before D7 each target
// had its own bucket, so N targets meant N× the agreed rate at the client.
func TestThrottleGlobalRateIsSharedAcrossTargets(t *testing.T) {
	th := testThrottle(engagement.RoE{MaxRPS: 1}) // one request per second, globally
	rel, err := th.acquire(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	rel()
	// The global burst is spent; a DIFFERENT target must still wait, because the
	// ceiling belongs to the engagement, not to the target.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := th.acquire(ctx, "b"); err == nil {
		t.Fatal("a spent global budget must delay every target, not just the one that spent it")
	}
}

func TestThrottleCancelledContext(t *testing.T) {
	th := testThrottle(engagement.RoE{MaxConcurrent: 1})
	rel, _ := th.acquire(context.Background(), "h")
	defer rel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := th.acquire(ctx, "h2"); err == nil {
		t.Fatal("a cancelled context must abort acquire")
	}
}

func TestThrottleUnlimitedByDefault(t *testing.T) {
	th := testThrottle(engagement.RoE{})
	if got := th.auth.Limit(); got != rate.Inf {
		t.Fatalf("no MaxRPS should mean an unpaced authority, got %v", got)
	}
	for i := 0; i < 50; i++ {
		rel, err := th.acquire(context.Background(), "h")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
}
