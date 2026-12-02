package racecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// raceCanary is copied verbatim from proving-ground/lab-surfaces.py, which is
// also the `match` string of answer-key-surfaces.json class
// race-coupon-double-spend.
const raceCanary = "race-double-spend-canary"

// checkWindow is the replica's read-modify-write window. The lab sleeps 120ms
// between the check and the decrement; the replica sleeps a KNOWN amount for
// the same reason, so the test proves the detection logic rather than the Go
// scheduler. Nothing in the test depends on requests racing by luck: every
// request that passes the check is held until the window elapses, so all of
// them pass it.
const checkWindow = 60 * time.Millisecond

// couponLab replicates the /coupon/redeem + /coupon/reset surface of
// proving-ground/lab-surfaces.py, including the exact JSON bodies and the
// canary that only appears on the SECOND successful redemption.
//
// atomic=true is the clean control: the same endpoint with the check and the
// decrement under one lock.
func couponLab(atomic bool) *httptest.Server {
	var mu sync.Mutex     // guards remaining+redeemed
	var window sync.Mutex // held across the check/decrement window when atomic
	remaining, redeemed := 1, 0

	mux := http.NewServeMux()
	mux.HandleFunc("/coupon/redeem", func(w http.ResponseWriter, r *http.Request) {
		if atomic {
			window.Lock()
			defer window.Unlock()
		}
		mu.Lock()
		left := remaining
		mu.Unlock()
		if left <= 0 {
			mu.Lock()
			n := redeemed
			mu.Unlock()
			writeJSON(w, 409, map[string]any{"error": "coupon exhausted", "redeemed_count": n})
			return
		}
		// The window: the check has passed, the state has not changed yet.
		time.Sleep(checkWindow)
		mu.Lock()
		remaining--
		redeemed++
		n := redeemed
		mu.Unlock()
		code := r.URL.Query().Get("code")
		if code == "" {
			code = "LAUNCH50"
		}
		lab := "single-use ok"
		if n > 1 {
			lab = raceCanary
			w.Header().Set("X-Lab-Race", raceCanary)
		}
		mu.Lock()
		rem := remaining
		mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"code": code, "redeemed_count": n, "remaining": rem, "_lab": lab,
		})
	})
	mux.HandleFunc("/coupon/reset", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remaining, redeemed = 1, 0
		mu.Unlock()
		writeJSON(w, 200, map[string]any{"reset": true})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 404, map[string]any{"error": "not found"})
	})
	return httptest.NewServer(mux)
}

func writeJSON(w http.ResponseWriter, code int, body map[string]any) {
	b, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := New().Execute(ctx, action.Action{ID: "A1", Target: target, Params: params})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

// findingText is the benchmark's own matcher: title + description + evidence +
// repro + impact + remediation, lowercased.
func findingText(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

func TestRacecheckFindsTheCouponDoubleSpend(t *testing.T) {
	srv := couponLab(false)
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly one finding, got %d (output: %s)", len(res.Findings), res.Output)
	}
	f := res.Findings[0]
	if !strings.Contains(findingText(f), raceCanary) {
		t.Errorf("finding text does not carry the answer-key match %q:\n%s", raceCanary, findingText(f))
	}
	if !f.Validated {
		t.Error("the race was observed in responses the tool received; the finding must be Validated")
	}
	if f.Severity != state.SeverityHigh {
		t.Errorf("severity = %v, want high", f.Severity)
	}
	if f.Repro == "" || f.Impact == "" {
		t.Error("a submittable finding needs repro and impact")
	}
	if !strings.Contains(f.Target, "/coupon/redeem") {
		t.Errorf("finding target = %q, want the redeem endpoint", f.Target)
	}
}

// The negative that matters: the SAME endpoint, single-use, with the check and
// the decrement held together. A detector that fires here is worse than none.
func TestRacecheckFindsNothingWhenTheOperationIsAtomic(t *testing.T) {
	srv := couponLab(true)
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("atomic single-use endpoint produced %d finding(s): %+v", len(res.Findings), res.Findings)
	}
	if !strings.Contains(res.Output, "ATOMIC") {
		t.Errorf("output should say the class was refuted, got: %s", res.Output)
	}
}

// A clean server with no such endpoint at all.
func TestRacecheckFindsNothingOnACleanServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res := run(t, srv.URL, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("clean server produced %d finding(s): %+v", len(res.Findings), res.Findings)
	}
	if !res.Success {
		t.Error("a clean result is still a successful run")
	}
}

// A repeatable endpoint that answers 2xx to everything (a read, a soft 404, an
// idempotent write) must be refuted by the post-burst verification request,
// however many burst requests succeeded.
func TestRacecheckRefutesARepeatableEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "path": r.URL.Path})
	}))
	defer srv.Close()

	res := run(t, srv.URL, map[string]string{"path": "/coupon/redeem"})
	if len(res.Findings) != 0 {
		t.Fatalf("repeatable endpoint produced %d finding(s): %+v", len(res.Findings), res.Findings)
	}
	if !strings.Contains(res.Output, "repeatable by design") {
		t.Errorf("output should explain the refutation, got: %s", res.Output)
	}
}

// Single-use, consumed, and no reset sibling: the tool must say so and emit no
// finding — a statement about the invocation belongs in Output, never in a
// finding.
func TestRacecheckIsHonestWhenItCannotProbeAFreshState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/coupon/redeem" {
			writeJSON(w, 409, map[string]any{"error": "coupon exhausted"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res := run(t, srv.URL, map[string]string{"path": "/coupon/redeem"})
	if len(res.Findings) != 0 {
		t.Fatalf("want no finding, got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "no reset sibling") {
		t.Errorf("output should name the reason, got: %s", res.Output)
	}
}

// The burst is bounded: the default, and a params value, can never exceed
// maxBurst, and never drops below two (one request can never see a race).
func TestRacecheckBurstIsBoundedAndCapped(t *testing.T) {
	if defaultBurst > maxBurst {
		t.Fatalf("defaultBurst %d exceeds maxBurst %d", defaultBurst, maxBurst)
	}
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"", defaultBurst}, {"0", defaultBurst}, {"nonsense", defaultBurst},
		{"1", 2}, {"3", 3}, {fmt.Sprint(maxBurst), maxBurst},
		{fmt.Sprint(maxBurst + 1), maxBurst}, {"10000", maxBurst},
	} {
		if got := burstSize(tc.in); got != tc.want {
			t.Errorf("burstSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	var hits int64
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer srv.Close()
	run(t, srv.URL, nil)
	mu.Lock()
	total := hits
	mu.Unlock()
	// One probe per candidate path and nothing else on a server with no live
	// operation: a probe, not a flood. Derived from the candidate list.
	if int(total) > len(candidatePaths) {
		t.Errorf("sent %d requests against a dead surface, want at most one per candidate (%d)", total, len(candidatePaths))
	}
}

// Declared posture: this adapter changes state, so it must say so and let the
// guard decide.
func TestRacecheckDeclaresItsPostureHonestly(t *testing.T) {
	tl := New()
	if tl.Category() != action.CategoryExploit {
		t.Errorf("category = %v, want exploit for a state-changing probe", tl.Category())
	}
	if tl.MaxRisk() < action.RiskMedium {
		t.Errorf("max risk = %v, want at least medium", tl.MaxRisk())
	}
	if tl.Name() != "racecheck" {
		t.Errorf("name = %q", tl.Name())
	}
}

// TestRacecheckAgainstARealLab is the opt-in bridge to a live surfaces lab.
// The replica above is the committed proof (CI cannot bind the lab's fixed
// port, and six lanes share it), but pointing this at a running copy —
// TYTO_RACE_LAB_URL=http://127.0.0.1:8084 go test ./internal/tool/builtin/racecheck/
// — re-checks the same assertion against the real lab-surfaces.py routes.
func TestRacecheckAgainstARealLab(t *testing.T) {
	target := os.Getenv("TYTO_RACE_LAB_URL")
	if target == "" {
		t.Skip("set TYTO_RACE_LAB_URL to a running surfaces lab to run this")
	}
	res := run(t, target, nil)
	if len(res.Findings) != 1 {
		t.Fatalf("want one finding against the lab, got %d (output: %s)", len(res.Findings), res.Output)
	}
	if f := res.Findings[0]; !strings.Contains(findingText(f), raceCanary) || !f.Validated {
		t.Errorf("lab finding missed the canary or is not validated:\n%s", findingText(f))
	}
}
