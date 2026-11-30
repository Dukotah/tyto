package engine

import (
	"context"
	"strings"
	"sync"

	"golang.org/x/time/rate"

	"github.com/dukotah/tyto/internal/pace"
)

// Noise-governor tuning. The governor adds an ADAPTIVE backoff on top of the
// static RoE pacing: when a target shows trouble (rate-limiting / instability) it
// raises that target's "pressure", which slows that target at the rate authority;
// a clean result decays the pressure back toward calm. These are deliberately
// conservative — the governor only ever slows us down, and because it can only
// call Authority.Backoff it is structurally incapable of going past the RoE
// ceiling.
const (
	// governorMaxPressure caps how far a single target can be backed off.
	governorMaxPressure = 5
	// governorTroubleCeiling (req/s) is the rate a target is capped to the moment
	// ANY pressure is present — even if the static RoE left it unthrottled (Inf).
	governorTroubleCeiling rate.Limit = 1
	// governorFloor (req/s) is the slowest the governor will ever go: ~1 request
	// every 10s, so a struggling-but-live target is still probed, just gently.
	governorFloor rate.Limit = 0.1
)

// throttle is the engine's thin adapter onto the ONE rate authority
// (internal/pace, item D7). It owns no buckets of its own: the engagement's
// global request rate, the per-target rate and the concurrency cap all live in
// the shared Authority, so the engine, any other in-process consumer and (later)
// sub-runs all draw from the same ceiling instead of each enforcing a private
// copy of it. What the throttle keeps is the noise governor: the per-target
// trouble pressure observed in tool results, which it expresses by asking the
// authority to slow that target.
//
// It lives in the engine, not the guard, so the guard stays pure and I/O-free.
// Pacing is politeness, never authorization: it can only delay a request that
// the guard already allowed.
type throttle struct {
	auth *pace.Authority
	mu   sync.Mutex
	// perTarget holds each target's governor pressure. 0 is calm: the target runs
	// at exactly the authority's rate, so a target that never shows trouble
	// behaves identically to an ungoverned run.
	perTarget map[string]*targetState
}

// targetState is one target's governor pressure.
type targetState struct {
	pressure int
}

// newThrottleWith wraps an already-resolved authority (tests, and any caller
// that built the authority itself).
func newThrottleWith(a *pace.Authority) *throttle {
	return &throttle{auth: a, perTarget: make(map[string]*targetState)}
}

// stateFor returns the (lazily created) per-target governor state. Callers hold
// t.mu.
func (t *throttle) stateFor(target string) *targetState {
	ts, ok := t.perTarget[target]
	if !ok {
		ts = &targetState{}
		t.perTarget[target] = ts
	}
	return ts
}

// acquire blocks until the rate authority permits one more request against
// target, or ctx is cancelled. The returned release frees the concurrency slot
// and is always safe to call (even after an error).
func (t *throttle) acquire(ctx context.Context, target string) (func(), error) {
	return t.auth.Wait(ctx, target)
}

// granted reports how many requests the rate authority has released, so the
// run's ledger can account requests from the component that actually issues
// them rather than keeping a second, drifting count.
func (t *throttle) granted() int64 { return t.auth.Granted() }

// observe feeds one tool result to the noise governor. A trouble signal raises the
// target's pressure (slowing its limiter); a clean result decays it one step back
// toward calm. With no trouble ever seen, pressure stays 0 and the target keeps
// the authority's rate — so a quiet run is byte-for-byte the old behaviour.
func (t *throttle) observe(target, output, errText string) {
	troubled := troubleSignal(output, errText)
	t.mu.Lock()
	defer t.mu.Unlock()
	ts := t.stateFor(target)
	switch {
	case troubled && ts.pressure < governorMaxPressure:
		ts.pressure++
	case !troubled && ts.pressure > 0:
		ts.pressure-- // relax gradually as the target recovers
	default:
		return // no change ⇒ don't touch the authority
	}
	t.auth.Backoff(target, governedLimit(t.auth.Limit(), ts.pressure))
}

// governedLimit computes a target's effective rate for a given pressure. Pressure
// 0 returns the static base unchanged (today's behaviour); any pressure caps at
// governorTroubleCeiling and halves per further step, floored at governorFloor.
func governedLimit(base rate.Limit, pressure int) rate.Limit {
	if pressure <= 0 {
		return base
	}
	ceil := base
	if ceil == rate.Inf || ceil > governorTroubleCeiling {
		ceil = governorTroubleCeiling
	}
	eff := ceil / rate.Limit(int64(1)<<(pressure-1))
	if eff < governorFloor {
		eff = governorFloor
	}
	return eff
}

// troubleSignal reports whether a tool result shows the target is rate-limiting us
// or is unstable, so the governor should back off. Result carries no structured
// status code, so this is a conservative string heuristic over the tool's output
// and error text: over-matching only slows us (safe), under-matching is the risk,
// so the common forms of 429/503 and connection resets are all covered.
func troubleSignal(output, errText string) bool {
	hay := strings.ToLower(output + "\n" + errText)
	signals := []string{
		"429", "too many requests", "rate limit", "rate-limit", "retry-after",
		"503", "service unavailable", "server overloaded",
		"connection reset", "reset by peer", "connection refused",
		"i/o timeout", "broken pipe", "econnreset",
	}
	for _, s := range signals {
		if strings.Contains(hay, s) {
			return true
		}
	}
	return false
}
