// Package pace is tyto's single rate authority (item D7).
//
// Before this package every consumer that touched a client's server paced
// itself: the engine had its own per-target token bucket, and anything else
// that wanted to be polite had to grow its own. That is fine for one
// sequential loop and wrong for anything concurrent — three consumers each
// honouring "5 req/s" issue 15 req/s at the client, and the engagement's
// agreed rate is a number nobody actually enforces.
//
// An Authority is that number, enforced once. It holds ONE global token bucket
// for the whole engagement plus a per-target bucket, and every consumer waits
// on the same instance (resolve it with For, which is keyed by engagement ID).
// A request leaves only when both buckets permit it, so N concurrent consumers
// sum to the engagement rate instead of multiplying it.
//
// What this is NOT: an authorization gate. Nothing here decides whether an
// action MAY run — that is internal/guard's job and only its job. Pacing is
// politeness toward a client's server: it can make a request later, never
// forbidden. Wait returns an error only when the caller's own context ends.
package pace

import (
	"context"
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/dukotah/tyto/internal/engagement"
)

// Config is one engagement's pacing envelope, derived from its RoE.
type Config struct {
	// MaxRPS is the engagement's agreed global request rate, summed across every
	// consumer. <= 0 means unpaced (rate.Inf), which is today's default for an
	// engagement that sets no ceiling.
	MaxRPS float64
	// MaxConcurrent caps simultaneously in-flight requests across all consumers.
	// <= 0 means unlimited.
	MaxConcurrent int
	// Windows are the engagement's permitted operating windows. They are only
	// consulted when QuietHours is true.
	Windows []engagement.TimeWindow
	// QuietHours makes Wait HOLD a request that arrives outside every permitted
	// window until the next one opens, instead of letting it through. It is
	// off by default and deliberately opt-in: the guard already refuses
	// out-of-window actions, and a blocking wait in the request path is a hang
	// risk for a run whose budget is counted in wall-clock. Callers that want
	// "queue it until morning" semantics set this; the engine does not.
	QuietHours bool
	// Now is the clock, swappable for tests. nil means time.Now().UTC().
	Now func() time.Time
}

// FromRoE builds a Config from an engagement's rules of engagement. Quiet-hour
// holding stays off; see Config.QuietHours.
func FromRoE(r engagement.RoE) Config {
	return Config{MaxRPS: r.MaxRPS, MaxConcurrent: r.MaxConcurrent, Windows: r.TimeWindows}
}

// Authority is the one rate authority for an engagement. It is safe for
// concurrent use by any number of consumers; that is the entire point.
type Authority struct {
	cfg    Config
	limit  rate.Limit
	burst  int
	global *rate.Limiter

	mu        sync.Mutex
	perTarget map[string]*rate.Limiter
	slots     chan struct{} // nil ⇒ unlimited concurrency
	granted   int64
	held      time.Duration
}

// New builds an Authority. Prefer For when several consumers in one process
// must share the engagement's rate — a second New would be a second ceiling.
func New(cfg Config) *Authority {
	limit, burst := rate.Inf, 1
	if cfg.MaxRPS > 0 {
		limit = rate.Limit(cfg.MaxRPS)
		if b := int(math.Ceil(cfg.MaxRPS)); b > 1 {
			burst = b
		}
	}
	a := &Authority{
		cfg:       cfg,
		limit:     limit,
		burst:     burst,
		global:    rate.NewLimiter(limit, burst),
		perTarget: make(map[string]*rate.Limiter),
	}
	if cfg.MaxConcurrent > 0 {
		a.slots = make(chan struct{}, cfg.MaxConcurrent)
	}
	return a
}

// Limit reports the enforced global rate (rate.Inf when unpaced).
func (a *Authority) Limit() rate.Limit { return a.limit }

// Granted reports how many requests the authority has released so far, across
// every consumer. It is the measurement behind "the global limit is real".
func (a *Authority) Granted() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.granted
}

// Held reports the total time consumers spent waiting on pacing. It makes the
// cost of politeness visible in a run's ledger instead of looking like slowness.
func (a *Authority) Held() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held
}

// now reads the (swappable) clock.
func (a *Authority) now() time.Time {
	if a.cfg.Now != nil {
		return a.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// limiterFor returns the (lazily created) per-target limiter. A target starts at
// the global rate; a consumer that wants a target slowed further calls Backoff.
func (a *Authority) limiterFor(target string) *rate.Limiter {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, ok := a.perTarget[target]
	if !ok {
		l = rate.NewLimiter(a.limit, a.burst)
		a.perTarget[target] = l
	}
	return l
}

// Backoff slows ONE target to at most limit req/s (and burst 1). It can only
// slow a target, never speed it past the engagement rate, so an adaptive
// governor can hand its decision to the authority without being able to widen
// the ceiling. A limit of rate.Inf or above the global rate restores the target
// to the global rate.
func (a *Authority) Backoff(target string, limit rate.Limit) {
	l := a.limiterFor(target)
	if limit == rate.Inf || (a.limit != rate.Inf && limit > a.limit) {
		l.SetLimit(a.limit)
		l.SetBurst(a.burst)
		return
	}
	l.SetLimit(limit)
	l.SetBurst(1)
}

// Wait blocks until the engagement's global rate, the target's rate and (when
// configured) a concurrency slot all permit one more request. The returned
// release frees the concurrency slot and is always safe to call, including
// after an error. The error is non-nil only when ctx ends.
func (a *Authority) Wait(ctx context.Context, target string) (release func(), err error) {
	start := a.now()
	noop := func() {}
	if a.cfg.QuietHours {
		if err := a.waitForWindow(ctx); err != nil {
			return noop, err
		}
	}
	if a.slots != nil {
		select {
		case a.slots <- struct{}{}:
		case <-ctx.Done():
			return noop, ctx.Err()
		}
	}
	release = func() {
		if a.slots != nil {
			select {
			case <-a.slots:
			default:
			}
		}
	}
	// Global first, then the target: the engagement's ceiling is the one that
	// must hold no matter how the work is spread across targets or consumers.
	if err := a.global.Wait(ctx); err != nil {
		release()
		return noop, err
	}
	if err := a.limiterFor(target).Wait(ctx); err != nil {
		release()
		return noop, err
	}
	a.mu.Lock()
	a.granted++
	a.held += a.now().Sub(start)
	a.mu.Unlock()
	return release, nil
}

// quietNow reports whether the clock is outside every permitted window. With no
// windows configured nothing is quiet, so an engagement that names none is
// never held.
func (a *Authority) quietNow(t time.Time) bool {
	if len(a.cfg.Windows) == 0 {
		return false
	}
	for _, w := range a.cfg.Windows {
		if w.Contains(t) {
			return false
		}
	}
	return true
}

// waitForWindow holds the caller until the clock is inside a permitted window.
// It polls rather than computing the next opening because TimeWindow is a
// recurring HH:MM pair with no calendar date, and a poll cannot drift.
func (a *Authority) waitForWindow(ctx context.Context) error {
	for a.quietNow(a.now()) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(quietPoll):
		}
	}
	return nil
}

// quietPoll is how often a held request re-checks the clock. Small enough that
// a window opening is acted on promptly, large enough to cost nothing.
const quietPoll = 250 * time.Millisecond

// registry holds one Authority per engagement ID so every in-process consumer
// resolves to the SAME ceiling. This is what makes the limit global rather than
// per-consumer.
var (
	regMu sync.Mutex
	reg   = map[string]*Authority{}
)

// For returns the engagement's shared Authority, creating it on first use. The
// cfg of the first caller wins; later callers get the existing authority, so a
// consumer cannot quietly raise the rate by asking for a looser one.
func For(engagementID string, cfg Config) *Authority {
	regMu.Lock()
	defer regMu.Unlock()
	if a, ok := reg[engagementID]; ok {
		return a
	}
	a := New(cfg)
	reg[engagementID] = a
	return a
}

// Forget drops an engagement's authority (end of a run, or a test). A later For
// with the same ID builds a fresh one.
func Forget(engagementID string) {
	regMu.Lock()
	defer regMu.Unlock()
	delete(reg, engagementID)
}
