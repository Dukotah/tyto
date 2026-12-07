// Package governor is the budget governor and deadman for an unattended run.
//
// THE REQUIREMENT. Point tyto at a bounty program on a Friday with leftover
// usage, cap it, read a digest on Saturday. That needs four caps and one
// watchdog, all enforced in code:
//
//   - wall clock       — the run stops at a deadline, come what may
//   - total requests   — the run stops after N requests
//   - per-host RPS     — the program's published rate ceiling, per host
//   - concurrency      — the program's published parallel ceiling
//   - deadman          — if nothing happens for a while, something hung; stop
//
// WHERE IT IS ENFORCED. At the same http.DefaultTransport seam the evidence
// recorder and the marker use (see internal/evidence/install.go). Counting
// requests where the requests actually are means the cap cannot be bypassed by
// an adapter that builds its own client, and "total requests" means exactly what
// a program's policy means by it. Enforcement is therefore per-request and
// blocking: a request over the RPS ceiling waits, a request over the hard caps
// fails with ErrStopped instead of reaching the target.
//
// WHY A DEADMAN AND NOT JUST A DEADLINE. A wall-clock context deadline stops a
// run that is still running. It does not stop a run that is wedged in a dialled
// connection with no timeout — the exact failure that leaves an unattended
// Friday run burning until Monday. The deadman fires on SILENCE: no request
// completed within the idle window means stop, regardless of the wall clock.
//
// RESUME IS FREE. hunt is already a pure, idempotent, resumable function of
// (state, scope, done). The governor therefore does not re-implement resume: it
// checkpoints the completed action keys plus its own counters (see
// checkpoint.go), and a resumed run feeds those keys straight back to hunt.
//
// The governor decides nothing about authorization. It only ever says "not any
// more" — never "yes, go".
package governor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// ErrStopped is returned by the governed transport once a cap has been hit. It
// is deliberately an error at the transport: a tool that cannot make its request
// reports a failed action, which is accurate — the budget stopped it.
var ErrStopped = errors.New("governor: budget exhausted, run stopped")

// Caps is the budget. A zero field means "no cap" for MaxRequests, Wall and
// Deadman; RPS and Concurrency default to safe, low values rather than to
// unlimited, because an unattended run against a third party must not be able to
// become unbounded through an omission.
type Caps struct {
	// Wall bounds total run time. 0 = no wall-clock cap.
	Wall time.Duration
	// MaxRequests bounds total outbound requests. 0 = no request cap.
	MaxRequests int64
	// MaxRPSPerHost is the per-host request ceiling. <= 0 defaults to
	// DefaultRPSPerHost.
	MaxRPSPerHost float64
	// MaxConcurrent bounds in-flight requests process-wide. <= 0 defaults to
	// DefaultConcurrency.
	MaxConcurrent int
	// Deadman stops the run when no request has completed for this long. 0 = no
	// deadman (attended runs only).
	Deadman time.Duration
}

// Conservative defaults for an omitted pacing field.
const (
	DefaultRPSPerHost  = 1.0
	DefaultConcurrency = 2
)

func (c Caps) rps() float64 {
	if c.MaxRPSPerHost <= 0 {
		return DefaultRPSPerHost
	}
	return c.MaxRPSPerHost
}

func (c Caps) concurrency() int {
	if c.MaxConcurrent <= 0 {
		return DefaultConcurrency
	}
	return c.MaxConcurrent
}

// Validate rejects a nonsensical budget at construction instead of mid-run.
func (c Caps) Validate() error {
	if c.Wall < 0 {
		return fmt.Errorf("governor: wall clock cap must not be negative")
	}
	if c.MaxRequests < 0 {
		return fmt.Errorf("governor: request cap must not be negative")
	}
	if c.Deadman < 0 {
		return fmt.Errorf("governor: deadman must not be negative")
	}
	return nil
}

// Summary renders the budget deterministically for logs and the digest.
func (c Caps) Summary() string {
	wall, reqs, dead := "none", "none", "none"
	if c.Wall > 0 {
		wall = c.Wall.String()
	}
	if c.MaxRequests > 0 {
		reqs = fmt.Sprintf("%d", c.MaxRequests)
	}
	if c.Deadman > 0 {
		dead = c.Deadman.String()
	}
	return fmt.Sprintf("wall=%s requests=%s rps_per_host=%g concurrency=%d deadman=%s",
		wall, reqs, c.rps(), c.concurrency(), dead)
}

// Governor enforces Caps. It is safe for concurrent use.
type Governor struct {
	caps  Caps
	now   func() time.Time
	sem   chan struct{}
	start time.Time

	mu       sync.Mutex
	requests int64
	hosts    map[string]int64
	limiters map[string]*rate.Limiter
	lastSeen time.Time
	stopped  bool
	reason   string
	cancel   context.CancelFunc
}

// New builds a governor for caps. now may be nil (defaults to time.Now) and is
// the only clock the governor reads, which keeps the cap logic testable.
func New(caps Caps, now func() time.Time) (*Governor, error) {
	if err := caps.Validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	g := &Governor{
		caps:     caps,
		now:      now,
		sem:      make(chan struct{}, caps.concurrency()),
		hosts:    map[string]int64{},
		limiters: map[string]*rate.Limiter{},
	}
	g.start = now()
	g.lastSeen = g.start
	return g, nil
}

// Caps returns the budget this governor enforces.
func (g *Governor) Caps() Caps { return g.caps }

// Begin returns a context the whole run must use. It carries the wall-clock
// deadline and is cancelled by any hard stop, so an in-flight tool call dies
// with the budget rather than outliving it. The returned stop func releases the
// watchdog and must be deferred.
func (g *Governor) Begin(parent context.Context) (context.Context, func()) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	g.mu.Lock()
	g.cancel = cancel
	g.mu.Unlock()

	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() { close(done) })
		cancel()
	}

	if g.caps.Wall > 0 || g.caps.Deadman > 0 {
		go g.watch(done)
	}
	return ctx, stop
}

// watch is the wall-clock + deadman watchdog. It polls rather than arming one
// timer per cap because the deadman's deadline moves on every request, and a
// short poll is simpler to reason about than a reset race. The tick is small
// relative to any realistic cap.
func (g *Governor) watch(done <-chan struct{}) {
	tick := time.Second
	if g.caps.Deadman > 0 && g.caps.Deadman/4 < tick {
		tick = g.caps.Deadman / 4
	}
	if g.caps.Wall > 0 && g.caps.Wall/4 < tick {
		tick = g.caps.Wall / 4
	}
	if tick <= 0 {
		tick = time.Millisecond
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if reason, over := g.overTime(); over {
				g.Stop(reason)
				return
			}
		}
	}
}

// overTime reports whether a time-based cap has been exceeded. Pure given the
// injected clock, so the tests do not sleep.
func (g *Governor) overTime() (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return g.reason, true
	}
	now := g.now()
	if g.caps.Wall > 0 && now.Sub(g.start) >= g.caps.Wall {
		return fmt.Sprintf("wall-clock cap reached (%s)", g.caps.Wall), true
	}
	if g.caps.Deadman > 0 && now.Sub(g.lastSeen) >= g.caps.Deadman {
		return fmt.Sprintf("deadman fired: no request completed for %s", g.caps.Deadman), true
	}
	return "", false
}

// Stop hard-stops the run with a reason, cancelling the run context. The first
// reason wins, so the digest names what actually ended the run.
func (g *Governor) Stop(reason string) {
	g.mu.Lock()
	if !g.stopped {
		g.stopped = true
		g.reason = reason
	}
	cancel := g.cancel
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Stopped reports whether the run has been hard-stopped, and why.
func (g *Governor) Stopped() (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reason, g.stopped
}

// Requests returns the total outbound requests the governor has admitted.
func (g *Governor) Requests() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.requests
}

// Hosts returns the per-host request counts. The map is a copy.
func (g *Governor) Hosts() map[string]int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int64, len(g.hosts))
	for k, v := range g.hosts {
		out[k] = v
	}
	return out
}

// Elapsed returns how long the run has been going.
func (g *Governor) Elapsed() time.Duration { return g.now().Sub(g.start) }

// admit charges one request against the budget for host, or refuses. The caller
// holds a concurrency slot for the duration of the request and releases it with
// the returned func.
func (g *Governor) admit(host string) error {
	g.mu.Lock()
	if g.stopped {
		reason := g.reason
		g.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrStopped, reason)
	}
	if g.caps.MaxRequests > 0 && g.requests >= g.caps.MaxRequests {
		g.mu.Unlock()
		g.Stop(fmt.Sprintf("request cap reached (%d)", g.caps.MaxRequests))
		return fmt.Errorf("%w: request cap reached (%d)", ErrStopped, g.caps.MaxRequests)
	}
	g.requests++
	g.hosts[host]++
	g.lastSeen = g.now()
	g.mu.Unlock()
	return nil
}

// limiterFor returns the per-host rate limiter, creating it on first sight. The
// burst is 1: a bounty program's "1 request per second" means one request per
// second, not a saved-up volley.
func (g *Governor) limiterFor(host string) *rate.Limiter {
	g.mu.Lock()
	defer g.mu.Unlock()
	l, ok := g.limiters[host]
	if !ok {
		l = rate.NewLimiter(rate.Limit(g.caps.rps()), 1)
		g.limiters[host] = l
	}
	return l
}

// Wait blocks until one request to host may proceed under the per-host RPS and
// the global concurrency ceiling, charging it against the request cap. The
// returned release func must be called when the request completes.
//
// It is exported so a non-HTTP adapter (a shell-out scanner) can be paced by the
// same budget as the HTTP arsenal.
func (g *Governor) Wait(ctx context.Context, host string) (release func(), err error) {
	if reason, over := g.overTime(); over {
		g.Stop(reason)
		return nil, fmt.Errorf("%w: %s", ErrStopped, reason)
	}
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	released := false
	rel := func() {
		if released {
			return
		}
		released = true
		<-g.sem
		g.mu.Lock()
		g.lastSeen = g.now()
		g.mu.Unlock()
	}
	if err := g.limiterFor(host).Wait(ctx); err != nil {
		rel()
		return nil, err
	}
	if err := g.admit(host); err != nil {
		rel()
		return nil, err
	}
	return rel, nil
}

// RoundTripper is the governed transport: every request it carries is paced and
// charged against the budget, and once a cap is hit it carries nothing at all.
type RoundTripper struct {
	// Base is the underlying transport. If nil, http.DefaultTransport is used.
	Base http.RoundTripper
	// Gov is the budget. Required.
	Gov *Governor
}

// RoundTrip paces, charges, delegates.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if rt.Gov == nil {
		return base.RoundTrip(req)
	}
	host := hostOf(req)
	release, err := rt.Gov.Wait(req.Context(), host)
	if err != nil {
		return nil, err
	}
	defer release()
	return base.RoundTrip(req)
}

func hostOf(req *http.Request) string {
	if req == nil || req.URL == nil {
		return "unknown"
	}
	h := req.URL.Hostname()
	if h == "" {
		h = strings.TrimSpace(req.Host)
	}
	if h == "" {
		return "unknown"
	}
	return strings.ToLower(h)
}

var (
	installMu     sync.Mutex
	installed     *Governor
	installedPrev http.RoundTripper
)

// Install makes the governed transport the process default, so every request
// any adapter issues is paced and counted. It returns a restore func, and
// refuses to double-install so two budgets cannot both think they are the
// ceiling.
//
// Install the evidence recorder first, then the marker, then the governor: the
// governor is the outermost layer, so a request refused by the budget never
// reaches the marker or the recorder and is not counted as traffic that happened.
func Install(g *Governor) (restore func(), err error) {
	if g == nil {
		return nil, fmt.Errorf("governor: Install needs a governor")
	}
	installMu.Lock()
	defer installMu.Unlock()
	if installed != nil {
		return nil, fmt.Errorf("governor: a budget is already installed; refusing to stack a second one")
	}
	installedPrev = http.DefaultTransport
	if installedPrev == nil {
		installedPrev = &http.Transport{}
	}
	installed = g
	http.DefaultTransport = &RoundTripper{Base: installedPrev, Gov: g}
	return func() {
		installMu.Lock()
		defer installMu.Unlock()
		if installed == nil {
			return
		}
		http.DefaultTransport = installedPrev
		installed = nil
		installedPrev = nil
	}, nil
}

// Installed returns the governor currently enforcing the process budget, or nil.
func Installed() *Governor {
	installMu.Lock()
	defer installMu.Unlock()
	return installed
}
