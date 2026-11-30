package evidence

import (
	"context"
	"net/http"
	"sync"
)

// The recording seam.
//
// tyto's HTTP adapters each build their own `&http.Client{Timeout: ...}` and
// leave Transport nil. That was recorded as a deferred seam: the RoundTripper
// above had no way in, so nothing was ever archived. Rather than edit ~26 tool
// packages to accept an injected client (a churn-heavy change across a package
// boundary the adapters do not own), the seam is closed where Go already put a
// seam: `http.DefaultTransport`.
//
// net/http resolves a nil Client.Transport to http.DefaultTransport ON EACH
// REQUEST, not at client construction. So installing a recording transport as
// the process default makes every adapter that builds a default-transport
// client record its traffic, with no change to the adapter.
//
// Two properties make that safe rather than merely convenient:
//
//  1. It is OPT-IN PER REQUEST. The installed transport records only requests
//     whose context carries a Capture (see WithCapture / NewCapture). The engine
//     tags the context once per admitted action; everything else on the default
//     transport — planner/LLM calls, feed downloads, update checks — is carried
//     through untouched and never enters the archive. The archive is therefore
//     target traffic by construction, and model prompts can never leak into a
//     client-facing HAR.
//
//  2. It is REVERSIBLE and single-owner. Install returns a restore func and
//     refuses to double-install, so a test or a second engagement cannot stack
//     recorders and double-count exchanges.
//
// Install touches a package-level variable in net/http, so it must be called
// during setup, before the first request goroutine starts — exactly like
// http.DefaultTransport tuning. `tyto run` calls it before engine.Run.
//
// This changes nothing about authorization: the Scope Guard has already decided
// whether an action may run before any request exists to record. Recording is
// strictly downstream of the guard and adds no path around it.

var (
	installMu   sync.Mutex
	installed   Archive
	installPrev http.RoundTripper
)

// Install makes a RoundTripper recording into store the process default
// transport, so every tyto HTTP adapter archives the exchanges it issues under
// an engine action. It returns a restore func that puts the previous default
// transport back.
//
// Install is a no-op returning a no-op restore when store is nil. Calling it
// while an archive is already installed returns the existing archive and a
// no-op restore — the first installer owns the seam.
func Install(store Archive) (restore func(), already bool) {
	if store == nil {
		return func() {}, false
	}
	installMu.Lock()
	defer installMu.Unlock()
	if installed != nil {
		return func() {}, true
	}
	installPrev = http.DefaultTransport
	if installPrev == nil {
		// Defensive: a nil Base would make RoundTrip fall back to
		// http.DefaultTransport — which is about to be this very recorder, i.e.
		// infinite recursion. Never let that be possible.
		installPrev = &http.Transport{}
	}
	installed = store
	http.DefaultTransport = &RoundTripper{Base: installPrev, Store: store, OnlyTagged: true}
	return func() {
		installMu.Lock()
		defer installMu.Unlock()
		if installed == nil {
			return
		}
		http.DefaultTransport = installPrev
		installed = nil
		installPrev = nil
	}, false
}

// Installed returns the archive currently recording process-wide, or nil.
func Installed() Archive {
	installMu.Lock()
	defer installMu.Unlock()
	return installed
}

// NewCapture returns a Capture stamped with the issuing tool and engine action,
// for the engine to put on an action's context. Traffic issued under it is
// archived and attributed; traffic with no Capture is not archived at all when
// the recorder was installed with OnlyTagged (which Install always does).
func NewCapture(toolName, actionID string) *Capture {
	return &Capture{Tool: toolName, ActionID: actionID}
}

// TagContext is WithCapture plus construction: it returns a context carrying a
// fresh Capture for (toolName, actionID) and that Capture, so the caller can
// read back the evidence IDs after the action runs. It is the one call the
// engine needs.
func TagContext(ctx context.Context, toolName, actionID string) (context.Context, *Capture) {
	c := NewCapture(toolName, actionID)
	return WithCapture(ctx, c), c
}
