// Package marker injects a bug-bounty program's identifying headers into every
// outbound HTTP request, at the transport.
//
// WHY AT THE TRANSPORT. The header is what makes my traffic attributable to a
// researcher instead of indistinguishable from an attack, so it is the one thing
// in bounty mode that must be impossible to forget. tyto has ~26 HTTP adapters,
// each building its own &http.Client{Timeout: ...} with a nil Transport, and
// net/http resolves a nil Transport to http.DefaultTransport PER REQUEST. That
// is the same seam internal/evidence closed for recording (see
// internal/evidence/install.go), and it is the only place where one change
// covers every adapter — present and future — without any adapter opting in.
// An adapter added next month carries the marker without knowing it exists.
//
// INSTALL ORDER. Install the evidence recorder FIRST, then the marker. The
// marker then wraps the recorder, so injection happens before recording and the
// archived request (and the HAR handed to a program) shows the marker exactly as
// the target saw it.
//
// NO EMPTY PATH. Install refuses an empty header set rather than silently
// proceeding: in bounty mode "no required headers configured" is a configuration
// error, not a permissive default. engagement.Program.validate() already refuses
// such a profile at load; this is the second lock on the same door.
//
// This package decides nothing about authorization. The Scope Guard has already
// admitted the action before there is a request to mark.
package marker

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// RoundTripper wraps a base transport and sets Headers on every request it
// carries. The caller's request is never mutated: the headers are applied to a
// shallow clone, as an http.RoundTripper must.
type RoundTripper struct {
	// Base is the underlying transport. If nil, http.DefaultTransport is used.
	Base http.RoundTripper
	// Headers are the identifying headers to set. Set, not add: the program's
	// marker is authoritative over anything an adapter happens to have put there.
	Headers map[string]string
}

// RoundTrip injects the markers and delegates.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if len(rt.Headers) == 0 {
		return base.RoundTrip(req)
	}
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	for k, v := range rt.Headers {
		clone.Header.Set(k, v)
	}
	return base.RoundTrip(clone)
}

var (
	mu        sync.Mutex
	installed map[string]string
	prev      http.RoundTripper
)

// Install makes a marking RoundTripper the process default transport, so every
// request any tyto adapter issues carries the program's identifying headers.
// It returns a restore func that puts the previous default transport back.
//
// Install returns an error when headers is empty or carries an empty name or
// value — bounty mode must never run unmarked — and when a marker is already
// installed, so two engagements cannot stack conflicting handles.
func Install(headers map[string]string) (restore func(), err error) {
	clean, err := normalize(headers)
	if err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	if installed != nil {
		return nil, fmt.Errorf("marker: identifying headers are already installed (%s); refusing to stack a second program's marker", Describe(installed))
	}
	prev = http.DefaultTransport
	if prev == nil {
		// Defensive: a nil Base resolves to http.DefaultTransport, which is about
		// to be this very marker — infinite recursion. Never allow it.
		prev = &http.Transport{}
	}
	installed = clean
	http.DefaultTransport = &RoundTripper{Base: prev, Headers: clean}
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if installed == nil {
			return
		}
		http.DefaultTransport = prev
		installed = nil
		prev = nil
	}, nil
}

// Installed returns the identifying headers currently injected process-wide, or
// nil when none are. The map is a copy.
func Installed() map[string]string {
	mu.Lock()
	defer mu.Unlock()
	if installed == nil {
		return nil
	}
	out := make(map[string]string, len(installed))
	for k, v := range installed {
		out[k] = v
	}
	return out
}

// Describe renders a header set deterministically, for logs and the digest.
func Describe(headers map[string]string) string {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+headers[k])
	}
	return strings.Join(parts, ", ")
}

func normalize(headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return nil, fmt.Errorf("marker: no identifying headers configured; bounty mode must not send unattributable traffic")
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		name := strings.TrimSpace(k)
		value := strings.TrimSpace(v)
		if name == "" {
			return nil, fmt.Errorf("marker: empty header name")
		}
		if value == "" {
			return nil, fmt.Errorf("marker: header %q has an empty value", name)
		}
		out[http.CanonicalHeaderKey(name)] = value
	}
	return out, nil
}
