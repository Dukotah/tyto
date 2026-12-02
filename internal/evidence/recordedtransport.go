package evidence

import "net/http"

// Keeping proof when an adapter needs its own transport
// -----------------------------------------------------
// Install swaps http.DefaultTransport for the recorder, so any adapter whose
// http.Client leaves Transport nil has its exchanges archived and bound to its
// findings for free. An adapter that MUST configure its transport — a
// kube-apiserver and a private container registry both serve certificates no
// public root signs, so reading them at all means setting TLSClientConfig —
// used to lose that for nothing: a client with its own Transport never reaches
// the installed recorder, and internal/report then flags every finding it
// produces `unproven`, because no archived exchange backs the claim.
//
// Recorded closes that hole. It wraps a configured base transport so the
// archive is resolved PER REQUEST, which matters because adapters are
// constructed when the registry is wired and Install happens later, when a run
// starts. With no recorder installed it is a pass-through.

// Recorded is an http.RoundTripper that carries requests through base while
// archiving them into whatever Archive is installed process-wide at the moment
// of the request. Untagged traffic is carried and not archived, exactly as the
// installed recorder does.
type Recorded struct {
	// Base is the configured transport to delegate to. A nil Base means
	// http.DefaultTransport, which is the recorder itself when one is
	// installed — so callers that do not need a custom transport should simply
	// leave Client.Transport nil instead of using this type.
	Base http.RoundTripper
}

// RoundTrip archives the exchange when a recorder is installed and the request
// is tagged with a Capture, then returns the response unchanged.
func (r *Recorded) RoundTrip(req *http.Request) (*http.Response, error) {
	base := r.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if store := Installed(); store != nil {
		return (&RoundTripper{Base: base, Store: store, OnlyTagged: true}).RoundTrip(req)
	}
	return base.RoundTrip(req)
}
