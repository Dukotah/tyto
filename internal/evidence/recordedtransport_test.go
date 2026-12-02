package evidence

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// countingTransport stands in for a configured base transport (the TLS-relaxed
// one a kube-apiserver or private registry adapter needs).
type countingTransport struct {
	n    int
	base http.RoundTripper
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n++
	return c.base.RoundTrip(r)
}

func TestRecordedArchivesThroughAConfiguredBase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	store := NewMemStore()
	restore, already := Install(store)
	if already {
		t.Fatal("a recorder was already installed")
	}
	defer restore()

	base := &countingTransport{base: &http.Transport{}}
	client := &http.Client{Transport: &Recorded{Base: base}}

	// Tagged traffic is archived AND carried through the configured base.
	ctx, capt := TagContext(t.Context(), "testtool", "a1")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/tagged", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if base.n != 1 {
		t.Errorf("the configured base transport was used %d times, want 1", base.n)
	}
	if store.Len() != 1 {
		t.Fatalf("archived %d exchanges, want 1 — a configured transport is bypassing the recorder", store.Len())
	}
	if len(capt.IDs()) != 1 {
		t.Errorf("the capture holds %d exchange ids, want 1 — findings would be reported unproven", len(capt.IDs()))
	}

	// Untagged traffic is carried and NOT archived, same as the installed
	// recorder's own rule.
	resp, err = client.Get(srv.URL + "/untagged")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if store.Len() != 1 {
		t.Errorf("untagged traffic was archived; store holds %d", store.Len())
	}
	if base.n != 2 {
		t.Errorf("untagged traffic did not reach the base transport (n=%d)", base.n)
	}
}

func TestRecordedIsAPassThroughWithNoRecorderInstalled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	base := &countingTransport{base: &http.Transport{}}
	client := &http.Client{Transport: &Recorded{Base: base}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if base.n != 1 {
		t.Errorf("base used %d times, want 1", base.n)
	}
}
