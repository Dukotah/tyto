package marker

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type recordingTransport struct {
	seen http.Header
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.seen = req.Header.Clone()
	return &http.Response{StatusCode: 204, Body: http.NoBody, Request: req}, nil
}

func TestRoundTripInjectsAndDoesNotMutateCaller(t *testing.T) {
	base := &recordingTransport{}
	rt := &RoundTripper{Base: base, Headers: map[string]string{"X-Bug-Bounty": "dukotah"}}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if got := base.seen.Get("X-Bug-Bounty"); got != "dukotah" {
		t.Fatalf("marker not injected, headers=%v", base.seen)
	}
	if req.Header.Get("X-Bug-Bounty") != "" {
		t.Fatal("a RoundTripper must not mutate the caller's request")
	}
}

func TestRoundTripOverwritesAnAdaptersValue(t *testing.T) {
	base := &recordingTransport{}
	rt := &RoundTripper{Base: base, Headers: map[string]string{"X-Bug-Bounty": "dukotah"}}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Header.Set("X-Bug-Bounty", "someone-else")
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if got := base.seen.Get("X-Bug-Bounty"); got != "dukotah" {
		t.Fatalf("the program's marker must be authoritative, got %q", got)
	}
}

// The seam that matters: an adapter that builds its own client with a nil
// Transport must carry the marker without knowing it exists.
func TestInstallCoversAnAdapterStyleClient(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Bug-Bounty")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	restore, err := Install(map[string]string{"X-Bug-Bounty": "dukotah"})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()

	// Exactly how tyto's ~26 HTTP adapters build a client.
	client := &http.Client{}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got != "dukotah" {
		t.Fatalf("installed marker did not reach the target, got %q", got)
	}
	if Installed()["X-Bug-Bounty"] != "dukotah" {
		t.Fatal("Installed should report the live header set")
	}
	restore()
	if Installed() != nil {
		t.Fatal("restore must uninstall")
	}
}

func TestInstallRefusesToRunUnmarked(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"nil":         nil,
		"empty":       {},
		"empty name":  {" ": "x"},
		"empty value": {"X-Bug-Bounty": "  "},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Install(headers); err == nil {
				t.Fatal("Install must refuse rather than silently proceed unmarked")
			}
		})
	}
}

func TestInstallRefusesToStack(t *testing.T) {
	restore, err := Install(map[string]string{"X-Bug-Bounty": "a"})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	if _, err := Install(map[string]string{"X-Bug-Bounty": "b"}); err == nil {
		t.Fatal("a second marker must be refused, not stacked")
	}
}

func TestDescribeIsDeterministic(t *testing.T) {
	got := Describe(map[string]string{"B": "2", "A": "1"})
	if !strings.HasPrefix(got, "A: 1") {
		t.Fatalf("Describe must sort by header name, got %q", got)
	}
}
