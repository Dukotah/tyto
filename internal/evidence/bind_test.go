package evidence

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func put(s Store, url string) string {
	return s.Put(Record{Method: "GET", URL: url, Status: 200})
}

func urlsFor(s Store, key string) string {
	var u []string
	for _, r := range s.For(key) {
		u = append(u, strings.TrimPrefix(r.URL, "http://h"))
	}
	return strings.Join(u, " ")
}

func TestBindPicksTheProvingRequest(t *testing.T) {
	s := NewMemStore()
	base := put(s, "http://h/search?q=hello")
	sqli := put(s, "http://h/search?q=hello%27")
	xss := put(s, "http://h/search?q=%3Csvg%2Fonload%3Dalert%281%29%3E")
	other := put(s, "http://h/about")
	all := []string{base, sqli, xss, other}

	Bind(s, all, []Claim{{Key: "xss", Target: "http://h/search?q=%3Csvg%2Fonload%3Dalert%281%29%3E", Text: "Reflected XSS in parameter q"}}, 3)

	if got := urlsFor(s, "xss"); got != "/search?q=%3Csvg%2Fonload%3Dalert%281%29%3E" {
		t.Fatalf("exact-URL match must win alone, got %q", got)
	}
	// Everything not bound is released.
	for _, id := range []string{base, sqli, other} {
		if _, ok := s.Get(id); ok {
			t.Errorf("unbound record %s should have been discarded", id)
		}
	}
	if _, ok := s.Get(xss); !ok {
		t.Error("bound record must survive Discard")
	}
}

func TestBindPayloadQuotedInText(t *testing.T) {
	s := NewMemStore()
	ids := []string{put(s, "http://h/item?id=1"), put(s, "http://h/item?id=1%27+OR+1%3D1--")}
	// The finding's target is the clean URL; its text quotes the payload.
	Bind(s, ids, []Claim{{Key: "k", Target: "http://h/item", Text: "SQL error with payload 1' OR 1=1-- in id"}}, 3)
	if got := urlsFor(s, "k"); got != "/item?id=1%27+OR+1%3D1--" {
		t.Fatalf("the request whose payload the finding quotes must win, got %q", got)
	}
}

func TestBindPathNamedInTextIsWholePath(t *testing.T) {
	s := NewMemStore()
	ids := []string{put(s, "http://h/.git"), put(s, "http://h/.git/config"), put(s, "http://h/config")}
	// Target is the bare host; only the title names the path.
	Bind(s, ids, []Claim{{Key: "k", Target: "http://h", Text: "Exposed .git/config at /.git/config"}}, 3)
	if got := urlsFor(s, "k"); got != "/.git/config" {
		t.Fatalf("path fragments (/.git, /config) must not match /.git/config, got %q", got)
	}
}

func TestBindFallbacks(t *testing.T) {
	// Few requests and nothing matches: they are the proof.
	s := NewMemStore()
	ids := []string{put(s, "http://h/a"), put(s, "http://h/b")}
	Bind(s, ids, []Claim{{Key: "k", Target: "tcp://elsewhere", Text: "something"}}, 3)
	if len(s.For("k")) != 2 {
		t.Fatalf("a small action's requests should all be bound when nothing scores, got %d", len(s.For("k")))
	}

	// Many requests and nothing matches: bind nothing rather than guess.
	s = NewMemStore()
	ids = nil
	for _, p := range []string{"/a", "/b", "/c", "/d", "/e"} {
		ids = append(ids, put(s, "http://h"+p))
	}
	Bind(s, ids, []Claim{{Key: "k", Target: "tcp://elsewhere", Text: "something"}}, 3)
	if len(s.For("k")) != 0 || len(s.Bound()) != 0 {
		t.Fatal("with many unrelated requests, nothing should be bound")
	}

	// No claims at all: everything captured is released.
	s = NewMemStore()
	id := put(s, "http://h/a")
	Bind(s, []string{id}, nil, 3)
	if _, ok := s.Get(id); ok {
		t.Fatal("an action with no findings must not retain its traffic")
	}
}

func TestBoundAndRestoreRoundTrip(t *testing.T) {
	s := NewMemStore()
	id := s.Put(Record{Method: "GET", URL: "http://h/x", Status: 200, ResponseBody: "proof"})
	s.Associate("k", id)

	fresh := NewMemStore()
	for key, recs := range s.Bound() {
		fresh.Restore(key, recs)
	}
	got := fresh.For("k")
	if len(got) != 1 || got[0].URL != "http://h/x" || got[0].ResponseBody != "proof" {
		t.Fatalf("restore lost evidence: %+v", got)
	}
}

func TestOnlyCapturedSkipsUnscopedRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	s := NewMemStore()
	client := &http.Client{Transport: &RoundTripper{Store: s, OnlyCaptured: true}}

	// No Capture on the context: nothing is recorded.
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if s.seq != 0 {
		t.Fatal("a request outside a captured action must not be recorded")
	}

	// With a Capture: recorded, and the body is still readable by the caller.
	cap := &Capture{}
	req, _ := http.NewRequestWithContext(WithCapture(context.Background(), cap), http.MethodGet, srv.URL, nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" || len(cap.IDs()) != 1 {
		t.Fatalf("captured request should record once and leave the body intact: body=%q ids=%v", body, cap.IDs())
	}
}
