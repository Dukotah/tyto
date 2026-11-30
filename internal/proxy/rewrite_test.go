package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/rewrite"
	"github.com/dukotah/tyto/internal/state"
)

// echo records what each request actually arrived carrying, so the test asserts
// on what the TARGET saw, not on what the engine said it did.
type echo struct {
	mu   sync.Mutex
	auth []string
	ids  []string
}

func (e *echo) note(r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.auth = append(e.auth, r.Header.Get("Authorization"))
	e.ids = append(e.ids, r.URL.Query().Get("id"))
}

func (e *echo) snapshot() ([]string, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.auth...), append([]string(nil), e.ids...)
}

// E5's done-when end to end: a rule injects a bearer token into every in-scope
// request as it passes through the proxy, out-of-scope traffic is untouched,
// and the proxy carries a trace of what fired.
func TestProxyAppliesRewriteRulesToInScopeTrafficOnly(t *testing.T) {
	seen := &echo{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.note(r)
		fmt.Fprint(w, "ok")
	})
	inScope := httptest.NewServer(handler)
	t.Cleanup(inScope.Close)
	third := httptest.NewServer(handler)
	t.Cleanup(third.Close)

	rules, err := rewrite.Parse([]byte(`
rules:
  - name: inject-bearer
    match: {}
    set_headers:
      Authorization: "Bearer TOKEN-VALUE"
  - name: switch-tenant
    match:
      has_query: id
    set_query:
      id: "2"
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	p := New(Options{
		Scope: scopeFor(t, inScope.URL), Store: evidence.NewMemStore(),
		State: state.New(), Rewrite: rules,
	})
	client := startProxy(t, p)

	for _, u := range []string{inScope.URL + "/api/user", inScope.URL + "/item?id=1", third.URL + "/item?id=1"} {
		resp, err := client.Get(u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		resp.Body.Close()
	}

	auth, ids := seen.snapshot()
	if len(auth) != 3 {
		t.Fatalf("target saw %d requests, want 3", len(auth))
	}
	// Both in-scope requests carry the injected token.
	if auth[0] != "Bearer TOKEN-VALUE" || auth[1] != "Bearer TOKEN-VALUE" {
		t.Errorf("in-scope requests did not carry the token: %q", auth[:2])
	}
	// The tenant switch rewrote the parameter the target actually received.
	if ids[1] != "2" {
		t.Errorf("tenant switch did not reach the target: id = %q", ids[1])
	}
	// The third party saw neither.
	if auth[2] != "" {
		t.Errorf("an out-of-scope request was given the engagement's token: %q", auth[2])
	}
	if ids[2] != "1" {
		t.Errorf("an out-of-scope request was rewritten: id = %q", ids[2])
	}

	if got := p.Stats().RulesFired; got != 3 {
		t.Errorf("stats say %d rule firings, want 3 (2 injections + 1 tenant switch)", got)
	}
	trace := p.RuleTrace()
	if len(trace) != 3 {
		t.Fatalf("trace has %d lines, want 3: %v", len(trace), trace)
	}
	for _, line := range trace {
		if strings.Contains(line, "TOKEN-VALUE") {
			t.Errorf("the proxy's rule trace leaked the token: %s", line)
		}
	}
	if !strings.Contains(trace[0], "inject-bearer") || !strings.Contains(trace[2], "switch-tenant") {
		t.Errorf("trace does not name the rules in order: %v", trace)
	}
}

// A rewrite engine that errors must abort the exchange rather than forward a
// half-mutated request to the client's app.
func TestRewriteErrorAbortsTheExchange(t *testing.T) {
	srv := lab(t)
	p := New(Options{Scope: scopeFor(t, srv.URL), State: state.New(), Rewrite: brokenRewriter{}})
	client := startProxy(t, p)

	resp, err := client.Get(srv.URL + "/item?id=1")
	if err != nil {
		t.Fatalf("expected a 502 response, got transport error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if s := p.Stats(); s.Errors != 1 || s.Recorded != 0 {
		t.Errorf("stats = %+v, want 1 error / 0 recorded", s)
	}
}

type brokenRewriter struct{}

func (brokenRewriter) Rewrite(*http.Request) ([]string, error) {
	return nil, fmt.Errorf("rule file is nonsense")
}
