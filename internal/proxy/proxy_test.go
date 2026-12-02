package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// lab stands in for the proving-ground app: one route with a query parameter,
// one that takes a form POST, one JSON API route.
func lab(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<h1>Item %s</h1>", r.URL.Query().Get("id"))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		fmt.Fprintln(w, "<h1>Invalid credentials</h1>")
	})
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"user":"guest"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// scopeFor builds an engagement scope that contains only the given origin, so
// the recording filter is exercised against the real Scope implementation
// rather than a test double.
func scopeFor(t *testing.T, origins ...string) engagement.Scope {
	t.Helper()
	sc := engagement.Scope{}
	for _, o := range origins {
		sc.InScope = append(sc.InScope, engagement.Target{Type: engagement.TargetURL, Value: o})
	}
	return sc
}

// startProxy runs p on a loopback listener and returns an http.Client that
// speaks to the world only through it.
func startProxy(t *testing.T, p *Proxy) *http.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = p.Serve(ctx, ln)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			// The interception CA is checked explicitly in the TLS test; this
			// client is for plaintext.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test client against a local lab
		},
	}
}

// E4's done-when: browsing the lab through the proxy populates the asset graph
// with endpoints AND parameters, and archives the exchanges.
func TestBrowsingThroughProxyPopulatesTheGraph(t *testing.T) {
	srv := lab(t)
	st := state.New()
	archive := evidence.NewMemStore()
	p := New(Options{Scope: scopeFor(t, srv.URL), Store: archive, State: st})
	client := startProxy(t, p)

	get := func(path string) {
		t.Helper()
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s through proxy: %v", path, err)
		}
		defer resp.Body.Close()
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatalf("read body: %v", err)
		}
	}
	get("/item?id=1")
	get("/item?id=2") // same endpoint, same param: must not double-count
	get("/api/user")

	// A form POST teaches a body parameter no crawler saw.
	resp, err := client.PostForm(srv.URL+"/admin", url.Values{
		"username": {"admin"}, "password": {"Password123!"},
	})
	if err != nil {
		t.Fatalf("POST through proxy: %v", err)
	}
	resp.Body.Close()

	// A JSON XHR teaches a JSON key.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/user", strings.NewReader(`{"token":"abc","admin":true}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("JSON POST through proxy: %v", err)
	}
	resp.Body.Close()

	stats := p.Stats()
	if stats.Recorded != 5 {
		t.Errorf("recorded %d exchanges, want 5", stats.Recorded)
	}
	if archive.Len() != 5 {
		t.Errorf("archive holds %d exchanges, want 5", archive.Len())
	}

	// Endpoints: /item, /api/user, /admin — three, not five, because the query
	// string is not part of endpoint identity.
	endpoints := map[string]bool{}
	params := map[string]bool{}
	for _, n := range st.Graph() {
		switch n.Kind {
		case state.KindEndpoint:
			endpoints[n.Value] = true
		case state.KindParam:
			params[n.Value] = true
		}
	}
	for _, want := range []string{srv.URL + "/item", srv.URL + "/api/user", srv.URL + "/admin"} {
		if !endpoints[want] {
			t.Errorf("endpoint %q missing from the graph; have %v", want, endpoints)
		}
	}
	// A param node is keyed "<endpoint>#<name>": assert the owner AND the name,
	// so a parameter learned against the wrong endpoint fails the test.
	for _, want := range []string{"/item#id", "/admin#username", "/admin#password", "/api/user#token", "/api/user#admin"} {
		if !params[srv.URL+want] {
			t.Errorf("param %q missing from the graph; have %v", srv.URL+want, params)
		}
	}
	if stats.Endpoints != 3 {
		t.Errorf("stats say %d new endpoints, want 3", stats.Endpoints)
	}
	if stats.Params != 5 {
		t.Errorf("stats say %d new params, want 5", stats.Params)
	}

	// Every learned endpoint must carry provenance naming the proxy: an
	// unattributed node is a node a report cannot defend.
	for _, n := range st.Graph() {
		if n.Kind != state.KindEndpoint {
			continue
		}
		if n.Prov.Tool != "proxy" {
			t.Errorf("endpoint %q provenance tool = %q, want proxy", n.Value, n.Prov.Tool)
		}
	}
}

// Out-of-scope traffic must be forwarded (the browser still works) but never
// recorded and never learned. This is the recording filter, not a denial.
func TestOutOfScopeIsForwardedButNotRecorded(t *testing.T) {
	inScope := lab(t)
	other := lab(t)
	st := state.New()
	archive := evidence.NewMemStore()
	p := New(Options{Scope: scopeFor(t, inScope.URL), Store: archive, State: st})
	client := startProxy(t, p)

	resp, err := client.Get(other.URL + "/item?id=9")
	if err != nil {
		t.Fatalf("out-of-scope GET must still be forwarded: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Item 9") {
		t.Fatalf("out-of-scope response not relayed intact: %d %q", resp.StatusCode, body)
	}

	if archive.Len() != 0 {
		t.Errorf("archive holds %d out-of-scope exchanges, want 0", archive.Len())
	}
	if n := len(st.Graph()); n != 0 {
		t.Errorf("graph holds %d out-of-scope nodes, want 0", n)
	}
	s := p.Stats()
	if s.Recorded != 0 || s.Passthrough != 1 {
		t.Errorf("stats = %+v, want 0 recorded / 1 passthrough", s)
	}
}

// A nil scope must record NOTHING. An operator who starts the proxy without an
// engagement should get an empty archive, not someone else's traffic in a
// client's evidence file.
func TestNilScopeRecordsNothing(t *testing.T) {
	srv := lab(t)
	st := state.New()
	archive := evidence.NewMemStore()
	p := New(Options{Store: archive, State: st})
	client := startProxy(t, p)

	resp, err := client.Get(srv.URL + "/item?id=1")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if archive.Len() != 0 || len(st.Graph()) != 0 {
		t.Errorf("nil scope recorded %d exchanges and %d nodes, want 0 and 0", archive.Len(), len(st.Graph()))
	}
}

// Archived proxy exchanges are ordinary archive records: they carry the proxy's
// provenance, a content hash, and they export as HAR like any other exchange.
func TestProxyExchangesAreOrdinaryArchiveRecords(t *testing.T) {
	srv := lab(t)
	archive := evidence.NewMemStore()
	p := New(Options{Scope: scopeFor(t, srv.URL), Store: archive, State: state.New()})
	client := startProxy(t, p)

	resp, err := client.Get(srv.URL + "/item?id=1")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()

	recs := archive.All()
	if len(recs) != 1 {
		t.Fatalf("archive holds %d records, want 1", len(recs))
	}
	rec := recs[0]
	if rec.Tool != "proxy" {
		t.Errorf("record tool = %q, want proxy", rec.Tool)
	}
	if rec.RequestHash == "" || rec.ResponseHash == "" {
		t.Errorf("record not hashed: req=%q resp=%q", rec.RequestHash, rec.ResponseHash)
	}
	if !strings.Contains(rec.ResponseBody, "Item 1") {
		t.Errorf("response body not captured: %q", rec.ResponseBody)
	}
	har, err := evidence.ExportHAR(archive, "test")
	if err != nil {
		t.Fatalf("HAR export: %v", err)
	}
	if err := evidence.ValidateHAR(har); err != nil {
		t.Fatalf("proxy exchanges did not export as valid HAR: %v", err)
	}
}

// HTTPS: an in-scope host is intercepted with a minted leaf the CA signs, and
// the decrypted exchange is archived and learned.
func TestHTTPSInterceptionRecordsInScopeTraffic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "secret item %s", r.URL.Query().Get("id"))
	}))
	t.Cleanup(srv.Close)

	ca, err := NewCA("tyto test CA")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	st := state.New()
	archive := evidence.NewMemStore()
	p := New(Options{Scope: scopeFor(t, srv.URL), Store: archive, State: st, CA: ca})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx, ln) }()

	// The driving browser trusts ONLY tyto's CA — which is exactly the operator
	// setup, and proves the leaf chains to the CA we minted.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("CA PEM did not parse")
	}
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}

	resp, err := client.Get(srv.URL + "/item?id=7")
	if err != nil {
		t.Fatalf("HTTPS through the proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "secret item 7") {
		t.Fatalf("intercepted response corrupted: %q", body)
	}
	if archive.Len() != 1 {
		t.Fatalf("archive holds %d HTTPS exchanges, want 1", archive.Len())
	}
	if rec := archive.All()[0]; !strings.HasPrefix(rec.URL, "https://") {
		t.Errorf("archived URL %q lost its https scheme", rec.URL)
	}
	found := false
	for _, n := range st.Graph() {
		if n.Kind == state.KindParam && strings.HasSuffix(n.Value, "#id") {
			found = true
		}
	}
	if !found {
		t.Error("intercepted HTTPS request did not teach the graph its parameter")
	}
}

// Out-of-scope HTTPS must be tunnelled BLIND: forwarded, never decrypted,
// nothing recorded. tyto does not break TLS it is not authorized to record.
func TestOutOfScopeHTTPSIsTunnelledNotDecrypted(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "third party")
	}))
	t.Cleanup(srv.Close)

	ca, err := NewCA("tyto test CA")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	archive := evidence.NewMemStore()
	st := state.New()
	p := New(Options{Scope: scopeFor(t, "http://127.0.0.1:1"), Store: archive, State: st, CA: ca})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx, ln) }()

	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	// The client trusts the LAB's own cert, not tyto's CA. If tyto intercepted
	// this connection the handshake would fail — so a success here proves the
	// tunnel was blind.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}

	resp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("out-of-scope HTTPS must tunnel to the origin untouched: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "third party" {
		t.Fatalf("tunnelled body = %q", body)
	}
	if archive.Len() != 0 || len(st.Graph()) != 0 {
		t.Errorf("blind tunnel recorded %d exchanges / %d nodes, want 0 / 0", archive.Len(), len(st.Graph()))
	}
	if s := p.Stats(); s.Tunnelled != 1 {
		t.Errorf("stats = %+v, want 1 tunnelled", s)
	}
}

// A direct (non-proxy) request to the proxy port must be refused with advice,
// not treated as a relative-path request to nowhere.
func TestNonProxyRequestIsRejectedClearly(t *testing.T) {
	p := New(Options{})
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/item?id=1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "absolute-URI") {
		t.Errorf("unhelpful error body: %q", rec.Body.String())
	}
}
