// Package proxy is tyto's scoped intercepting proxy (item E4).
//
// A scanner only ever sees the surface it can guess at. A human — or a headless
// browser — driving the real application walks the surface that actually
// exists: the SPA's XHR endpoints, the parameters only a logged-in user reaches,
// the forms behind a wizard. `tyto proxy` puts tyto in the middle of that
// session: the operator points their browser at it, uses the app, and every
// exchange is archived (the E1 HTTP archive, unchanged) and LEARNED into the
// asset graph as endpoints and parameters the planner can then work from.
//
// Three properties, in the order they matter:
//
//  1. It is SCOPED. Every exchange is checked against the engagement's scope
//     before it is recorded or learned. Out-of-scope traffic is forwarded
//     untouched and never enters the archive or the graph, so a browser that
//     also loads a font CDN does not smuggle a third party into the client's
//     evidence file. This is a recording filter, not an authorization decision:
//     the proxy adds NO denial, and nothing here can admit an action the Scope
//     Guard would refuse. The guard governs what tyto DOES; this governs what
//     tyto WRITES DOWN.
//
//  2. It is downstream of everything. The proxy issues no requests of its own.
//     It forwards what the operator's browser already asked for, which is why
//     it needs no approval gate: the human at the keyboard is the actor.
//
//  3. It reuses the recording seam rather than duplicating it. In-scope
//     exchanges go through an evidence.RoundTripper into the same store `tyto
//     run` archives into, with the same redaction, body caps, hashing and HAR
//     export. A proxied exchange and a scanned exchange are the same record.
//
// HTTPS is intercepted by minting a leaf certificate from a per-run CA (ca.go);
// a browser must trust that CA to see decrypted traffic. Hosts the proxy is not
// recording are tunnelled blind (plain CONNECT relay), so nothing outside scope
// is ever decrypted.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// Scoper is the engagement scope the proxy filters recording by.
// engagement.Scope satisfies it.
type Scoper interface {
	Contains(target string) bool
}

// Rewriter is the optional request-rewrite engine (item E5): it mutates an
// outbound in-scope request in place and returns the names of the rules that
// fired, in order. The proxy keeps the returned names as a trace. An error
// aborts the exchange rather than forwarding a half-mutated request.
type Rewriter interface {
	Rewrite(req *http.Request) ([]string, error)
}

// Options configures a Proxy. Only Addr is required; a Proxy with no Store and
// no State is a plain forwarding proxy, which is a useful smoke test.
type Options struct {
	// Addr is the listen address. 127.0.0.1 only, by convention and by default.
	Addr string
	// Scope decides what may be RECORDED. Nil records nothing (fail closed):
	// an operator who forgot to load an engagement gets an empty archive, not a
	// client's traffic in someone else's file.
	Scope Scoper
	// Store receives in-scope exchanges. Nil disables archiving.
	Store evidence.Store
	// State is the asset graph that learned endpoints and parameters land in.
	// Nil disables learning.
	State *state.State
	// Rewrite is the optional rule engine applied to in-scope requests.
	Rewrite Rewriter
	// CA mints leaf certificates for intercepted HTTPS hosts. Nil means HTTPS
	// CONNECT is tunnelled blind (forwarded, not decrypted, not recorded).
	CA *CA
	// Base is the transport used to reach the target. Nil uses a dedicated
	// transport (NOT http.DefaultTransport, which may itself be a recorder —
	// the proxy wraps its own and must not double-record).
	Base http.RoundTripper
	// Out receives one line per exchange. Nil is silent.
	Out io.Writer
	// Timeout bounds a single forwarded exchange. Zero uses 60s.
	Timeout time.Duration
}

// Stats is what the proxy learned, for the operator and for tests.
type Stats struct {
	// Recorded is the number of in-scope exchanges archived.
	Recorded int
	// Passthrough is the number of out-of-scope exchanges forwarded without
	// being recorded or learned.
	Passthrough int
	// Tunnelled is the number of CONNECTs relayed without interception.
	Tunnelled int
	// Endpoints / Params count NEW asset-graph nodes the proxy contributed.
	Endpoints int
	Params    int
	// RulesFired is the total number of rewrite-rule firings.
	RulesFired int
	// Errors is the number of exchanges that failed to reach the target.
	Errors int
}

// Proxy is a scoped intercepting HTTP/HTTPS proxy.
type Proxy struct {
	opts Options

	// record carries in-scope traffic through the evidence recorder; forward
	// carries out-of-scope traffic untouched.
	record  *http.Client
	forward *http.Client

	mu    sync.Mutex
	stats Stats
	trace []string
}

// New wires a Proxy. It never dials anything.
func New(opts Options) *Proxy {
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}
	base := opts.Base
	if base == nil {
		base = &http.Transport{
			Proxy:               nil, // the proxy IS the proxy; no chaining by accident
			TLSHandshakeTimeout: 10 * time.Second,
			// Lab targets are routinely self-signed. The proxy is the operator's
			// own interception point on their own engagement; refusing to reach a
			// self-signed client host would make it useless for its one job.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // operator-driven interception of an in-scope target
		}
	}
	p := &Proxy{opts: opts}
	// The recording client's transport is an evidence.RoundTripper with
	// OnlyTagged left false: everything the proxy hands it is already
	// scope-checked, so it is all meant to be archived.
	p.record = &http.Client{
		Transport:     &evidence.RoundTripper{Base: base, Store: opts.Store},
		Timeout:       opts.Timeout,
		CheckRedirect: noFollow,
	}
	p.forward = &http.Client{Transport: base, Timeout: opts.Timeout, CheckRedirect: noFollow}
	return p
}

// noFollow keeps the proxy transparent: a 302 is the client's to follow, and
// following it here would hide a redirect chain from both the browser and the
// archive.
func noFollow(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Stats returns a snapshot of what the proxy has seen.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats
}

// RuleTrace returns the ordered trace of rewrite rules that fired, as
// "METHOD url -> rule" lines. It is the answer to "which rule touched this
// request?" (item E5's done-when).
func (p *Proxy) RuleTrace() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.trace...)
}

// Serve accepts proxy connections on ln until ctx is cancelled.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler: p,
		// A CONNECT tunnel and a long-polling XHR both outlive a short header
		// timeout; the per-exchange bound is on the outbound client instead.
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ListenAndServe binds Addr and serves until ctx is cancelled.
func (p *Proxy) ListenAndServe(ctx context.Context) error {
	addr := p.opts.Addr
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	p.logf("tyto proxy listening on %s", ln.Addr())
	return p.Serve(ctx, ln)
}

// ServeHTTP implements the proxy protocol: CONNECT for TLS, absolute-URI
// requests for plaintext.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if r.URL == nil || !r.URL.IsAbs() {
		// A browser configured to use the proxy always sends an absolute URI. A
		// relative one means someone pointed a client straight at this port.
		http.Error(w, "tyto proxy: expected an absolute-URI proxy request (configure this address as an HTTP proxy)", http.StatusBadRequest)
		return
	}
	p.exchange(w, r, r.URL.String())
}

// hopByHop are the headers a proxy must not forward.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// exchange forwards one request and, when it is in scope, archives and learns
// from it. absURL is the absolute URL being requested (reconstructed for
// intercepted TLS, where the request line carries only a path).
func (p *Proxy) exchange(w http.ResponseWriter, r *http.Request, absURL string) {
	target, err := url.Parse(absURL)
	if err != nil {
		p.fail(w, absURL, fmt.Errorf("unparseable request URL: %w", err))
		return
	}

	inScope := p.recordable(absURL)

	out := r.Clone(r.Context())
	out.URL = target
	out.Host = target.Host
	out.RequestURI = "" // required: a client request may not carry one
	out.Close = false
	for _, h := range hopByHop {
		out.Header.Del(h)
	}

	var fired []string
	if inScope && p.opts.Rewrite != nil {
		fired, err = p.opts.Rewrite.Rewrite(out)
		if err != nil {
			p.fail(w, absURL, fmt.Errorf("rewrite: %w", err))
			return
		}
		if len(fired) > 0 {
			p.noteRules(out.Method, out.URL.String(), fired)
		}
	}

	client := p.forward
	var capt *evidence.Capture
	if inScope && p.opts.Store != nil {
		ctx, c := evidence.TagContext(out.Context(), "proxy", "proxy")
		out = out.WithContext(ctx)
		capt = c
		client = p.record
	}

	resp, err := client.Do(out)
	if err != nil {
		p.fail(w, absURL, err)
		return
	}
	defer resp.Body.Close()

	// Count before learning so a learn error still counts the exchange.
	p.mu.Lock()
	if capt != nil {
		p.stats.Recorded++
	} else {
		// Either out of scope, or in scope with archiving off (--no-archive).
		p.stats.Passthrough++
	}
	p.mu.Unlock()

	if inScope {
		p.learnFrom(capt, out, resp)
	}

	hdr := w.Header()
	for k, vs := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vs {
			hdr.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	p.logf("%3d %-6s %s%s", resp.StatusCode, out.Method, absURL, scopeNote(inScope, capt != nil, fired))
}

// learnFrom feeds the asset graph. It prefers the archived Record (canonical,
// redacted, hashed) and falls back to the live request/response when archiving
// is off, so learning works with --no-archive.
func (p *Proxy) learnFrom(capt *evidence.Capture, out *http.Request, resp *http.Response) {
	if p.opts.State == nil {
		return
	}
	if capt != nil {
		if store, ok := p.opts.Store.(interface {
			Get(string) (evidence.Record, bool)
		}); ok {
			for _, id := range capt.IDs() {
				if rec, found := store.Get(id); found {
					p.applyLearned(Learn(p.opts.State, rec))
				}
			}
			return
		}
	}
	p.applyLearned(Learn(p.opts.State, evidence.Record{
		Method: out.Method, URL: out.URL.String(), Status: resp.StatusCode,
		RequestHeaders: out.Header.Clone(), CapturedAt: time.Now().UTC(), Tool: "proxy",
	}))
}

func (p *Proxy) applyLearned(l Learned) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats.Endpoints += l.NewEndpoints
	p.stats.Params += l.NewParams
}

// handleConnect serves a CONNECT. In-scope hosts are intercepted with a minted
// leaf certificate so their traffic can be recorded; everything else is relayed
// byte-for-byte and never decrypted.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hostPort := r.URL.Host
	if hostPort == "" {
		hostPort = r.Host
	}
	intercept := p.opts.CA != nil && p.recordable("https://"+hostPort)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "tyto proxy: CONNECT unsupported on this server", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, "tyto proxy: hijack failed", http.StatusInternalServerError)
		return
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	if !intercept {
		p.mu.Lock()
		p.stats.Tunnelled++
		p.mu.Unlock()
		p.relay(conn, hostPort)
		return
	}
	p.intercept(conn, hostPort)
}

// relay is a blind TCP tunnel: used for every host the proxy is not recording,
// so out-of-scope TLS is never broken.
func (p *Proxy) relay(client net.Conn, hostPort string) {
	up, err := net.DialTimeout("tcp", hostPort, 15*time.Second)
	if err != nil {
		p.logf("CONNECT %s tunnel failed: %v", hostPort, err)
		return
	}
	defer up.Close()
	done := make(chan struct{})
	go func() { _, _ = io.Copy(up, client); close(done) }()
	_, _ = io.Copy(client, up)
	<-done
}

// intercept terminates TLS with a minted certificate and serves the requests
// inside the tunnel through the same exchange path as plaintext.
func (p *Proxy) intercept(client net.Conn, hostPort string) {
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	cert, err := p.opts.CA.LeafFor(host)
	if err != nil {
		p.logf("CONNECT %s: cannot mint a certificate: %v", hostPort, err)
		return
	}
	tlsConn := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		// Overwhelmingly this is the browser refusing the CA. Say so.
		p.logf("CONNECT %s: TLS handshake failed (%v) — is tyto's CA trusted by this client?", hostPort, err)
		return
	}
	defer tlsConn.Close()
	p.serveTunnel(tlsConn, hostPort)
}

// serveTunnel reads HTTP requests off a decrypted connection and forwards each
// one, reconstructing the absolute URL the request line omits.
func (p *Proxy) serveTunnel(conn net.Conn, hostPort string) {
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Host
			if h == "" {
				h = hostPort
			}
			u := *r.URL
			u.Scheme = "https"
			u.Host = h
			p.exchange(w, r, u.String())
		}),
		ReadHeaderTimeout: 30 * time.Second,
	}
	// One connection, served to completion. http.Server has no public
	// "serve this conn" entry point, so hand it a one-shot listener.
	_ = srv.Serve(newOneConnListener(conn))
}

// recordable reports whether an exchange may be archived and learned from. A
// nil scope records nothing: the operator has not told us whose traffic this is.
func (p *Proxy) recordable(rawURL string) bool {
	if p.opts.Scope == nil {
		return false
	}
	if p.opts.Scope.Contains(rawURL) {
		return true
	}
	// A scope entry is commonly "http://host:port" while the browser asks for
	// "http://host:port/path?q=1". Scope.Contains already handles URL prefixes;
	// try the bare origin too so an IP/domain entry matches a deep path.
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return p.opts.Scope.Contains(u.Scheme + "://" + u.Host)
	}
	return false
}

func (p *Proxy) noteRules(method, u string, fired []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, name := range fired {
		p.stats.RulesFired++
		p.trace = append(p.trace, fmt.Sprintf("%s %s -> %s", method, u, name))
	}
}

func (p *Proxy) fail(w http.ResponseWriter, absURL string, err error) {
	p.mu.Lock()
	p.stats.Errors++
	p.mu.Unlock()
	p.logf("ERR %s — %v", absURL, err)
	http.Error(w, "tyto proxy: "+err.Error(), http.StatusBadGateway)
}

func (p *Proxy) logf(format string, args ...any) {
	if p.opts.Out == nil {
		return
	}
	fmt.Fprintf(p.opts.Out, format+"\n", args...)
}

func scopeNote(inScope, recorded bool, fired []string) string {
	var b strings.Builder
	switch {
	case recorded:
		b.WriteString("  [archived]")
	case inScope:
		b.WriteString("  [in scope, not archived]")
	default:
		b.WriteString("  [out of scope — forwarded, not recorded]")
	}
	if len(fired) > 0 {
		b.WriteString("  rules: " + strings.Join(fired, ","))
	}
	return b.String()
}

func isHopByHop(key string) bool {
	for _, h := range hopByHop {
		if strings.EqualFold(h, key) {
			return true
		}
	}
	return false
}

// oneConnListener hands a single already-accepted connection to http.Server.
//
// http.Server.Serve spawns a goroutine per connection and returns as soon as
// Accept fails, so a naive one-shot listener returns BEFORE the request has
// been served and the caller closes the connection under the handler's feet
// (the symptom is an EOF at the browser). Accept therefore blocks on the
// second call until the server has closed the connection, which is the signal
// that the tunnel is finished.
type oneConnListener struct {
	conn   net.Conn
	mu     sync.Mutex
	done   bool
	closed chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, closed: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.done {
		l.mu.Unlock()
		<-l.closed // the tunnel is still live; do not let Serve return yet
		return nil, io.EOF
	}
	l.done = true
	l.mu.Unlock()
	return &notifyConn{Conn: l.conn, closed: l.closed}, nil
}

func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// notifyConn closes a channel the first time the connection is closed.
type notifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}
