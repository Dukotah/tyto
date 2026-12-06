package infoleak

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// The lab this adapter was written for binds 8081-8083 and another process holds
// those ports, so every case here is an httptest server. That is also the better
// test: the bodies below are hand-written status documents from four unrelated
// imaginary stacks, which is the only way to show the detector is not reading a
// signature of one particular target.

// serve answers path with body and 404s everything else, including the
// catch-all probe the adapter sends first.
func serve(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(strings.TrimSpace(body), "<") {
			w.Header().Set("Content-Type", "text/html")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func run(t *testing.T, srv *httptest.Server, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: srv.URL, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return res
}

func onlyFinding(t *testing.T, res action.Result) state.Finding {
	t.Helper()
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	return res.Findings[0]
}

// A JSON status document that publishes the service inventory behind the edge.
// Nothing in it is a string this adapter knows: the addresses are RFC1918, the
// names are arbitrary, and the inventory key is spelled in a way no list could
// have anticipated.
const jsonStatus = `{
  "service": "edge-gw",
  "tier": "dmz",
  "version": "9.1.0",
  "downstream_members": [
    {"name": "ledger-api", "tier": "restricted", "addr": "10.44.2.19", "port": 8500,
     "role": "payments ledger (cardholder data)"},
    {"name": "warehouse", "tier": "restricted", "addr": "172.20.7.4", "port": 5432,
     "role": "analytics warehouse"}
  ],
  "resolver": "ns1.ops.intranet",
  "note": "restricted tier requires the deploy token"
}`

func TestJSONStatusDisclosesInternalTopology(t *testing.T) {
	srv := serve(t, map[string]string{"/status": jsonStatus})
	res := run(t, srv, nil)

	f := onlyFinding(t, res)
	if f.Severity != state.SeverityMedium {
		t.Errorf("severity = %v, the class is medium", f.Severity)
	}
	if !f.Validated {
		t.Error("the adapter directly observed the response, so it must claim validation " +
			"and let the state-side evidence contract decide")
	}
	// The disclosed material must be QUOTED. A finding that only counts what it
	// saw is an assertion, and a reader cannot check an assertion.
	for _, want := range []string{"10.44.2.19", "172.20.7.4", "ns1.ops.intranet"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence does not quote the disclosed %q:\n%s", want, f.Evidence)
		}
	}
	// The inventory KEY is quoted too, because the key is what tells a reader
	// that the list is of internal peers rather than of anything else.
	if !strings.Contains(f.Evidence, "downstream_members") {
		t.Errorf("evidence does not quote the inventory key:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Repro, srv.URL) {
		t.Errorf("repro should be a runnable request, got %q", f.Repro)
	}
}

func TestDiscoveredInternalHostsBecomeAssets(t *testing.T) {
	srv := serve(t, map[string]string{"/status": jsonStatus})
	res := run(t, srv, nil)

	got := map[string]string{}
	for _, a := range res.Assets {
		got[a.Value] = a.Type
	}
	for _, want := range []string{"10.44.2.19", "172.20.7.4", "ns1.ops.intranet"} {
		if got[want] != "host" {
			t.Errorf("internal host %q was not emitted as a host asset (got %q); without the "+
				"asset the graph and the coverage ledger never see it and no later stage can target it",
				want, got[want])
		}
	}
	for _, a := range res.Assets {
		if a.FoundBy == "" {
			t.Errorf("asset %q carries no provenance, so the graph grades it unattributed", a.Value)
		}
		if a.Attrs["disclosed_by"] == "" {
			t.Errorf("asset %q does not record which endpoint disclosed it", a.Value)
		}
	}
}

// An HTML operations page. Same class, no JSON, no keys — only a table. The
// detector has to work off the addresses and names themselves.
const htmlStatus = `<!doctype html><html><head><title>Cluster status</title></head><body>
<h1>fleet-01 status</h1>
<table>
<tr><th>node</th><th>endpoint</th><th>zone</th></tr>
<tr><td>queue-a</td><td>192.168.40.11:6379</td><td>back-office</td></tr>
<tr><td>queue-b</td><td>broker-02.svc.cluster.local:9092</td><td>back-office</td></tr>
</table></body></html>`

func TestHTMLStatusDisclosesInternalTopology(t *testing.T) {
	srv := serve(t, map[string]string{"/cluster/health": htmlStatus})
	res := run(t, srv, nil)

	f := onlyFinding(t, res)
	for _, want := range []string{"192.168.40.11", "broker-02.svc.cluster.local"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence does not quote the disclosed %q:\n%s", want, f.Evidence)
		}
	}
	// A host glued to a port is a service inventory, and the port is part of what
	// was disclosed: it is what makes the named host actionable.
	svc := map[string]bool{}
	for _, a := range res.Assets {
		if a.Type == "service" {
			svc[a.Value] = true
		}
	}
	for _, want := range []string{"192.168.40.11:6379", "broker-02.svc.cluster.local:9092"} {
		if !svc[want] {
			t.Errorf("internal service %q was not emitted as a service asset; got %+v", want, res.Assets)
		}
	}
}

// THE NEGATIVE CASE, and the one that matters most. This is a correct, healthy,
// perfectly ordinary status endpoint: it answers the liveness question, names a
// public region and a public hostname, and labels its environment. Every one of
// those is something a naive detector fires on. None of them tells a stranger
// anything about the inside of the network, so reporting it would be a false
// positive — and the surfaces lab scores false positives against precision,
// which is 100% today.
const benignStatus = `{
  "status": "ok",
  "environment": "production",
  "region": "us-east-1",
  "version": "4.2.0",
  "uptime_seconds": 918244,
  "docs": "https://status.example.com/api",
  "cluster_size": 3,
  "dependencies": [
    {"name": "payments", "status": "ok", "url": "https://payments.example.com"},
    {"name": "search", "status": "degraded", "url": "https://search.example.com"}
  ]
}`

func TestBenignStatusEndpointProducesNoFinding(t *testing.T) {
	srv := serve(t, map[string]string{
		"/status":  benignStatus,
		"/healthz": `{"status":"ok"}`,
		"/version": `{"version":"4.2.0","commit":"8f21c0d"}`,
	})
	res := run(t, srv, nil)

	if len(res.Findings) != 0 {
		t.Fatalf("a status endpoint disclosing only public information must produce NO finding; got %+v",
			res.Findings)
	}
	if len(res.Assets) != 0 {
		t.Errorf("no internal host was disclosed, so no asset may be invented; got %+v", res.Assets)
	}
	if !strings.Contains(res.Output, "none disclosed") {
		t.Errorf("the no-disclosure outcome should say so in Output, got %q", res.Output)
	}
}

// The target's own address is not a disclosure. On a loopback engagement every
// response mentions it, and a detector that fired on that would report a finding
// on every host it was ever pointed at.
func TestTargetsOwnAddressIsNotADisclosure(t *testing.T) {
	srv := serve(t, map[string]string{
		"/status": `{"status":"ok","bind":"127.0.0.1:65000","self":"localhost"}`,
	})
	res := run(t, srv, nil)
	if len(res.Findings) != 0 {
		t.Fatalf("the targeted host's own address must not be reported as disclosed: %+v", res.Findings)
	}
}

// A server that answers everything makes "a status endpoint is served here"
// unfalsifiable, so nothing may be attributed to a path.
func TestCatchAllServerIsSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(jsonStatus))
	}))
	defer srv.Close()

	res, _ := New().Execute(context.Background(), action.Action{ID: "a2", Target: srv.URL})
	if len(res.Findings) != 0 {
		t.Fatalf("a catch-all server must not yield findings: %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "non-existent path") {
		t.Errorf("the skip reason should name the catch-all, got %q", res.Output)
	}
}

// An endpoint that refuses an unauthenticated caller is the control WORKING.
func TestUnauthenticatedRefusalIsNotAFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(jsonStatus)) // body present, but behind a 401
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, _ := New().Execute(context.Background(), action.Action{ID: "a3", Target: srv.URL})
	if len(res.Findings) != 0 {
		t.Fatalf("a 401 is the endpoint declining to disclose; not a finding: %+v", res.Findings)
	}
}

// The adapter must never replay a session: the whole claim is that an
// unauthenticated caller receives this.
func TestNoCredentialIsEverSent(t *testing.T) {
	var sawCred bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			sawCred = true
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	_, _ = New().Execute(context.Background(), action.Action{
		ID: "a4", Target: srv.URL, Cookie: "session=deadbeef",
	})
	if sawCred {
		t.Error("infoleak sent a credential; the finding it reports would then be one the " +
			"client cannot reproduce unauthenticated")
	}
}

// An operator (or a chain stage) can aim the adapter at a path no convention
// covers, which is where most real status endpoints live.
func TestOperatorSuppliedPathIsHonoured(t *testing.T) {
	srv := serve(t, map[string]string{"/ops/v2/fleet-summary": jsonStatus})
	res := run(t, srv, map[string]string{"path": "ops/v2/fleet-summary"})
	f := onlyFinding(t, res)
	if !strings.Contains(f.Target, "/ops/v2/fleet-summary") {
		t.Errorf("finding target %q is not the operator-supplied path", f.Target)
	}
}

// Unit-level proof that the supporting class cannot fire on its own. This is the
// precision rule stated as a test rather than only as a comment, so loosening it
// breaks here instead of showing up as a false positive on the benchmark.
func TestLabelsAloneNeverDiscloseAnything(t *testing.T) {
	body := `{"tier":"internal","environment":"staging","zone":"rack-7","cluster_nodes":4,"peers":3}`
	d := analyze(body, map[string]bool{})
	if len(d.supporting) == 0 {
		t.Fatal("the tier/inventory keys should be collected as supporting material")
	}
	if d.discloses() {
		t.Errorf("tier and inventory LABELS with no address and no internal name are on most "+
			"health endpoints alive; firing on them is the false positive this split exists to "+
			"prevent. strong=%+v", d.strong)
	}
}

// A structured status document keeps the address and the port in sibling fields.
// Pairing them is what turns a named host into a target; pairing the WRONG ones
// would hand an operator a port that is not there, so the pairing must not cross
// an object boundary into the next entry of a peer list.
func TestPortIsPairedFromASiblingFieldButNeverAcrossEntries(t *testing.T) {
	body := `{"peers":[` +
		`{"name":"a","addr":"10.1.1.1","port":7001},` +
		`{"name":"b","addr":"10.1.1.2"},` +
		`{"name":"c","port":7003,"addr":"10.1.1.3"}]}`
	d := analyze(body, map[string]bool{})

	want := map[string]bool{"10.1.1.1:7001": true}
	for _, s := range d.services {
		if !want[s] {
			t.Errorf("paired a port that does not belong to the host: %q (services=%v)", s, d.services)
		}
		delete(want, s)
	}
	for s := range want {
		t.Errorf("sibling-field port was not paired with its host: %q (services=%v)", s, d.services)
	}
	// 10.1.1.2 has no port at all, and 10.1.1.3's port sits BEFORE it in the
	// object; neither may acquire 7001 or 7003 from a neighbour.
	for _, h := range []string{"10.1.1.2", "10.1.1.3"} {
		for _, s := range d.services {
			if strings.HasPrefix(s, h+":") {
				t.Errorf("%s was given a port it was not disclosed with: %q", h, s)
			}
		}
	}
}

// The ranges are decided by net.IP, not by a hand-written alternation, and this
// pins the ones that matter — including RFC6598 shared space, which net's own
// predicates do not cover.
func TestAddressRangeClassification(t *testing.T) {
	internal := []string{"10.0.0.1", "172.16.5.9", "172.31.255.254", "192.168.1.1",
		"169.254.10.2", "100.72.0.5", "fd00::5"}
	public := []string{"8.8.8.8", "172.32.0.1", "100.128.0.1", "203.0.113.7", "2606:4700::1111"}

	for _, s := range internal {
		d := analyze(`{"peer":"`+s+`"}`, map[string]bool{})
		if !d.discloses() {
			t.Errorf("%s is internal and must be reported as disclosed", s)
		}
	}
	for _, s := range public {
		d := analyze(`{"peer":"`+s+`"}`, map[string]bool{})
		if d.discloses() {
			t.Errorf("%s is publicly routable; naming it discloses nothing: %+v", s, d.strong)
		}
	}
}

// Internal-use DNS namespaces, and the public names that must not be mistaken
// for them. A version string and a filename are both dotted and neither is a host.
func TestInternalNameClassification(t *testing.T) {
	internal := []string{"db.internal", "ns1.ops.intranet", "host.lan", "printer.local",
		"api.default.svc.cluster.local", "fileshare.corp", "11.2.0.10.in-addr.arpa"}
	public := []string{"api.example.com", "status.example.io", "bundle.min.js", "status.json"}

	for _, s := range internal {
		if !internalName(s) {
			t.Errorf("%s is in an internal-use namespace", s)
		}
	}
	for _, s := range public {
		if internalName(s) {
			t.Errorf("%s is not an internal hostname", s)
		}
	}
}
