package mcpsrv

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// seedLabState puts a small, realistic lab discovery into a server's state: one
// host, one HTTP service, one endpoint with a parameter, one finding, and one
// coverage anchor.
func seedLabState(t *testing.T, srv *Server) {
	t.Helper()
	st := srv.State()
	st.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "127.0.0.1", FoundBy: "netsweep"})
	st.AddAsset(&state.Asset{ID: "a2", Type: "service", Value: "127.0.0.1:8080",
		Attrs: map[string]string{"service": "http", "port": "8080", "banner": "ATTR-LEAK-CANARY"}, FoundBy: "portscan"})
	if _, ok := st.Observe(state.Observation{Kind: state.KindEndpoint, Value: "http://127.0.0.1:8080/login",
		Attrs: map[string]string{"title": "ATTR-LEAK-CANARY"},
		Prov:  state.Provenance{Action: "act-3", Tool: "webcrawl", Target: "127.0.0.1:8080"}}); !ok {
		t.Fatal("seed: endpoint observation rejected")
	}
	if _, ok := st.ObserveParam("http://127.0.0.1:8080/login", "next", "query",
		state.Provenance{Action: "act-3", Tool: "webcrawl", Target: "127.0.0.1:8080"}); !ok {
		t.Fatal("seed: param observation rejected")
	}
	xss := state.Finding{ID: "f1", Title: "Reflected XSS in next", Target: "http://127.0.0.1:8080/login",
		Severity: state.SeverityHigh, Validated: true}
	st.AddFinding(xss)
	if _, ok := st.ObserveFinding(xss, state.Provenance{Action: "act-4", Tool: "webinject", Target: "http://127.0.0.1:8080/login"}); !ok {
		t.Fatal("seed: finding observation rejected")
	}
	st.AddCoverage(state.CoverageAnchor{AssetRef: "127.0.0.1:8080", Kind: state.CoverageAction,
		Ref: "httpprobe", Direction: "http fingerprinting"})
}

func digestOf(t *testing.T, srv *Server, scope string) (*StateDigest, string) {
	t.Helper()
	out, isErr := srv.Call(context.Background(), "tyto_state", map[string]any{"scope": scope})
	if isErr {
		t.Fatalf("tyto_state{scope:%q} errored: %s", scope, out)
	}
	var d StateDigest
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("tyto_state{scope:%q} is not valid JSON: %v\n%s", scope, err, out)
	}
	return &d, out
}

// A3: a driver with only tyto_state output knows the graph, the frontier, the
// coverage and the next action.
func TestStateDigestReorients(t *testing.T) {
	srv := arsenalServer(t)
	seedLabState(t, srv)
	d, raw := digestOf(t, srv, "")

	if d.Scope != "all" {
		t.Errorf("empty scope should default to all, got %q", d.Scope)
	}
	if d.Engagement.ID != "ENG-MCP-TEST" || len(d.Engagement.InScope) == 0 {
		t.Errorf("digest lost the engagement boundary: %+v", d.Engagement)
	}
	if d.Graph == nil || d.Graph.Nodes == 0 || d.Graph.Edges == 0 {
		t.Fatalf("digest lost the asset graph: %+v", d.Graph)
	}
	for _, want := range []string{"ip", "service", "endpoint", "param", "finding"} {
		if _, ok := d.Graph.ByKind[want]; !ok {
			t.Errorf("graph digest missing kind %q (have %v)", want, kindKeys(d.Graph.ByKind))
		}
	}
	if len(d.Frontier) == 0 {
		t.Fatal("digest lost the frontier")
	}
	fr := d.Frontier[0]
	if fr.Asset != "127.0.0.1:8080" || fr.Service != "http" {
		t.Errorf("frontier entry wrong: %+v", fr)
	}
	if len(fr.Done) == 0 || len(fr.Open) == 0 {
		t.Errorf("frontier should split tested vs open directions, got done=%v open=%v", fr.Done, fr.Open)
	}
	if d.Coverage == nil || !d.Coverage.Available || d.Coverage.Anchors == 0 {
		t.Errorf("coverage rollup missing: %+v", d.Coverage)
	}
	if len(d.Findings) != 1 || d.Findings[0].Severity != "high" || !d.Findings[0].Validated {
		t.Errorf("findings section wrong: %+v", d.Findings)
	}
	if len(d.NextActions) == 0 {
		t.Fatal("digest carries no next action — a re-orienting driver would have to guess")
	}
	// The ranked next action must name a tool that is actually armed, or the
	// driver is being pointed at a dead end.
	for _, na := range d.NextActions {
		if na.Tool == "" {
			continue
		}
		if _, ok := srv.reg.Get(na.Tool); !ok {
			t.Errorf("next action names unarmed tool %q", na.Tool)
		}
	}
	if len(raw) > 8192 {
		t.Errorf("digest is %d bytes — too big to be a compaction remedy", len(raw))
	}
	t.Logf("tyto_state{all} after a 1-host/1-service/1-endpoint/1-param/1-finding discovery: %d bytes, %d graph nodes, %d edges, %d next actions",
		len(raw), d.Graph.Nodes, d.Graph.Edges, len(d.NextActions))
}

func kindKeys(m map[string]digestKind) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Every scope returns only its own section, and the counts are always there.
func TestStateDigestScopes(t *testing.T) {
	srv := arsenalServer(t)
	seedLabState(t, srv)
	for _, scope := range StateScopes {
		d, _ := digestOf(t, srv, scope)
		if d.Scope != scope {
			t.Errorf("scope %q echoed as %q", scope, d.Scope)
		}
		if len(d.Counts) == 0 {
			t.Errorf("scope %q dropped the counts header", scope)
		}
		switch scope {
		case "graph":
			if d.Graph == nil || d.Frontier != nil || d.Coverage != nil || d.Findings != nil {
				t.Errorf("scope graph should carry only the graph, got %+v", d)
			}
		case "frontier":
			if d.Frontier == nil || d.Graph != nil || d.Coverage != nil {
				t.Errorf("scope frontier should carry only the frontier, got %+v", d)
			}
		case "coverage":
			if d.Coverage == nil || d.Graph != nil || d.Frontier != nil {
				t.Errorf("scope coverage should carry only coverage, got %+v", d)
			}
		case "findings":
			if d.Findings == nil || d.Graph != nil {
				t.Errorf("scope findings should carry only findings, got %+v", d)
			}
		case "next":
			if len(d.NextActions) == 0 || d.Graph != nil {
				t.Errorf("scope next should carry only next actions, got %+v", d)
			}
		}
	}
}

// Totality: every graph kind the state actually holds appears in the digest,
// DERIVED from the graph rather than from a hardcoded list of kinds, so a new
// AssetKind cannot be silently dropped from the digest.
func TestStateDigestCoversEveryGraphKindPresent(t *testing.T) {
	srv := arsenalServer(t)
	seedLabState(t, srv)
	want := map[string]int{}
	for _, n := range srv.State().Graph() {
		want[string(n.Kind)]++
	}
	d, _ := digestOf(t, srv, "graph")
	if len(d.Graph.ByKind) != len(want) {
		t.Errorf("digest reports %d kinds, graph holds %d", len(d.Graph.ByKind), len(want))
	}
	for k, n := range want {
		got, ok := d.Graph.ByKind[k]
		if !ok {
			t.Errorf("kind %q present in the graph but missing from the digest", k)
			continue
		}
		if got.Count != n {
			t.Errorf("kind %q: digest count %d, graph holds %d", k, got.Count, n)
		}
	}
	if d.Graph.Nodes != len(srv.State().Graph()) {
		t.Errorf("node total %d != graph size %d", d.Graph.Nodes, len(srv.State().Graph()))
	}
}

// An unknown scope is a clear error naming the real ones — not a silent "all".
func TestStateDigestUnknownScope(t *testing.T) {
	srv := arsenalServer(t)
	out, isErr := srv.Call(context.Background(), "tyto_state", map[string]any{"scope": "everything"})
	if !isErr {
		t.Fatalf("unknown scope should be an error, got: %s", out)
	}
	for _, s := range StateScopes {
		if !strings.Contains(out, s) {
			t.Errorf("error should name scope %q: %s", s, out)
		}
	}
}

// Graceful degradation: an empty run, and a run with a graph but no coverage
// ledger entries, both answer honestly instead of claiming zero coverage.
func TestStateDigestDegradesWithoutCoverage(t *testing.T) {
	srv := arsenalServer(t)
	d, _ := digestOf(t, srv, "all")
	if d.Coverage == nil || d.Coverage.Available {
		t.Errorf("with no anchors recorded, coverage should report available=false: %+v", d.Coverage)
	}
	if len(d.Notes) == 0 {
		t.Error("an empty run should say so in notes")
	}

	srv2 := arsenalServer(t)
	srv2.State().AddAsset(&state.Asset{ID: "b1", Type: "service", Value: "127.0.0.1:22",
		Attrs: map[string]string{"service": "ssh", "port": "22"}})
	d2, _ := digestOf(t, srv2, "coverage")
	if d2.Coverage.Available {
		t.Error("coverage.available should stay false until an anchor is recorded")
	}
	if len(d2.Coverage.UntestedAssets) != 1 || d2.Coverage.UntestedAssets[0] != "127.0.0.1:22" {
		t.Errorf("an untouched service should be listed untested: %+v", d2.Coverage)
	}
}

// The digest is a model-facing surface, so it must respect the same quarantine
// the planner prompt does: no tool-controlled Attrs, no computed graph keys.
func TestStateDigestRespectsQuarantine(t *testing.T) {
	srv := arsenalServer(t)
	seedLabState(t, srv)
	_, raw := digestOf(t, srv, "all")
	if strings.Contains(raw, "ATTR-LEAK-CANARY") {
		t.Errorf("digest leaked quarantined Attrs free text:\n%s", raw)
	}
	if strings.Contains(raw, state.KeySep) {
		t.Errorf("digest leaked a computed graph key:\n%s", raw)
	}
	for _, n := range srv.State().Graph() {
		if strings.Contains(raw, n.Key) && n.Key != n.Value {
			t.Errorf("digest leaked graph key %q", n.Key)
		}
	}
}

// Read-only: asking for the state neither executes nor admits anything.
func TestStateDigestIsReadOnly(t *testing.T) {
	probe := probeTool()
	srv, sink := newTestServer(t, probe)
	before := sink.Len()
	if _, isErr := srv.Call(context.Background(), "tyto_state", nil); isErr {
		t.Fatal("tyto_state on an empty run should not error")
	}
	if probe.called != 0 {
		t.Errorf("tyto_state executed a tool %d time(s)", probe.called)
	}
	if sink.Len() != before {
		t.Error("tyto_state wrote an action record to the audit log; it is not an action")
	}
}
