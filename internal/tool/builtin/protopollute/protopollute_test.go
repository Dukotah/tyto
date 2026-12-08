package protopollute

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// The servers below are independent imitations of four merge behaviours, only
// one of which is a vulnerability. Nothing in the adapter knows their paths,
// their field names or their shapes; the only keys it writes are the two the
// JavaScript language defines, plus nonces it generates. In particular the
// FLATTENING and the SAFE-MERGE-WITH-ECHO servers are the two shapes a naive
// "send __proto__[x]=y and grep for x" check gets wrong, and both of them must
// come back with nothing.

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: target, Params: params,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("adapter did not succeed: %+v", res)
	}
	return res
}

// ------------------------------------------------- a JavaScript-shaped target

// protoApp imitates JavaScript's prototype chain with an explicit map: a merge
// that walks `__proto__` or `constructor.prototype` writes into proto, and every
// object the handler serialises afterwards is rendered with proto's keys
// underneath its own. persistent decides whether proto survives the request,
// which is the difference between the high and the critical form of the class.
type protoApp struct {
	proto      map[string]any
	own        map[string]any
	persistent bool
}

func newProtoApp(t *testing.T, persistent bool) (*httptest.Server, *protoApp) {
	t.Helper()
	app := &protoApp{proto: map[string]any{}, own: map[string]any{"theme": "light"}, persistent: persistent}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !app.persistent {
			app.proto = map[string]any{}
		}
		doc := readDoc(r)
		own := map[string]any{}
		for k, v := range app.own {
			own[k] = v
		}
		app.unsafeMerge(own, doc, false)
		// Two sibling objects, both rendered through the same prototype.
		out := map[string]any{"settings": app.inherited(own)}
		for k, v := range app.inherited(map[string]any{}) {
			out[k] = v
		}
		writeJSON(w, out)
	}))
	t.Cleanup(srv.Close)
	return srv, app
}

// unsafeMerge is the bug: no key filter, so the magic keys lead out of the
// object and onto the prototype.
func (a *protoApp) unsafeMerge(dst, src map[string]any, protoPath bool) {
	for k, v := range src {
		sub, isObj := v.(map[string]any)
		switch {
		case k == "__proto__" || (protoPath && k == "prototype"):
			if isObj {
				a.unsafeMerge(a.proto, sub, false)
			}
		case k == "constructor":
			if isObj {
				a.unsafeMerge(dst, sub, true)
			}
		case isObj:
			if cur, ok := dst[k].(map[string]any); ok {
				a.unsafeMerge(cur, sub, protoPath)
			} else {
				dst[k] = sub
			}
		default:
			dst[k] = v
		}
	}
}

func (a *protoApp) inherited(obj map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a.proto {
		out[k] = v
	}
	for k, v := range obj {
		out[k] = v
	}
	return out
}

// readDoc accepts both of the vectors a real merge endpoint accepts: a JSON body
// and bracket-notation query parameters.
func readDoc(r *http.Request) map[string]any {
	if b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20)); len(strings.TrimSpace(string(b))) > 0 {
		var doc map[string]any
		if json.Unmarshal(b, &doc) == nil {
			return doc
		}
		return map[string]any{}
	}
	return nestBrackets(r.URL.Query())
}

// nestBrackets expands a[b][c]=v, which is what mainstream query parsers do.
func nestBrackets(q url.Values) map[string]any {
	out := map[string]any{}
	for name, vals := range q {
		keys := splitBrackets(name)
		node := out
		for _, k := range keys[:len(keys)-1] {
			nxt, ok := node[k].(map[string]any)
			if !ok {
				nxt = map[string]any{}
				node[k] = nxt
			}
			node = nxt
		}
		node[keys[len(keys)-1]] = vals[0]
	}
	return out
}

func splitBrackets(name string) []string {
	i := strings.Index(name, "[")
	if i < 0 {
		return []string{name}
	}
	keys := []string{name[:i]}
	for _, part := range strings.Split(name[i:], "[") {
		if part = strings.TrimSuffix(part, "]"); part != "" {
			keys = append(keys, part)
		}
	}
	return keys
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(v)
	_, _ = w.Write(b)
}

// ------------------------------------------------------------- the true positive

func TestFindsPrototypePollutionAndNamesTheVector(t *testing.T) {
	srv, _ := newProtoApp(t, false)
	res := run(t, srv.URL+"/api/prefs", nil)

	if len(res.Findings) == 0 {
		t.Fatalf("the merge walks __proto__ and the injected property surfaced on a sibling "+
			"object; nothing was reported (%s)", res.Output)
	}
	vectors := map[string]bool{}
	for _, f := range res.Findings {
		if f.Severity != state.SeverityHigh {
			t.Errorf("a per-request pollution is high; got %v", f.Severity)
		}
		if !f.Validated {
			t.Error("the property was directly observed outside the container it was sent in")
		}
		if !strings.Contains(strings.ToLower(f.Title), "prototype pollution") {
			t.Errorf("title does not name the class: %q", f.Title)
		}
		// The CONTROL is what makes the claim honest, so it has to be in the
		// evidence a reader checks, not only in the adapter's reasoning.
		if !strings.Contains(f.Evidence, "did NOT surface outside it") {
			t.Errorf("evidence does not record the non-magic control:\n%s", f.Evidence)
		}
		if !strings.Contains(f.Evidence, "response path(s)") {
			t.Errorf("evidence does not say where the property surfaced:\n%s", f.Evidence)
		}
		if !strings.Contains(f.Evidence, "$.") {
			t.Errorf("the path-aware read should quote a JSON path:\n%s", f.Evidence)
		}
		vectors[f.Title] = true
	}
	// Both vectors are real on this target and both must be found: a query-string
	// parser and a JSON body merge are different code paths in a real app.
	var query, body bool
	for title := range vectors {
		if strings.Contains(title, "query-string") {
			query = true
		}
		if strings.Contains(title, "JSON request body") {
			body = true
		}
	}
	if !query || !body {
		t.Errorf("want both vectors reported, got query=%v body=%v: %v", query, body, vectors)
	}
	// And both magic key paths, because an application may filter one and not
	// the other.
	var proto, ctor bool
	for _, f := range res.Findings {
		if f.Param == "__proto__" {
			proto = true
		}
		if f.Param == "constructor.prototype" {
			ctor = true
		}
	}
	if !proto || !ctor {
		t.Errorf("want both __proto__ and constructor.prototype reported, got %v / %v", proto, ctor)
	}
}

func TestPersistentPollutionIsCriticalAndProvenByACleanRequest(t *testing.T) {
	srv, _ := newProtoApp(t, true)
	res := run(t, srv.URL+"/api/prefs", map[string]string{"persist": "on"})

	if len(res.Findings) == 0 {
		t.Fatalf("nothing reported against a persistently polluting target (%s)", res.Output)
	}
	f := res.Findings[0]
	if f.Severity != state.SeverityCritical {
		t.Errorf("a pollution that outlives the request is critical; got %v", f.Severity)
	}
	if !strings.Contains(f.Evidence, "persistence: a CLEAN GET") {
		t.Errorf("the persistence proof must be in the evidence:\n%s", f.Evidence)
	}
	if !strings.Contains(f.Description, "process-wide and persistent") {
		t.Errorf("the scope of the effect must be stated: %q", f.Description)
	}
}

// Without persist=on the adapter must not run the persistence probe, and must
// say so rather than leaving the reader to assume it did.
func TestPersistenceProbeIsOffByDefaultAndApprovalGated(t *testing.T) {
	// EVERY invocation is gated, including the default. The default probe writes
	// the magic keys at the target's merge; whether that write outlives the
	// request is a property of the TARGET, not of this adapter, so gating only
	// the follow-up look would have gated the evidence and not the act.
	for _, params := range []map[string]string{
		nil, {}, {"persist": "off"}, {"persist": "on"}, {"persist": "1"},
		{"persist": "TRUE"}, {"persist": "yes"}, {"reset_path": "/reset"},
	} {
		if !New().NeedsApproval(params) {
			t.Errorf("params %v: a probe that may write onto a prototype shared by the whole "+
				"target process MUST force operator approval", params)
		}
	}
	srv, _ := newProtoApp(t, true)
	res := run(t, srv.URL+"/api/prefs", nil)
	if !strings.Contains(res.Output, "persistence probe not run") {
		t.Errorf("the status must say the persistence probe was skipped: %q", res.Output)
	}
	for _, f := range res.Findings {
		if f.Severity == state.SeverityCritical {
			t.Error("critical is the persistent form; it cannot be claimed without the persistence proof")
		}
	}
}

func TestRiskIsHighAndFlat(t *testing.T) {
	if New().MaxRisk() != action.RiskHigh {
		t.Error("a write that lands on a prototype shared by the whole target process is high risk")
	}
	// EXPLOIT, like racecheck: the success condition is that shared state on the
	// target changed. Declaring `scan` let this adapter into every engagement
	// that allows scanning.
	if New().Category() != action.CategoryExploit {
		t.Errorf("category = %v, want exploit for a probe whose success condition is a write "+
			"onto state shared by the target process", New().Category())
	}
	if _, ok := any(New()).(interface {
		NeedsApproval(map[string]string) bool
	}); !ok {
		t.Error("protopollute must implement tool.ApprovalGater")
	}
}

// ------------------------------------------------- the shapes that must NOT fire

// THE DECOY. A safe merge that refuses the magic keys AND echoes the submitted
// document back. The echo puts the nonce in the response, so a detector that
// greps for its nonce fires here; a path-aware one sees the nonce only at the
// path it was sent to and says nothing.
func TestSafeMergeThatEchoesTheRequestIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc := readDoc(r)
		merged := map[string]any{"display_name": "guest"}
		var ignored []string
		for k, v := range doc {
			if k == "__proto__" || k == "constructor" || k == "prototype" {
				ignored = append(ignored, k)
				continue
			}
			merged[k] = v
		}
		writeJSON(w, map[string]any{"merged": merged, "ignored": ignored, "received": doc})
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL+"/api/profile", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("a merge that refuses the magic keys must not be claimed, however loudly it "+
			"echoes the request; got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "0 confirmed") {
		t.Errorf("want a clean nothing-to-test status, got %q", res.Output)
	}
}

// THE OTHER DECOY SHAPE. A merge that flattens EVERY nested object to the top
// level. The magic-key probe surfaces, so it looks exactly like a pollution —
// but the non-magic control surfaces too, which means the result said nothing
// about prototypes. The whole location is dropped.
func TestIndiscriminateFlatteningMergeIsNotClaimed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{"theme": "light"}
		var flatten func(m map[string]any)
		flatten = func(m map[string]any) {
			for k, v := range m {
				if sub, ok := v.(map[string]any); ok {
					flatten(sub)
					continue
				}
				out[k] = v
			}
		}
		flatten(readDoc(r))
		writeJSON(w, out)
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL+"/api/flat", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("an endpoint that flattens everything proves nothing about prototypes; got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "dropped as indiscriminate") {
		t.Errorf("the control's verdict must be stated, not silent: %q", res.Output)
	}
}

func TestInertEndpointIsNothingToTest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"status": "ok"})
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL+"/healthz", nil)
	if len(res.Findings) != 0 {
		t.Fatalf("want no findings, got %+v", res.Findings)
	}
	if !strings.Contains(res.Output, "0 confirmed") {
		t.Errorf("got %q", res.Output)
	}
}

// The path-aware read is the discriminator the two decoys above turn on, so it
// is also tested directly: the same property name at an echo path and at an
// inherited path must be told apart.
func TestPathAwareReadSeparatesEchoFromInheritance(t *testing.T) {
	const key = "tytoppdeadbeef"
	echo := fmt.Sprintf(`{"merged":{"a":1},"received":{"__proto__":{%q:"v"}}}`, key)
	if out, parsed, paths := surfacedOutsideMagic(echo, key); out {
		t.Errorf("an echo under __proto__ was read as inheritance (parsed=%v, paths=%v)", parsed, paths)
	}
	inherit := fmt.Sprintf(`{"settings":{%q:"v","theme":"light"},%q:"v"}`, key, key)
	out, parsed, paths := surfacedOutsideMagic(inherit, key)
	if !out || !parsed {
		t.Fatalf("inheritance was not recognised (out=%v parsed=%v)", out, parsed)
	}
	if len(paths) != 2 {
		t.Errorf("want both non-magic paths recorded, got %v", paths)
	}
	// Both at once: the echo AND the inherited copy. The inherited copy wins,
	// because an echo cannot explain it.
	both := fmt.Sprintf(`{"received":{"__proto__":{%q:"v"}},"settings":{%q:"v"}}`, key, key)
	if out, _, _ := surfacedOutsideMagic(both, key); !out {
		t.Error("a response that both echoes and inherits must still be a finding")
	}
	// Non-JSON: no path exists, so the weaker rule applies — present, and no
	// magic key anywhere, or it could be a verbatim echo.
	if out, parsed, _ := surfacedOutsideMagic("<p>set "+key+"=v</p>", key); !out || parsed {
		t.Errorf("non-JSON present-and-not-echoed should pass the weak rule (out=%v parsed=%v)", out, parsed)
	}
	if out, _, _ := surfacedOutsideMagic("<pre>{\"__proto__\":{\""+key+"\":\"v\"}}</pre>", key); out {
		t.Error("a non-JSON body quoting the wrapper could be an echo and must not be claimed")
	}
}
